use tracing::debug;

use crate::sockets::WasiSocketsCtx;
use std::net::{IpAddr, ToSocketAddrs};
use std::str::FromStr;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};
use tokio::runtime::Handle;
use tokio::sync::{Semaphore, oneshot};

// Running OS calls keep their slots after guest cancellation or timeout.
static LOOKUP_SLOTS: LazyLock<Arc<Semaphore>> = LazyLock::new(|| Arc::new(Semaphore::new(16)));

// A pending lookup keeps its timer driver alive across fallback startup.
#[derive(Clone)]
struct LookupClock {
    handle: Handle,
    _keep_alive: Option<Arc<oneshot::Sender<()>>>,
}

static LOOKUP_CLOCK: Mutex<Option<LookupClock>> = Mutex::new(None);

pub(crate) fn use_fallback_clock(handle: &Handle) {
    *LOOKUP_CLOCK.lock().unwrap() = Some(LookupClock {
        handle: handle.clone(),
        _keep_alive: None,
    });
}

fn lookup_clock() -> Result<LookupClock, ErrorCode> {
    let mut current = LOOKUP_CLOCK.lock().unwrap();
    if let Some(clock) = &*current {
        return Ok(clock.clone());
    }
    let (keep_alive, stopped) = oneshot::channel();
    let (send, recv) = std::sync::mpsc::sync_channel::<tokio::runtime::Runtime>(1);
    std::thread::Builder::new()
        .name("wasi-dns-clock".into())
        .spawn(move || {
            if let Ok(clock) = recv.recv() {
                let _ = clock.block_on(stopped);
            }
        })
        .map_err(|_| ErrorCode::TemporaryResolverFailure)?;
    let clock = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .map_err(|_| ErrorCode::TemporaryResolverFailure)?;
    let handle = clock.handle().clone();
    send.send(clock)
        .expect("clock thread is waiting for its runtime");
    let clock = LookupClock {
        handle,
        _keep_alive: Some(Arc::new(keep_alive)),
    };
    *current = Some(clock.clone());
    Ok(clock)
}

/// Maximum length, in bytes, of a name that a guest may ask to resolve.
///
/// DNS has a mostly 253-byte limit anyway
/// (https://www.rfc-editor.org/info/rfc1035/#section-2.3.4) so this serves as a
/// gate on incoming names so we don't even have to process/parse names that a
/// longer than this.
const MAX_NAME_LEN: usize = 512;

#[derive(Debug, Clone)]
#[allow(unused, reason = "want to retain parity with the WIT enum")]
pub enum ErrorCode {
    AccessDenied,
    InvalidArgument,
    NameUnresolvable,
    TemporaryResolverFailure,
    PermanentResolverFailure,
    Other,
}

pub(crate) fn resolve_addresses(
    ctx: &WasiSocketsCtx,
    name: String,
) -> impl Future<Output = Result<Vec<IpAddr>, ErrorCode>> + Send + use<> {
    let allowed = ctx.allowed_network_uses.ip_name_lookup;
    let timeout = ctx.ip_name_lookup_timeout;

    async move {
        if !allowed {
            return Err(ErrorCode::PermanentResolverFailure);
        }

        if name.len() > MAX_NAME_LEN {
            return Err(ErrorCode::InvalidArgument);
        }

        // `url::Host::parse` serves us two purposes:
        // 1. validate the input is a valid domain name or IP,
        // 2. convert unicode domains to punycode.
        let domain = match url::Host::parse(&name) {
            Ok(url::Host::Domain(domain)) => domain,
            Ok(url::Host::Ipv4(addr)) => return Ok(vec![IpAddr::V4(addr)]),
            Ok(url::Host::Ipv6(addr)) => return Ok(vec![IpAddr::V6(addr)]),
            // `url::Host::parse` doesn't understand bare IPv6 addresses without [brackets]
            Err(_) if let Ok(addr) = std::net::Ipv6Addr::from_str(&name) => {
                return Ok(vec![IpAddr::V6(addr)]);
            }
            Err(_) => return Err(ErrorCode::InvalidArgument),
        };

        lookup(timeout, LOOKUP_SLOTS.clone(), move || {
            let addrs = (domain.as_str(), 0).to_socket_addrs().map_err(|e| {
                debug!("DNS resolution of `{}` failed because: {}", domain, e);
                // If/when we use `getaddrinfo` directly, map the error properly.
                ErrorCode::NameUnresolvable
            })?;
            Ok(addrs.map(|addr| addr.ip().to_canonical()).collect())
        })
        .await
    }
}

async fn lookup<T: Send + 'static>(
    timeout: Duration,
    slots: Arc<Semaphore>,
    work: impl FnOnce() -> Result<T, ErrorCode> + Send + 'static,
) -> Result<T, ErrorCode> {
    if timeout.is_zero() {
        return Err(ErrorCode::TemporaryResolverFailure);
    }
    let permit = slots
        .try_acquire_owned()
        .map_err(|_| ErrorCode::TemporaryResolverFailure)?;
    let start = Instant::now();
    let clock = crate::runtime::with_ambient_tokio_runtime(lookup_clock)?;
    let mut worker = crate::runtime::spawn_blocking(move || {
        let _permit = permit;
        // The guest may stop polling while the worker is queued or running.
        if start.elapsed() >= timeout {
            return Err(ErrorCode::TemporaryResolverFailure);
        }
        let result = work();
        if start.elapsed() >= timeout {
            return Err(ErrorCode::TemporaryResolverFailure);
        }
        result
    });
    let wait = {
        let _enter = clock.handle.enter();
        tokio::time::timeout(timeout.saturating_sub(start.elapsed()), &mut *worker)
    };
    wait.await
        .map_err(|_| ErrorCode::TemporaryResolverFailure)?
        .map_err(|_| ErrorCode::NameUnresolvable)?
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::Notify;

    fn assert_busy(slots: Arc<Semaphore>) {
        let job = lookup(Duration::from_secs(60), slots, || Ok(()));
        assert!(matches!(
            crate::runtime::poll_noop(std::pin::pin!(job)),
            Some(Err(ErrorCode::TemporaryResolverFailure))
        ));
    }

    async fn assert_reusable(slots: Arc<Semaphore>) {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match lookup(Duration::from_secs(1), slots.clone(), || Ok(7)).await {
                    Ok(value) => break assert_eq!(value, 7),
                    Err(ErrorCode::TemporaryResolverFailure) => tokio::task::yield_now().await,
                    other => panic!("{other:?}"),
                }
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn permissions_literals_and_expired_deadline() {
        let mut ctx = WasiSocketsCtx::default();
        assert_eq!(ctx.ip_name_lookup_timeout, Duration::from_secs(30));
        assert!(matches!(
            resolve_addresses(&ctx, "127.0.0.1".into()).await,
            Err(ErrorCode::PermanentResolverFailure)
        ));
        ctx.allowed_network_uses.ip_name_lookup = true;
        ctx.set_ip_name_lookup_timeout(Duration::ZERO);
        for (literal, address) in [("127.0.0.1", "127.0.0.1"), ("::1", "::1"), ("[::1]", "::1")] {
            assert_eq!(
                resolve_addresses(&ctx, literal.into()).await.unwrap(),
                [address.parse::<IpAddr>().unwrap()]
            );
        }
        assert!(matches!(
            resolve_addresses(&ctx, "invalid name".into()).await,
            Err(ErrorCode::InvalidArgument)
        ));
        assert!(matches!(
            resolve_addresses(&ctx, "localhost".into()).await,
            Err(ErrorCode::TemporaryResolverFailure)
        ));
        ctx.set_ip_name_lookup_timeout(Duration::from_secs(5));
        assert!(
            !resolve_addresses(&ctx, "localhost".into())
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn timeout_configuration_is_captured_per_lookup() {
        let mut builder = crate::WasiCtxBuilder::new();
        builder
            .ip_name_lookup_timeout(Duration::ZERO)
            .allow_ip_name_lookup(true);
        let mut ctx = builder.build().sockets;
        let expired = resolve_addresses(&ctx, "localhost".into());
        ctx.set_ip_name_lookup_timeout(Duration::from_secs(5));
        assert!(matches!(
            expired.await,
            Err(ErrorCode::TemporaryResolverFailure)
        ));
        assert!(
            !resolve_addresses(&ctx, "localhost".into())
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn lookup_after_runtime_shutdown() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let handle = rt.handle().clone();
        drop(rt);
        let mut ctx = WasiSocketsCtx::default();
        ctx.allowed_network_uses.ip_name_lookup = true;
        assert!(matches!(
            handle.block_on(resolve_addresses(&ctx, "localhost".into())),
            Err(ErrorCode::NameUnresolvable)
        ));
    }

    #[test]
    fn deadline_without_caller_timers() {
        tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .build()
            .unwrap()
            .block_on(async {
                let (release, wait) = std::sync::mpsc::channel::<()>();
                let blocker = crate::runtime::spawn_blocking(move || {
                    wait.recv_timeout(Duration::from_secs(5))
                });
                let slots = Arc::new(Semaphore::new(2));
                let mut late =
                    std::pin::pin!(lookup(Duration::from_millis(10), slots.clone(), || {
                        panic!("expired lookup started")
                    }));
                assert!(crate::runtime::poll_noop(late.as_mut()).is_none());
                let mut deadline =
                    std::pin::pin!(lookup(Duration::from_millis(10), slots.clone(), || Ok(())));
                assert!(crate::runtime::poll_noop(deadline.as_mut()).is_none());
                std::thread::spawn(|| crate::runtime::with_ambient_tokio_runtime(|| ()))
                    .join()
                    .unwrap();
                assert!(matches!(
                    deadline.await,
                    Err(ErrorCode::TemporaryResolverFailure)
                ));
                release.send(()).unwrap();
                blocker.await.unwrap();
                // Drain the blocking queue before polling the expired lookup again.
                crate::runtime::spawn_blocking(|| ()).await;
                assert!(matches!(
                    late.await,
                    Err::<(), _>(ErrorCode::TemporaryResolverFailure)
                ));
                assert_eq!(
                    lookup(Duration::from_secs(5), slots, || Ok(7))
                        .await
                        .unwrap(),
                    7
                );
            });
    }

    #[test]
    fn cancellation_before_worker_start() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        runtime.block_on(async {
            let (release, wait) = oneshot::channel();
            let blocker = crate::runtime::spawn_blocking(move || wait.blocking_recv());
            let slots = Arc::new(Semaphore::new(1));
            let ran = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let worker_ran = ran.clone();
            {
                let mut job =
                    std::pin::pin!(lookup(Duration::from_secs(60), slots.clone(), move || {
                        worker_ran.store(true, std::sync::atomic::Ordering::SeqCst);
                        Ok(())
                    }));
                assert!(crate::runtime::poll_noop(job.as_mut()).is_none());
                assert_busy(slots.clone());
            }
            release.send(()).unwrap();
            blocker.await.unwrap();
            assert_reusable(slots.clone()).await;
            assert!(!ran.load(std::sync::atomic::Ordering::SeqCst));
        });
    }

    #[tokio::test]
    async fn deadline_and_cancellation_keep_worker_budget() {
        for cancel in [false, true] {
            let slots = Arc::new(Semaphore::new(1));
            let entered = Arc::new(Notify::new());
            let worker_entered = entered.clone();
            let (release, wait) = oneshot::channel();
            let job = tokio::spawn(lookup(
                if cancel {
                    Duration::from_secs(60)
                } else {
                    Duration::from_millis(50)
                },
                slots.clone(),
                move || {
                    worker_entered.notify_one();
                    wait.blocking_recv().unwrap();
                    Ok(42)
                },
            ));
            tokio::time::timeout(Duration::from_secs(5), entered.notified())
                .await
                .unwrap();
            if cancel {
                job.abort();
                assert!(
                    tokio::time::timeout(Duration::from_secs(5), job)
                        .await
                        .unwrap()
                        .unwrap_err()
                        .is_cancelled()
                );
            } else {
                assert!(matches!(
                    tokio::time::timeout(Duration::from_secs(5), job)
                        .await
                        .unwrap()
                        .unwrap(),
                    Err(ErrorCode::TemporaryResolverFailure)
                ));
            }
            assert_busy(slots.clone());
            release.send(()).unwrap();
            assert_reusable(slots.clone()).await;
            assert!(matches!(
                lookup(Duration::from_secs(1), slots, || {
                    Err::<(), _>(ErrorCode::NameUnresolvable)
                })
                .await,
                Err(ErrorCode::NameUnresolvable)
            ));
        }
    }
}
