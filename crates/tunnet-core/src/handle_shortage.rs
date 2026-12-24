//! For tests: a process that has run out of file handles.

use std::fs::File;
use std::os::fd::AsRawFd;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::time::Duration;

use tracing::subscriber::DefaultGuard;
use tracing::{Event, Id, Level, Metadata, Subscriber, span};

const IS_ALONE: &str = "TUNNET_TEST_IS_ALONE";
const WATCHED: Duration = Duration::from_secs(3);
/// More errors in [`WATCHED`] than a listener that pauses can report.
const TOO_MANY: usize = 20;

/// Runs the async rest of a test in a process of its own, because a shortage
/// would disturb the others. `test` is the path of the test in its crate.
pub fn run_alone(test: &str, rest: impl Future<Output = ()>) {
    if std::env::var_os(IS_ALONE).is_some() {
        let mut runtime = tokio::runtime::Builder::new_current_thread();
        return runtime.enable_all().build().unwrap().block_on(rest);
    }
    let run = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test, "--nocapture"])
        .env(IS_ALONE, "")
        .output()
        .unwrap();
    let output = [run.stdout, run.stderr].concat();
    let output = String::from_utf8_lossy(&output);
    assert!(run.status.success(), "{output}");
    assert!(output.contains("1 passed"), "{output}");
}

/// The process gets no new file handle until this is dropped.
pub struct Shortage {
    limit: libc::rlimit,
    warnings: Warnings,
    _log: DefaultGuard,
}

impl Shortage {
    pub fn begin() -> Self {
        let warnings = Warnings::default();
        let log = tracing::subscriber::set_default(warnings.clone());
        // The system gives the lowest free number, and none from the limit on.
        let lowest_free = File::open("/dev/null").unwrap().as_raw_fd();
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `limit` outlives both calls.
        unsafe {
            assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit), 0);
            let lowered = libc::rlimit {
                rlim_cur: lowest_free as libc::rlim_t,
                ..limit
            };
            assert_eq!(libc::setrlimit(libc::RLIMIT_NOFILE, &lowered), 0);
        }
        Self {
            limit,
            warnings,
            _log: log,
        }
    }

    /// Fails if a listener that cannot accept a connection tries again at once.
    pub async fn expect_patience(&self) {
        let reported = async {
            while self.warnings.count() == 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        let reported = tokio::time::timeout(Duration::from_secs(20), reported).await;
        reported.expect("no listener reports an error");
        tokio::time::sleep(WATCHED).await;
        let count = self.warnings.count();
        assert!(count < TOO_MANY, "{count} errors in {WATCHED:?}");
    }
}

impl Drop for Shortage {
    fn drop(&mut self) {
        // SAFETY: the limit is a valid one, that of before.
        let restored = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &self.limit) };
        assert_eq!(restored, 0);
    }
}

/// Counts the warnings of this workspace.
#[derive(Clone, Default)]
struct Warnings(Arc<AtomicUsize>);

impl Warnings {
    fn count(&self) -> usize {
        self.0.load(SeqCst)
    }
}

impl Subscriber for Warnings {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        *metadata.level() == Level::WARN && metadata.target().starts_with("tunnet_")
    }

    fn event(&self, _: &Event<'_>) {
        self.0.fetch_add(1, SeqCst);
    }

    fn new_span(&self, _: &span::Attributes<'_>) -> Id {
        Id::from_u64(1)
    }

    fn record(&self, _: &Id, _: &span::Record<'_>) {}
    fn record_follows_from(&self, _: &Id, _: &Id) {}
    fn enter(&self, _: &Id) {}
    fn exit(&self, _: &Id) {}
}
