//! Tasks that end with whoever started them.

use std::time::Duration;

use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

/// How long [`TaskGroup::stop`] waits for tasks that have something to finish.
const TIME_TO_FINISH: Duration = Duration::from_secs(10);

/// Tasks that are stopped together, whichever clone started them.
#[derive(Clone, Default)]
pub struct TaskGroup {
    stopping: CancellationToken,
    out_of_time: CancellationToken,
    tasks: TaskTracker,
}

impl TaskGroup {
    /// Runs `task` until the group stops, which drops it at once.
    pub fn spawn(&self, task: impl Future<Output = ()> + Send + 'static) {
        let stopping = self.stopping.clone();
        self.tasks.spawn(stopping.run_until_cancelled_owned(task));
    }

    /// Runs `task`, which ends by itself soon after [`Self::stopping`].
    pub fn spawn_finishing(&self, task: impl Future<Output = ()> + Send + 'static) {
        let out_of_time = self.out_of_time.clone();
        self.tasks
            .spawn(out_of_time.run_until_cancelled_owned(task));
    }

    /// Cancelled when the group stops.
    pub fn stopping(&self) -> CancellationToken {
        self.stopping.clone()
    }

    /// Fails once the group stops, after which [`Self::spawn`] runs nothing.
    pub fn ensure_running(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            !self.stopping.is_cancelled(),
            "this node was stopped or restarted meanwhile; try again"
        );
        Ok(())
    }

    /// Returns once no task is left.
    pub async fn stop(&self) {
        self.stopping.cancel();
        self.tasks.close();
        let finished = tokio::time::timeout(TIME_TO_FINISH, self.tasks.wait()).await;
        if finished.is_err() {
            tracing::warn!(
                left = self.tasks.len(),
                "stopping tasks that did not finish"
            );
            self.out_of_time.cancel();
            self.tasks.wait().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::future::pending;

    use tokio::sync::oneshot;

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn no_task_is_left_after_a_stop() {
        let group = TaskGroup::default();
        let (dropped_at_once, first) = oneshot::channel::<()>();
        group.spawn(async move {
            let _held = dropped_at_once;
            pending().await
        });
        let (finished, second) = oneshot::channel();
        let stopping = group.stopping();
        group.clone().spawn_finishing(async move {
            stopping.cancelled().await;
            tokio::time::sleep(TIME_TO_FINISH / 2).await;
            finished.send(()).unwrap();
        });
        let (never_finished, third) = oneshot::channel::<()>();
        group.spawn_finishing(async move {
            let _held = never_finished;
            pending().await
        });

        group.stop().await;

        assert!(first.await.is_err());
        assert_eq!(second.await, Ok(()));
        assert!(third.await.is_err());
        assert!(group.tasks.is_empty());
    }

    #[tokio::test]
    async fn nothing_starts_in_a_group_that_has_stopped() {
        let group = TaskGroup::default();
        group.stop().await;
        let (started, start) = oneshot::channel();

        group.spawn(async move { started.send(()).unwrap() });

        assert!(start.await.is_err(), "the task ran");
    }
}
