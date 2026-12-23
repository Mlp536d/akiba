//! One connection, as a reader task and a writer task: the runtime never waits
//! for the network, and no read is ever cancelled halfway through a frame.

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{Instant, timeout, timeout_at};

use crate::framing::{read_frame, write_frame};

/// Frames waiting to be written. Past it the other side is not reading.
const QUEUE: usize = 256;
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);

/// A task stopped when this is dropped.
pub(crate) struct Task(JoinHandle<()>);

impl Task {
    pub(crate) fn spawn(future: impl Future<Output = ()> + Send + 'static) -> Task {
        Task(tokio::spawn(future))
    }
}

impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Dropping it stops reading, writes what is queued, then closes.
pub(crate) struct Link {
    queue: mpsc::Sender<Vec<u8>>,
    _reader: Task,
}

impl Link {
    /// Each frame received goes to `inbox` through `wrap`, then `None` once the
    /// connection is over. `keep` lives until the last frame is written.
    pub(crate) fn open<S, M>(
        stream: S,
        inbox: mpsc::Sender<M>,
        wrap: impl Fn(Option<Vec<u8>>) -> M + Clone + Send + Sync + 'static,
        writers: &mut JoinSet<()>,
        keep: Option<Arc<Task>>,
    ) -> Link
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
        M: Send + 'static,
    {
        let (mut reading, mut writing) = tokio::io::split(stream);
        let (queue, mut queued) = mpsc::channel::<Vec<u8>>(QUEUE);
        let (failed, wrap_failed) = (inbox.clone(), wrap.clone());
        writers.spawn(async move {
            let _keep = keep;
            // Once the link is dropped, for the frames left all together.
            let mut end = None;
            while let Some(frame) = queued.recv().await {
                let mut deadline = Instant::now() + WRITE_TIMEOUT;
                if queued.is_closed() {
                    deadline = *end.get_or_insert(deadline);
                }
                let written = timeout_at(deadline, write_frame(&mut writing, &frame)).await;
                if !matches!(written, Ok(Ok(()))) {
                    let _ = failed.send(wrap_failed(None)).await;
                    return;
                }
            }
            let _ = timeout(WRITE_TIMEOUT, writing.shutdown()).await;
        });
        let reader = Task::spawn(async move {
            loop {
                let frame = read_frame(&mut reading).await.ok();
                let over = frame.is_none();
                if inbox.send(wrap(frame)).await.is_err() || over {
                    return;
                }
            }
        });
        Link {
            queue,
            _reader: reader,
        }
    }

    /// Queues a frame; `false` if the connection is lost or stuck.
    pub(crate) fn send(&self, frame: Vec<u8>) -> bool {
        self.queue.try_send(frame).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_slow_reader_does_not_keep_a_dropped_link() {
        let (ours, mut theirs) = tokio::io::duplex(64);
        let (inbox, _messages) = mpsc::channel(8);
        let mut writers = JoinSet::new();
        let link = Link::open(ours, inbox, |frame| frame, &mut writers, None);
        for _ in 0..100 {
            assert!(link.send(vec![0; 60]));
        }
        drop(link);
        let slow = async {
            while read_frame(&mut theirs).await.is_ok() {
                tokio::time::sleep(Duration::from_secs(20)).await;
            }
        };
        let finished = timeout(Duration::from_secs(70), writers.join_next());
        let (finished, ()) = tokio::join!(finished, slow);
        assert!(finished.is_ok());
    }
}
