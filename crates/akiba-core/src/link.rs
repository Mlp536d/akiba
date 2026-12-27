//! One connection, as a reader task and a writer task: the runtime never waits
//! for the network, and no read is ever cancelled halfway through a frame.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{Instant, timeout, timeout_at};
use zeroize::Zeroizing;

use crate::framing::{FrameOpener, FrameSealer, read_frame_within, write_frame};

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
    /// The keys of the phrase exchange that opened the connection, once it goes on
    /// as a session.
    sealed: Option<Mutex<(FrameSealer, FrameOpener)>>,
    _reader: Task,
}

impl Link {
    /// Each frame received goes to `inbox` through `wrap`, then `None` once the
    /// connection is over: also when a frame is longer than `max`, before it is
    /// read. `keep` lives until the last frame is written.
    pub(crate) fn open<S, M>(
        stream: S,
        inbox: mpsc::Sender<M>,
        wrap: impl Fn(Option<Vec<u8>>) -> M + Clone + Send + Sync + 'static,
        writers: &mut JoinSet<()>,
        keep: Option<Arc<Task>>,
        max: usize,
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
                let frame = read_frame_within(&mut reading, max).await.ok();
                let over = frame.is_none();
                if inbox.send(wrap(frame)).await.is_err() || over {
                    return;
                }
            }
        });
        Link {
            queue,
            sealed: None,
            _reader: reader,
        }
    }

    /// From now on, every frame is sealed and opened with these keys, in the order of
    /// the exchange they come from.
    pub(crate) fn seal(&mut self, sealer: FrameSealer, opener: FrameOpener) {
        self.sealed = Some(Mutex::new((sealer, opener)));
    }

    /// Queues a frame; `false` if the connection is lost or stuck, or the frame could
    /// not be sealed: the connection must then be closed.
    pub(crate) fn send(&self, frame: Vec<u8>) -> bool {
        let frame = match &self.sealed {
            None => frame,
            Some(keys) => {
                let mut keys = keys.lock().unwrap_or_else(PoisonError::into_inner);
                match keys.0.seal_bytes(&frame) {
                    Ok(sealed) => sealed,
                    Err(_) => return false,
                }
            }
        };
        self.queue.try_send(frame).is_ok()
    }

    /// Frames queued and not yet taken by the writer: what the other side has
    /// not drained. Past [`QUEUE`], [`Link::send`] fails.
    pub(crate) fn pending(&self) -> usize {
        QUEUE.saturating_sub(self.queue.capacity())
    }

    /// A frame received, as it was before sealing; `None` if it is not the next one
    /// of the other side: the connection must then be closed.
    pub(crate) fn unseal(&self, frame: Vec<u8>) -> Option<Zeroizing<Vec<u8>>> {
        let Some(keys) = &self.sealed else {
            return Some(Zeroizing::new(frame));
        };
        let mut keys = keys.lock().unwrap_or_else(PoisonError::into_inner);
        keys.1.open_bytes(&frame).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::framing::{MAX_FRAME, read_frame};

    #[tokio::test(start_paused = true)]
    async fn a_link_tells_how_many_frames_wait() {
        // A buffer of one frame, and nobody reading.
        let (ours, mut theirs) = tokio::io::duplex(64);
        let (inbox, _messages) = mpsc::channel(8);
        let mut writers = JoinSet::new();
        let link = Link::open(ours, inbox, |frame| frame, &mut writers, None, MAX_FRAME);
        assert_eq!(link.pending(), 0);
        for _ in 0..10 {
            assert!(link.send(vec![0; 60]));
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
        // One or two are in the stream or being written, the rest wait.
        assert!((8..=9).contains(&link.pending()), "{}", link.pending());
        // Read, they drain.
        for _ in 0..10 {
            read_frame(&mut theirs).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(link.pending(), 0);
        // Past the queue, a frame is refused.
        for _ in 0..QUEUE + 1 {
            link.send(vec![0; 60]);
        }
        assert!(!link.send(vec![0; 60]));
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_reader_does_not_keep_a_dropped_link() {
        let (ours, mut theirs) = tokio::io::duplex(64);
        let (inbox, _messages) = mpsc::channel(8);
        let mut writers = JoinSet::new();
        let link = Link::open(ours, inbox, |frame| frame, &mut writers, None, MAX_FRAME);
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
