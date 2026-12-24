//! Pseudo-terminal for the debuggee, so its I/O never mixes with gdb's MI pipes.

use cutegdb_mi::LockExt;
use nix::errno::Errno;
use nix::fcntl::{FcntlArg, OFlag, fcntl};
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use std::collections::VecDeque;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, mpsc as std_mpsc};
use tokio::sync::{mpsc, oneshot};

/// What the pty reader sends: the debuggee's output, and the answer to a drain request.
pub enum TtyMessage {
    Text(String),
    InputError(std::io::Error),
    /// Everything the debuggee had written when the drain was requested has been sent before this.
    Drained(oneshot::Sender<()>),
}

pub struct InferiorTty {
    path: PathBuf,
    input: Arc<Mutex<VecDeque<u8>>>,
    // Keeping the slave open stops reads on the master failing with EIO between runs.
    _slave: OwnedFd,
    drains: std_mpsc::Sender<oneshot::Sender<()>>,
    /// Written to wake the worker for input or a drain.
    wake: OwnedFd,
}

/// The size programs see for their terminal; without one they see 0×0.
const COLUMNS: u16 = 120;
const ROWS: u16 = 40;
const INPUT_LIMIT: usize = 128 * 1024;

impl InferiorTty {
    /// Opens a pty; everything the debuggee writes is sent to `output` in raw chunks.
    pub fn open(output: mpsc::UnboundedSender<TtyMessage>) -> nix::Result<Self> {
        let size = nix::pty::Winsize { ws_row: ROWS, ws_col: COLUMNS, ws_xpixel: 0, ws_ypixel: 0 };
        let pty = nix::pty::openpty(&size, None)?;
        let path = nix::unistd::ttyname(&pty.slave)?;
        let mut reader = File::from(pty.master);
        let flags = OFlag::from_bits_retain(fcntl(&reader, FcntlArg::F_GETFL)?);
        fcntl(&reader, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK))?;
        let (wake_read, wake) = nix::unistd::pipe2(OFlag::O_CLOEXEC | OFlag::O_NONBLOCK)?;
        let input = Arc::new(Mutex::new(VecDeque::<u8>::new()));
        let queue = input.clone();
        let (drains, drain_requests) = std_mpsc::channel::<oneshot::Sender<()>>();
        std::thread::Builder::new()
            .name("inferior-tty".into())
            .spawn(move || {
                let mut buf = [0u8; 4096];
                let mut pending = Vec::new();
                // Reads once; false when the pty is gone or the receiver dropped.
                let mut read_once = |reader: &mut File, pending: &mut Vec<u8>| -> bool {
                    match reader.read(&mut buf) {
                        Ok(0) => false,
                        Ok(n) => {
                            pending.extend_from_slice(&buf[..n]);
                            let text = take_utf8(pending);
                            text.is_empty() || output.send(TtyMessage::Text(text)).is_ok()
                        }
                        Err(e) => matches!(e.kind(), std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock),
                    }
                };
                let readable = |reader: &File, timeout: PollTimeout| {
                    let mut fds = [PollFd::new(reader.as_fd(), PollFlags::POLLIN)];
                    matches!(poll(&mut fds, timeout), Ok(n) if n > 0)
                        && fds[0].revents().is_some_and(|r| r.contains(PollFlags::POLLIN))
                };
                loop {
                    let (ready, woken) = {
                        let mut interest = PollFlags::POLLIN;
                        if !queue.locked().is_empty() {
                            interest |= PollFlags::POLLOUT;
                        }
                        let mut fds =
                            [PollFd::new(reader.as_fd(), interest), PollFd::new(wake_read.as_fd(), PollFlags::POLLIN)];
                        match poll(&mut fds, PollTimeout::NONE) {
                            Ok(_) => {}
                            Err(Errno::EINTR) => continue,
                            Err(_) => break,
                        }
                        (
                            fds[0].revents().unwrap_or_else(PollFlags::empty),
                            fds[1].revents().is_some_and(|r| !r.is_empty()),
                        )
                    };
                    if ready.intersects(PollFlags::POLLIN | PollFlags::POLLHUP | PollFlags::POLLERR)
                        && !read_once(&mut reader, &mut pending)
                    {
                        break;
                    }
                    if ready.contains(PollFlags::POLLOUT) {
                        // The lock also covers the nonblocking write: discard_input cannot
                        // race a write of bytes belonging to the preceding process.
                        let mut input = queue.locked();
                        if !input.is_empty()
                            && let Err(error) = write_pending(&mut reader, &mut input)
                        {
                            input.clear();
                            if output.send(TtyMessage::InputError(error)).is_err() {
                                return;
                            }
                        }
                    }
                    if woken {
                        if matches!(nix::unistd::read(&wake_read, &mut [0u8; 64]), Ok(0)) {
                            return;
                        }
                        let Ok(first) = drain_requests.try_recv() else { continue };
                        // Whatever the debuggee wrote before it stopped is in the pty by now.
                        while readable(&reader, PollTimeout::ZERO) {
                            if !read_once(&mut reader, &mut pending) {
                                return;
                            }
                        }
                        for done in std::iter::once(first).chain(drain_requests.try_iter()) {
                            if output.send(TtyMessage::Drained(done)).is_err() {
                                return;
                            }
                        }
                    }
                }
            })
            .map_err(|_| Errno::last())?;
        Ok(Self { path, input, _slave: pty.slave, drains, wake })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Queues a whole input line or EOF without waiting for terminal space.
    pub fn write_input(&self, data: &[u8]) -> std::io::Result<()> {
        let mut input = self.input.locked();
        if data.len() > INPUT_LIMIT - input.len() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                "the program's input queue is full (128 KiB); try again when it reads input",
            ));
        }
        self.wake_worker()?;
        input.extend(data);
        Ok(())
    }

    fn wake_worker(&self) -> std::io::Result<()> {
        loop {
            match nix::unistd::write(&self.wake, &[1]) {
                // A full pipe means the worker already has a pending wake-up.
                Ok(_) | Err(Errno::EAGAIN) => return Ok(()),
                Err(Errno::EINTR) => continue,
                Err(error) => return Err(error.into()),
            }
        }
    }

    /// Discards input the previous process did not read, so it doesn't reach the next one.
    pub fn discard_input(&self) {
        let mut input = self.input.locked();
        input.clear();
        // On the slave side, "input" is what was written to the master for the program to read.
        let _ = nix::sys::termios::tcflush(&self._slave, nix::sys::termios::FlushArg::TCIFLUSH);
    }

    /// Resolves once everything the debuggee has written so far has been passed on.
    pub fn drain(&self) -> Option<oneshot::Receiver<()>> {
        let (done, drained) = oneshot::channel();
        self.drains.send(done).ok()?;
        self.wake_worker().ok()?;
        Some(drained)
    }
}

fn write_pending(writer: &mut impl Write, input: &mut VecDeque<u8>) -> std::io::Result<()> {
    use std::io::ErrorKind;
    let bytes = input.as_slices().0;
    match writer.write(&bytes[..bytes.len().min(4096)]) {
        Ok(0) => Err(ErrorKind::WriteZero.into()),
        Ok(n) => {
            input.drain(..n);
            Ok(())
        }
        Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => Ok(()),
        Err(e) => Err(e),
    }
}

/// Takes the decodable text out of `pending`, leaving a character whose last bytes have not been
/// read yet. Bytes that can never become valid UTF-8 are replaced.
fn take_utf8(pending: &mut Vec<u8>) -> String {
    let mut end = pending.len();
    // A UTF-8 character has at most four bytes, so only the last three can start an unfinished one.
    for start in (pending.len().saturating_sub(3)..pending.len()).rev() {
        if pending[start] & 0xc0 != 0x80 {
            if std::str::from_utf8(&pending[start..]).is_err_and(|e| e.error_len().is_none()) {
                end = start;
            }
            break;
        }
    }
    let rest = pending.split_off(end);
    let text = String::from_utf8_lossy(pending).into_owned();
    *pending = rest;
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_full_terminal_queue_keeps_drain_responsive_and_preserves_byte_order() {
        use nix::sys::termios::{SetArg, cfmakeraw, tcgetattr, tcsetattr};
        use std::time::Duration;
        let (tx, mut rx) = mpsc::unbounded_channel();
        let tty = InferiorTty::open(tx).unwrap();
        let mut mode = tcgetattr(&tty._slave).unwrap();
        cfmakeraw(&mut mode);
        tcsetattr(&tty._slave, SetArg::TCSANOW, &mode).unwrap();
        let bytes: Vec<u8> = (0..INPUT_LIMIT).map(|i| i as u8).collect();
        tty.write_input(&bytes).unwrap();
        // No reader yet: most of the first line is still queued. Reject the next
        // whole line, and still honour an output drain without waiting for space.
        assert_eq!(tty.write_input(&bytes).unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
        let drained = tty.drain().unwrap();
        let message = tokio::time::timeout(Duration::from_secs(2), rx.recv()).await.unwrap().unwrap();
        let TtyMessage::Drained(done) = message else { panic!("unexpected terminal output") };
        done.send(()).unwrap();
        drained.await.unwrap();
        let mut received = Vec::new();
        let mut buf = [0; 8192];
        while received.len() < bytes.len() {
            let mut fds = [PollFd::new(tty._slave.as_fd(), PollFlags::POLLIN)];
            assert_eq!(poll(&mut fds, 2000u16).unwrap(), 1);
            let count = nix::unistd::read(&tty._slave, &mut buf).unwrap();
            assert!(count > 0);
            received.extend_from_slice(&buf[..count]);
        }
        assert_eq!(received, bytes);
        assert!(tty.input.locked().is_empty());
        tty.write_input(&bytes).unwrap();
        tty.discard_input();
        assert!(tty.input.locked().is_empty());
    }

    #[test]
    fn partial_writes_keep_the_unwritten_suffix_and_failures_are_reported() {
        let mut queue = VecDeque::from(*b"abc\x04");
        let mut buf = [0; 2];
        write_pending(&mut buf.as_mut_slice(), &mut queue).unwrap();
        assert_eq!(&buf, b"ab");
        assert_eq!(queue, [b'c', 4]);
        let err = write_pending(&mut [].as_mut_slice(), &mut queue).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::WriteZero);
    }

    #[test]
    fn characters_split_across_reads_are_kept_whole() {
        let mut pending = b"ab\xe4\xb8".to_vec();
        assert_eq!(take_utf8(&mut pending), "ab");
        assert_eq!(pending, b"\xe4\xb8");
        pending.extend_from_slice(b"\xadc");
        assert_eq!(take_utf8(&mut pending), "\u{4e2d}c");
        assert!(pending.is_empty());

        // Invalid bytes are replaced instead of being held back.
        let mut pending = b"x\xff\x80y\xff".to_vec();
        assert_eq!(take_utf8(&mut pending), "x\u{fffd}\u{fffd}y\u{fffd}");
        assert!(pending.is_empty());
    }
}
