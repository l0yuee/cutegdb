//! Pseudo-terminal for the debuggee, so its I/O never mixes with gdb's MI pipes.

use nix::errno::Errno;
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::mpsc as std_mpsc;
use tokio::sync::{mpsc, oneshot};

/// What the pty reader sends: the debuggee's output, and the answer to a drain request.
pub enum TtyMessage {
    Text(String),
    /// Everything the debuggee had written when the drain was requested has been sent before this.
    Drained(oneshot::Sender<()>),
}

pub struct InferiorTty {
    path: PathBuf,
    master: File,
    // Keeping the slave open stops reads on the master failing with EIO between runs.
    _slave: OwnedFd,
    drains: std_mpsc::Sender<oneshot::Sender<()>>,
    /// Written to wake the reader for a drain.
    wake: OwnedFd,
}

/// The size programs see for their terminal; without one they see 0×0.
const COLUMNS: u16 = 120;
const ROWS: u16 = 40;

impl InferiorTty {
    /// Opens a pty; everything the debuggee writes is sent to `output` in raw chunks.
    pub fn open(output: mpsc::UnboundedSender<TtyMessage>) -> nix::Result<Self> {
        let size = nix::pty::Winsize { ws_row: ROWS, ws_col: COLUMNS, ws_xpixel: 0, ws_ypixel: 0 };
        let pty = nix::pty::openpty(&size, None)?;
        let path = nix::unistd::ttyname(&pty.slave)?;
        let master = File::from(pty.master);
        let mut reader = master.try_clone().map_err(|_| Errno::last())?;
        let (wake_read, wake) = nix::unistd::pipe()?;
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
                        Err(e) => e.kind() == std::io::ErrorKind::Interrupted,
                    }
                };
                let readable = |reader: &File, timeout: PollTimeout| {
                    let mut fds = [PollFd::new(reader.as_fd(), PollFlags::POLLIN)];
                    matches!(poll(&mut fds, timeout), Ok(n) if n > 0)
                        && fds[0].revents().is_some_and(|r| r.contains(PollFlags::POLLIN))
                };
                loop {
                    let (data, woken) = {
                        let mut fds = [
                            PollFd::new(reader.as_fd(), PollFlags::POLLIN),
                            PollFd::new(wake_read.as_fd(), PollFlags::POLLIN),
                        ];
                        match poll(&mut fds, PollTimeout::NONE) {
                            Ok(_) => {}
                            Err(Errno::EINTR) => continue,
                            Err(_) => break,
                        }
                        let ready = |fd: &PollFd| fd.revents().is_some_and(|r| !r.is_empty());
                        (ready(&fds[0]), ready(&fds[1]))
                    };
                    if data && !read_once(&mut reader, &mut pending) {
                        break;
                    }
                    if woken {
                        let _ = nix::unistd::read(&wake_read, &mut [0u8; 64]);
                        // Whatever the debuggee wrote before it stopped is in the pty by now.
                        while readable(&reader, PollTimeout::ZERO) {
                            if !read_once(&mut reader, &mut pending) {
                                return;
                            }
                        }
                        while let Ok(done) = drain_requests.try_recv() {
                            if output.send(TtyMessage::Drained(done)).is_err() {
                                return;
                            }
                        }
                    }
                }
            })
            .map_err(|_| Errno::last())?;
        Ok(Self { path, master, _slave: pty.slave, drains, wake })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Sends keyboard input to the debuggee.
    pub fn write_input(&self, data: &[u8]) -> std::io::Result<()> {
        (&self.master).write_all(data)
    }

    /// Discards input the previous process did not read, so it doesn't reach the next one.
    pub fn discard_input(&self) {
        // On the slave side, "input" is what was written to the master for the program to read.
        let _ = nix::sys::termios::tcflush(&self._slave, nix::sys::termios::FlushArg::TCIFLUSH);
    }

    /// Resolves once everything the debuggee has written so far has been passed on.
    pub fn drain(&self) -> Option<oneshot::Receiver<()>> {
        let (done, drained) = oneshot::channel();
        self.drains.send(done).ok()?;
        nix::unistd::write(&self.wake, &[1]).ok()?;
        Some(drained)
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
    use super::take_utf8;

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
