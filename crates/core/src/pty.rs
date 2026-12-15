//! Pseudo-terminal for the debuggee, so its I/O never mixes with gdb's MI pipes.

use nix::errno::Errno;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use tokio::sync::mpsc;

pub struct InferiorTty {
    path: PathBuf,
    master: File,
    // Keeping the slave open stops reads on the master failing with EIO between runs.
    _slave: OwnedFd,
}

impl InferiorTty {
    /// Opens a pty; everything the debuggee writes is sent to `output` in raw chunks.
    pub fn open(output: mpsc::UnboundedSender<String>) -> nix::Result<Self> {
        let pty = nix::pty::openpty(None, None)?;
        let path = nix::unistd::ttyname(&pty.slave)?;
        let master = File::from(pty.master);
        let mut reader = master.try_clone().map_err(|_| Errno::last())?;
        std::thread::Builder::new()
            .name("inferior-tty".into())
            .spawn(move || {
                let mut buf = [0u8; 4096];
                let mut pending = Vec::new();
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            pending.extend_from_slice(&buf[..n]);
                            let text = take_utf8(&mut pending);
                            if !text.is_empty() && output.send(text).is_err() {
                                break;
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                        Err(_) => break,
                    }
                }
            })
            .map_err(|_| Errno::last())?;
        Ok(Self { path, master, _slave: pty.slave })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Sends keyboard input to the debuggee.
    pub fn write_input(&self, data: &[u8]) -> std::io::Result<()> {
        (&self.master).write_all(data)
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
