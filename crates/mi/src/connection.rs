//! Async GDB/MI session over a spawned gdb process.

use crate::parser::{AsyncKind, Record, ResultClass, StreamKind, Tuple, parse_line, parse_result_prefix};
use crate::sync::LockExt;
use std::collections::VecDeque;
use std::io::Write as _;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, Command};
use tokio::sync::{mpsc, oneshot};

/// Directory in which each session writes a full transcript of MI traffic, when set.
pub const TRACE_ENV: &str = "CUTEGDB_MI_TRACE";

#[derive(Debug, Clone)]
pub struct MiResult {
    pub class: ResultClass,
    pub results: Tuple,
    /// Either `^running` or a `*running` notification before the command returned.
    pub resumed: bool,
    /// Console stream output produced while this command was executing.
    pub console: Vec<String>,
}

#[derive(Debug, Clone)]
pub enum Event {
    Exec {
        class: String,
        results: Tuple,
    },
    Status {
        class: String,
        results: Tuple,
    },
    Notify {
        class: String,
        results: Tuple,
    },
    /// Console output of a command that is not quiet, or a user dprintf.
    Console(String),
    /// Console output no command asked for: what gdb prints about the debuggee on its own, such
    /// as the banner of a stop or a signal.
    Unrequested(String),
    Target(String),
    /// Unfiltered diagnostic fragments in wire order, for internal recovery. Unlike
    /// `Log`, these also include quiet commands and must not be shown to the user.
    Diagnostic(String),
    Log(String),
    /// Non-MI output on gdb's stdout or stderr.
    Raw(String),
    /// A result record for a command that already has its result. gdb answers a resuming command
    /// with `^running` and, if resuming then fails (e.g. a breakpoint cannot be inserted), with a
    /// second `^error` for the same token.
    LateResult {
        class: ResultClass,
        results: Tuple,
    },
    GdbExited,
}

#[derive(Debug, thiserror::Error)]
pub enum MiError {
    #[error("{0}")]
    Gdb(String),
    #[error("gdb is not running")]
    Terminated,
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone)]
pub struct GdbOptions {
    pub program: String,
    pub args: Vec<String>,
}

impl Default for GdbOptions {
    fn default() -> Self {
        Self { program: default_gdb(), args: Vec::new() }
    }
}

/// `CUTEGDB_GDB` if set; otherwise `gdb-multiarch` (needed for foreign-architecture remote
/// targets), falling back to `gdb`.
fn default_gdb() -> String {
    if let Some(program) = std::env::var_os("CUTEGDB_GDB").filter(|p| !p.is_empty()) {
        return program.to_string_lossy().into_owned();
    }
    let found = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).any(|d| d.join("gdb-multiarch").is_file()))
        .unwrap_or(false);
    if found { "gdb-multiarch".into() } else { "gdb".into() }
}

struct Pending {
    token: u64,
    resumed: bool,
    console: Vec<String>,
    /// gdb's log stream (warnings and errors), held until the result so that an error is not
    /// shown twice: once as this text and once as the error the caller reports.
    log: Vec<String>,
    /// Stream output produced while this command runs is captured but not emitted as events.
    quiet: bool,
    tx: oneshot::Sender<MiResult>,
}

type PendingQueue = Arc<Mutex<VecDeque<Pending>>>;

/// Optional transcript of everything sent to and received from gdb.
#[derive(Clone)]
struct Trace {
    file: Option<Arc<Mutex<std::fs::File>>>,
    start: Instant,
}

impl Trace {
    fn from_env() -> Trace {
        static SESSION: AtomicU64 = AtomicU64::new(0);
        let file = std::env::var_os(TRACE_ENV).and_then(|dir| {
            let n = SESSION.fetch_add(1, Ordering::Relaxed);
            let path = PathBuf::from(dir).join(format!("mi-{}-{n}.log", std::process::id()));
            std::fs::File::create(path).ok().map(|f| Arc::new(Mutex::new(f)))
        });
        Trace { file, start: Instant::now() }
    }

    fn line(&self, direction: &str, text: &str) {
        if let Some(file) = &self.file {
            let ms = self.start.elapsed().as_millis();
            let _ = writeln!(file.locked(), "{ms:>7} {direction} {}", text.trim_end());
        }
    }
}

pub struct Gdb {
    stdin: tokio::sync::Mutex<ChildStdin>,
    token: AtomicU64,
    pending: PendingQueue,
    /// Set, under the `pending` lock, once gdb's output has ended: no command can be answered.
    exited: Arc<AtomicBool>,
    child: tokio::sync::Mutex<Child>,
    trace: Trace,
}

impl Gdb {
    pub async fn spawn(opts: GdbOptions) -> Result<(Self, mpsc::UnboundedReceiver<Event>), MiError> {
        let mut child = Command::new(&opts.program)
            .args(["--interpreter=mi3", "--nx", "--quiet"])
            .args(&opts.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        let stdin = child.stdin.take().expect("piped stdin");
        let stdout = child.stdout.take().expect("piped stdout");
        let stderr = child.stderr.take().expect("piped stderr");

        let trace = Trace::from_env();
        let (ev_tx, ev_rx) = mpsc::unbounded_channel();
        let pending: PendingQueue = Arc::default();
        let exited = Arc::new(AtomicBool::new(false));
        tokio::spawn(read_stdout(stdout, pending.clone(), exited.clone(), ev_tx.clone(), trace.clone()));
        tokio::spawn(read_stderr(stderr, ev_tx, trace.clone()));

        let gdb = Gdb {
            stdin: tokio::sync::Mutex::new(stdin),
            token: AtomicU64::new(1),
            pending,
            exited,
            child: tokio::sync::Mutex::new(child),
            trace,
        };
        for cmd in [
            "-gdb-set mi-async on",
            "-gdb-set pagination off",
            "-gdb-set confirm off",
            "-gdb-set width 0",
            "-gdb-set height 0",
            "-gdb-set disassembly-flavor intel",
            // Started from a terminal, gdb would colour its messages with escape codes and prefix
            // errors with an emoji. TERM is left alone: the debuggee inherits it.
            "-gdb-set style enabled off",
        ] {
            gdb.execute_quiet(cmd).await?;
        }
        Ok((gdb, ev_rx))
    }

    /// Sends an MI command and waits for its result record. `^error` becomes `MiError::Gdb`.
    pub async fn execute(&self, cmd: &str) -> Result<MiResult, MiError> {
        self.run(cmd, false).await
    }

    /// Like `execute`, but stream output produced by the command is not emitted as events.
    pub async fn execute_quiet(&self, cmd: &str) -> Result<MiResult, MiError> {
        self.run(cmd, true).await
    }

    /// Sends an MI command without waiting; the receiver yields the raw result record.
    pub async fn submit(&self, cmd: &str) -> Result<oneshot::Receiver<MiResult>, MiError> {
        self.submit_with(cmd, false).await
    }

    /// Runs a CLI command through the MI console interpreter and returns its console output.
    pub async fn console(&self, cmd: &str) -> Result<String, MiError> {
        let r = self.execute(&console_command(cmd)).await?;
        Ok(r.console.concat())
    }

    /// Like `console`, but the output is only returned, not emitted as events.
    pub async fn console_quiet(&self, cmd: &str) -> Result<String, MiError> {
        let r = self.execute_quiet(&console_command(cmd)).await?;
        Ok(r.console.concat())
    }

    pub async fn exit(&self) {
        let _ = self.submit("-gdb-exit").await;
        let mut child = self.child.lock().await;
        if tokio::time::timeout(Duration::from_secs(3), child.wait()).await.is_err() {
            let _ = child.kill().await;
        }
    }

    async fn run(&self, cmd: &str, quiet: bool) -> Result<MiResult, MiError> {
        let rx = self.submit_with(cmd, quiet).await?;
        let r = rx.await.map_err(|_| MiError::Terminated)?;
        if r.class == ResultClass::Error {
            return Err(MiError::Gdb(r.results.get_str("msg").unwrap_or("unknown gdb error").to_owned()));
        }
        Ok(r)
    }

    async fn submit_with(&self, cmd: &str, quiet: bool) -> Result<oneshot::Receiver<MiResult>, MiError> {
        // A line break would make the rest a second command, whose result no one waits for.
        if cmd.trim().contains(['\n', '\r']) {
            return Err(MiError::Gdb("a command cannot contain a line break".into()));
        }
        let token = self.token.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        // Holding the stdin lock keeps queue order identical to write order.
        let mut stdin = self.stdin.lock().await;
        // Queued before writing, so that the reply can't arrive first; taken out again if the
        // write fails or the caller gives up during it, or it would claim later commands' output.
        {
            let mut queue = self.pending.locked();
            // Queued after gdb's output ended, it would wait forever.
            if self.exited.load(Ordering::SeqCst) {
                return Err(MiError::Terminated);
            }
            queue.push_back(Pending { token, resumed: false, console: Vec::new(), log: Vec::new(), quiet, tx });
        }
        let unsent = Unsent { pending: &self.pending, token: Some(token) };
        let line = format!("{token}{}\n", cmd.trim());
        self.trace.line(">>", &line);
        let written = async {
            stdin.write_all(line.as_bytes()).await?;
            stdin.flush().await
        };
        if let Err(e) = written.await {
            return Err(if e.kind() == std::io::ErrorKind::BrokenPipe { MiError::Terminated } else { e.into() });
        }
        unsent.sent();
        Ok(rx)
    }
}

/// Removes a queued command again unless it was written.
struct Unsent<'a> {
    pending: &'a PendingQueue,
    token: Option<u64>,
}

impl Unsent<'_> {
    fn sent(mut self) {
        self.token = None;
    }
}

impl Drop for Unsent<'_> {
    fn drop(&mut self) {
        if let Some(token) = self.token {
            self.pending.locked().retain(|p| p.token != token);
        }
    }
}

pub fn console_command(cmd: &str) -> String {
    format!("-interpreter-exec console {}", quote(cmd))
}

/// Quotes a string as an MI c-string argument.
pub fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

async fn read_stdout(
    stdout: impl AsyncRead + Unpin,
    pending: PendingQueue,
    exited: Arc<AtomicBool>,
    ev: mpsc::UnboundedSender<Event>,
    trace: Trace,
) {
    let mut reader = BufReader::new(stdout);
    let mut buf = Vec::new();
    // Between `*running` and `*stopped`.
    let mut running = false;
    let mut dprintf_remaining = 0usize;
    loop {
        buf.clear();
        match reader.read_until(b'\n', &mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        let line = String::from_utf8_lossy(&buf);
        let line = line.trim_end_matches(['\r', '\n']);
        trace.line("<<", line);
        let record = parse_line(line);
        // Only consecutive console fragments can belong to the same dprintf hit.
        if !matches!(record, Ok(Record::Stream { kind: StreamKind::Console, .. })) {
            dprintf_remaining = 0;
        }
        match record {
            Ok(Record::Result { token, class, results }) => {
                let waiting = {
                    let mut q = pending.locked();
                    q.iter().position(|p| Some(p.token) == token).and_then(|pos| q.remove(pos))
                };
                match waiting {
                    Some(p) => {
                        let error = (class == ResultClass::Error).then(|| results.get_str("msg")).flatten();
                        for text in p.log {
                            // The caller reports the error itself.
                            if error.is_none_or(|msg| text.trim_end() != msg.trim_end()) {
                                let _ = ev.send(Event::Log(text));
                            }
                        }
                        let resumed = p.resumed || class == ResultClass::Running;
                        let _ = p.tx.send(MiResult { class, results, resumed, console: p.console });
                    }
                    None => {
                        let _ = ev.send(Event::LateResult { class, results });
                    }
                }
            }
            Ok(Record::Async { kind, class, results, .. }) => {
                if kind == AsyncKind::Exec {
                    running = class == "running";
                    if running && let Some(p) = pending.locked().front_mut() {
                        p.resumed = true;
                    }
                } else if running && kind == AsyncKind::Notify && class == "breakpoint-modified" {
                    // GDB reports a dprintf hit before writing its (possibly fragmented,
                    // multiline) console text. This output may look exactly like a stop banner.
                    dprintf_remaining = dprintf_lines(&results);
                }
                let _ = ev.send(match kind {
                    AsyncKind::Exec => Event::Exec { class, results },
                    AsyncKind::Status => Event::Status { class, results },
                    AsyncKind::Notify => Event::Notify { class, results },
                });
            }
            Ok(Record::Stream { kind: StreamKind::Console, text }) if dprintf_remaining > 0 => {
                dprintf_remaining = dprintf_remaining.saturating_sub(text.matches('\n').count());
                let _ = ev.send(Event::Console(text));
            }
            Ok(Record::Stream { kind, text }) => {
                // A late failure can refer to an earlier resume even with a quiet query
                // at the head of the queue. Its diagnostics must precede the late result.
                if kind == StreamKind::Log {
                    let _ = ev.send(Event::Diagnostic(text.clone()));
                }
                // gdb executes commands in order, so stream output belongs to the oldest pending one.
                // Notices such as "[New Thread ...]" come from the debuggee, not from a command, and
                // so may anything gdb prints while it runs: those are always shown.
                let notice = kind != StreamKind::Log && is_notice(&text);
                let mut for_command = false;
                let credited = !notice
                    && match pending.locked().front_mut() {
                        Some(p) => match kind {
                            StreamKind::Console => {
                                p.console.push(text.clone());
                                for_command = !p.quiet;
                                !p.quiet
                            }
                            StreamKind::Log => {
                                if !p.quiet {
                                    p.log.push(text.clone());
                                }
                                false
                            }
                            StreamKind::Target => !p.quiet,
                        },
                        None => true,
                    };
                let emit = notice || credited || (running && kind != StreamKind::Log);
                if emit {
                    let _ = ev.send(match kind {
                        StreamKind::Console if for_command => Event::Console(text),
                        StreamKind::Console => Event::Unrequested(text),
                        StreamKind::Target => Event::Target(text),
                        StreamKind::Log => Event::Log(text),
                    });
                }
            }
            Ok(Record::Prompt) => {}
            Err(_) if parse_result_prefix(line).is_some() => {
                // Never leave a command waiting because its result record did not parse.
                let (token, class) = parse_result_prefix(line).unwrap_or((None, ResultClass::Error));
                let waiting = {
                    let mut q = pending.locked();
                    q.iter().position(|p| Some(p.token) == token).and_then(|pos| q.remove(pos))
                };
                if let Some(p) = waiting {
                    for text in p.log {
                        let _ = ev.send(Event::Log(text));
                    }
                    let resumed = p.resumed || class == ResultClass::Running;
                    let _ = p.tx.send(MiResult { class, results: Tuple::default(), resumed, console: p.console });
                }
                let _ = ev.send(Event::Raw(format!("unparsed gdb result: {line}")));
            }
            Ok(Record::Other(_)) | Err(_) => {
                let _ = ev.send(Event::Raw(line.to_owned()));
            }
        }
    }
    trace.line("--", "gdb stdout closed");
    // Dropping the senders fails every outstanding command with `Terminated`.
    {
        let mut queue = pending.locked();
        exited.store(true, Ordering::SeqCst);
        queue.clear();
    }
    let _ = ev.send(Event::GdbExited);
}

/// A dprintf script is a CLI printf command. Count only its format's line breaks,
/// ignoring escaped backslashes and any strings in the argument expressions. Stop
/// treating console output as user text once those lines have been delivered.
fn dprintf_lines(results: &Tuple) -> usize {
    let Some(bp) = results.get("bkpt") else { return 0 };
    if bp.get_str("type") != Some("dprintf") || bp.get_str("times") == Some("0") {
        return 0;
    }
    let Some(format) = bp
        .get("script")
        .and_then(|script| script.items().next())
        .and_then(|command| command.as_str())
        .and_then(|command| command.split_once('"').map(|(_, format)| format))
    else {
        return 1;
    };
    let mut chars = format.chars();
    let mut lines = 0;
    let mut newline = false;
    while let Some(c) = chars.next() {
        newline = match c {
            '"' => break,
            '\\' => chars.next() == Some('n'),
            _ => c == '\n',
        };
        lines += usize::from(newline);
    }
    lines + usize::from(!newline)
}

/// A line gdb prints about the debuggee on its own, such as `[New Thread 0x7f... (LWP 12)]` or
/// `[Inferior 1 (process 42) exited normally]`.
fn is_notice(text: &str) -> bool {
    let text = text.trim();
    text.starts_with('[') && text.ends_with(']') && {
        let inner = &text[1..];
        [
            "New Thread",
            "Thread ",
            "Inferior ",
            "Switching to",
            "Detaching after",
            "Attaching after",
            "New inferior",
            "New process",
        ]
        .iter()
        .any(|prefix| inner.starts_with(prefix))
    }
}

async fn read_stderr(stderr: impl AsyncRead + Unpin, ev: mpsc::UnboundedSender<Event>, trace: Trace) {
    // Bytes, not text: one line that isn't UTF-8 must not end the reading.
    let mut reader = BufReader::new(stderr);
    let mut buf = Vec::new();
    loop {
        buf.clear();
        match reader.read_until(b'\n', &mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        let line = String::from_utf8_lossy(&buf).trim_end_matches(['\r', '\n']).to_owned();
        trace.line("!!", &line);
        let _ = ev.send(Event::Raw(line));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn queue(pending: &PendingQueue, token: u64, quiet: bool) -> oneshot::Receiver<MiResult> {
        let (tx, rx) = oneshot::channel();
        pending.locked().push_back(Pending { token, resumed: false, console: vec![], log: vec![], quiet, tx });
        rx
    }

    async fn replay(input: &str, pending: PendingQueue) -> Vec<Event> {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let trace = Trace { file: None, start: Instant::now() };
        read_stdout(input.as_bytes(), pending, Arc::default(), tx, trace).await;
        std::iter::from_fn(|| rx.try_recv().ok()).collect()
    }

    #[tokio::test]
    async fn late_resume_diagnostics_precede_the_error_even_with_a_quiet_query() {
        for queued in [false, true] {
            let pending = PendingQueue::default();
            let resume = queue(&pending, 1, true);
            let _query = queued.then(|| queue(&pending, 2, true));
            let events = replay(
                r#"1^running
*running,thread-id="all"
&"Cannot insert break"
&"point 17.\n"
1^error,msg="Command aborted."
"#,
                pending,
            )
            .await;
            assert!(resume.await.unwrap().resumed);
            let mut diagnostics = String::new();
            let mut shown = String::new();
            let mut late = false;
            for event in events {
                match event {
                    Event::Diagnostic(text) => diagnostics.push_str(&text),
                    Event::Log(text) => shown.push_str(&text),
                    Event::LateResult { class: ResultClass::Error, .. } => {
                        assert_eq!(diagnostics, "Cannot insert breakpoint 17.\n");
                        late = true;
                    }
                    _ => {}
                }
            }
            assert!(late);
            assert_eq!(shown, if queued { "" } else { &diagnostics });
        }
    }

    #[tokio::test]
    async fn dprintf_lines_are_user_output_even_when_they_look_like_stop_banners() {
        let pending = PendingQueue::default();
        let resume = queue(&pending, 1, false);
        let query = queue(&pending, 2, true);
        let events = replay(
            r#"*running,thread-id="all"
1^running
=breakpoint-modified,bkpt={number="4",type="dprintf",times="1",script={"printf \"Value = %X\\nvar = %X\\nProgram stopped.\\n\",$eax,$eax"}}
~"Value = FFFF"
~"FFFF\nvar = FFFFFFFF\n"
~"Program stopped.\n"
~"Value = 1\n"
2^done
*stopped,reason="watchpoint-trigger"
"#,
            pending,
        )
        .await;
        assert!(resume.await.unwrap().resumed);
        assert_eq!(query.await.unwrap().console, ["Value = 1\n"]);
        let mut printed = String::new();
        let mut banner = String::new();
        for event in events {
            match event {
                Event::Console(text) => printed.push_str(&text),
                Event::Unrequested(text) => banner.push_str(&text),
                _ => {}
            }
        }
        assert_eq!(printed, "Value = FFFFFFFF\nvar = FFFFFFFF\nProgram stopped.\n");
        assert_eq!(banner, "Value = 1\n");
    }

    #[tokio::test]
    async fn command_reports_a_resume_in_either_notification_order() {
        for (input, resumed) in [
            ("1^running\n*running\n", true),
            ("*running\n1^done\n", true),
            ("*running\n*stopped,reason=\"end-stepping-range\"\n1^running\n", true),
            ("1^done\n", false),
        ] {
            let pending = PendingQueue::default();
            let result = queue(&pending, 1, false);
            replay(input, pending).await;
            assert_eq!(result.await.unwrap().resumed, resumed, "{input:?}");
        }
    }

    #[test]
    fn debuggee_notices_are_recognised() {
        assert!(is_notice("[New Thread 0x7ffff7d8a6c0 (LWP 1234)]\n"));
        assert!(is_notice("[Inferior 1 (process 42) exited normally]"));
        assert!(is_notice("[Thread 0x7ffff7d8a6c0 (LWP 1234) exited]"));
        assert!(!is_notice("[heap]"));
        assert!(!is_notice("0x400000 0x401000 [stack]"));
        assert!(!is_notice("New Thread"));
    }

    #[test]
    fn quoting_escapes_control_characters() {
        assert_eq!(quote("a\tb\r\n\"\\"), r#""a\tb\r\n\"\\""#);
    }

    #[tokio::test]
    async fn stderr_reading_survives_invalid_utf8() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let trace = Trace { file: None, start: Instant::now() };
        read_stderr(&b"one\n\xff\xfe bad\nthree\n"[..], tx, trace).await;
        let mut lines = Vec::new();
        while let Ok(Event::Raw(line)) = rx.try_recv() {
            lines.push(line);
        }
        assert_eq!(lines, ["one", "\u{fffd}\u{fffd} bad", "three"]);
    }
}
