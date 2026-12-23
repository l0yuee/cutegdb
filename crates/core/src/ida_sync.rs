//! IDA Pro sync: a [ret-sync](https://github.com/bootleg/ret-sync)-compatible
//! debugger client that mirrors the debugger into a live IDA Pro session.
//!
//! Unlike the anti-anti-debug / anti-anti-VM plugins (which run inside gdb's
//! Python to fool the target), this is a *front-end* concern: whenever the
//! debugger pauses, push the current address to IDA so its cursor follows along;
//! whenever IDA sends one of its debugger commands back, carry it out. The debugger drives
//! it from its single `Paused` choke point, so a synthesized step-over or
//! run-to-return syncs once, at the final instruction, with no cursor flicker.
//!
//! # Wire protocol (ret-sync)
//!
//! cutegdb is a ret-sync *debugger client*. It opens a TCP connection to the
//! ret-sync **dispatcher** that the IDA plugin spawns (default `127.0.0.1:9100`;
//! set another host/port for a remote IDA). Messages are newline-terminated and
//! carry a `[notice]` (control/routing) or `[sync]` (payload) prefix followed by
//! JSON, exactly as ret-sync's own debugger plugins send:
//!
//! * on connect — `[notice]{"type":"new_dbg","msg":"dbg connect - cutegdb","dialect":"gdb"}`
//! * on module change — `[notice]{"type":"module","path":"<elf>","modules":[{"base":<b>,"path":"<elf>"}]}`
//! * on every pause — `[sync]{"type":"loc","base":<runtime_base>,"offset":<absolute_pc>}`
//! * on breakpoint set — `[notice]{"type":"bc","msg":"oneshot","base":<b>,"offset":<addr>}`
//! * on disable — `[notice]{"type":"dbg_quit","msg":"dbg disconnected"}`
//!
//! `base`/`offset` are decimal, as ret-sync formats them. IDA rebases with
//! `ea = offset - base + get_imagebase()`, so cutegdb never needs to know IDA's
//! image base; this is correct for PIE, non-PIE and shared libraries. The
//! current-line highlight is applied by the IDA side on each `loc`, so it comes
//! for free. The reverse channel is newline-delimited gdb command strings: ret-sync's
//! gdb dialect sends `si`, `ni`, `continue`, `run`, `b *0x…`, `hb *0x…`, `tb *0x…`,
//! `thb *0x…` and `translate …` (not supported); ret-sync's own gdb client also
//! understands `syncoff`.
//!
//! Only those are understood ([`IdaRequest`]); the text never reaches gdb. Whoever
//! listens on the dispatcher's port can send anything, and that can be any local
//! program, the debuggee included: passed to gdb, `shell …` or `python …` would run
//! with the user's rights.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

/// What IDA asked the debugger to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdaRequest {
    StepInto,
    StepOver,
    Continue,
    /// Start the program if it is not running. gdb's `run` would also restart a live process.
    Run,
    Breakpoint {
        address: u64,
        hardware: bool,
        temporary: bool,
    },
    /// Turn the sync off.
    SyncOff,
    /// A line that is none of the above, shortened to something printable for the log.
    Ignored(String),
}

impl IdaRequest {
    /// The request in a line of ret-sync's gdb dialect.
    pub fn parse(line: &str) -> IdaRequest {
        use IdaRequest::*;
        let line = line.trim();
        let (verb, rest) = line.split_once(char::is_whitespace).map_or((line, ""), |(verb, rest)| (verb, rest.trim()));
        let breakpoint =
            |hardware, temporary| breakpoint_address(rest).map(|address| Breakpoint { address, hardware, temporary });
        let request = match (verb, rest.is_empty()) {
            ("si" | "stepi", true) => Some(StepInto),
            ("ni" | "nexti", true) => Some(StepOver),
            ("c" | "continue", true) => Some(Continue),
            ("r" | "run", true) => Some(Run),
            ("syncoff", true) => Some(SyncOff),
            ("b" | "break", false) => breakpoint(false, false),
            ("hb" | "hbreak", false) => breakpoint(true, false),
            ("tb" | "tbreak", false) => breakpoint(false, true),
            ("thb" | "thbreak", false) => breakpoint(true, true),
            _ => None,
        };
        request.unwrap_or_else(|| Ignored(printable(line)))
    }
}

impl std::fmt::Display for IdaRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IdaRequest::StepInto => f.write_str("step into"),
            IdaRequest::StepOver => f.write_str("step over"),
            IdaRequest::Continue => f.write_str("continue"),
            IdaRequest::Run => f.write_str("start the program"),
            IdaRequest::Breakpoint { address, hardware, temporary } => write!(
                f,
                "set a {}{}breakpoint at 0x{address:x}",
                if *temporary { "one-shot " } else { "" },
                if *hardware { "hardware " } else { "" }
            ),
            IdaRequest::SyncOff => f.write_str("turn sync off"),
            IdaRequest::Ignored(text) => write!(f, "\"{text}\""),
        }
    }
}

/// `*0x401000` or `*4198400`, the form ret-sync sends: a plain address, no gdb expression.
fn breakpoint_address(text: &str) -> Option<u64> {
    let number = text.strip_prefix('*')?.trim();
    let (digits, radix) = match number.strip_prefix("0x").or_else(|| number.strip_prefix("0X")) {
        Some(hex) => (hex, 16),
        None => (number, 10),
    };
    // `from_str_radix` would also accept a sign.
    let valid = !digits.is_empty() && digits.chars().all(|c| c.is_digit(radix));
    valid.then(|| u64::from_str_radix(digits, radix).ok()).flatten()
}

/// `text` without control characters and cut short, safe to put in the log.
fn printable(text: &str) -> String {
    const SHOWN: usize = 60;
    let mut shown: String = text.chars().take(SHOWN).map(|c| if c.is_control() { '?' } else { c }).collect();
    if text.chars().count() > SHOWN {
        shown.push('…');
    }
    shown
}

/// The longest line accepted from the dispatcher. ret-sync's commands are a few dozen bytes;
/// the limit keeps a peer from filling memory with one endless line.
const MAX_LINE: usize = 1024;

/// Reads one line of at most `MAX_LINE` bytes, skipping the rest of a longer one. Returns the
/// text and whether the line was too long, or `None` at the end of the stream.
async fn read_bounded_line(
    reader: &mut (impl AsyncBufRead + Unpin),
    buf: &mut Vec<u8>,
) -> std::io::Result<Option<(String, bool)>> {
    let limit = MAX_LINE as u64 + 1;
    buf.clear();
    if (&mut *reader).take(limit).read_until(b'\n', buf).await? == 0 {
        return Ok(None);
    }
    let complete = buf.last() == Some(&b'\n') || buf.len() < limit as usize;
    let text = String::from_utf8_lossy(buf).into_owned();
    if !complete {
        let mut rest = Vec::new();
        loop {
            rest.clear();
            if (&mut *reader).take(limit).read_until(b'\n', &mut rest).await? == 0 || rest.last() == Some(&b'\n') {
                break;
            }
        }
    }
    Ok(Some((text, !complete)))
}

/// Where the ret-sync dispatcher lives. Read once, at gdb startup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetSyncConfig {
    pub host: String,
    pub port: u16,
}

impl Default for RetSyncConfig {
    fn default() -> Self {
        Self { host: "127.0.0.1".to_owned(), port: 9100 }
    }
}

impl RetSyncConfig {
    /// The endpoint, resolved from `CUTEGDB_RETSYNC` (`host` or `host:port`),
    /// then a `.sync` INI in `$HOME`, then the ret-sync default `127.0.0.1:9100`.
    pub fn load() -> Self {
        std::env::var("CUTEGDB_RETSYNC")
            .ok()
            .and_then(|v| Self::parse_endpoint(&v))
            .or_else(Self::from_sync_file)
            .unwrap_or_default()
    }

    /// Parses `host`, `host:port`, `[v6]` or `[v6]:port`; the port defaults to ret-sync's 9100.
    fn parse_endpoint(spec: &str) -> Option<Self> {
        let spec = spec.trim();
        if spec.is_empty() {
            return None;
        }
        // Bracketed IPv6, with an optional port: `[::1]` or `[::1]:9500`.
        if let Some(rest) = spec.strip_prefix('[') {
            let (host, after) = rest.split_once(']')?;
            let port = match after.strip_prefix(':') {
                Some(port) => port.trim().parse().ok()?,
                None if after.is_empty() => 9100,
                None => return None,
            };
            return Some(Self { host: host.trim().to_owned(), port });
        }
        // A bare IPv6 address has several colons and no port; keep it whole.
        if spec.matches(':').count() > 1 {
            return Some(Self { host: spec.to_owned(), ..Self::default() });
        }
        match spec.rsplit_once(':') {
            Some((host, port)) => Some(Self { host: host.trim().to_owned(), port: port.trim().parse().ok()? }),
            None => Some(Self { host: spec.to_owned(), ..Self::default() }),
        }
    }

    /// Reads `[INTERFACE] host/port` from ret-sync's own `~/.sync`, for parity
    /// with an existing ret-sync setup.
    fn from_sync_file() -> Option<Self> {
        let home = std::env::var_os("HOME")?;
        let text = std::fs::read_to_string(Path::new(&home).join(".sync")).ok()?;
        Self::parse_sync_ini(&text)
    }

    fn parse_sync_ini(text: &str) -> Option<Self> {
        let mut in_interface = false;
        let (mut host, mut port) = (None, None);
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with(['#', ';']) {
                continue;
            }
            if let Some(section) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                in_interface = section.trim().eq_ignore_ascii_case("INTERFACE");
                continue;
            }
            if !in_interface {
                continue;
            }
            if let Some((key, value)) = line.split_once('=') {
                match key.trim().to_ascii_lowercase().as_str() {
                    "host" => host = Some(value.trim().to_owned()),
                    "port" => port = value.trim().parse().ok(),
                    _ => {}
                }
            }
        }
        // A `.sync` is only meaningful once it names a host.
        Some(Self { host: host?, port: port.unwrap_or(9100) })
    }
}

/// Control messages from the debugger to the connection worker.
enum Cmd {
    Enable,
    Disable,
    Pause { module_path: String, base: u64, pc: u64 },
    Breakpoint { base: u64, addr: u64 },
}

/// A ret-sync debugger client. Cheap to hold when disabled: every hook checks a
/// flag before touching the channel, and the worker does nothing until enabled.
pub struct RetSyncClient {
    cmd_tx: mpsc::UnboundedSender<Cmd>,
    enabled: AtomicBool,
    count: Arc<AtomicU64>,
    config: RetSyncConfig,
}

impl RetSyncClient {
    /// Spawns the connection worker and returns the client together with the
    /// stream of requests from IDA for the caller to carry out, and the messages
    /// about the connection for the log. Must be called inside a Tokio runtime.
    pub fn new(config: RetSyncConfig) -> (Arc<Self>, mpsc::Receiver<IdaRequest>, mpsc::UnboundedReceiver<String>) {
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        // Bounded: a peer that sends faster than the debugger can follow is slowed down.
        let (inbound_tx, inbound_rx) = mpsc::channel(32);
        let (status_tx, status_rx) = mpsc::unbounded_channel();
        let count = Arc::new(AtomicU64::new(0));
        tokio::spawn(worker(config.clone(), cmd_rx, inbound_tx, status_tx, count.clone()));
        let client = Arc::new(Self { cmd_tx, enabled: AtomicBool::new(false), count, config });
        (client, inbound_rx, status_rx)
    }

    /// Turns syncing on or off; returns whether the state actually changed.
    pub fn set_enabled(&self, on: bool) -> bool {
        let changed = self.enabled.swap(on, Ordering::SeqCst) != on;
        if changed {
            let _ = self.cmd_tx.send(if on { Cmd::Enable } else { Cmd::Disable });
        }
        changed
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::SeqCst)
    }

    /// Report the current location after a pause. `base` is the runtime load base
    /// of the module containing `pc` (from the symbol table).
    pub fn on_pause(&self, module_path: &str, base: u64, pc: u64) {
        if self.is_enabled() {
            let _ = self.cmd_tx.send(Cmd::Pause { module_path: module_path.to_owned(), base, pc });
        }
    }

    /// Mark a breakpoint address in IDA (best-effort colour; ret-sync has no
    /// first-class debugger→IDA breakpoint marker, so this reuses its `bc` channel).
    pub fn on_breakpoint(&self, base: u64, addr: u64) {
        if self.is_enabled() {
            let _ = self.cmd_tx.send(Cmd::Breakpoint { base, addr });
        }
    }

    /// How many locations have been synced, for the plugin status view.
    pub fn count(&self) -> u64 {
        self.count.load(Ordering::Relaxed)
    }

    pub fn endpoint(&self) -> String {
        format!("{}:{}", self.config.host, self.config.port)
    }
}

/// Why a single connection ended.
enum ServeEnd {
    /// The command channel closed (the debugger is gone): stop for good.
    ChannelClosed,
    /// The user disabled syncing: wait to be re-enabled.
    Disabled,
    /// The socket dropped: reconnect if still enabled.
    Disconnected,
}

/// Owns the connection lifecycle: connect, serve, reconnect while enabled.
async fn worker(
    config: RetSyncConfig,
    mut cmd_rx: mpsc::UnboundedReceiver<Cmd>,
    inbound_tx: mpsc::Sender<IdaRequest>,
    status: mpsc::UnboundedSender<String>,
    count: Arc<AtomicU64>,
) {
    let endpoint = format!("{}:{}", config.host, config.port);
    let mut enabled = false;
    // A failed connection is retried every 2 seconds, and reported once until one succeeds.
    let mut failure_reported = false;
    // The latest location, kept while (re)connecting so a stop that happened
    // before the tunnel was up is still delivered once it is.
    let mut pending: Option<(String, u64, u64)> = None;

    loop {
        if !enabled {
            match cmd_rx.recv().await {
                None => return,
                Some(Cmd::Enable) => {
                    enabled = true;
                    failure_reported = false;
                }
                Some(Cmd::Pause { module_path, base, pc }) => pending = Some((module_path, base, pc)),
                Some(Cmd::Disable | Cmd::Breakpoint { .. }) => {}
            }
            continue;
        }

        let stream = match tokio::time::timeout(
            Duration::from_secs(5),
            TcpStream::connect((config.host.as_str(), config.port)),
        )
        .await
        {
            Ok(Ok(stream)) => stream,
            failed => {
                if !failure_reported {
                    failure_reported = true;
                    let reason = match failed {
                        Ok(Err(e)) => e.to_string(),
                        _ => "no answer in 5 seconds".to_owned(),
                    };
                    let _ = status.send(format!(
                        "IDA Pro sync: cannot connect to {endpoint} ({reason}). Start ret-sync in IDA (Alt+Shift+S) and \
                         enable syncing; cutegdb keeps trying every 2 seconds."
                    ));
                }
                if !idle_wait(&mut cmd_rx, &mut enabled, &mut pending, Duration::from_secs(2)).await {
                    return;
                }
                continue;
            }
        };
        failure_reported = false;
        let _ = status.send(format!("IDA Pro sync: connected to {endpoint}"));

        match serve(stream, &mut cmd_rx, &inbound_tx, &count, &mut enabled, &mut pending).await {
            ServeEnd::ChannelClosed => return,
            ServeEnd::Disabled => {}
            ServeEnd::Disconnected => {
                if enabled {
                    let _ = status.send(format!("IDA Pro sync: the connection to {endpoint} ended; reconnecting"));
                    if !idle_wait(&mut cmd_rx, &mut enabled, &mut pending, Duration::from_secs(1)).await {
                        return;
                    }
                }
            }
        }
    }
}

/// Waits up to `dur` while staying responsive to control commands. Returns false
/// only when the command channel has closed (the debugger is gone).
async fn idle_wait(
    cmd_rx: &mut mpsc::UnboundedReceiver<Cmd>,
    enabled: &mut bool,
    pending: &mut Option<(String, u64, u64)>,
    dur: Duration,
) -> bool {
    let sleep = tokio::time::sleep(dur);
    tokio::pin!(sleep);
    loop {
        tokio::select! {
            _ = &mut sleep => return true,
            cmd = cmd_rx.recv() => match cmd {
                None => return false,
                Some(Cmd::Enable) => *enabled = true,
                Some(Cmd::Disable) => *enabled = false,
                Some(Cmd::Pause { module_path, base, pc }) => *pending = Some((module_path, base, pc)),
                Some(Cmd::Breakpoint { .. }) => {}
            },
        }
    }
}

/// Serves one live connection until it drops or syncing is disabled. Reads run in
/// a separate task because [`AsyncBufReadExt::read_line`] is not cancel-safe, so
/// it must never sit in the `select!` below.
async fn serve(
    stream: TcpStream,
    cmd_rx: &mut mpsc::UnboundedReceiver<Cmd>,
    inbound_tx: &mpsc::Sender<IdaRequest>,
    count: &Arc<AtomicU64>,
    enabled: &mut bool,
    pending: &mut Option<(String, u64, u64)>,
) -> ServeEnd {
    let (read_half, mut write) = stream.into_split();
    let mut last_module: Option<(String, u64)> = None;

    if write.write_all(msg_new_dbg("cutegdb").as_bytes()).await.is_err() {
        return ServeEnd::Disconnected;
    }
    let _ = write.flush().await;
    if let Some((module_path, base, pc)) = pending.take()
        && send_location(&mut write, &mut last_module, &module_path, base, pc, count).await.is_err()
    {
        *pending = Some((module_path, base, pc));
        return ServeEnd::Disconnected;
    }

    // Reader task: forwards requests from IDA and signals when the peer goes away.
    let (dead_tx, mut dead_rx) = mpsc::channel::<()>(1);
    let inbound = inbound_tx.clone();
    let reader = tokio::spawn(async move {
        let mut lines = BufReader::new(read_half);
        let mut buf = Vec::new();
        while let Ok(Some((line, too_long))) = read_bounded_line(&mut lines, &mut buf).await {
            let request = if too_long { IdaRequest::Ignored(printable(&line)) } else { IdaRequest::parse(&line) };
            if request == IdaRequest::Ignored(String::new()) {
                continue; // an empty line
            }
            if inbound.send(request).await.is_err() {
                break;
            }
        }
        let _ = dead_tx.send(()).await;
    });

    let end = loop {
        tokio::select! {
            cmd = cmd_rx.recv() => match cmd {
                None => {
                    let _ = write.write_all(msg_dbg_quit().as_bytes()).await;
                    break ServeEnd::ChannelClosed;
                }
                Some(Cmd::Disable) => {
                    let _ = write.write_all(msg_dbg_quit().as_bytes()).await;
                    let _ = write.flush().await;
                    *enabled = false;
                    break ServeEnd::Disabled;
                }
                Some(Cmd::Enable) => {}
                Some(Cmd::Pause { module_path, base, pc }) => {
                    if send_location(&mut write, &mut last_module, &module_path, base, pc, count).await.is_err() {
                        *pending = Some((module_path, base, pc));
                        break ServeEnd::Disconnected;
                    }
                }
                Some(Cmd::Breakpoint { base, addr }) => {
                    if write.write_all(msg_bc_oneshot(base, addr).as_bytes()).await.is_err() {
                        break ServeEnd::Disconnected;
                    }
                    let _ = write.flush().await;
                }
            },
            _ = dead_rx.recv() => break ServeEnd::Disconnected,
        }
    };
    reader.abort();
    end
}

/// Sends a `module` notice when the module changed, then the `loc` update.
async fn send_location(
    write: &mut (impl AsyncWriteExt + Unpin),
    last_module: &mut Option<(String, u64)>,
    module_path: &str,
    base: u64,
    pc: u64,
    count: &Arc<AtomicU64>,
) -> std::io::Result<()> {
    if last_module.as_ref().is_none_or(|(path, b)| path != module_path || *b != base) {
        write.write_all(msg_module(module_path, base).as_bytes()).await?;
        *last_module = Some((module_path.to_owned(), base));
    }
    write.write_all(msg_loc(base, pc).as_bytes()).await?;
    write.flush().await?;
    count.fetch_add(1, Ordering::Relaxed);
    Ok(())
}

fn msg_new_dbg(id: &str) -> String {
    format!("[notice]{{\"type\":\"new_dbg\",\"msg\":\"dbg connect - {}\",\"dialect\":\"gdb\"}}\n", json_escape(id))
}

fn msg_module(path: &str, base: u64) -> String {
    let escaped = json_escape(path);
    format!(
        "[notice]{{\"type\":\"module\",\"path\":\"{escaped}\",\"modules\":[{{\"base\":{base},\"path\":\"{escaped}\"}}]}}\n"
    )
}

fn msg_loc(base: u64, pc: u64) -> String {
    format!("[sync]{{\"type\":\"loc\",\"base\":{base},\"offset\":{pc}}}\n")
}

fn msg_bc_oneshot(base: u64, addr: u64) -> String {
    format!("[notice]{{\"type\":\"bc\",\"msg\":\"oneshot\",\"base\":{base},\"offset\":{addr}}}\n")
}

fn msg_dbg_quit() -> String {
    "[notice]{\"type\":\"dbg_quit\",\"msg\":\"dbg disconnected\"}\n".to_owned()
}

/// Minimal JSON string escaping for the few characters a module path can hold.
fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            // JSON allows no raw control character in a string.
            c if u32::from(c) < 0x20 => out.push_str(&format!("\\u{:04x}", u32::from(c))),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_match_the_ret_sync_wire_format() {
        assert_eq!(
            msg_new_dbg("cutegdb"),
            "[notice]{\"type\":\"new_dbg\",\"msg\":\"dbg connect - cutegdb\",\"dialect\":\"gdb\"}\n"
        );
        assert_eq!(
            msg_module("/tmp/hello64", 0x5555_5555_4000),
            "[notice]{\"type\":\"module\",\"path\":\"/tmp/hello64\",\"modules\":\
             [{\"base\":93824992231424,\"path\":\"/tmp/hello64\"}]}\n"
        );
        // base and offset are decimal, as ret-sync formats them.
        assert_eq!(msg_loc(0x400000, 0x401129), "[sync]{\"type\":\"loc\",\"base\":4194304,\"offset\":4198697}\n");
        assert_eq!(
            msg_bc_oneshot(0x400000, 0x401200),
            "[notice]{\"type\":\"bc\",\"msg\":\"oneshot\",\"base\":4194304,\"offset\":4198912}\n"
        );
        assert_eq!(msg_dbg_quit(), "[notice]{\"type\":\"dbg_quit\",\"msg\":\"dbg disconnected\"}\n");
    }

    #[test]
    fn only_ret_sync_debugger_commands_are_understood() {
        use IdaRequest::*;
        let parse = IdaRequest::parse;
        assert_eq!(parse("si"), StepInto);
        assert_eq!(parse(" stepi \r"), StepInto);
        assert_eq!((parse("ni"), parse("nexti")), (StepOver, StepOver));
        assert_eq!((parse("continue"), parse("c")), (Continue, Continue));
        assert_eq!(parse("run"), Run);
        assert_eq!(parse("syncoff"), SyncOff);
        let bp = |address, hardware, temporary| Breakpoint { address, hardware, temporary };
        assert_eq!(parse("b *0x555555555200"), bp(0x5555_5555_5200, false, false));
        assert_eq!(parse("break *4198400"), bp(0x40_1000, false, false));
        assert_eq!(parse("hb *0x401000"), bp(0x40_1000, true, false));
        assert_eq!(parse("tb *0X401000"), bp(0x40_1000, false, true));
        assert_eq!(parse("thb  * 0x401000"), bp(0x40_1000, true, true));

        // Everything else is refused, however gdb would read it.
        for line in [
            "shell touch /tmp/x",
            "python import os; os.system('id')",
            "-gdb-exit",
            "-interpreter-exec console \"shell id\"",
            "pipe info registers | sh",
            "source /tmp/evil.gdb",
            "b main",
            "b *$pc",
            "b *0x401000 if $rax == 0",
            "b *+5",
            "b *0x",
            "si 1000",
            "run --evil-argument",
            "translate 0x400000 0x401000 hello",
            "continue 5",
            "kill",
        ] {
            assert!(matches!(parse(line), Ignored(_)), "{line}");
        }
        assert_eq!(parse("\u{1b}[2Jshell\tid"), Ignored("?[2Jshell?id".into()));
        assert_eq!(parse(&"x".repeat(100)), Ignored(format!("{}…", "x".repeat(60))));
    }

    #[tokio::test]
    async fn long_lines_are_cut_and_skipped() {
        let input = format!("{}\nsi\nlast", "y".repeat(5000));
        let mut reader = BufReader::new(input.as_bytes());
        let mut buf = Vec::new();
        let (first, too_long) = read_bounded_line(&mut reader, &mut buf).await.unwrap().unwrap();
        assert!(too_long);
        assert_eq!(first.len(), MAX_LINE + 1);
        assert_eq!(read_bounded_line(&mut reader, &mut buf).await.unwrap(), Some(("si\n".into(), false)));
        assert_eq!(read_bounded_line(&mut reader, &mut buf).await.unwrap(), Some(("last".into(), false)));
        assert_eq!(read_bounded_line(&mut reader, &mut buf).await.unwrap(), None);
        assert!(buf.capacity() < 2 * MAX_LINE, "an endless line is never held whole");
    }

    #[test]
    fn json_escapes_paths_with_quotes_and_backslashes() {
        assert_eq!(json_escape("a\\b\"c"), "a\\\\b\\\"c");
        assert_eq!(json_escape("/plain/path"), "/plain/path");
        assert_eq!(json_escape("a\u{1}b\u{1f}\n"), "a\\u0001b\\u001f\\n");
    }

    #[test]
    fn endpoint_from_env_spec() {
        assert_eq!(
            RetSyncConfig::parse_endpoint("10.0.0.5:9500"),
            Some(RetSyncConfig { host: "10.0.0.5".into(), port: 9500 })
        );
        // Bare host keeps the default port.
        assert_eq!(
            RetSyncConfig::parse_endpoint("10.0.0.5"),
            Some(RetSyncConfig { host: "10.0.0.5".into(), port: 9100 })
        );
        assert_eq!(RetSyncConfig::parse_endpoint("  "), None);
        // A non-numeric port is rejected.
        assert_eq!(RetSyncConfig::parse_endpoint("host:nope"), None);
        // Bare IPv6 keeps the default port; brackets can carry one.
        assert_eq!(RetSyncConfig::parse_endpoint("::1"), Some(RetSyncConfig { host: "::1".into(), port: 9100 }));
        assert_eq!(
            RetSyncConfig::parse_endpoint("fe80::1"),
            Some(RetSyncConfig { host: "fe80::1".into(), port: 9100 })
        );
        assert_eq!(RetSyncConfig::parse_endpoint("[::1]:9500"), Some(RetSyncConfig { host: "::1".into(), port: 9500 }));
        assert_eq!(
            RetSyncConfig::parse_endpoint("[fe80::1]"),
            Some(RetSyncConfig { host: "fe80::1".into(), port: 9100 })
        );
    }

    #[test]
    fn endpoint_from_sync_ini() {
        let ini = "# comment\n[INTERFACE]\nhost = 192.168.1.20\nport = 9123\n[ALIASES]\nfoo=bar\n";
        assert_eq!(RetSyncConfig::parse_sync_ini(ini), Some(RetSyncConfig { host: "192.168.1.20".into(), port: 9123 }));
        // Host is required; port falls back to the default.
        assert_eq!(
            RetSyncConfig::parse_sync_ini("[INTERFACE]\nhost=box\n"),
            Some(RetSyncConfig { host: "box".into(), port: 9100 })
        );
        // A host outside the [INTERFACE] section does not count.
        assert_eq!(RetSyncConfig::parse_sync_ini("[OTHER]\nhost=box\n"), None);
    }
}
