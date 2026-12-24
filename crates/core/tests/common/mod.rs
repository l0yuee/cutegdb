//! Helpers shared by the integration tests: fixture builds and an event-collecting session.
#![allow(dead_code)]

use cutegdb_core::{DebugEvent, DebugState, Debugger, InsnKind, Instruction, Snapshot};
use cutegdb_mi::GdbOptions;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::UnboundedReceiver;

pub const TIMEOUT: Duration = Duration::from_secs(20);

/// Reports a test that can't run because a tool is missing. With `CUTEGDB_REQUIRE_TOOLS=1`, as in
/// CI, that fails the test instead: libtest hides the message, so a skipped test looks passed.
pub fn skip(reason: &str) {
    if std::env::var_os("CUTEGDB_REQUIRE_TOOLS").is_some_and(|v| v == "1") {
        panic!("{reason}, and CUTEGDB_REQUIRE_TOOLS=1 requires every tool");
    }
    eprintln!("{reason}; skipping");
}

/// Builds `tests/fixtures/<source>` as `<name>`; `None` when `compiler` is not installed.
///
/// A per-process directory keeps concurrently running test binaries from overwriting each other's
/// fixtures while leaving file (and therefore module) names unchanged.
pub fn fixture(name: &str, source: &str, compiler: &str, flags: &[&str]) -> Option<PathBuf> {
    build(name, &workspace_path("tests/fixtures").join(source), compiler, flags)
}

/// Builds an anti-debug / anti-VM example program from `examples/<relpath>`.
pub fn example(name: &str, relpath: &str, compiler: &str, flags: &[&str]) -> Option<PathBuf> {
    build(name, &workspace_path("examples").join(relpath), compiler, flags)
}

/// Like `fixture`, for compilers that do not take gcc's options.
pub fn fixture_without_flags(name: &str, source: &str, compiler: &str, flags: &[&str]) -> Option<PathBuf> {
    compile(name, &workspace_path("tests/fixtures").join(source), compiler, flags)
}

fn workspace_path(sub: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..").join(sub)
}

fn build(name: &str, src: &Path, compiler: &str, flags: &[&str]) -> Option<PathBuf> {
    compile(name, src, compiler, &[&["-g", "-O0"], flags].concat())
}

fn compile(name: &str, src: &Path, compiler: &str, flags: &[&str]) -> Option<PathBuf> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("fixtures-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let out = dir.join(name);
    // Tests in one binary run at once and may build the same program. Written in place, one test
    // could start it while another is still writing it ("Text file busy", exit code 126); a
    // rename leaves a running copy alone.
    let partial = dir.join(format!(".{name}.{}", NEXT.fetch_add(1, Ordering::Relaxed)));
    let status = Command::new(compiler).args(flags).arg("-o").arg(&partial).arg(src).status().ok()?;
    assert!(status.success(), "{compiler} failed to build {name}");
    std::fs::rename(&partial, &out).unwrap();
    Some(out)
}

pub struct Session {
    pub dbg: Arc<Debugger>,
    pub rx: UnboundedReceiver<DebugEvent>,
    pub logs: Vec<String>,
    pub output: Vec<String>,
}

/// A debugger whose databases go to a folder of its own. Tests rebuild the same programs, which
/// get the same database file; shared, one test would restore another's breakpoints.
pub async fn debugger() -> (Arc<Debugger>, UnboundedReceiver<DebugEvent>) {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let (dbg, rx) = Debugger::spawn(GdbOptions::default()).await.unwrap();
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("fixtures-{}", std::process::id()))
        .join(format!("db-{}", NEXT.fetch_add(1, Ordering::Relaxed)));
    dbg.set_database_dir(dir);
    (dbg, rx)
}

impl Session {
    /// Loads and starts `exe`; the first pause is the system breakpoint.
    pub async fn open(exe: &Path, args: &[&str]) -> Session {
        let (dbg, rx) = debugger().await;
        let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
        dbg.load(exe, &args).await.unwrap();
        dbg.start().await.unwrap();
        Session { dbg, rx, logs: Vec::new(), output: Vec::new() }
    }

    pub async fn next_event(&mut self) -> DebugEvent {
        let event = tokio::time::timeout(TIMEOUT, self.rx.recv())
            .await
            .unwrap_or_else(|_| panic!("timed out; logs: {:#?}", self.logs))
            .expect("event channel closed");
        match &event {
            DebugEvent::Log(l) => self.logs.push(l.clone()),
            DebugEvent::Output(l) => self.output.push(l.clone()),
            _ => {}
        }
        event
    }

    /// Next pause; a process that exits instead makes `next_event` time out with the logs.
    pub async fn next_pause(&mut self) -> Arc<Snapshot> {
        loop {
            if let DebugEvent::Paused(s) = self.next_event().await {
                return s;
            }
        }
    }

    pub async fn wait_state(&mut self, want: DebugState) {
        loop {
            if let DebugEvent::State(s) = self.next_event().await
                && s == want
            {
                return;
            }
        }
    }

    pub async fn wait_output(&mut self, line: &str) {
        while !self.output.iter().any(|l| l == line) {
            self.next_event().await;
        }
    }

    pub async fn wait_log(&mut self, needle: &str) {
        while !self.logs.iter().any(|l| l.contains(needle)) {
            self.next_event().await;
        }
    }

    /// Steps over until the instruction at the program counter is a call.
    pub async fn step_to_call(&mut self, mut snap: Arc<Snapshot>) -> Instruction {
        for _ in 0..64 {
            let insn = self.dbg.instruction_at(snap.pc).await.expect("decodable instruction");
            if insn.kind == InsnKind::Call {
                return insn;
            }
            self.dbg.step_over().await.unwrap();
            snap = self.next_pause().await;
        }
        panic!("no call reached");
    }
}
