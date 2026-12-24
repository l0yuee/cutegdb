//! Controlled MI interleavings that are difficult to force with a live inferior.

mod common;

use common::{Session, TIMEOUT};
use cutegdb_core::{DebugState, Debugger, StopReason, TraceOptions};
use cutegdb_mi::GdbOptions;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::time::timeout;

async fn session(scenario: &str) -> Session {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "mi-order-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    // Gdb adds its own interpreter flags before our arguments, so execute the
    // shebang script. Finish writing it before any test can fork (ETXTBSY).
    static PEER: OnceLock<PathBuf> = OnceLock::new();
    let peer = PEER.get_or_init(|| {
        let path = dir.join("peer.py");
        let source = include_str!("../../../tests/fixtures/execution_order.py").replace("\r\n", "\n");
        std::fs::write(&path, source).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        path
    });
    let options = GdbOptions { program: peer.to_string_lossy().into_owned(), args: vec![scenario.into()] };
    let (dbg, rx) = Debugger::spawn(options).await.unwrap();
    dbg.set_database_dir(dir);
    // A file without executable symbols makes every simulated stop outside user code.
    dbg.load(peer, &[]).await.unwrap();
    dbg.gdb().execute_quiet("-fixture-start").await.unwrap();
    let mut s = Session { dbg, rx, logs: vec![], output: vec![] };
    assert_eq!(s.next_pause().await.pc, 0x8000);
    s
}

async fn count(s: &Session) -> usize {
    let result = s.dbg.gdb().execute_quiet("-fixture-count").await.unwrap();
    result.results.get_str("steps").unwrap().parse().unwrap()
}

#[tokio::test]
async fn restart_only_deletes_run_to_breakpoints_that_never_fired() {
    let mut s = session("run-to").await;
    for number in 11..=14 {
        s.dbg.run_to(0x8000 + u64::from(number - 10)).await.unwrap();
        let snap = s.next_pause().await;
        assert_eq!(snap.reason, StopReason::Breakpoint(number));
        assert!(s.logs.iter().any(|line| line.starts_with("Reached ")));
    }
    // A signal interrupts the fifth F4. Its temporary breakpoint is still live.
    s.dbg.run_to(0x9000).await.unwrap();
    assert_eq!(s.next_pause().await.reason, StopReason::Signal("SIGUSR1".into()));
    s.dbg.gdb().execute_quiet("-fixture-exit").await.unwrap();
    s.wait_state(DebugState::Terminated).await;
    s.dbg.start().await.unwrap();
    assert_eq!(s.next_pause().await.reason, StopReason::SystemBreakpoint);
    let result = s.dbg.gdb().execute_quiet("-fixture-deletions").await.unwrap();
    assert_eq!(result.results.get_str("ids"), Some("15"));
}

#[tokio::test]
async fn a_quiet_query_cannot_swallow_a_late_breakpoint_failure() {
    for scenario in ["late-alone", "late-quiet"] {
        let mut s = session(scenario).await;
        s.dbg.run().await.unwrap();
        if scenario == "late-quiet" {
            s.dbg.gdb().execute_quiet("-fixture-release").await.unwrap();
        }
        s.wait_log("Breakpoint number 17 could not be written").await;
        assert_eq!(s.dbg.state(), DebugState::Paused);
    }
}

#[tokio::test]
async fn script_commands_observe_the_resume_or_its_new_stop() {
    for (scenario, command) in [
        ("reply-first", "-exec-continue"),
        ("notify-first", "continue"),
        ("instant", "-exec-continue"),
        ("reply-first", "-exec-next"),
        ("notify-first", "next"),
        ("instant", "-exec-next"),
    ] {
        let mut s = session(scenario).await;
        let d = s.dbg.clone();
        let result = tokio::spawn(async move { d.execute_user_command(command).await });
        if scenario == "instant" {
            // Hold the acknowledgement until the new snapshot is already visible.
            assert_eq!(s.next_pause().await.pc, 0x8001);
            s.dbg.gdb().execute_quiet("-fixture-release").await.unwrap();
        }
        timeout(TIMEOUT, result).await.unwrap().unwrap().unwrap();
        if scenario != "instant" {
            // A script checks this state immediately after the command returns.
            assert_eq!(s.dbg.state(), DebugState::Running, "{scenario}");
            s.dbg.gdb().execute_quiet("-fixture-release").await.unwrap();
            assert_eq!(s.next_pause().await.pc, 0x8001);
        }
        assert_eq!(s.dbg.state(), DebugState::Paused, "{scenario}");
        assert_eq!(s.dbg.snapshot().unwrap().pc, 0x8001);
    }
}

#[tokio::test]
async fn returning_to_user_code_stops_on_unexpected_library_events() {
    for (scenario, reason) in [
        (r#"reason="breakpoint-hit",bkptno="7""#, StopReason::Breakpoint(7)),
        (r#"reason="watchpoint-trigger",wpt={number="8"}"#, StopReason::Watchpoint { number: 8, old: None, new: None }),
        (r#"reason="signal-received",signal-name="SIGUSR1""#, StopReason::Signal("SIGUSR1".into())),
    ] {
        let mut s = session(scenario).await;
        timeout(TIMEOUT, s.dbg.run_to_user_code()).await.unwrap().unwrap();
        // One successful finish followed by the user's stop, with no third resume.
        assert_eq!(count(&s).await, 2, "{scenario}");
        assert_eq!(s.next_pause().await.reason, reason);
    }
}

#[tokio::test]
async fn cancellation_during_a_read_or_condition_prevents_the_next_step() {
    for (scenario, expected) in [("cancel-read-1", 0), ("cancel-read-2", 1), ("cancel-condition", 1)] {
        let mut s = session(scenario).await;
        let d = s.dbg.clone();
        let options = TraceOptions { step_over: false, max_steps: 2, stop_condition: Some("0".into()) };
        let trace = tokio::spawn(async move { d.trace(options).await });
        s.wait_log("waiting for input release").await;
        s.dbg.pause().await.unwrap();
        s.dbg.gdb().execute_quiet("-fixture-release").await.unwrap();
        assert_eq!(timeout(TIMEOUT, trace).await.unwrap().unwrap().unwrap(), expected, "{scenario}");
        assert_eq!(count(&s).await, expected, "{scenario}");
        assert_eq!(s.next_pause().await.pc, 0x8000 + expected as u64);
    }
}

#[tokio::test]
async fn vector_changes_preserve_low_and_high_bits_in_the_view_and_export() {
    let s = session("vectors").await;
    let options = TraceOptions { step_over: false, max_steps: 2, stop_condition: None };
    assert_eq!(timeout(TIMEOUT, s.dbg.trace(options)).await.unwrap().unwrap(), 2);
    let file = s.dbg.executable().unwrap().with_extension("trace");
    assert_eq!(s.dbg.export_trace(&file).await.unwrap(), 2);
    let exported = std::fs::read_to_string(file).unwrap();
    let entries = s.dbg.trace_entries();
    assert_eq!(exported.lines().count(), 2);
    for (i, entry) in entries.iter().enumerate() {
        let changes = entry.changes_text();
        assert!(exported.lines().nth(i).unwrap().ends_with(&format!(" | {changes}")));
        for (name, digits) in [("xmm0", 32), ("ymm1", 64), ("zmm2", 128)] {
            let first = if i == 0 { '0' } else { '8' };
            let value = format!("{name}={first}{}1", "0".repeat(digits - 2));
            assert!(changes.split_whitespace().any(|change| change == value), "{changes}");
        }
    }
}
