//! What IDA can make the debugger do over the ret-sync connection: its debugger commands, and
//! nothing else. Whoever listens on the dispatcher's port (any local program, the debuggee
//! included) controls what arrives there.
//!
//! Kept as the only test in this binary because it sets CUTEGDB_RETSYNC before gdb starts.

mod common;

use common::Session;
use cutegdb_core::{Debugger, StopReason};
use cutegdb_mi::GdbOptions;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

#[tokio::test(flavor = "multi_thread")]
async fn ida_runs_debugger_commands_but_no_gdb_commands() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    // SAFETY: this binary contains a single test, so no other thread reads the environment.
    unsafe { std::env::set_var("CUTEGDB_RETSYNC", format!("127.0.0.1:{port}")) };

    let exe = common::fixture("ida_hello64", "hello.c", "gcc", &[]).unwrap();
    let marker = exe.with_file_name("ida_marker");
    let _ = std::fs::remove_file(&marker);
    let (dbg, rx) = Debugger::spawn(GdbOptions::default()).await.unwrap();
    let mut s = Session { dbg, rx, logs: Vec::new(), output: Vec::new() };
    s.dbg.load(&exe, &[]).await.unwrap();
    s.dbg.start().await.unwrap();
    s.next_pause().await;
    s.dbg.run().await.unwrap();
    assert_eq!(s.next_pause().await.reason, StopReason::EntryBreakpoint);

    s.dbg.set_ida_sync(true);
    let (stream, _) = tokio::time::timeout(Duration::from_secs(10), listener.accept()).await.unwrap().unwrap();
    let (read_half, mut ida) = stream.into_split();
    let mut from_debugger = BufReader::new(read_half).lines();
    assert!(from_debugger.next_line().await.unwrap().unwrap().contains("new_dbg"));

    // gdb commands that would run code as the user, or end the session.
    let path = marker.display();
    for line in [
        format!("shell touch {path}"),
        format!("python open('{path}', 'w')"),
        format!("-interpreter-exec console \"shell touch {path}\""),
        "-gdb-exit".to_owned(),
        "kill".to_owned(),
    ] {
        ida.write_all(format!("{line}\n").as_bytes()).await.unwrap();
    }
    let add = s.dbg.symbols().find("ida_hello64.add").unwrap();
    ida.write_all(format!("b *0x{add:x}\ncontinue\n").as_bytes()).await.unwrap();
    ida.flush().await.unwrap();

    let at_add = s.next_pause().await;
    assert_eq!(at_add.pc, add, "{:#?}", s.logs);
    assert_eq!(s.logs.iter().filter(|l| l.starts_with("IDA Pro sync: ignored")).count(), 5, "{:#?}", s.logs);
    assert!(s.logs.iter().any(|l| l.starts_with("Breakpoint at ") && l.ends_with(" set!")), "{:#?}", s.logs);
    assert!(!marker.exists(), "a command from the sync connection ran in gdb");
    assert_eq!(s.dbg.breakpoints(), [add]);

    ida.write_all(b"si\n").await.unwrap();
    let stepped = s.next_pause().await;
    assert_eq!(stepped.reason, StopReason::Step);
    assert_ne!(stepped.pc, add);

    // `run` only starts a program that is not running; it never restarts this one.
    ida.write_all(b"run\n").await.unwrap();
    s.wait_log("IDA Pro sync: could not start the program: the program is already running").await;
    s.dbg.stop().await.unwrap();
    ida.write_all(b"run\n").await.unwrap();
    assert_eq!(s.next_pause().await.reason, StopReason::SystemBreakpoint);

    ida.write_all(b"syncoff\n").await.unwrap();
    s.wait_log("IDA Pro sync: disconnected").await;
    s.dbg.stop().await.unwrap();
    assert!(!marker.exists());
}
