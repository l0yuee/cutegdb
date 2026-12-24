//! The debuggee's terminal: its output in order with stops, and input typed for it.

mod common;

use common::{Session, fixture};
use cutegdb_core::{DebugEvent, DebugState, StopReason};

#[tokio::test(flavor = "multi_thread")]
async fn all_output_is_shown_before_the_exit() {
    let exe = fixture("out_chatty", "chatty.c", "gcc", &[]).unwrap();
    let mut s = Session::open(&exe, &[]).await;
    s.next_pause().await;
    s.dbg.run().await.unwrap();
    assert_eq!(s.next_pause().await.reason, StopReason::EntryBreakpoint);
    s.dbg.run().await.unwrap();
    let mut lines = 0;
    loop {
        match s.next_event().await {
            DebugEvent::Output(_) => lines += 1,
            DebugEvent::Log(l) if l.contains("exit code") => break,
            _ => {}
        }
    }
    assert_eq!(lines, 20_001, "every line, and the unfinished one, before the exit message");
    assert_eq!(s.output.last().map(String::as_str), Some("tail without newline"));
}

#[tokio::test(flavor = "multi_thread")]
async fn long_partial_output_is_drained_before_the_next_stop() {
    let exe = fixture("out_long", "long_line.c", "gcc", &[]).unwrap();
    let mut s = Session::open(&exe, &[]).await;
    s.next_pause().await;
    s.dbg.run().await.unwrap();
    assert_eq!(s.next_pause().await.reason, StopReason::EntryBreakpoint);
    let stop = s.dbg.symbols().find("out_long.after_output").unwrap();
    s.dbg.run_to(stop).await.unwrap();
    assert_eq!(s.next_pause().await.pc, stop);

    // A slow system may have shown parts of the line early through the partial-line timer.
    let bytes = s.output.concat();
    assert_eq!(bytes.len(), 512 * 4096);
    for (i, block) in bytes.as_bytes().as_chunks::<4096>().0.iter().enumerate() {
        assert!(block.iter().all(|b| *b == b'a' + (i % 26) as u8), "fragment {i}");
    }
    s.output.clear();
    s.dbg.run().await.unwrap();
    s.wait_state(DebugState::Terminated).await;
    assert_eq!(s.output, ["after stop"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn input_reaches_the_program() {
    let exe = fixture("out_echo", "chatty.c", "gcc", &[]).unwrap();
    let mut s = Session::open(&exe, &["echo"]).await;
    s.next_pause().await;
    // Typed before this process: dropped when the next one starts.
    s.dbg.write_input(b"stale\n").unwrap();
    s.dbg.restart().await.unwrap();
    s.next_pause().await;
    s.dbg.run().await.unwrap();
    assert_eq!(s.next_pause().await.reason, StopReason::EntryBreakpoint);
    s.dbg.run().await.unwrap();
    s.wait_output("size 120x40").await;
    s.dbg.write_input(b"hello\n").unwrap();
    s.wait_output("got hello").await;
    s.wait_state(DebugState::Terminated).await;
    // The terminal echoes what is typed, as a terminal does, but the program never read it.
    assert!(!s.output.iter().any(|l| l.contains("got stale")), "{:?}", s.output);
}
