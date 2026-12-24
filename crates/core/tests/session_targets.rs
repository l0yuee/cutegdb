//! Ownership of a live inferior and the thread displayed by the CPU view.

mod common;

use common::Session;
use cutegdb_core::{DebugState, StopReason};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

struct TestChild(Child);

impl Drop for TestChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl TestChild {
    fn running(exe: &Path) -> Self {
        Self(Command::new(exe).arg("loop").stdout(Stdio::null()).spawn().unwrap())
    }

    fn assert_detached(&mut self) {
        assert!(self.0.try_wait().unwrap().is_none(), "the external process was killed");
        let status = std::fs::read_to_string(format!("/proc/{}/status", self.0.id())).unwrap();
        assert!(status.lines().any(|l| l.strip_prefix("TracerPid:").is_some_and(|s| s.trim() == "0")));
    }
}

async fn session() -> Session {
    let (dbg, rx) = common::debugger().await;
    Session { dbg, rx, logs: Vec::new(), output: Vec::new() }
}

#[tokio::test]
async fn switching_files_detaches_an_external_process_and_ends_a_local_launch() {
    let exe = common::fixture("target_attach", "hello.c", "gcc", &[]).unwrap();
    let next = common::fixture("target_next", "hello.c", "gcc", &[]).unwrap();
    let mut child = TestChild::running(&exe);
    let mut s = session().await;
    s.dbg.attach(child.0.id()).await.unwrap();
    assert_eq!(s.next_pause().await.reason, StopReason::Attach);
    assert_eq!(s.dbg.write_input(b"hello\n").unwrap_err().kind(), std::io::ErrorKind::Unsupported);
    assert!(s.dbg.restart().await.is_err());
    s.dbg.run().await.unwrap();
    s.dbg.load(&next, &[]).await.unwrap();
    child.assert_detached();
    assert_eq!(s.dbg.state(), DebugState::Loaded);

    s.dbg.start().await.unwrap();
    assert_eq!(s.next_pause().await.reason, StopReason::SystemBreakpoint);
    let pid = s.dbg.process_id().await.unwrap().unwrap();
    s.dbg.load(&exe, &[]).await.unwrap();
    assert!(!Path::new(&format!("/proc/{pid}")).exists());
    child.assert_detached();
}

#[tokio::test]
async fn a_rejected_file_after_attach_never_gives_ownership_of_the_external_process() {
    let exe = common::fixture("target_invalid", "hello.c", "gcc", &[]).unwrap();
    // The path must resolve successfully, so gdb gets to reject the file's contents.
    let invalid = exe.with_extension("txt");
    std::fs::write(&invalid, "This text file is not an executable.\n").unwrap();
    let mut child = TestChild::running(&exe);
    let mut s = session().await;
    s.dbg.attach(child.0.id()).await.unwrap();
    assert_eq!(s.next_pause().await.reason, StopReason::Attach);
    assert!(s.dbg.is_attached());

    assert!(s.dbg.load(&invalid, &[]).await.is_err());
    child.assert_detached();
    assert_eq!(s.dbg.state(), DebugState::Terminated);
    assert_eq!(s.dbg.pid(), None);
    assert_eq!(s.dbg.process_id().await.unwrap(), None);
    s.dbg.shutdown().await.unwrap();
    child.assert_detached();
}

#[tokio::test]
async fn closing_at_the_first_stop_ends_a_local_launch() {
    // If detached by mistake, this fixture stays alive for a second before exiting on its own.
    let exe = common::fixture("target_shutdown", "prompt.c", "gcc", &[]).unwrap();
    let mut s = Session::open(&exe, &[]).await;
    assert_eq!(s.next_pause().await.reason, StopReason::SystemBreakpoint);
    assert!(!s.dbg.is_attached());
    let pid = s.dbg.process_id().await.unwrap().unwrap();
    s.dbg.shutdown().await.unwrap();
    assert_eq!(s.dbg.state(), DebugState::Terminated);
    assert!(!Path::new(&format!("/proc/{pid}")).exists());
}

#[tokio::test]
async fn closing_after_raw_gdb_attach_keeps_the_process_alive() {
    let exe = common::fixture("target_raw", "hello.c", "gcc", &[]).unwrap();
    let mut child = TestChild::running(&exe);
    for attach in ["-target-attach", "att"] {
        let mut s = session().await;
        s.dbg.load(&exe, &[]).await.unwrap();
        s.dbg.execute_user_command(&format!("{attach} {}", child.0.id())).await.unwrap();
        s.next_pause().await;
        assert!(s.dbg.is_attached());
        s.dbg.shutdown().await.unwrap();
        child.assert_detached();
    }
}

#[tokio::test]
async fn restart_queued_during_connect_cannot_kill_the_remote_process() {
    let exe = common::fixture("target_remote", "hello.c", "gcc", &[]).unwrap();
    let mut child = TestChild::running(&exe);
    for connect in ["connect", "-target-select remote", "target remote"] {
        let mut s = session().await;
        s.dbg.load(&exe, &[]).await.unwrap();
        let address = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().to_string();
        let server = Command::new("gdbserver")
            .args(["--once", "--attach", &address, &child.0.id().to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
        let _server = match server {
            Ok(server) => TestChild(server),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                common::skip("gdbserver missing");
                return;
            }
            Err(e) => panic!("starting gdbserver: {e}"),
        };
        tokio::time::sleep(Duration::from_millis(500)).await;
        if connect == "connect" {
            // On the current-thread runtime the first poll takes the lifecycle lock and waits
            // for a gdb reply. The restart is queued before that reply can be processed.
            let (connected, restarted) = tokio::join!(biased; s.dbg.connect_remote(&address, None), s.dbg.restart());
            connected.unwrap();
            assert!(restarted.is_err());
            assert_eq!(s.next_pause().await.reason, StopReason::Connected);
            assert_eq!(s.dbg.write_input(b"\x04").unwrap_err().kind(), std::io::ErrorKind::Unsupported);
            s.dbg.load(&exe, &[]).await.unwrap();
        } else {
            s.dbg.execute_user_command(&format!("{connect} {address}")).await.unwrap();
            s.next_pause().await;
            s.dbg.shutdown().await.unwrap();
        }
        child.assert_detached();
    }
}

#[tokio::test]
async fn cpu_edits_use_the_innermost_frame_even_after_up() {
    let exe = common::fixture("target_frame", "hello.c", "gcc", &[]).unwrap();
    let mut s = Session::open(&exe, &[]).await;
    s.next_pause().await;
    s.dbg.run().await.unwrap();
    assert_eq!(s.next_pause().await.reason, StopReason::EntryBreakpoint);
    let add = s.dbg.symbols().find("target_frame.add").unwrap();
    s.dbg.toggle_breakpoint(add).await.unwrap();
    s.dbg.run().await.unwrap();
    let hit = s.next_pause().await;
    assert_eq!(hit.pc, add);

    s.dbg.execute_user_command("up").await.unwrap();
    let caller = s.dbg.evaluate("(unsigned long)$pc").await.unwrap();
    assert_ne!(caller, hit.pc);
    // Both sides of the assignment must use the CPU view's frame, including the value of $pc.
    s.dbg.assign_in_snapshot(&hit, "$rax = (unsigned long)$pc").await.unwrap();
    let edited = s.next_pause().await;
    assert_eq!(edited.register("rax").unwrap().as_u64(), Some(hit.pc));
    assert_eq!(s.dbg.evaluate("(unsigned long)$pc").await.unwrap(), caller);
    s.dbg.stop().await.unwrap();
}

#[tokio::test]
async fn cli_and_mi_thread_switches_update_the_snapshot_and_reject_stale_edits() {
    let exe = common::fixture("target_threads", "threads.c", "gcc", &["-pthread"]).unwrap();
    let mut s = Session::open(&exe, &["signal"]).await;
    s.next_pause().await;
    s.dbg.run().await.unwrap();
    s.next_pause().await;
    s.dbg.run().await.unwrap();
    let first = s.next_pause().await;
    assert_eq!(first.reason, StopReason::Signal("SIGUSR1".into()));
    let main = first.thread_id.unwrap();
    let worker = s.dbg.threads().await.unwrap().into_iter().find(|t| !t.current).unwrap().id;
    let original = first.register("rax").unwrap().as_u64();

    let switch = format!("thread {worker}");
    let (switched, edit) = tokio::join!(
        biased;
        s.dbg.execute_user_command(&switch),
        s.dbg.assign_in_snapshot(&first, "$rax = 0x99"),
    );
    switched.unwrap();
    assert!(edit.is_err(), "an edit queued against the old thread must not follow the switch");
    let selected = s.dbg.snapshot().unwrap();
    assert_eq!(selected.thread_id, Some(worker));
    assert_eq!(s.next_pause().await.thread_id, Some(worker));
    assert_eq!(selected.pc, s.dbg.evaluate("(unsigned long)$pc").await.unwrap());
    s.dbg.assign_in_snapshot(&selected, "$rax = 0x1234").await.unwrap();
    assert_eq!(s.next_pause().await.register("rax").unwrap().as_u64(), Some(0x1234));

    s.dbg.execute_user_command(&format!("-thread-select {main}")).await.unwrap();
    let back = s.next_pause().await;
    assert_eq!(back.thread_id, Some(main));
    assert_eq!(back.register("rax").unwrap().as_u64(), original);
    assert!(s.dbg.assign_in_snapshot(&first, "$rax = 0x99").await.is_err(), "same id, stale snapshot");
    s.dbg.select_thread(worker).await.unwrap();
    assert_eq!(s.next_pause().await.register("rax").unwrap().as_u64(), Some(0x1234));
    s.dbg.stop().await.unwrap();
}
