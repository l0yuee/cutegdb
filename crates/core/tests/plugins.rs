//! The plugin framework loads into a real gdb, installs a plugin against the running process, and
//! reports activity. Individual countermeasures have their own fixture-driven tests.

mod common;

use common::{Session, fixture};
use cutegdb_core::{DebugEvent, DebugState};

#[tokio::test]
async fn framework_installs_and_reports_activity() {
    let Some(exe) = fixture("hello_plugins", "hello.c", "gcc", &[]) else {
        common::skip("gcc not installed");
        return;
    };
    let mut session = Session::open(&exe, &[]).await;
    session.next_pause().await; // system breakpoint

    // Activate the internal self-test plugin, which silently counts hits at `main`.
    session.dbg.set_active_plugins(&["_selftest".to_string()]).await.unwrap();
    session.wait_log("Countermeasures active").await;
    let before = session.dbg.plugin_stats().await.unwrap();
    assert_eq!(before, [("_selftest".to_owned(), 0)], "plugin installed with a zeroed counter");

    // Running to completion: the self-test counts `main` once and never surfaces a pause there.
    // x64dbg stops at the entry point first, so continue until the process actually exits.
    session.dbg.run().await.unwrap();
    loop {
        match session.next_event().await {
            DebugEvent::State(DebugState::Terminated) => break,
            DebugEvent::Paused(_) => session.dbg.run().await.unwrap(),
            _ => {}
        }
    }

    let after = session.dbg.plugin_stats().await.unwrap();
    assert_eq!(after, [("_selftest".to_owned(), 1)], "the silent breakpoint fired exactly once");

    // Deactivating clears the active set.
    session.dbg.set_active_plugins(&[]).await.unwrap();
    assert!(session.dbg.plugin_stats().await.unwrap().is_empty());
}

/// Runs `exe` to its end with `plugins` active and returns its output.
/// The program's output, and the log (with the plugins' own messages) for a failure message.
async fn output_with(exe: &std::path::Path, plugins: &[&str]) -> (Vec<String>, Vec<String>) {
    let mut session = Session::open(exe, &[]).await;
    session.next_pause().await;
    session.dbg.run().await.unwrap();
    session.next_pause().await; // entry breakpoint
    let ids: Vec<String> = plugins.iter().map(|id| id.to_string()).collect();
    session.dbg.set_active_plugins(&ids).await.unwrap();
    assert_eq!(session.dbg.has_active_plugins(), !plugins.is_empty());
    session.dbg.run().await.unwrap();
    session.wait_state(DebugState::Terminated).await;
    // The last output can arrive after the exit is reported.
    while session.output.len() < 2 {
        session.next_event().await;
    }
    (session.output, session.logs)
}

#[tokio::test]
async fn instruction_operands_are_not_mistaken_for_instructions() {
    // The directory also covers module paths with spaces, which the instruction scan has to read.
    let Some(built) = fixture("opcodes", "opcodes.c", "gcc", &[]) else {
        common::skip("gcc not installed");
        return;
    };
    let dir = built.with_file_name("with a space");
    std::fs::create_dir_all(&dir).unwrap();
    let exe = dir.join("opcodes");
    std::fs::copy(&built, &exe).unwrap();
    let (output, logs) = output_with(&exe, &["cpuid_spoof", "timing_normalizer"]).await;
    assert_eq!(output, ["a20f 310f", "hypervisor leaf: 0"], "log: {logs:#?}");

    // The same without symbols, where instruction boundaries have to be found by decoding.
    assert!(std::process::Command::new("strip").arg(&exe).status().unwrap().success());
    let (output, logs) = output_with(&exe, &["cpuid_spoof", "timing_normalizer"]).await;
    assert_eq!(output, ["a20f 310f", "hypervisor leaf: 0"], "log: {logs:#?}");
}

#[tokio::test]
async fn reused_descriptors_are_read_unmodified() {
    let Some(exe) = fixture("fdreuse", "fdreuse.c", "gcc", &[]) else {
        common::skip("gcc not installed");
        return;
    };
    for plugins in [&[][..], &["swbp_cloak"]] {
        let (output, logs) = output_with(&exe, plugins).await;
        assert_eq!(output, ["same descriptor: 1", "ELF magic: 1"], "{plugins:?}, log: {logs:#?}");
    }
}
