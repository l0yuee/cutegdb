//! Symbols of a process whose mappings would mislead a debugger: its own executable mapped a
//! second time, device files, functions with several names or an indirect-function resolver, and
//! the executable rebuilt while it runs.

mod common;

use common::Session;
use cutegdb_core::{DebugState, StopReason};
use std::process::Command;

#[tokio::test(flavor = "multi_thread")]
async fn symbols_hold_up_against_self_mappings_devices_aliases_and_rebuilds() {
    let built = common::fixture("core_selfmap", "selfmap.c", "gcc", &[]).unwrap();
    // A copy, so that it can be replaced while it runs.
    let exe = built.with_file_name("core_selfmap_run");
    std::fs::copy(&built, &exe).unwrap();

    let mut s = Session::open(&exe, &[]).await;
    s.next_pause().await;
    s.dbg.run().await.unwrap();
    assert_eq!(s.next_pause().await.reason, StopReason::EntryBreakpoint);
    let checkpoint = s.dbg.symbols().find("core_selfmap_run.checkpoint").unwrap();
    s.dbg.set_breakpoint(checkpoint, false).await.unwrap();
    s.dbg.run().await.unwrap();
    s.next_pause().await; // 1: the extra mappings exist.
    s.dbg.run().await.unwrap();
    s.next_pause().await; // 2: libm was loaded, so the mappings were read again.

    let symbols = s.dbg.symbols();
    let executable = symbols.module("core_selfmap_run").expect("executable module");
    let libc = symbols.module("libc").expect("libc module");
    assert!(executable.end <= libc.base, "the second mapping of the executable is not part of it");
    let printf = symbols.find("printf").expect("printf, which shares its address with _IO_printf");
    assert_eq!(symbols.module_at(printf).map(|m| m.name.as_str()), Some("libc"));
    assert_eq!(symbols.label(printf).as_deref(), Some("libc.printf"));
    assert_eq!(Some(printf), s.dbg.evaluate("(unsigned long)&printf").await.ok());
    for name in ["free", "libc.free", "malloc", "strlen", "memcpy", "libc.memcpy"] {
        assert!(symbols.find(name).is_some(), "{name}");
    }

    // An indirect function's breakpoint goes where its code runs.
    let strlen = symbols.find("strlen").unwrap();
    assert!(symbols.is_ifunc(strlen));
    let implementation = s.dbg.code_address(strlen).await;
    assert_ne!(implementation, strlen);
    assert_eq!(symbols.module_at(implementation).map(|m| m.name.as_str()), Some("libc"));
    let number = s.dbg.set_breakpoint(implementation, false).await.unwrap();
    s.dbg.run().await.unwrap();
    assert_eq!(s.next_pause().await.pc, implementation);
    s.dbg.delete_breakpoint(number).await.unwrap();
    s.dbg.run().await.unwrap();
    s.wait_output("mapped 1 1 1 1, length 3").await;
    s.next_pause().await; // 3

    // Rebuilt while it runs: the file now at the path is different code.
    s.dbg.set_comment(checkpoint, "kept across the rebuild").unwrap();
    let variant = exe.with_file_name("core_selfmap_variant");
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/selfmap.c");
    let status =
        Command::new("gcc").args(["-g", "-O0", "-DVARIANT", "-o"]).arg(&variant).arg(&source).status().unwrap();
    assert!(status.success());
    std::fs::rename(&variant, &exe).unwrap();
    s.dbg.run().await.unwrap();
    s.next_pause().await; // 4: libresolv was loaded.
    s.wait_log("was replaced on disk").await;

    let symbols = s.dbg.symbols();
    let executable = symbols.module("core_selfmap_run").expect("the module keeps its name");
    assert!(executable.deleted);
    assert!(executable.symbols().is_empty(), "the new file's symbols would be at the wrong addresses");
    assert_eq!(s.dbg.comment_at(checkpoint).as_deref(), Some("kept across the rebuild"));
    let error = s.dbg.export_patches(&exe.with_file_name("core_selfmap_patched")).await.unwrap_err().to_string();
    assert!(error.contains("replaced on disk"), "{error}");

    s.dbg.run().await.unwrap();
    s.wait_output("loaded 1").await;
    s.wait_state(DebugState::Terminated).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_sessions_keep_independent_databases_for_the_same_executable() {
    let exe = common::fixture("rebuild_sessions", "hello.c", "gcc", &[]).unwrap();
    let (mut first, mut second) = tokio::join!(Session::open(&exe, &[]), Session::open(&exe, &[]));
    for (s, text) in [(&mut first, "first"), (&mut second, "second")] {
        s.next_pause().await;
        let add = s.dbg.symbols().find("rebuild_sessions.add").unwrap();
        s.dbg.set_comment(add, text).unwrap();
        s.dbg.flush_saves();
        s.dbg.stop().await.unwrap();
    }
    // Reload both from disk after both writes. In memory the sessions would
    // appear isolated even if they were sharing a database file.
    for (s, text) in [(&first, "first"), (&second, "second")] {
        s.dbg.load(&exe, &[]).await.unwrap();
        let add = s.dbg.symbols().find("rebuild_sessions.add").unwrap();
        assert_eq!(s.dbg.comment_at(add).as_deref(), Some(text));
    }
}
