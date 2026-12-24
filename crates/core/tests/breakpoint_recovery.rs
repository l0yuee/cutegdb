//! Breakpoint edits and restoration against real, isolated gdb sessions.

mod common;

use common::Session;
use cutegdb_core::{
    Database, DebugState, ModuleAddress, SavedBreakpoint, StopReason, SymbolTable, TraceOptions, database_path_in,
};
use std::path::Path;

async fn open(exe: &Path, args: &[String], dir: &Path) -> Session {
    let (dbg, rx) = common::debugger().await;
    dbg.set_database_dir(dir.to_owned());
    dbg.load(exe, args).await.unwrap();
    dbg.start().await.unwrap();
    let mut s = Session { dbg, rx, logs: vec![], output: vec![] };
    assert_eq!(s.next_pause().await.reason, StopReason::SystemBreakpoint);
    s.dbg.run().await.unwrap();
    assert_eq!(s.next_pause().await.reason, StopReason::EntryBreakpoint);
    s
}

#[tokio::test(flavor = "multi_thread")]
async fn failed_edits_leave_gdb_the_view_and_the_database_unchanged() {
    let exe = common::fixture("bp_edit", "hello.c", "gcc", &[]).unwrap().canonicalize().unwrap();
    let dir = exe.with_file_name("bp-edit");
    let path = database_path_in(&dir, &exe, Some(&std::fs::read(&exe).unwrap()));
    let s = open(&exe, &[], &dir).await;
    let add = s.dbg.symbols().find("bp_edit.add").unwrap();
    s.dbg.set_comment(add, "baseline").unwrap();
    for existing in [false, true] {
        if existing {
            s.dbg.edit_breakpoint(add, "rdi==2", "argument {rdi}").await.unwrap();
        }
        s.dbg.reload_breakpoints().await.unwrap();
        let before = s.dbg.breakpoint_list();
        s.dbg.flush_saves();
        let disk = Database::load(&path).unwrap();
        // The dangling member operator is a gdb expression accepted by the front-end
        // ($-prefixed names pass through). GDB rejects it after the new log is staged.
        for (condition, log) in [("(", "hello"), ("rdi==3", "{missing"), ("$rax.", "changed {rdi}")] {
            let error = s.dbg.edit_breakpoint(add, condition, log).await.unwrap_err();
            if condition == "$rax." {
                assert!(matches!(error, cutegdb_core::DebugError::Mi(_)), "{error}");
            }
            assert_eq!(s.dbg.breakpoint_list(), before);
            s.dbg.reload_breakpoints().await.unwrap();
            assert_eq!(s.dbg.breakpoint_list(), before);
            s.dbg.flush_saves();
            assert_eq!(Database::load(&path).unwrap(), disk);
        }
    }
    s.dbg.edit_breakpoint(add, "rdi==3", "").await.unwrap();
    assert_eq!(s.dbg.breakpoint_at(add).unwrap().condition_text.as_deref(), Some("rdi==3"));
    assert!(s.dbg.log_breakpoints_at(add).is_empty());
    s.dbg.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn saved_library_breakpoints_hit_the_constructor_and_first_call_after_reopen() {
    let lib = common::fixture("libreopen.so", "plugin.c", "gcc", &["-shared", "-fPIC"]).unwrap();
    let exe = common::fixture("db_reopen", "loader.c", "gcc", &[]).unwrap().canonicalize().unwrap();
    let args = [lib.to_string_lossy().into_owned()];
    let dir = exe.with_file_name("db-reopen");
    let path = database_path_in(&dir, &exe, Some(&std::fs::read(&exe).unwrap()));
    let mut s = open(&exe, &args, &dir).await;
    let after = s.dbg.symbols().find("db_reopen.after_open").unwrap();
    let after_bp = s.dbg.set_breakpoint(after, false).await.unwrap();
    s.dbg.run().await.unwrap();
    assert_eq!(s.next_pause().await.pc, after);
    s.dbg.delete_breakpoint(after_bp).await.unwrap();
    let symbols = s.dbg.symbols();
    let init = symbols.find("libreopen.plugin_init").unwrap();
    let work = symbols.find("libreopen.plugin_work").unwrap();
    let init_bp = s.dbg.set_breakpoint(init, false).await.unwrap();
    let work_bp = s.dbg.set_breakpoint(work, false).await.unwrap();
    // Deliberately stale translation also tests a machine with ASLR disabled.
    s.dbg.set_translated_condition(init_bp, "0 == 1", "libreopen.plugin_ready!=0").await.unwrap();
    s.dbg.set_breakpoint_condition(work_bp, "$rdi == 20").await.unwrap();
    s.dbg.flush_saves();
    let original = Database::load(&path).unwrap().breakpoints;
    assert_eq!(original.len(), 2);

    // Save while both locations are still absent and one of them has been disabled.
    s.dbg.restart().await.unwrap();
    assert_eq!(s.next_pause().await.reason, StopReason::SystemBreakpoint);
    s.dbg.set_breakpoint_enabled(work_bp, false).await.unwrap();
    let main = s.dbg.symbols().find("db_reopen.main").unwrap();
    s.dbg.set_comment(main, "before dlopen").unwrap();
    s.dbg.flush_saves();
    let saved = Database::load(&path).unwrap();
    assert_eq!(saved.breakpoints.len(), 2);
    for (new, old) in saved.breakpoints.iter().zip(&original) {
        assert_eq!(new.location, old.location);
        assert_eq!(new.enabled, old.location.resolve(&symbols) != Some(work));
    }
    s.dbg.set_breakpoint_enabled(work_bp, true).await.unwrap();
    s.dbg.stop().await.unwrap();
    s.dbg.flush_saves();
    assert_eq!(Database::load(&path).unwrap().breakpoints, original);
    drop(s);

    for (command, user_stop) in [
        (None, None),
        (None, Some("catch load libreopen")),
        (Some("-exec-continue"), None),
        (Some("continue"), None),
        (Some("-exec-continue"), Some("catch load libreopen")),
        (Some("continue"), Some("set stop-on-solib-events 1")),
    ] {
        let mut s = open(&exe, &args, &dir).await;
        assert!(s.dbg.breakpoint_list().is_empty(), "the private loader catchpoint is hidden");
        if let Some(setting) = user_stop {
            s.dbg.execute_user_command(setting).await.unwrap();
        }
        if let Some(command) = command {
            s.dbg.execute_user_command(command).await.unwrap();
        } else {
            s.dbg.run().await.unwrap();
        }
        if user_stop.is_some() {
            assert_eq!(s.next_pause().await.reason, StopReason::Other("solib-event".into()));
            s.dbg.execute_user_command("set stop-on-solib-events 0").await.unwrap();
            s.dbg.run().await.unwrap();
        }
        let hit = s.next_pause().await;
        let symbols = s.dbg.symbols();
        assert_eq!(hit.pc, symbols.find("libreopen.plugin_init").unwrap(), "{command:?} {user_stop:?}");
        let ready = symbols.find("libreopen.plugin_ready").unwrap();
        assert_eq!(s.dbg.breakpoint_at(hit.pc).unwrap().condition.unwrap(), format!("0x{ready:x} != 0x0"));
        s.dbg.run().await.unwrap();
        let hit = s.next_pause().await;
        assert_eq!(hit.pc, symbols.find("libreopen.plugin_work").unwrap());
        assert_eq!(s.dbg.breakpoint_at(hit.pc).unwrap().condition.as_deref(), Some("$rdi == 20"));
        s.dbg.run().await.unwrap();
        s.wait_state(DebugState::Terminated).await;
        s.dbg.flush_saves();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_loader_event_during_a_step_finish_or_trace_never_turns_it_into_continue() {
    let lib = common::fixture("libstep.so", "plugin.c", "gcc", &["-shared", "-fPIC"]).unwrap().canonicalize().unwrap();
    let exe = common::fixture("db_step", "loader.c", "gcc", &[]).unwrap().canonicalize().unwrap();
    let dir = exe.with_file_name("db-step");
    let symbols = SymbolTable::from_executable(&lib);
    let location = ModuleAddress::from_address(&symbols, symbols.find("libstep.plugin_init").unwrap()).unwrap();
    let bp = SavedBreakpoint {
        location,
        hardware: false,
        enabled: true,
        condition: String::new(),
        condition_text: String::new(),
    };
    let path = database_path_in(&dir, &exe, Some(&std::fs::read(&exe).unwrap()));
    Database { breakpoints: vec![bp], ..Database::default() }.save(&path).unwrap();
    for action in ["step over", "trace", "finish", "raw next", "raw finish"] {
        let mut s = open(&exe, &[lib.to_string_lossy().into_owned()], &dir).await;
        if matches!(action, "finish" | "raw finish") {
            let dlopen = s.dbg.symbols().find("libc.dlopen").unwrap();
            s.dbg.run_to(dlopen).await.unwrap();
            assert_eq!(s.next_pause().await.pc, dlopen);
            if action == "raw finish" {
                s.dbg.execute_user_command("finish").await.unwrap();
            } else {
                s.dbg.run_to_user_code().await.unwrap();
            }
        } else {
            let main = s.dbg.symbols().find("db_step.main").unwrap();
            s.dbg.run_to(main).await.unwrap();
            let at_main = s.next_pause().await;
            s.step_to_call(at_main).await; // dlopen
            if action == "trace" {
                let trace = TraceOptions { step_over: true, max_steps: 1, stop_condition: None };
                assert_eq!(s.dbg.trace(trace).await.unwrap(), 1);
            } else if action == "raw next" {
                s.dbg.execute_user_command("-exec-next-instruction").await.unwrap();
            } else {
                s.dbg.step_over().await.unwrap();
            }
        }
        assert_eq!(s.next_pause().await.reason, StopReason::Other("solib-event".into()), "{action}");
        let init = s.dbg.symbols().find("libstep.plugin_init").unwrap();
        s.dbg.run().await.unwrap();
        assert_eq!(s.next_pause().await.pc, init, "{action}");
        s.dbg.stop().await.unwrap();
        s.dbg.flush_saves();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_main_breakpoint_waits_for_its_conditions_library_symbol() {
    let lib = common::fixture("liblate.so", "plugin.c", "gcc", &["-shared", "-fPIC"]).unwrap();
    let exe = common::fixture("db_late", "loader.c", "gcc", &[]).unwrap().canonicalize().unwrap();
    let args = [lib.to_string_lossy().into_owned()];
    let dir = exe.with_file_name("db-late");
    let path = database_path_in(&dir, &exe, Some(&std::fs::read(&exe).unwrap()));
    let text = "liblate.plugin_ready!=0";
    let s = open(&exe, &args, &dir).await;
    let after = s.dbg.symbols().find("db_late.after_open").unwrap();
    let number = s.dbg.set_breakpoint(after, false).await.unwrap();
    s.dbg.set_translated_condition(number, "0 == 1", text).await.unwrap();
    s.dbg.stop().await.unwrap();
    s.dbg.flush_saves();
    drop(s);

    let mut s = open(&exe, &args, &dir).await;
    let after = s.dbg.symbols().find("db_late.after_open").unwrap();
    assert!(s.logs.iter().any(|line| line.contains(text) && line.contains("could not be set")));
    assert!(s.dbg.breakpoint_at(after).is_none(), "no stale condition was sent to gdb");
    s.dbg.set_comment(after, "the library is still absent").unwrap();
    s.dbg.flush_saves();
    assert_eq!(Database::load(&path).unwrap().breakpoints[0].condition_text, text);
    for restart in [false, true] {
        if restart {
            // This time GDB already holds a disabled breakpoint at the main image's
            // address. It still cannot be enabled until its condition can be resolved.
            s.dbg.restart().await.unwrap();
            assert_eq!(s.next_pause().await.reason, StopReason::SystemBreakpoint);
            s.dbg.run().await.unwrap();
            assert_eq!(s.next_pause().await.reason, StopReason::EntryBreakpoint);
        }
        s.dbg.run().await.unwrap();
        let hit = s.next_pause().await;
        let symbols = s.dbg.symbols();
        assert_eq!(hit.pc, symbols.find("db_late.after_open").unwrap());
        let ready = symbols.find("liblate.plugin_ready").unwrap();
        let restored = s.dbg.breakpoint_at(hit.pc).unwrap();
        assert_eq!(restored.condition_text.as_deref(), Some(text));
        assert_eq!(restored.condition.unwrap(), format!("0x{ready:x} != 0x0"));
    }
    s.dbg.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn execution_watchpoints_obey_restore_on_hit_and_reopen() {
    let exe = common::fixture("watch_repeat", "repeat.c", "gcc", &[]).unwrap().canonicalize().unwrap();
    for restore in [false, true] {
        let dir = exe.with_file_name(format!("repeat-{restore}"));
        let path = database_path_in(&dir, &exe, Some(&std::fs::read(&exe).unwrap()));
        for first in [true, false] {
            let mut s = open(&exe, &[], &dir).await;
            let twice = s.dbg.symbols().find("watch_repeat.twice").unwrap();
            if first {
                s.dbg.set_execution_watchpoint(twice, restore).await.unwrap();
                assert_eq!(s.dbg.breakpoint_at(twice).unwrap().temporary, !restore);
                s.dbg.set_comment(twice, "force a save before the first hit").unwrap();
                s.dbg.flush_saves();
                assert_eq!(Database::load(&path).unwrap().breakpoints.len(), usize::from(restore));
            } else {
                assert_eq!(s.dbg.breakpoint_at(twice).is_some(), restore);
            }
            for _ in 0..if restore { 2 } else { usize::from(first) } {
                s.dbg.run().await.unwrap();
                assert_eq!(s.next_pause().await.pc, twice);
            }
            s.dbg.run().await.unwrap();
            s.wait_state(DebugState::Terminated).await;
            s.dbg.flush_saves();
        }
    }
}
