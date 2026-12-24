//! Database recovery and export against a paused process, before any new mapping notification.

mod common;

use common::Session;
use cutegdb_core::{
    DATABASE_VERSION, Database, DebugState, ModuleAddress, Patch, SavedBreakpoint, StopReason, SymbolTable,
    database_path_in, legacy_database_path,
};

#[tokio::test(flavor = "multi_thread")]
async fn a_newer_database_is_neither_migrated_nor_overwritten_by_a_session_save() {
    let exe = common::fixture("db_future", "hello.c", "gcc", &["-Wl,--build-id=none"]).unwrap().canonicalize().unwrap();
    let data = std::fs::read(&exe).unwrap();
    let source = br#"{"comments":{"main":"note"},"version":99}"#;
    for legacy in [false, true] {
        let dir = exe.with_file_name(format!("db-future-{legacy}"));
        std::fs::create_dir_all(&dir).unwrap();
        let path = if legacy {
            legacy_database_path(&dir, &exe, Some(&data)).unwrap()
        } else {
            database_path_in(&dir, &exe, Some(&data))
        };
        std::fs::write(&path, source).unwrap();
        let (dbg, _) = common::debugger().await;
        dbg.set_database_dir(dir.clone());
        dbg.load(&exe, &[]).await.unwrap();
        let main = dbg.symbols().find("db_future.main").unwrap();
        dbg.set_comment(main, "temporary").unwrap();
        dbg.flush_saves();
        assert_eq!(dbg.comment_at(main).as_deref(), Some("temporary"));
        assert_eq!(std::fs::read(&path).unwrap(), source);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);

        // Restoring a supported file at the old path must still migrate it.
        if legacy {
            let supported = br#"{"comments":[]}"#;
            std::fs::write(&path, supported).unwrap();
            dbg.load(&exe, &[]).await.unwrap();
            let current = database_path_in(&dir, &exe, Some(&data));
            assert!(!path.exists());
            assert_eq!(std::fs::read(current).unwrap(), supported);
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pre_versioned_database_for_a_dotted_executable_migrates_all_annotations() {
    let exe = common::fixture("my.solver", "hello.c", "gcc", &[]).unwrap().canonicalize().unwrap();
    let dir = exe.with_file_name("db-legacy-name");
    std::fs::create_dir_all(&dir).unwrap();
    let data = std::fs::read(&exe).unwrap();
    let path = database_path_in(&dir, &exe, Some(&data));
    let symbols = SymbolTable::from_executable_image(&exe, &data);
    let add = symbols.find("my.solver.add").unwrap();
    let old = serde_json::json!({"module": "my", "rva": add - symbols.module("my.solver").unwrap().base});
    let legacy = serde_json::json!({
        "comments": [{"location": old, "text": "a comment"}],
        "labels": [{"location": old, "text": "sum"}],
        "bookmarks": [old]
    });
    std::fs::write(&path, serde_json::to_vec(&legacy).unwrap()).unwrap();
    let (dbg, _) = common::debugger().await;
    dbg.set_database_dir(dir);
    dbg.load(&exe, &[]).await.unwrap();
    assert_eq!(dbg.find_label("sum"), Some(add));
    assert_eq!(dbg.comment_at(add).as_deref(), Some("a comment"));
    assert!(dbg.is_bookmarked(add));
    dbg.start().await.unwrap();
    let runtime_add = dbg.symbols().find("my.solver.add").unwrap();
    assert_eq!(dbg.find_label("sum"), Some(runtime_add));
    dbg.set_comment(runtime_add, "updated").unwrap();
    dbg.flush_saves();
    let saved = Database::load(&path).unwrap();
    assert_eq!(saved.comments.len(), 1);
    assert_eq!(saved.comments[0].location.module, "my.solver");
    assert_eq!(saved.labels[0].location.module, "my.solver");
    assert_eq!(saved.bookmarks[0].module, "my.solver");
    dbg.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn reapply_checks_the_whole_edit_and_keeps_independent_adjacent_edits() {
    let exe = common::fixture("db_group", "hello.c", "gcc", &[]).unwrap().canonicalize().unwrap();
    let dir = exe.with_file_name("db-group");
    let path = database_path_in(&dir, &exe, Some(&std::fs::read(&exe).unwrap()));
    let (dbg, _) = common::debugger().await;
    dbg.set_database_dir(dir.clone());
    dbg.load(&exe, &[]).await.unwrap();
    dbg.start().await.unwrap();
    let add = dbg.symbols().find("db_group.add").unwrap();
    let original: Vec<u8> = dbg.read_memory(add, 4).await.into_iter().map(Option::unwrap).collect();
    dbg.write_memory(add, &[original[0] ^ 1, original[1], original[2] ^ 1]).await.unwrap();
    // A second edit to the last byte still depends on the rest of its original group.
    dbg.write_memory(add + 2, &[original[2] ^ 3]).await.unwrap();
    dbg.write_memory(add + 3, &[original[3] ^ 1]).await.unwrap();
    dbg.stop().await.unwrap();
    dbg.flush_saves();
    let saved = Database::load(&path).unwrap();
    assert_eq!(saved.patches.len(), 3);
    assert_eq!(saved.patches[0].edit, saved.patches[1].edit);
    assert_ne!(saved.patches[0].edit, saved.patches[2].edit);

    let (dbg, _) = common::debugger().await;
    dbg.set_database_dir(dir);
    dbg.load(&exe, &[]).await.unwrap();
    dbg.start().await.unwrap();
    let add = dbg.symbols().find("db_group.add").unwrap();
    // External change, not a new user edit which would supersede the saved byte.
    let change = |value: u8| format!("-data-write-memory-bytes 0x{:x} {value:02x}", add + 2);
    dbg.gdb().execute_quiet(&change(original[2] ^ 2)).await.unwrap();
    let (count, problems) = dbg.reapply_patches().await.unwrap();
    assert_eq!((count, problems.len(), dbg.saved_patch_count()), (1, 1, 2));
    assert_eq!(
        dbg.read_memory(add, 4).await,
        [Some(original[0]), Some(original[1]), Some(original[2] ^ 2), Some(original[3] ^ 1)]
    );
    dbg.flush_saves();
    assert_eq!(Database::load(&path).unwrap().patches, saved.patches);
    dbg.gdb().execute_quiet(&change(original[2])).await.unwrap();
    assert_eq!(dbg.reapply_patches().await.unwrap(), (2, vec![]));
    assert_eq!(dbg.read_memory(add, 3).await, [Some(original[0] ^ 1), Some(original[1]), Some(original[2] ^ 3)]);
    dbg.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn editing_a_pending_group_checks_its_live_byte_before_replay_and_after_reopen() {
    check_overlapping_edit("db_overlap", PriorEdit::Pending).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn editing_a_legacy_group_keeps_adjacent_bytes_together_before_and_after_replay() {
    check_overlapping_edit("db_old_pending", PriorEdit::LegacyPending).await;
    check_overlapping_edit("db_old_applied", PriorEdit::LegacyApplied).await;
}

enum PriorEdit {
    Pending,
    LegacyPending,
    LegacyApplied,
}

async fn check_overlapping_edit(name: &str, prior: PriorEdit) {
    let exe = common::fixture(name, "hello.c", "gcc", &[]).unwrap().canonicalize().unwrap();
    let dir = exe.with_file_name(format!("{name}-data"));
    let path = database_path_in(&dir, &exe, Some(&std::fs::read(&exe).unwrap()));
    let (dbg, _) = common::debugger().await;
    dbg.set_database_dir(dir.clone());
    dbg.load(&exe, &[]).await.unwrap();
    dbg.start().await.unwrap();
    let add = dbg.symbols().find("add").unwrap();
    let original: Vec<u8> = dbg.read_memory(add, 2).await.into_iter().map(Option::unwrap).collect();
    let (first, last, conflict) = (original[0] ^ 1, original[1] ^ 3, original[1] ^ 2);
    dbg.write_memory(add, &[first, original[1] ^ 1]).await.unwrap();
    dbg.stop().await.unwrap();
    dbg.flush_saves();
    drop(dbg);
    if !matches!(prior, PriorEdit::Pending) {
        let mut db = Database::load(&path).unwrap();
        db.version = 2;
        for patch in &mut db.patches {
            patch.edit = None;
        }
        std::fs::write(&path, serde_json::to_vec(&db).unwrap()).unwrap();
    }

    for editing in [true, false] {
        let (dbg, _) = common::debugger().await;
        dbg.set_database_dir(dir.clone());
        dbg.load(&exe, &[]).await.unwrap();
        dbg.start().await.unwrap();
        let add = dbg.symbols().find("add").unwrap();
        assert_eq!(dbg.saved_patch_count(), 2);
        if editing {
            if matches!(prior, PriorEdit::LegacyApplied) {
                assert_eq!(dbg.reapply_patches().await.unwrap(), (2, vec![]));
            }
            dbg.write_memory(add + 1, &[last]).await.unwrap();
        }
        // First check an external change to a live sibling, then the same conflict
        // with both bytes pending again after closing and reopening the debugger.
        if !editing || !matches!(prior, PriorEdit::LegacyApplied) {
            let change = |value: u8| format!("-data-write-memory-bytes 0x{:x} {value:02x}", add + 1);
            dbg.gdb().execute_quiet(&change(conflict)).await.unwrap();
            let (count, problems) = dbg.reapply_patches().await.unwrap();
            assert_eq!((count, problems.len(), dbg.saved_patch_count()), (0, 1, if editing { 1 } else { 2 }));
            assert_eq!(dbg.read_memory(add, 2).await, [Some(original[0]), Some(conflict)]);
            if editing && matches!(prior, PriorEdit::LegacyPending) {
                dbg.gdb().execute_quiet(&change(last)).await.unwrap();
                assert_eq!(dbg.reapply_patches().await.unwrap(), (1, vec![]));
                assert_eq!(dbg.saved_patch_count(), 0);
                assert_eq!(dbg.read_memory(add, 2).await, [Some(first), Some(last)]);
            } else if !editing {
                dbg.gdb().execute_quiet(&change(original[1])).await.unwrap();
                assert_eq!(dbg.reapply_patches().await.unwrap(), (2, vec![]));
                assert_eq!(dbg.read_memory(add, 2).await, [Some(first), Some(last)]);
            }
        }
        dbg.stop().await.unwrap();
        dbg.flush_saves();
        let saved = Database::load(&path).unwrap();
        assert_eq!(saved.patches.len(), 2);
        assert!(saved.patches[0].edit.is_some());
        assert_eq!(saved.patches[0].edit, saved.patches[1].edit);
        assert_eq!(saved.patches[1].patched, last);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn editing_a_pending_legacy_byte_replaces_it_across_restart_and_reopen() {
    let exe = common::fixture("db_edit", "hello.c", "gcc", &[]).unwrap().canonicalize().unwrap();
    let dir = exe.with_file_name("db-edit");
    std::fs::create_dir_all(&dir).unwrap();
    let data = std::fs::read(&exe).unwrap();
    let path = database_path_in(&dir, &exe, Some(&data));
    let symbols = SymbolTable::from_executable_image(&exe, &data);
    let location = ModuleAddress::for_annotation(&symbols, symbols.find("add").unwrap()).unwrap();
    let original = data[cutegdb_core::file_offset(&data, location.rva).unwrap() as usize];
    let old = if original == 0xff { 0xfe } else { 0xff };
    let new = if original == 0 { 1 } else { 0 };
    let patch = Patch { location, original, patched: old, edit: None };
    let db = Database { version: 1, patches: vec![patch], ..Database::default() };
    std::fs::write(&path, serde_json::to_vec(&db).unwrap()).unwrap();
    for first in [true, false] {
        let (dbg, rx) = common::debugger().await;
        dbg.set_database_dir(dir.clone());
        let mut s = Session { dbg, rx, logs: Vec::new(), output: Vec::new() };
        s.dbg.load(&exe, &[]).await.unwrap();
        s.dbg.start().await.unwrap();
        s.next_pause().await;
        if first {
            assert_eq!(s.dbg.saved_patch_count(), 1);
            let add = s.dbg.symbols().find("db_edit.add").unwrap();
            s.dbg.write_memory(add, &[new]).await.unwrap();
            assert_eq!(s.dbg.saved_patch_count(), 0);
            s.dbg.flush_saves();
            let saved = Database::load(&path).unwrap();
            assert_eq!(saved.patches.len(), 1);
            assert_eq!(saved.patches[0].patched, new);
            assert!(saved.patches[0].location.path.is_some());
            s.dbg.restart().await.unwrap();
            s.next_pause().await;
        }
        assert_eq!(s.dbg.saved_patch_count(), 1);
        assert_eq!(s.dbg.reapply_patches().await.unwrap(), (1, vec![]));
        let add = s.dbg.symbols().find("db_edit.add").unwrap();
        assert_eq!(s.dbg.read_memory(add, 1).await, [Some(new)]);
        s.dbg.stop().await.unwrap();
        s.dbg.flush_saves();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_replaced_library_does_not_arm_its_old_constructor_breakpoint() {
    let lib = common::fixture("libdbdefer.so", "plugin.c", "gcc", &["-shared", "-fPIC"]).unwrap();
    let exe = common::fixture("db_loader", "loader.c", "gcc", &[]).unwrap();
    let mut s = Session::open(&exe, &[lib.to_str().unwrap()]).await;
    s.next_pause().await;
    s.dbg.run().await.unwrap();
    assert_eq!(s.next_pause().await.reason, StopReason::EntryBreakpoint);
    let after_open = s.dbg.symbols().find("db_loader.after_open").unwrap();
    s.dbg.toggle_breakpoint(after_open).await.unwrap();
    s.dbg.run().await.unwrap();
    assert_eq!(s.next_pause().await.pc, after_open);
    for name in ["libdbdefer.plugin_init", "libdbdefer.plugin_work"] {
        s.dbg.toggle_breakpoint(s.dbg.symbols().find(name).unwrap()).await.unwrap();
    }
    // Same path, offsets and build id, but a different file.
    let mut replacement = std::fs::read(&lib).unwrap();
    replacement.extend_from_slice(b"different library");
    let new_file = lib.with_extension("new");
    std::fs::write(&new_file, replacement).unwrap();
    std::fs::rename(new_file, &lib).unwrap();
    s.dbg.restart().await.unwrap();
    assert_eq!(s.next_pause().await.reason, StopReason::SystemBreakpoint);
    s.dbg.run().await.unwrap();
    assert_eq!(s.next_pause().await.reason, StopReason::EntryBreakpoint);
    s.dbg.run().await.unwrap();
    assert_eq!(s.next_pause().await.pc, after_open, "the old constructor breakpoint stayed disabled");
    s.dbg.run().await.unwrap();
    s.wait_state(DebugState::Terminated).await;
    s.wait_output("work=41").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn another_file_with_the_same_name_and_bytes_is_not_a_restore_target() {
    let exe = common::fixture("db_identity", "hello.c", "gcc", &[]).unwrap().canonicalize().unwrap();
    let dir = exe.with_file_name("db-identity");
    let data = std::fs::read(&exe).unwrap();
    let path = database_path_in(&dir, &exe, Some(&data));
    let symbols = SymbolTable::from_executable_image(&exe, &data);
    let mut location = ModuleAddress::from_address(&symbols, symbols.find("add").unwrap()).unwrap();
    location.path = Some("/different/db_identity".into());
    let original = data[cutegdb_core::file_offset(&data, location.rva).unwrap() as usize];
    let bp = SavedBreakpoint {
        location: location.clone(),
        hardware: false,
        enabled: true,
        condition: String::new(),
        condition_text: String::new(),
    };
    let patch = Patch { location, original, patched: original ^ 1, edit: None };
    let db = Database { breakpoints: vec![bp], patches: vec![patch], ..Database::default() };
    db.save(&path).unwrap();
    let (dbg, rx) = common::debugger().await;
    dbg.set_database_dir(dir);
    let mut s = Session { dbg, rx, logs: Vec::new(), output: Vec::new() };
    s.dbg.load(&exe, &[]).await.unwrap();
    s.dbg.start().await.unwrap();
    s.next_pause().await;
    let add = s.dbg.symbols().find("db_identity.add").unwrap();
    assert!(s.dbg.breakpoint_at(add).is_none());
    let (written, problems) = s.dbg.reapply_patches().await.unwrap();
    assert_eq!((written, problems.len()), (0, 1));
    assert_eq!(s.dbg.read_memory(add, 1).await, [Some(original)]);
    assert_eq!(s.dbg.saved_patch_count(), 1);
    s.dbg.flush_saves();
    let saved = Database::load(&path).unwrap();
    assert_eq!(saved.patches, db.patches);
    assert_eq!(saved.breakpoints, db.breakpoints);
    s.dbg.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_restore_keeps_the_pending_configuration_on_disk() {
    let exe = common::fixture("db_conditions", "hello.c", "gcc", &[]).unwrap().canonicalize().unwrap();
    let dir = exe.with_file_name("db-conditions");
    std::fs::create_dir_all(&dir).unwrap();
    let data = std::fs::read(&exe).unwrap();
    let path = database_path_in(&dir, &exe, Some(&data));
    let symbols = SymbolTable::from_executable_image(&exe, &data);
    let legacy = |name| ModuleAddress::for_annotation(&symbols, symbols.find(name).unwrap()).unwrap();
    let invalid = SavedBreakpoint {
        location: legacy("add"),
        hardware: false,
        enabled: true,
        condition: "1 + (".into(),
        condition_text: "invalid condition".into(),
    };
    let valid = SavedBreakpoint {
        location: legacy("main"),
        hardware: false,
        enabled: false,
        condition: "$rdi == 9".into(),
        condition_text: "rdi==9".into(),
    };
    let db = Database { version: 1, breakpoints: vec![invalid.clone(), valid.clone()], ..Database::default() };
    std::fs::write(&path, serde_json::to_vec(&db).unwrap()).unwrap();
    let (dbg, rx) = common::debugger().await;
    dbg.set_database_dir(dir.clone());
    let mut s = Session { dbg, rx, logs: Vec::new(), output: Vec::new() };
    s.dbg.load(&exe, &[]).await.unwrap();
    s.dbg.start().await.unwrap();
    s.next_pause().await;
    let symbols = s.dbg.symbols();
    let add = symbols.find("db_conditions.add").unwrap();
    let main = symbols.find("db_conditions.main").unwrap();
    assert!(s.logs.iter().any(|line| line.contains("could not be set")), "{:?}", s.logs);
    assert!(s.logs.iter().any(|line| line.contains("1 breakpoint(s) saved")), "{:?}", s.logs);
    s.dbg.reload_breakpoints().await.unwrap();
    assert!(s.dbg.breakpoint_at(add).is_none(), "no unconditional breakpoint was left in gdb");
    let bp = s.dbg.breakpoint_at(main).unwrap();
    assert!(!bp.enabled);
    assert_eq!(bp.condition.as_deref(), Some("$rdi == 0x9"), "retranslated from the original condition");
    assert_eq!(bp.condition_text.as_deref(), Some(valid.condition_text.as_str()));
    // An unrelated save used to discard failed restores or persist an enabled default.
    s.dbg.set_comment(main, "save again").unwrap();
    s.dbg.flush_saves();
    let saved = Database::load(&path).unwrap();
    assert_eq!(saved.version, DATABASE_VERSION);
    assert_eq!(saved.breakpoints.len(), 2);
    assert!(saved.breakpoints.contains(&invalid));
    let restored = saved.breakpoints.iter().find(|b| b.location.resolve(&symbols) == Some(main)).unwrap();
    assert_eq!(restored.location, ModuleAddress::from_address(&symbols, main).unwrap());
    assert!(!restored.enabled);
    assert_eq!(restored.condition, "$rdi == 0x9");
    assert_eq!(restored.condition_text, valid.condition_text);

    // Explicitly replacing the failed breakpoint through F2 and editing it must succeed,
    // otherwise the user would have to hand-edit the database to fix the condition.
    assert!(s.dbg.toggle_breakpoint(add).await.unwrap());
    let number = s.dbg.breakpoint_at(add).unwrap().number;
    s.dbg.set_translated_condition(number, "$rdi == 2", "rdi==2").await.unwrap();
    s.dbg.flush_saves();
    let corrected = Database::load(&path).unwrap();
    assert_eq!(corrected.breakpoints.len(), 2);
    assert!(!corrected.breakpoints.contains(&invalid));
    let fixed = corrected.breakpoints.iter().find(|b| b.location.resolve(&symbols) == Some(add)).unwrap();
    assert_eq!((fixed.condition.as_str(), fixed.condition_text.as_str()), ("$rdi == 2", "rdi==2"));
    s.dbg.stop().await.unwrap();
    s.dbg.flush_saves();
    let (dbg, _) = common::debugger().await;
    dbg.set_database_dir(dir);
    dbg.load(&exe, &[]).await.unwrap();
    dbg.start().await.unwrap();
    let restored = dbg.breakpoint_at(dbg.symbols().find("db_conditions.add").unwrap()).unwrap();
    assert_eq!(restored.condition_text.as_deref(), Some("rdi==2"));
    dbg.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn replacing_the_file_while_paused_blocks_export_even_without_a_build_id() {
    let exe = common::fixture("db_export", "hello.c", "gcc", &["-Wl,--build-id=none"]).unwrap();
    let mut s = Session::open(&exe, &[]).await;
    s.next_pause().await;
    let add = s.dbg.symbols().find("db_export.add").unwrap();
    let original = s.dbg.read_memory(add, 1).await[0].unwrap();
    s.dbg.write_memory(add, &[original ^ 1]).await.unwrap();
    let output = exe.with_file_name("db_export.patched");
    assert_eq!(s.dbg.export_patches(&output).await.unwrap().written, 1);
    let previous = std::fs::read(&output).unwrap();
    // Every original byte still matches, including the patched offset. There is no new stop
    // or library-loaded event between the replacement and the second export.
    let mut replacement = std::fs::read(&exe).unwrap();
    replacement.extend_from_slice(b"different file");
    let new_file = exe.with_file_name("db_export.new");
    std::fs::write(&new_file, replacement).unwrap();
    std::fs::rename(new_file, &exe).unwrap();
    let error = s.dbg.export_patches(&output).await.unwrap_err().to_string();
    assert!(error.contains("replaced on disk"), "{error}");
    assert_eq!(std::fs::read(&output).unwrap(), previous);
    s.dbg.stop().await.unwrap();
}
