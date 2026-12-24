//! Assembling, patching, patch export and persistent annotations against a real debuggee.
//!
//! Its sessions share one database folder of their own, next to the test program.

mod common;

use common::Session;
use cutegdb_core::{DebugState, Debugger, InsnKind};
use cutegdb_mi::GdbOptions;
use std::process::Command;

#[tokio::test(flavor = "multi_thread")]
async fn assemble_patch_export_and_persistent_annotations() {
    let exe = common::fixture("anno_hello64", "hello.c", "gcc", &[]).unwrap();
    // Every session of this test keeps its databases here, as the app keeps them in
    // ~/.local/share/cutegdb/db.
    let db_dir = exe.with_file_name("annotations-db");
    let _ = std::fs::remove_dir_all(&db_dir);
    let (dbg, rx) = Debugger::spawn(GdbOptions::default()).await.unwrap();
    dbg.set_database_dir(db_dir.clone());
    let mut s = Session { dbg, rx, logs: Vec::new(), output: Vec::new() };
    s.dbg.load(&exe, &[]).await.unwrap();
    s.dbg.start().await.unwrap();
    s.next_pause().await;
    s.dbg.run().await.unwrap();
    s.next_pause().await;
    let symbols = s.dbg.symbols();
    let add = symbols.find("anno_hello64.add").unwrap();
    let main = symbols.find("anno_hello64.main").unwrap();

    // Annotations are keyed by module and saved immediately.
    s.dbg.set_comment(add, "adds two numbers").unwrap();
    s.dbg.set_label(add, "my_add").unwrap();
    assert!(s.dbg.toggle_bookmark(add).unwrap());
    assert_eq!(s.dbg.find_label("my_add"), Some(add));
    assert!(s.dbg.set_label(main, "my_add").is_err(), "labels are unique");
    assert!(s.dbg.set_label(main, "two words").is_err());
    assert!(s.dbg.set_comment(0x10, "nowhere").is_err());
    // Breakpoints are kept with them, conditions and all (this one never stops).
    let breakpoint = s.dbg.set_breakpoint(add, false).await.unwrap();
    s.dbg.set_translated_condition(breakpoint, "$rdi == 9", "rdi==9").await.unwrap();

    // Patch `mov esi, 3` in main to pass 5 instead: add(2, 5) = 7.
    let mut at = main;
    let mov = loop {
        let insn = s.dbg.instruction_at(at).await.unwrap();
        if insn.mnemonic == "mov" && insn.operands == "esi, 3" {
            break insn;
        }
        assert!(insn.kind != InsnKind::Call || at < main + 0x40, "mov esi, 3 not found");
        at += insn.len() as u64;
    };
    assert_eq!(s.dbg.assemble_at(mov.address, "mov esi, 5", true).await.unwrap(), 5);
    let gdb_view = s.dbg.gdb().console_quiet(&format!("x/5xb 0x{:x}", mov.address)).await.unwrap();
    assert!(gdb_view.contains("0xbe\t0x05\t0x00\t0x00\t0x00"), "{gdb_view}");
    assert_eq!(s.dbg.patches().len(), 1, "only the immediate byte changed");

    // A shorter instruction is padded with NOPs; restoring every byte removes the patches again.
    let push = s.dbg.instruction_at(add).await.unwrap();
    let frame_setup = s.dbg.instruction_at(add + push.len() as u64).await.unwrap();
    assert_eq!(frame_setup.len(), 3);
    assert_eq!(s.dbg.assemble_at(frame_setup.address, "nop", true).await.unwrap(), 3);
    assert_eq!(s.dbg.read_memory(frame_setup.address, 3).await, [Some(0x90); 3]);
    let replaced = frame_setup.address..frame_setup.address + 3;
    let originals: Vec<u8> =
        s.dbg.patches().iter().filter(|(a, _)| replaced.contains(a)).map(|(_, p)| p.original).collect();
    assert_eq!(originals, frame_setup.bytes);
    assert!(s.dbg.restore_patch(frame_setup.address).await.unwrap());
    // The rest of the patch at once: restoring it a byte at a time leaves broken code in between.
    assert_eq!(s.dbg.restore_patches(frame_setup.address..frame_setup.address + 16).await.unwrap(), 2);
    assert_eq!(s.dbg.patches().len(), 1);
    assert_eq!(
        s.dbg.read_memory(frame_setup.address, 3).await.iter().map(|b| b.unwrap()).collect::<Vec<_>>(),
        frame_setup.bytes
    );
    assert!(s.dbg.assemble_at(mov.address, "mov esi,", false).await.is_err());

    // The exported file carries the patch on its own.
    let exported = exe.with_file_name("anno_hello64.patched");
    assert_eq!(s.dbg.export_patches(&exported).await.unwrap().written, 1);
    let run = Command::new(&exported).output().unwrap();
    assert_eq!((String::from_utf8_lossy(&run.stdout).trim(), run.status.code()), ("x=7", Some(2)));

    // And the patched process behaves the same.
    s.dbg.run().await.unwrap();
    s.wait_state(DebugState::Terminated).await;
    // The program's output can still arrive after the exit is reported.
    s.wait_output("x=7").await;
    assert!(s.logs.iter().any(|l| l.contains("exit code 0x2")), "{:#?}", s.logs);
    s.dbg.stop().await.ok();
    s.dbg.flush_saves();

    // A new session finds the annotations, before and after the process maps the executable.
    let (dbg, _events) = Debugger::spawn(GdbOptions::default()).await.unwrap();
    dbg.set_database_dir(db_dir.clone());
    dbg.load(&exe, &[]).await.unwrap();
    let static_add = dbg.symbols().find("anno_hello64.add").unwrap();
    assert_eq!(dbg.comment_at(static_add).as_deref(), Some("adds two numbers"));
    assert_eq!(dbg.label_at(static_add).as_deref(), Some("my_add"));
    assert!(dbg.is_bookmarked(static_add));
    assert!(dbg.patches().is_empty(), "a new process starts unpatched");
    assert_eq!(dbg.saved_patch_count(), 1, "the patch is kept, to be written again");
    dbg.start().await.unwrap();
    let runtime_add = dbg.symbols().find("anno_hello64.add").unwrap();
    let restored = dbg.breakpoint_at(runtime_add).expect("the saved breakpoint is set again");
    assert_eq!(restored.condition_text.as_deref(), Some("rdi==9"));
    assert_eq!(dbg.reapply_patches().await.unwrap(), (1, Vec::new()));
    assert_eq!((dbg.patches().len(), dbg.saved_patch_count()), (1, 0));
    dbg.flush_saves();
    dbg.stop().await.ok();
    drop(dbg);
    let files: Vec<_> = std::fs::read_dir(&db_dir).unwrap().collect();
    assert_eq!(files.len(), 1);

    // A file damaged by a hand edit is set aside, not overwritten by the next annotation.
    let database = files[0].as_ref().unwrap().path();
    let mut damaged = std::fs::read_to_string(&database).unwrap();
    damaged.insert(damaged.rfind('}').unwrap(), ',');
    std::fs::write(&database, &damaged).unwrap();
    let (dbg, rx) = Debugger::spawn(GdbOptions::default()).await.unwrap();
    dbg.set_database_dir(db_dir.clone());
    let mut s = Session { dbg, rx, logs: Vec::new(), output: Vec::new() };
    s.dbg.load(&exe, &[]).await.unwrap();
    s.wait_log("could not be read").await;
    let warning = s.logs.iter().find(|l| l.contains("could not be read")).unwrap();
    assert!(warning.contains("It was renamed to"), "{warning}");
    assert_eq!(s.dbg.comment_at(static_add), None);
    s.dbg.set_comment(static_add, "new comment").unwrap();
    s.dbg.flush_saves();
    let mut files: Vec<_> = std::fs::read_dir(&db_dir).unwrap().map(|f| f.unwrap().path()).collect();
    files.sort();
    assert_eq!(files.len(), 2, "{files:?}");
    assert_eq!(files[0], database);
    assert!(std::fs::read_to_string(&files[0]).unwrap().contains("new comment"));
    assert!(files[1].to_string_lossy().contains(".json.corrupt-"));
    assert_eq!(std::fs::read_to_string(&files[1]).unwrap(), damaged, "the old annotations are kept");
    std::fs::remove_dir_all(&db_dir).unwrap();
}
