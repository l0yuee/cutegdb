//! Conditional tracing against a real debuggee.

mod common;

use common::Session;
use cutegdb_core::{TraceOptions, display_operands};

#[tokio::test(flavor = "multi_thread")]
async fn a_user_label_overrides_the_call_target_in_disassembly_trace_and_export() {
    let exe = common::fixture("trace_label", "hello.c", "gcc", &[]).unwrap();
    let mut s = Session::open(&exe, &[]).await;
    s.next_pause().await;
    s.dbg.run().await.unwrap();
    s.next_pause().await;
    let symbols = s.dbg.symbols();
    let main = symbols.find("trace_label.main").unwrap();
    let add = symbols.find("trace_label.add").unwrap();
    s.dbg.run_to(main).await.unwrap();
    let at_main = s.next_pause().await;
    assert_eq!(at_main.pc, main);
    let call = s.step_to_call(at_main).await;
    assert_eq!(call.target, Some(add));
    let target = || s.dbg.database().target_label(&symbols, add);
    assert_eq!(target().as_deref(), Some("trace_label.add"));
    s.dbg.set_label(add, "sum_here").unwrap();
    let operands = display_operands(&call, target().as_deref(), s.dbg.arch().unwrap());
    assert_eq!(operands, "sum_here");

    let options = TraceOptions { step_over: true, max_steps: 1, stop_condition: None };
    assert_eq!(s.dbg.trace(options).await.unwrap(), 1);
    let expected = format!("{} {operands}", call.mnemonic);
    assert_eq!(s.dbg.trace_entries()[0].text, expected);
    s.dbg.set_label(add, "").unwrap();
    assert_eq!(target().as_deref(), Some("trace_label.add"));
    // The export reflects what was recorded, even after the label was removed.
    let path = exe.with_extension("trace.txt");
    assert_eq!(s.dbg.export_trace(&path).await.unwrap(), 1);
    let text = std::fs::read_to_string(path).unwrap();
    assert!(text.contains(&format!(" | {expected} | ")), "{text}");
    s.dbg.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn conditional_trace_records_instructions() {
    let exe = common::fixture("trace_hello64", "hello.c", "gcc", &[]).unwrap();
    let mut s = Session::open(&exe, &[]).await;
    s.next_pause().await;
    s.dbg.run().await.unwrap();
    s.next_pause().await;
    let add = s.dbg.symbols().find("trace_hello64.add").unwrap();
    s.dbg.toggle_breakpoint(add).await.unwrap();
    s.dbg.run().await.unwrap();
    assert_eq!(s.next_pause().await.pc, add);

    // Trace over until the next instruction is `ret`.
    let condition = Some("*(unsigned char*)$pc == 0xc3".to_owned());
    let steps =
        s.dbg.trace(TraceOptions { step_over: true, max_steps: 1000, stop_condition: condition }).await.unwrap();
    let stopped = s.next_pause().await;
    assert_eq!(s.dbg.instruction_at(stopped.pc).await.unwrap().bytes, [0xc3]);

    let entries = s.dbg.trace_entries();
    assert_eq!(entries.len(), steps);
    assert!(steps > 2, "{entries:#?}");
    assert_eq!(entries[0].address, add);
    assert!(entries[0].text.starts_with("push"), "{:?}", entries[0]);
    assert!(entries[0].changes.iter().any(|(name, _)| name == "rsp"), "{:?}", entries[0].changes);
    // rip changes at every step: listing it says nothing.
    assert!(entries.iter().all(|e| e.changes.iter().all(|(name, _)| name != "rip")), "{entries:#?}");
    // Written as the CPU view writes it.
    assert_eq!(entries[1].text, "mov rbp,rsp", "{entries:#?}");
    assert_eq!(s.dbg.trace_steps(), steps);
    let last = entries.last().unwrap();
    assert_eq!(last.address + last.bytes.len() as u64, stopped.pc);
    assert!(s.logs.iter().any(|l| *l == format!("Trace finished after {steps} steps!")), "{:#?}", s.logs);

    // The step limit ends a trace as well.
    let limited = s.dbg.trace(TraceOptions { step_over: false, max_steps: 2, stop_condition: None }).await.unwrap();
    assert_eq!(limited, 2);
    s.next_pause().await;
    assert_eq!(s.dbg.trace_entries().len(), 2);

    let path = exe.with_file_name("trace_hello64.trace.txt");
    assert_eq!(s.dbg.export_trace(&path).await.unwrap(), 2);
    let text = std::fs::read_to_string(&path).unwrap();
    assert_eq!(text.lines().count(), 2);
    assert_eq!(text.lines().next().unwrap().matches(" | ").count(), 3);
    let first = &s.dbg.trace_entries()[0];
    assert!(text.lines().next().unwrap().contains(&format!(" | {} | ", first.text)), "{text}");
    s.dbg.stop().await.unwrap();
}
