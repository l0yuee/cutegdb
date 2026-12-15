//! Ways a debugged process ends or starts again, and keeping what is shown in step with gdb.

mod common;

use common::Session;
use cutegdb_core::{
    Arch, Database, DebugEvent, DebugState, Debugger, Disassembler, Instruction, StopReason, SymbolTable, TraceOptions,
    WatchAccess, assemble, display_operands, resolve_address, resolve_name,
};
use cutegdb_mi::GdbOptions;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

async fn at_entry(exe: &Path, args: &[&str]) -> Session {
    let mut s = Session::open(exe, args).await;
    s.next_pause().await;
    s.dbg.run().await.unwrap();
    assert_eq!(s.next_pause().await.reason, StopReason::EntryBreakpoint);
    s
}

fn endless_trace() -> TraceOptions {
    TraceOptions { step_over: false, max_steps: 1_000_000, stop_condition: None }
}

#[tokio::test(flavor = "multi_thread")]
async fn stopping_during_a_trace_leaves_a_usable_session() {
    let exe = common::fixture("life_trace", "hello.c", "gcc", &[]).unwrap();
    for delay in [40, 130, 270] {
        let mut s = at_entry(&exe, &["loop"]).await;
        let dbg = s.dbg.clone();
        let trace = tokio::spawn(async move { dbg.trace(endless_trace()).await });
        tokio::time::sleep(Duration::from_millis(delay)).await;
        s.dbg.stop().await.unwrap();
        assert_eq!(s.dbg.state(), DebugState::Terminated);
        s.wait_state(DebugState::Terminated).await;
        assert!(trace.await.unwrap().is_ok());
        assert_eq!(s.dbg.state(), DebugState::Terminated, "the trace must not revive the session");

        s.dbg.restart().await.unwrap();
        assert_eq!(s.next_pause().await.reason, StopReason::SystemBreakpoint);
        s.dbg.stop().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn gdb_commands_that_end_the_process_are_noticed() {
    let exe = common::fixture("life_kill", "hello.c", "gcc", &[]).unwrap();
    for command in ["kill", "detach"] {
        let mut s = at_entry(&exe, &[]).await;
        s.dbg.execute_user_command(command).await.unwrap();
        s.wait_state(DebugState::Terminated).await;
        assert!(s.dbg.snapshot().is_none());
        s.dbg.restart().await.unwrap();
        assert_eq!(s.next_pause().await.reason, StopReason::SystemBreakpoint);
        s.dbg.stop().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn restarting_before_the_entry_point_still_stops_there() {
    let exe = common::fixture("life_restart", "hello.c", "gcc", &[]).unwrap();
    let mut s = Session::open(&exe, &[]).await;
    s.next_pause().await;
    s.dbg.restart().await.unwrap();
    s.next_pause().await;
    s.dbg.run().await.unwrap();
    assert_eq!(s.next_pause().await.reason, StopReason::EntryBreakpoint);
    s.dbg.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn library_breakpoints_survive_a_restart() {
    let exe = common::fixture("life_library", "hello.c", "gcc", &[]).unwrap();
    let mut s = at_entry(&exe, &["loop"]).await;
    let usleep = s.dbg.symbols().find("libc.usleep").expect("libc symbol");
    let number = s.dbg.set_breakpoint(usleep, false).await.unwrap();

    // libc is not mapped at the system breakpoint, where gdb could not insert the breakpoint.
    s.dbg.restart().await.unwrap();
    assert_eq!(s.next_pause().await.reason, StopReason::SystemBreakpoint);
    assert!(s.dbg.breakpoint_list().iter().any(|b| b.number == number && b.enabled), "still enabled for the user");
    s.dbg.run().await.unwrap();
    assert_eq!(s.next_pause().await.reason, StopReason::EntryBreakpoint);
    s.dbg.run().await.unwrap();
    assert_eq!(s.next_pause().await.pc, usleep);

    // Disabling it while it waits for its module is permanent.
    s.dbg.restart().await.unwrap();
    s.next_pause().await;
    s.dbg.set_breakpoint_enabled(number, false).await.unwrap();
    s.dbg.run().await.unwrap();
    assert_eq!(s.next_pause().await.reason, StopReason::EntryBreakpoint);
    assert!(s.dbg.breakpoint_list().iter().any(|b| b.number == number && !b.enabled));
    s.dbg.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn closing_keeps_attached_processes_and_kills_started_ones() {
    let exe = common::fixture("life_attach", "hello.c", "gcc", &[]).unwrap();
    for mode in ["paused", "running", "tracing"] {
        let mut child = KillOnDrop(Command::new(&exe).arg("loop").stdout(Stdio::null()).spawn().unwrap());
        tokio::time::sleep(Duration::from_millis(200)).await;
        let (dbg, rx) = Debugger::spawn(GdbOptions::default()).await.unwrap();
        let mut s = Session { dbg, rx, logs: Vec::new(), output: Vec::new() };
        s.dbg.attach(child.0.id()).await.unwrap();
        s.next_pause().await;
        let usleep = s.dbg.symbols().find("libc.usleep").expect("libc symbol");
        let number = s.dbg.set_breakpoint(usleep, false).await.unwrap();
        s.dbg.set_breakpoint_condition(number, "0").await.unwrap();
        match mode {
            "running" => s.dbg.run().await.unwrap(),
            "tracing" => drop(tokio::spawn({
                let dbg = s.dbg.clone();
                async move { dbg.trace(endless_trace()).await }
            })),
            _ => {}
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        s.dbg.shutdown().await.unwrap();
        assert_eq!(s.dbg.state(), DebugState::Terminated);
        drop(s);
        // A breakpoint left in its code would kill it at the next iteration.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(child.0.try_wait().unwrap().is_none(), "{mode}: the attached process must keep running");
    }

    let s = at_entry(&exe, &["loop"]).await;
    let pid = s.dbg.process_id().await.unwrap().unwrap();
    s.dbg.shutdown().await.unwrap();
    assert!(!Path::new(&format!("/proc/{pid}")).exists(), "a process started here ends with the window");
}

#[tokio::test(flavor = "multi_thread")]
async fn prompts_appear_and_signals_are_reported() {
    let exe = common::fixture("life_prompt", "prompt.c", "gcc", &[]).unwrap();
    let mut s = at_entry(&exe, &[]).await;
    s.dbg.run().await.unwrap();
    s.wait_output("Password: ").await;
    assert_eq!(s.dbg.state(), DebugState::Running, "shown while the process waits");
    s.wait_state(DebugState::Terminated).await;
    assert!(s.logs.iter().any(|l| l == "Process terminated by signal SIGKILL"), "{:#?}", s.logs);
    assert!(!s.logs.iter().any(|l| l.contains("exit code")), "{:#?}", s.logs);

    // gdb prints this without a newline as well.
    s.dbg.execute_user_command("output 42").await.unwrap();
    s.wait_log("42").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn gdb_commands_update_registers_and_memory() {
    let exe = common::fixture("life_views", "hello.c", "gcc", &[]).unwrap();
    let mut s = at_entry(&exe, &[]).await;
    s.dbg.execute_user_command("set $rax = 0x1234").await.unwrap();
    let register = |s: &Session, name: &str| s.dbg.snapshot().unwrap().register(name).unwrap().as_u64();
    assert_eq!(register(&s, "rax"), Some(0x1234));

    let counter = s.dbg.symbols().find("life_views.counter").unwrap();
    assert_eq!(s.dbg.read_memory(counter, 1).await, [Some(0)]);
    s.dbg.execute_user_command("set var counter = 5").await.unwrap();
    while !matches!(s.next_event().await, DebugEvent::MemoryWritten) {}
    assert_eq!(s.dbg.read_memory(counter, 1).await, [Some(5)]);

    // Assignments need not evaluate to a number: gdb prints flags as `[ PF ZF IF ]`.
    s.dbg.assign("$eflags = (unsigned int)(0x246ul)").await.unwrap();
    assert_eq!(register(&s, "eflags"), Some(0x246));
    s.dbg.assign("$rbx = 0xfffffffffffffff0ul").await.unwrap();
    assert_eq!(s.dbg.evaluate("(unsigned long)$rbx").await.unwrap(), 0xffff_ffff_ffff_fff0);
    assert_eq!(s.dbg.evaluate("(unsigned long)($eflags + 0) & 0x40ul").await.unwrap(), 0x40);
    assert_eq!(s.dbg.evaluate("0xfffffffful + 0x1ul").await.unwrap(), 0x1_0000_0000);
    s.dbg.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn conditions_remember_what_the_user_typed() {
    let exe = common::fixture("life_condition", "hello.c", "gcc", &[]).unwrap();
    let s = at_entry(&exe, &[]).await;
    let add = s.dbg.symbols().find("life_condition.add").unwrap();
    let number = s.dbg.set_breakpoint(add, false).await.unwrap();
    let shown = |s: &Session| s.dbg.breakpoint_list()[0].condition_text.clone();

    s.dbg.set_translated_condition(number, "$rdi == 0x10", "rdi == 10").await.unwrap();
    assert_eq!(shown(&s).as_deref(), Some("rdi == 10"));
    assert_eq!(s.dbg.breakpoint_list()[0].condition.as_deref(), Some("$rdi == 0x10"));
    // A condition that a gdb command replaced is not the user's text any more.
    s.dbg.execute_user_command(&format!("condition {number} $rdi == 0x20")).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(s.dbg.breakpoint_list()[0].condition.as_deref(), Some("$rdi == 0x20"));
    assert_eq!(shown(&s), None);
    s.dbg.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn rust_programs_accept_c_expressions() {
    let Some(exe) = common::fixture_without_flags("life_rust", "hello.rs", "rustc", &["-g", "--crate-name", "life_rust"]) else {
        eprintln!("rustc missing; skipping");
        return;
    };
    let mut s = at_entry(&exe, &[]).await;
    s.dbg.execute_user_command("break life_rust::main").await.unwrap();
    s.dbg.run().await.unwrap();
    let main = s.next_pause().await;
    let stack = main.register("rsp").unwrap().as_u64().unwrap();
    assert_eq!(s.dbg.evaluate("(unsigned long)$rsp").await.unwrap(), stack);
    s.dbg.evaluate("*(unsigned long long*)((unsigned long)$rsp)").await.unwrap();
    s.dbg.set_watchpoint(&format!("*(unsigned int*)0x{:x}", stack - 8), WatchAccess::Write).await.unwrap();
    s.dbg.stop().await.unwrap();
}

fn displayed(insn: &Instruction, symbols: &SymbolTable, database: &Database) -> String {
    let label = insn
        .target
        .and_then(|t| symbols.label(t))
        .filter(|l| resolve_address(l, &|name| resolve_name(symbols, database, name)) == insn.target);
    format!("{} {}", insn.mnemonic, display_operands(insn, label.as_deref(), Arch::X86_64)).trim_end().to_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn displayed_instructions_assemble_to_themselves() {
    let exe = common::fixture("life_assemble", "hello.c", "gcc", &[]).unwrap();
    let mut s = at_entry(&exe, &[]).await;
    let (symbols, database) = (s.dbg.symbols(), Database::default());
    let disassembler = Disassembler::new(Arch::X86_64).unwrap();
    let mut checked = 0;
    for function in ["life_assemble.main", "life_assemble.add", "libc.puts", "libc.getenv", "libc.usleep"] {
        let start = symbols.find(function).unwrap();
        for insn in s.dbg.disassemble(start, 40).await {
            let text = displayed(&insn, &symbols, &database);
            let bytes = assemble(Arch::X86_64, &text, insn.address, &|name| resolve_name(&symbols, &database, name))
                .unwrap_or_else(|e| panic!("{text}: {e}"));
            assert!(bytes.len() <= insn.len(), "`{text}` would overwrite the next instruction");
            let again = disassembler.disassemble(&bytes, insn.address, 2);
            assert_eq!(again.len(), 1, "{text}");
            assert_eq!(displayed(&again[0], &symbols, &database).replace("movabs", "mov"), text.replace("movabs", "mov"));
            checked += 1;
        }
    }
    assert!(checked > 100, "{checked}");

    // Longer code is padded to the end of the last instruction it overwrites.
    let add = symbols.find("life_assemble.add").unwrap();
    let old = s.dbg.disassemble(add, 3).await;
    assert_eq!((old[0].len(), old[1].len(), old[2].len()), (1, 3, 3), "push rbp; mov rbp, rsp; mov [rbp-4], edi");
    assert_eq!(s.dbg.assemble_at(add, "mov eax, 1", true).await.unwrap(), 7);
    let new = s.dbg.disassemble(add, 3).await;
    assert_eq!(new.iter().map(|i| i.mnemonic.as_str()).collect::<Vec<_>>(), ["mov", "nop", "nop"]);
    s.wait_log("replaced 3 instructions").await;
    s.dbg.stop().await.unwrap();
}
