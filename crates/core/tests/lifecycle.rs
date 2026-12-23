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
    let Some(exe) =
        common::fixture_without_flags("life_rust", "hello.rs", "rustc", &["-g", "--crate-name", "life_rust"])
    else {
        common::skip("rustc missing");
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
            assert_eq!(
                displayed(&again[0], &symbols, &database).replace("movabs", "mov"),
                text.replace("movabs", "mov")
            );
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

#[tokio::test(flavor = "multi_thread")]
async fn run_control_actions_do_not_race() {
    let exe = common::fixture("life_race", "hello.c", "gcc", &[]).unwrap();
    let mut s = at_entry(&exe, &["loop"]).await;

    // Held F7: repeats that arrive while a step runs are dropped, never reported as errors, and the
    // state ends Paused.
    for _ in 0..20 {
        let (a, b) = tokio::join!(s.dbg.step_into(), s.dbg.step_into());
        assert!(a.is_ok() && b.is_ok(), "{a:?} {b:?}");
        s.wait_state(DebugState::Paused).await;
    }
    assert!(!s.logs.iter().any(|l| l.contains("while the selected thread is running")), "{:#?}", s.logs);

    // F9 during a trace is refused instead of resuming under it.
    let dbg = s.dbg.clone();
    let trace = tokio::spawn(async move { dbg.trace(endless_trace()).await });
    tokio::time::sleep(Duration::from_millis(100)).await;
    let refused = s.dbg.run().await;
    let busy = matches!(&refused, Err(e) if e.to_string().contains("trace"));
    assert!(busy || s.dbg.state() == DebugState::Running, "{refused:?}");
    s.dbg.pause().await.unwrap();
    assert!(trace.await.unwrap().is_ok());
    s.wait_state(DebugState::Paused).await;

    // F4 while a step is still running is dropped rather than racing it.
    let main = s.dbg.symbols().find("life_race.main").unwrap();
    let (step, run_to) = tokio::join!(s.dbg.step_into(), s.dbg.run_to(main));
    assert!(step.is_ok(), "{step:?}");
    if run_to.is_err() {
        assert!(run_to.as_ref().is_err_and(|e| e.to_string().contains("not paused")), "{run_to:?}");
        s.wait_state(DebugState::Paused).await;
        s.dbg.run_to(main).await.unwrap();
    }
    while s.next_pause().await.pc != main {}

    // Two restarts in a row both reach the system breakpoint and then the entry point.
    let (a, b) = tokio::join!(s.dbg.restart(), s.dbg.restart());
    assert!(a.is_ok() && b.is_ok(), "{a:?} {b:?}");
    for _ in 0..2 {
        assert_eq!(s.next_pause().await.reason, StopReason::SystemBreakpoint);
    }
    s.dbg.run().await.unwrap();
    assert_eq!(s.next_pause().await.reason, StopReason::EntryBreakpoint);
    s.dbg.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn breakpoints_that_cannot_be_written_do_not_block_running() {
    let exe = common::fixture("life_unmapped", "hello.c", "gcc", &[]).unwrap();
    let mut s = at_entry(&exe, &[]).await;
    // Refused when set here, as in x64dbg.
    let refused = s.dbg.set_breakpoint(0x1234, false).await;
    assert!(refused.as_ref().is_err_and(|e| e.to_string().contains("not mapped")), "{refused:?}");

    // One set through gdb fails the next step, then is held back so that the step after works.
    s.dbg.execute_user_command("break *0x1234").await.unwrap();
    s.dbg.step_into().await.unwrap();
    s.wait_log("could not be written into the process").await;
    assert_eq!(s.dbg.state(), DebugState::Paused);
    let pc = s.dbg.snapshot().unwrap().pc;
    s.dbg.step_into().await.unwrap();
    let stepped = s.next_pause().await;
    assert_ne!(stepped.pc, pc, "the second step runs");
    assert!(s.dbg.breakpoint_list().iter().any(|b| b.address == Some(0x1234)), "kept in the list");
    s.dbg.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn kill_typed_while_running_ends_the_session() {
    let exe = common::fixture("life_kill_running", "hello.c", "gcc", &[]).unwrap();
    let mut s = at_entry(&exe, &["loop"]).await;
    s.dbg.run().await.unwrap();
    s.wait_state(DebugState::Running).await;
    // gdb runs `kill` only once the process is interrupted; what matters is the state after.
    s.dbg.pause().await.unwrap();
    s.wait_state(DebugState::Paused).await;
    s.dbg.execute_user_command("kill").await.unwrap();
    s.wait_state(DebugState::Terminated).await;
    s.dbg.restart().await.unwrap();
    assert_eq!(s.next_pause().await.reason, StopReason::SystemBreakpoint);
    s.dbg.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_trace_condition_that_cannot_be_evaluated_is_an_error() {
    let exe = common::fixture("life_badcond", "hello.c", "gcc", &[]).unwrap();
    let s = at_entry(&exe, &[]).await;
    let options =
        TraceOptions { step_over: false, max_steps: 50_000, stop_condition: Some("nosuch_symbol == 1".into()) };
    let started = std::time::Instant::now();
    let result = s.dbg.trace(options).await;
    assert!(result.as_ref().is_err_and(|e| e.to_string().contains("cannot be evaluated")), "{result:?}");
    assert!(started.elapsed() < Duration::from_secs(2));
    assert_eq!(s.dbg.state(), DebugState::Paused);
    s.dbg.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_static_program_starts_at_its_entry_point() {
    let Some(exe) = common::fixture("life_static", "hello.c", "gcc", &["-static"]) else {
        common::skip("static libc missing");
        return;
    };
    let mut s = Session::open(&exe, &[]).await;
    let first = s.next_pause().await;
    assert_eq!(first.reason, StopReason::SystemBreakpoint);
    // What the front end checks to install countermeasures before the program's code runs.
    assert_eq!(s.dbg.entry_point(), Some(first.pc));
    s.dbg.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn stepping_over_rep_finishes_every_repetition() {
    let exe = common::fixture("life_rep", "rep.c", "gcc", &[]).unwrap();
    let mut s = at_entry(&exe, &[]).await;
    let main = s.dbg.symbols().find("life_rep.main").unwrap();
    let rep = s
        .dbg
        .disassemble(main, 30)
        .await
        .into_iter()
        .find(|i| i.mnemonic.starts_with("rep "))
        .expect("rep stosb in main");
    s.dbg.run_to(rep.address).await.unwrap();
    assert_eq!(s.next_pause().await.pc, rep.address);
    s.dbg.step_over().await.unwrap();
    let after = s.next_pause().await;
    assert_eq!(after.pc, rep.address + rep.len() as u64);
    assert_eq!(after.register("rcx").and_then(|r| r.as_u64()), Some(0));
    assert!(s.dbg.breakpoint_list().is_empty(), "{:?}", s.dbg.breakpoint_list());
    s.dbg.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn selecting_a_caller_frame_keeps_the_register_view() {
    let exe = common::fixture("life_frames", "hello.c", "gcc", &[]).unwrap();
    let mut s = at_entry(&exe, &[]).await;
    let add = s.dbg.symbols().find("life_frames.add").unwrap();
    s.dbg.toggle_breakpoint(add).await.unwrap();
    s.dbg.run().await.unwrap();
    let hit = s.next_pause().await;
    assert_eq!(hit.pc, add);
    // `up` selects main's frame; the CPU view still shows where execution is.
    s.dbg.execute_user_command("up").await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let shown = s.dbg.snapshot().unwrap();
    assert_eq!(shown.pc, add);
    for name in ["rip", "rsp", "rbp"] {
        assert_eq!(shown.register(name), hit.register(name), "{name} is the innermost frame's");
    }

    // After a restart, nothing is marked as changed from the previous process.
    s.dbg.restart().await.unwrap();
    let first = s.next_pause().await;
    let changed: Vec<&str> = first.registers.iter().filter(|r| r.changed).map(|r| r.name.as_str()).collect();
    assert!(changed.is_empty(), "{changed:?}");
    s.dbg.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn breakpoints_in_a_library_opened_later_are_armed_when_it_loads() {
    let library = common::fixture("libdlplug.so", "plugin.c", "gcc", &["-shared", "-fPIC"]).unwrap();
    let exe = common::fixture("life_loader", "loader.c", "gcc", &[]).unwrap();
    let mut s = at_entry(&exe, &[library.to_str().unwrap()]).await;
    let after_open = s.dbg.symbols().find("life_loader.after_open").unwrap();
    s.dbg.toggle_breakpoint(after_open).await.unwrap();
    s.dbg.run().await.unwrap();
    assert_eq!(s.next_pause().await.pc, after_open);
    let init = s.dbg.symbols().find("libdlplug.plugin_init").expect("the library's symbols");
    let work = s.dbg.symbols().find("libdlplug.plugin_work").unwrap();
    s.dbg.toggle_breakpoint(init).await.unwrap();
    s.dbg.toggle_breakpoint(work).await.unwrap();
    s.dbg.toggle_breakpoint(after_open).await.unwrap();

    // In the next process the library is not loaded until main opens it.
    s.dbg.restart().await.unwrap();
    assert_eq!(s.next_pause().await.reason, StopReason::SystemBreakpoint);
    s.dbg.run().await.unwrap();
    assert_eq!(s.next_pause().await.reason, StopReason::EntryBreakpoint);
    s.dbg.run().await.unwrap();
    assert_eq!(s.next_pause().await.pc, init, "the constructor's breakpoint");
    s.dbg.run().await.unwrap();
    assert_eq!(s.next_pause().await.pc, work);
    let listed = s.dbg.breakpoint_list();
    assert!(
        listed.iter().filter(|b| [init, work].contains(&b.address.unwrap_or(0))).all(|b| b.enabled && b.hits == 1),
        "{listed:?}"
    );
    s.dbg.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn break_typed_for_a_library_not_loaded_yet_is_pending() {
    let library = common::fixture("libdlpend.so", "plugin.c", "gcc", &["-shared", "-fPIC"]).unwrap();
    let exe = common::fixture("life_pending", "loader.c", "gcc", &[]).unwrap();
    let mut s = at_entry(&exe, &[library.to_str().unwrap()]).await;
    s.dbg.execute_user_command("break plugin_work").await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let listed = s.dbg.breakpoint_list();
    assert!(listed.iter().any(|b| b.address.is_none() && b.location.contains("plugin_work")), "{listed:?}");
    s.dbg.run().await.unwrap();
    let hit = s.next_pause().await;
    let work = s.dbg.symbols().find("libdlpend.plugin_work").unwrap();
    assert!((work..work + 32).contains(&hit.pc), "stopped at {:#x}, plugin_work is at {work:#x}", hit.pc);
    s.dbg.stop().await.unwrap();
}

/// Shift+F9 delivers the signal the program stopped with, Ctrl+Alt+Shift+F9 drops it.
#[tokio::test(flavor = "multi_thread")]
async fn a_signal_can_be_passed_or_swallowed() {
    let exe = common::fixture("life_signal", "signal.c", "gcc", &["-g", "-O0"]).unwrap();
    for pass in [true, false] {
        let mut s = at_entry(&exe, &[]).await;
        s.dbg.run().await.unwrap();
        assert_eq!(s.next_pause().await.reason, StopReason::Signal("SIGUSR1".into()));
        s.dbg.run_signal(pass).await.unwrap();
        s.wait_output("after 5").await;
        s.wait_state(DebugState::Terminated).await;
        let handled = s.output.iter().any(|line| line.starts_with("handled"));
        assert_eq!(handled, pass, "pass={pass}");
    }
}

/// F11 and F10 step one source line, into and over calls.
#[tokio::test(flavor = "multi_thread")]
async fn source_lines_can_be_stepped_into_and_over() {
    let exe = common::fixture("life_source", "hello.c", "gcc", &["-g", "-O0"]).unwrap();
    let mut s = at_entry(&exe, &[]).await;
    let symbols = s.dbg.symbols();
    let main = symbols.find("life_source.main").unwrap();
    s.dbg.run_to(main).await.unwrap();
    s.next_pause().await;
    // From main's first instruction to its first line, `int x = add(2, 3);`.
    s.dbg.step_source(true).await.unwrap();
    let first_line = s.next_pause().await;
    assert!(symbols.label(first_line.pc).unwrap().starts_with("life_source.main+"));
    // F11 goes into add; F10 from there finishes its line without leaving it.
    s.dbg.step_source(false).await.unwrap();
    let inside = s.next_pause().await;
    let label = symbols.label(inside.pc).unwrap();
    assert!(label.starts_with("life_source.add"), "{label}");
    // F10 over the printf line prints and stays in main.
    s.dbg.execute_till_return().await.unwrap();
    s.next_pause().await;
    s.dbg.step_into().await.unwrap();
    s.next_pause().await;
    for _ in 0..3 {
        s.dbg.step_source(true).await.unwrap();
        let at = s.next_pause().await;
        assert!(symbols.label(at.pc).unwrap().starts_with("life_source.main+"));
        if s.output.iter().any(|line| line == "x=5") {
            return;
        }
    }
    panic!("F10 never stepped over the printf line: {:?}", s.output);
}
