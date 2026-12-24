//! Debugger session with x64dbg run/step semantics on top of gdb.

use crate::arch::Arch;
use crate::assembler::assemble;
use crate::breakpoints::{Breakpoint, BreakpointKind, WatchAccess, parse_breakpoint, parse_breakpoint_table};
use crate::database::{
    Database, ExportReport, ModuleAddress, OpenProblem, Patch, SavedBreakpoint, Saver, database_path_in,
    default_database_dir, export_patched_file, legacy_database_path,
};
use crate::disasm::Reference;
use crate::disasm::{Disassembler, InsnKind, Instruction};
use crate::format::display_operands;
use crate::ida_sync::{IdaRequest, RetSyncClient, RetSyncConfig};
use crate::inspect::{
    FileHandle, Frame, SignalInfo, ThreadInfo, parse_frames, parse_process_id, parse_signals, parse_threads,
};
use crate::memory::{MemoryCache, PAGE_SIZE};
use crate::pty::{InferiorTty, TtyMessage};
use crate::registers::{RegValue, Register, parse_value};
use crate::search::{Pattern, StringReference, referenced_string};
use crate::symbols::{Mapping, Module, SymbolTable, build_id_in_header, parse_mappings_process, parse_proc_mappings};
use crate::util::parse_hex;
use cutegdb_mi::{Event, Gdb, GdbOptions, LineBuffer, LockExt, MiError, ResultClass, Tuple, quote};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;
use tokio::sync::{mpsc, watch};

/// Upper bound for single-step loops such as "execute till return".
const MAX_TRACE_STEPS: usize = 1_000_000;

#[derive(Debug, thiserror::Error)]
pub enum DebugError {
    #[error(transparent)]
    Mi(#[from] MiError),
    #[error("pty: {0}")]
    Pty(#[from] nix::Error),
    #[error("{0}")]
    Invalid(String),
}

pub type Result<T> = std::result::Result<T, DebugError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DebugState {
    #[default]
    NoTarget,
    Loaded,
    Running,
    Paused,
    Terminated,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StopReason {
    /// First instruction of the process (the dynamic loader's entry).
    SystemBreakpoint,
    /// Stopped by attaching to a running process.
    Attach,
    /// Initial stop after connecting to a remote target (gdbserver, QEMU).
    Connected,
    /// The executable's entry point, reached from the system breakpoint.
    EntryBreakpoint,
    Breakpoint(u32),
    Watchpoint {
        number: u32,
        old: Option<String>,
        new: Option<String>,
    },
    Step,
    Pause,
    Signal(String),
    Other(String),
}

/// Upper bound for recorded trace entries.
const MAX_TRACE_ENTRIES: usize = 1_000_000;

#[derive(Debug, Clone)]
pub struct TraceOptions {
    /// Step over calls instead of into them.
    pub step_over: bool,
    pub max_steps: usize,
    /// gdb expression that ends the trace once it is non-zero.
    pub stop_condition: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceEntry {
    pub address: u64,
    pub bytes: Vec<u8>,
    pub text: String,
    /// Registers whose value changed by executing the instruction.
    pub changes: Vec<(String, u64)>,
}

#[derive(Debug, Clone)]
pub struct Snapshot {
    pub arch: Arch,
    pub pc: u64,
    pub sp: u64,
    pub thread_id: Option<u32>,
    pub reason: StopReason,
    pub registers: Vec<Register>,
}

impl Snapshot {
    pub fn register(&self, name: &str) -> Option<&RegValue> {
        self.registers.iter().find(|r| r.name == name).map(|r| &r.value)
    }
}

#[derive(Debug, Clone)]
pub enum DebugEvent {
    Log(String),
    /// A line written by the debuggee.
    Output(String),
    State(DebugState),
    Paused(Arc<Snapshot>),
    SymbolsChanged,
    BreakpointsChanged,
    /// Comments, labels, bookmarks or patches changed.
    AnnotationsChanged,
    /// Debuggee memory was modified (patching, byte editing).
    MemoryWritten,
    /// gdb itself ended (it crashed or was killed); this `Debugger` can do nothing more.
    GdbExited,
}

/// References of a module, with what they were computed from: after the debuggee has run, its code
/// may have changed (an unpacker writing it), which a different hash of the code bytes shows.
struct CachedReferences {
    references: Arc<Vec<Reference>>,
    code_hash: u64,
    /// The stop counter when the code was last seen to be the same.
    stop: u64,
}

#[derive(Default)]
struct Inner {
    state: DebugState,
    arch: Option<Arch>,
    executable: Option<PathBuf>,
    memory: MemoryCache,
    symbols: Arc<SymbolTable>,
    symbols_dirty: bool,
    register_names: Vec<String>,
    last_values: HashMap<String, RegValue>,
    /// The F12 count when the running step loop was asked for.
    loop_pauses: u64,
    /// The arguments the loaded program is started with.
    program_args: Vec<String>,
    /// The debugged process, from gdb's thread-group-started notification.
    pid: Option<u32>,
    /// The thread `last_values` were read from: another thread's values are not "changed".
    last_values_thread: Option<u32>,
    /// gdb's breakpoint table by number, including internal temporary breakpoints.
    breakpoints: BTreeMap<u32, Breakpoint>,
    /// Annotations of the loaded executable; `patches` only describe the current process.
    // Shared with the views, which read it for every row they draw; a change copies it.
    database: Arc<Database>,
    database_path: Option<PathBuf>,
    /// Where databases are kept; `default_database_dir()` unless set with `set_database_dir`.
    database_dir: Option<PathBuf>,
    /// Patches the user made in an earlier process or session that this process doesn't have;
    /// `database.patches` are the ones it has.
    saved_patches: Vec<Patch>,
    /// Breakpoints from the database not set yet, because their module isn't loaded.
    pending_breakpoints: Vec<SavedBreakpoint>,
    /// The breakpoints last written to the database, so that a hit count changing doesn't
    /// rewrite it.
    written_breakpoints: Vec<SavedBreakpoint>,
    /// Code references per module (path, base); cleared whenever code may have changed.
    reference_cache: HashMap<(String, u64), CachedReferences>,
    /// Instructions recorded by the last trace.
    trace: Vec<TraceEntry>,
    /// Steps the running trace has taken.
    trace_steps: usize,
    expect_system_breakpoint: bool,
    expect_attach: bool,
    expect_connect: bool,
    /// Debugging through gdbserver or a gdb stub rather than a local child process.
    remote: bool,
    /// Debugging a process that was already running when cutegdb attached to it.
    attached: bool,
    entry_breakpoint: Option<u32>,
    /// gdb's ids of the live inferiors. There is more than one after a fork when gdb was told to keep
    /// both processes.
    thread_groups: BTreeSet<String>,
    /// Temporary breakpoints set here (entry, run-to-address). gdb deletes them when they are hit;
    /// the others must not survive into the next process.
    temporaries: Vec<u32>,
    /// Enabled breakpoints that gdb holds disabled because their module is not mapped yet, with
    /// the path of the module their address was in. After a restart another library can be at
    /// that address before theirs is loaded.
    deferred: BTreeMap<u32, Option<String>>,
    /// What the user typed for a condition, with the gdb expression it was translated to.
    condition_texts: HashMap<u32, (String, String)>,
    /// What the user typed for a log breakpoint, which gdb holds only as a printf.
    log_texts: HashMap<u32, String>,
    /// Watchpoints deleted the first time they are hit (x64dbg's memory breakpoints without restore).
    one_shot: BTreeSet<u32>,
    pause_requested: bool,
    /// gdb's message when a resume that was already reported as running failed afterwards.
    resume_error: Option<String>,
    /// Counts resumes, so that a resume that failed reverts only the state it set itself.
    resume_generation: u64,
    /// Breakpoints gdb reported it could not write while resuming.
    uninsertable: BTreeSet<u32>,
    /// One-shot breakpoints of cutegdb's own (run to selection), not shown in the list.
    internal: BTreeSet<u32>,
    /// Set during internal step loops: intermediate stops update state without emitting events.
    quiet: bool,
    /// The process is being killed or detached: step loops end and report nothing.
    closing: bool,
    snapshot: Option<Arc<Snapshot>>,
    /// Whether gdb runs `arm.py`; None until the first breakpoint is held back.
    arming: Option<bool>,
    /// Whether the `cutegdb` Python plugin namespace has been sourced into this gdb.
    plugins_ready: bool,
    plugins_active: bool,
    /// The architecture gdb reported that cutegdb cannot disassemble, once it has said so.
    unsupported_arch: Option<String>,
}

pub struct Debugger {
    gdb: Arc<Gdb>,
    inner: Mutex<Inner>,
    events: mpsc::UnboundedSender<DebugEvent>,
    /// Incremented after every processed stop.
    stops: watch::Sender<u64>,
    /// Counts F12 presses. A step loop ends when it changes from the count when the loop was asked
    /// for, so a press that lands before the loop has started is not lost.
    pauses: AtomicU64,
    /// Held by step loops (trace, execute till return, ...) and while a process is being ended.
    step_loop: tokio::sync::Mutex<()>,
    /// Held by load, start, restart, stop, attach, connect and detach, so that one finishes
    /// before the next begins (two quick Ctrl+F2 presses, Stop during a restart).
    lifecycle: tokio::sync::Mutex<()>,
    tty: InferiorTty,
    /// ret-sync client that mirrors pauses to IDA Pro (the "IDA Pro sync" plugin).
    ida_sync: Arc<RetSyncClient>,
    saver: Saver,
}

impl Inner {
    /// Forgets everything about a process that is gone.
    fn clear_process(&mut self) {
        self.memory.clear();
        // The next process's registers are not changes from this one's.
        self.last_values.clear();
        self.last_values_thread = None;
        self.snapshot = None;
        self.temporaries.extend(self.entry_breakpoint.take());
        self.expect_system_breakpoint = false;
        self.pause_requested = false;
        self.remote = false;
        self.attached = false;
        self.pid = None;
    }
}

/// Largest single memory read from gdb.
const READ_CHUNK: u64 = 0x10_0000;

/// How long an unterminated line may stay incomplete before it is shown anyway, so that prompts
/// (`Password: `) appear while the debuggee waits for input.
const PARTIAL_LINE_DELAY: Duration = Duration::from_millis(150);

impl Debugger {
    pub async fn spawn(options: GdbOptions) -> Result<(Arc<Self>, mpsc::UnboundedReceiver<DebugEvent>)> {
        let (gdb, mi_events) = Gdb::spawn(options).await?;
        let (events, rx) = mpsc::unbounded_channel();
        let (output_tx, mut output_rx) = mpsc::unbounded_channel::<TtyMessage>();
        let tty = InferiorTty::open(output_tx)?;
        gdb.execute_quiet(&format!("-inferior-tty-set {}", quote(&tty.path().to_string_lossy()))).await?;
        // Like x64dbg's call stack, show the C runtime frames that call main.
        gdb.execute_quiet("-gdb-set backtrace past-main on").await?;
        // `break foo` typed for a library that is not loaded yet sets a pending breakpoint, as in
        // gdb's own console, instead of an automatic "no" to its question and nothing.
        gdb.execute_quiet("-gdb-set breakpoint pending on").await?;

        let (ida_sync, mut ida_inbound, mut ida_status) = RetSyncClient::new(RetSyncConfig::load());
        let debugger = Arc::new(Self {
            gdb: Arc::new(gdb),
            inner: Mutex::default(),
            events: events.clone(),
            stops: watch::Sender::new(0),
            pauses: AtomicU64::new(0),
            step_loop: tokio::sync::Mutex::new(()),
            lifecycle: tokio::sync::Mutex::new(()),
            tty,
            ida_sync,
            saver: Saver::new({
                let events = events.clone();
                move |message| {
                    let _ = events.send(DebugEvent::Log(message));
                }
            }),
        });
        supervise(tokio::spawn(event_loop(Arc::downgrade(&debugger), mi_events)), "gdb's messages", events.clone());
        // Carry out what IDA asks for (steps, breakpoints, ...) like the same actions in the UI.
        let ida_requests = tokio::spawn({
            let weak = Arc::downgrade(&debugger);
            async move {
                while let Some(request) = ida_inbound.recv().await {
                    let Some(debugger) = weak.upgrade() else { return };
                    debugger.handle_ida_request(request).await;
                }
            }
        });
        supervise(ida_requests, "IDA Pro's requests", events.clone());
        let ida_messages = tokio::spawn({
            let weak = Arc::downgrade(&debugger);
            async move {
                while let Some(message) = ida_status.recv().await {
                    let Some(debugger) = weak.upgrade() else { return };
                    debugger.log(message);
                }
            }
        });
        supervise(ida_messages, "IDA Pro sync messages", events.clone());
        let output_events = events.clone();
        let output = tokio::spawn(async move {
            let events = output_events;
            let mut lines = LineBuffer::default();
            loop {
                let message = if lines.is_empty() {
                    output_rx.recv().await
                } else {
                    match tokio::time::timeout(PARTIAL_LINE_DELAY, output_rx.recv()).await {
                        Ok(message) => message,
                        Err(_) => Some(TtyMessage::Text(String::new())),
                    }
                };
                let (complete, drained) = match message {
                    None => return,
                    // The partial-line delay ran out.
                    Some(TtyMessage::Text(chunk)) if chunk.is_empty() => (lines.flush().into_iter().collect(), None),
                    Some(TtyMessage::Text(chunk)) => (lines.push(&chunk), None),
                    // A stop is about to be reported: everything before it goes first, including
                    // an unfinished line such as a prompt.
                    Some(TtyMessage::Drained(done)) => (lines.flush().into_iter().collect(), Some(done)),
                };
                for line in complete {
                    if events.send(DebugEvent::Output(line)).is_err() {
                        return;
                    }
                }
                if let Some(done) = drained {
                    let _ = done.send(());
                }
            }
        });
        supervise(output, "the program's output", events);
        Ok((debugger, rx))
    }

    pub fn gdb(&self) -> &Arc<Gdb> {
        &self.gdb
    }

    pub fn state(&self) -> DebugState {
        self.inner.locked().state
    }

    pub fn arch(&self) -> Option<Arch> {
        self.inner.locked().arch
    }

    pub fn snapshot(&self) -> Option<Arc<Snapshot>> {
        self.inner.locked().snapshot.clone()
    }

    pub fn symbols(&self) -> Arc<SymbolTable> {
        self.inner.locked().symbols.clone()
    }

    pub fn executable(&self) -> Option<PathBuf> {
        self.inner.locked().executable.clone()
    }

    /// Addresses of user code breakpoints (software and hardware), enabled or not.
    pub fn breakpoints(&self) -> Vec<u64> {
        self.breakpoint_list().iter().filter(|b| b.is_code()).filter_map(|b| b.address).collect()
    }

    /// User-visible breakpoints ordered by number, one-shot ones included; cutegdb's own (the
    /// entry breakpoint, run to selection) are excluded.
    pub fn breakpoint_list(&self) -> Vec<Breakpoint> {
        let inner = self.inner.locked();
        let internal = |b: &Breakpoint| {
            b.temporary
                && (inner.entry_breakpoint == Some(b.number)
                    || inner.internal.contains(&b.number)
                    || b.address.is_none())
        };
        let mut list: Vec<Breakpoint> = inner.breakpoints.values().filter(|b| !internal(b)).cloned().collect();
        for bp in &mut list {
            bp.enabled |= inner.deferred.contains_key(&bp.number);
            bp.condition_text = inner
                .condition_texts
                .get(&bp.number)
                .filter(|(condition, _)| bp.condition.as_ref() == Some(condition))
                .map(|(_, text)| text.clone());
            if let Some(text) = inner.log_texts.get(&bp.number) {
                bp.log_text = Some(text.clone());
            }
        }
        list
    }

    /// The log breakpoints at `address`.
    pub fn log_breakpoints_at(&self, address: u64) -> Vec<Breakpoint> {
        self.breakpoint_list()
            .into_iter()
            .filter(|b| b.kind == BreakpointKind::Log && b.address == Some(address))
            .collect()
    }

    /// The user code breakpoint at `address`.
    /// The state of the code breakpoint at `address`, if one is shown there: whether it is
    /// enabled and whether it is a hardware breakpoint. Cheap enough for every row the
    /// disassembly draws, unlike `breakpoint_at`.
    pub fn breakpoint_state_at(&self, address: u64) -> Option<(bool, bool)> {
        let inner = self.inner.locked();
        inner
            .breakpoints
            .values()
            .filter(|b| b.is_code() && b.address == Some(address))
            .find(|b| {
                !(b.temporary
                    && (inner.entry_breakpoint == Some(b.number)
                        || inner.internal.contains(&b.number)
                        || b.address.is_none()))
            })
            .map(|b| (b.enabled || inner.deferred.contains_key(&b.number), b.kind == BreakpointKind::Hardware))
    }

    pub fn breakpoint_at(&self, address: u64) -> Option<Breakpoint> {
        self.breakpoint_list().into_iter().find(|b| b.is_code() && b.address == Some(address))
    }

    /// The id of the debugged process, while there is one.
    pub fn pid(&self) -> Option<u32> {
        self.inner.locked().pid
    }

    /// The arguments given to `load`.
    pub fn program_args(&self) -> Vec<String> {
        self.inner.locked().program_args.clone()
    }

    /// Changes the arguments the program gets the next time it starts (x64dbg: Change Command Line).
    pub async fn set_program_args(&self, args: &[String]) -> Result<()> {
        self.gdb.execute_quiet(&format!("-exec-arguments {}", shell_join(args))).await?;
        self.inner.locked().program_args = args.to_vec();
        Ok(())
    }

    /// Whether the process was attached to or connected to, rather than started here.
    pub fn is_attached(&self) -> bool {
        let inner = self.inner.locked();
        inner.attached || inner.remote
    }

    pub fn write_input(&self, data: &[u8]) -> std::io::Result<()> {
        self.tty.write_input(data)
    }

    /// Loads an executable (x64dbg: File → Open). Call `start` to begin debugging.
    pub async fn load(&self, path: &Path, args: &[String]) -> Result<()> {
        let _lifecycle = self.lifecycle.lock().await;
        self.load_file(path, args).await
    }

    async fn load_file(&self, path: &Path, args: &[String]) -> Result<()> {
        let path = std::fs::canonicalize(path)
            .map_err(|e| DebugError::Invalid(format!("{}: {}", path.display(), io_message(&e))))?;
        if matches!(self.state(), DebugState::Running | DebugState::Paused) {
            self.kill().await?;
        }
        // A remote target for another architecture (QEMU AArch64) leaves gdb holding its target
        // description, and gdb then refuses files of any other architecture.
        let _ = self.gdb.console_quiet("unset tdesc filename").await;
        let _ = self.gdb.console_quiet("set architecture auto").await;
        let _ = self.gdb.console_quiet("set osabi auto").await;
        self.gdb.execute_quiet(&format!("-file-exec-and-symbols {}", quote(&path.to_string_lossy()))).await?;
        self.gdb.execute_quiet(&format!("-exec-arguments {}", shell_join(args))).await?;
        self.inner.locked().program_args = args.to_vec();
        self.gdb.execute_quiet("-break-delete").await?;
        // Reading and parsing the file is no work for the async workers, and one read is enough.
        let (database_file, database, database_problem, symbols, arch) = {
            let file = path.clone();
            let dir = self.inner.locked().database_dir.clone().unwrap_or_else(default_database_dir);
            tokio::task::spawn_blocking(move || {
                let data = std::fs::read(&file).ok();
                let database_file = database_path_in(&dir, &file, data.as_deref());
                if !database_file.exists()
                    && let Some(legacy) = legacy_database_path(&dir, &file, data.as_deref())
                    && legacy.exists()
                {
                    let _ = std::fs::rename(&legacy, &database_file);
                }
                let (database, problem) = Database::open(&database_file);
                let symbols = match &data {
                    Some(data) => SymbolTable::from_executable_image(&file, data),
                    None => SymbolTable::default(),
                };
                let arch = data.as_deref().and_then(Arch::of_image);
                (database_file, database, problem, symbols, arch)
            })
            .await
            .map_err(|e| DebugError::Invalid(format!("reading {}: {e}", path.display())))?
        };
        {
            let mut inner = self.inner.locked();
            let mut database = database;
            // Patches in the file are from an earlier process; this one starts unpatched.
            inner.saved_patches = std::mem::take(&mut database.patches);
            inner.pending_breakpoints = database.breakpoints.clone();
            inner.written_breakpoints = database.breakpoints.clone();
            inner.database = Arc::new(database);
            inner.reference_cache.clear();
            // A file that could not be read or moved aside is never saved over.
            inner.database_path =
                (!matches!(database_problem, Some(OpenProblem::Kept(_)))).then(|| database_file.clone());
            inner.arch = arch;
            inner.executable = Some(path.clone());
            inner.register_names.clear();
            inner.last_values.clear();
            inner.breakpoints.clear();
            inner.temporaries.clear();
            inner.deferred.clear();
            inner.condition_texts.clear();
            inner.log_texts.clear();
            inner.one_shot.clear();
            inner.internal.clear();
            inner.remote = false;
            inner.attached = false;
            inner.symbols = Arc::new(symbols);
        }
        self.emit(DebugEvent::SymbolsChanged);
        self.emit(DebugEvent::BreakpointsChanged);
        self.emit(DebugEvent::AnnotationsChanged);
        self.log(format!("File loaded: {}", path.display()));
        match database_problem {
            None => {}
            Some(OpenProblem::MovedAside { error, backup }) => self.log(format!(
                "The annotations file {} could not be read ({error}). It was renamed to {} and a new one started.",
                database_file.display(),
                backup.display()
            )),
            Some(OpenProblem::Kept(error)) => self.log(format!(
                "The annotations file {} could not be read ({error}). Comments, labels and bookmarks \
                 made now will not be saved, so the file is left as it is.",
                database_file.display()
            )),
        }
        self.set_state(DebugState::Loaded);
        Ok(())
    }

    /// Starts the loaded executable, pausing at the system breakpoint. Returns once that stop has
    /// been processed.
    pub async fn start(&self) -> Result<()> {
        let _lifecycle = self.lifecycle.lock().await;
        self.start_process().await
    }

    async fn start_process(&self) -> Result<()> {
        if matches!(self.state(), DebugState::Running | DebugState::Paused) {
            return Err(DebugError::Invalid("the program is already running".into()));
        }
        let Some(path) = self.executable() else { return Err(DebugError::Invalid("no executable loaded".into())) };
        self.prepare_breakpoints_for_start().await;
        {
            let mut inner = self.inner.locked();
            inner.expect_system_breakpoint = true;
            // A new process starts from the unmodified file. Its patches are kept, to be written
            // again with Reapply.
            let applied = std::mem::take(&mut Arc::make_mut(&mut inner.database).patches);
            for patch in applied {
                inner.saved_patches.retain(|p| p.location != patch.location);
                inner.saved_patches.push(patch);
            }
            inner.saved_patches.sort_by(|a, b| a.location.cmp(&b.location));
            inner.reference_cache.clear();
        }
        self.emit(DebugEvent::AnnotationsChanged);
        let mut stops = self.stops.subscribe();
        self.tty.discard_input();
        if let Err(e) = self.gdb.console_quiet("starti").await {
            self.inner.locked().expect_system_breakpoint = false;
            return Err(e.into());
        }
        self.log(format!("Process started: {}", path.display()));
        let _ = tokio::time::timeout(Duration::from_secs(10), stops.changed()).await;
        let saved = self.inner.locked().saved_patches.len();
        if saved > 0 {
            self.log(format!(
                "{saved} patched byte(s) from an earlier run are not in this process; Patches (Ctrl+P) → Reapply writes them."
            ));
        }
        Ok(())
    }

    /// Attaches to a running local process (x64dbg: File → Attach); the first pause is the attach stop.
    pub async fn attach(&self, pid: u32) -> Result<()> {
        let _lifecycle = self.lifecycle.lock().await;
        if matches!(self.state(), DebugState::Running | DebugState::Paused) {
            return Err(DebugError::Invalid("already debugging a process".into()));
        }
        let executable = std::fs::read_link(format!("/proc/{pid}/exe")).map_err(|e| {
            DebugError::Invalid(match e.kind() {
                std::io::ErrorKind::NotFound => format!("there is no process {pid}"),
                _ => format!("process {pid}: {}", io_message(&e)),
            })
        })?;
        self.load_file(&executable, &[]).await?;
        self.inner.locked().expect_attach = true;
        if let Err(e) = self.gdb.execute_quiet(&format!("-target-attach {pid}")).await {
            self.inner.locked().expect_attach = false;
            return Err(e.into());
        }
        self.inner.locked().attached = true;
        self.log(format!("Attached to process {pid}"));
        Ok(())
    }

    /// Leaves the debuggee running and stops debugging it.
    /// Also while the process runs, as in x64dbg: it is stopped first, and keeps running after.
    pub async fn detach(&self) -> Result<()> {
        let _lifecycle = self.lifecycle.lock().await;
        if !matches!(self.state(), DebugState::Running | DebugState::Paused) {
            return Err(DebugError::Invalid("there is no process to detach from".into()));
        }
        self.end_process("detach").await?;
        self.log("Detached from process");
        Ok(())
    }

    /// Ends debugging because the front end is closing. A process that was running before cutegdb
    /// attached or connected to it is left running, without the breakpoints gdb has written into
    /// its code; one started here is killed.
    pub async fn shutdown(&self) -> Result<()> {
        if !matches!(self.state(), DebugState::Running | DebugState::Paused) {
            return Ok(());
        }
        let keep = {
            let inner = self.inner.locked();
            inner.attached || inner.remote
        };
        self.end_process(if keep { "detach" } else { "kill" }).await
    }

    /// Connects to gdbserver or a gdb stub (QEMU) at `address` ("host:port"). `executable` provides
    /// symbols for what the target runs.
    pub async fn connect_remote(&self, address: &str, executable: Option<&Path>) -> Result<()> {
        if address.is_empty() || !address.chars().all(|c| c.is_ascii_alphanumeric() || ":.-[]_".contains(c)) {
            return Err(DebugError::Invalid(format!("invalid remote address: {address}")));
        }
        let _lifecycle = self.lifecycle.lock().await;
        if matches!(self.state(), DebugState::Running | DebugState::Paused) {
            return Err(DebugError::Invalid("already debugging a process".into()));
        }
        if let Some(path) = executable {
            self.load_file(path, &[]).await?;
        }
        // gdb retries a refused connection for 15 seconds by default and then reports a timeout,
        // while every other command waits behind it.
        let _ = self.gdb.console_quiet("set tcp auto-retry off").await;
        let _ = self.gdb.console_quiet("set tcp connect-timeout 5").await;
        self.log(format!("Connecting to {address}…"));
        self.inner.locked().expect_connect = true;
        if let Err(e) = self.gdb.execute_quiet(&format!("-target-select remote {address}")).await {
            self.inner.locked().expect_connect = false;
            return Err(e.into());
        }
        self.inner.locked().remote = true;
        self.log(format!("Connected to {address}"));
        Ok(())
    }

    /// F9: start when not running, otherwise continue.
    pub async fn run(&self) -> Result<()> {
        match self.state() {
            DebugState::NoTarget => Err(DebugError::Invalid("no executable loaded".into())),
            DebugState::Loaded | DebugState::Terminated => self.start().await,
            DebugState::Paused => {
                let _action = self.single_action()?;
                self.resume_or_ignore("-exec-continue").await
            }
            DebugState::Running => Ok(()),
        }
    }

    /// Resumes; a key repeat that arrives while the previous step still runs is dropped quietly.
    async fn resume_or_ignore(&self, command: &str) -> Result<()> {
        match self.resume(command).await {
            Err(_) if self.state() == DebugState::Running => Ok(()),
            result => result,
        }
    }

    /// F12. Also cancels a running step loop.
    pub async fn pause(&self) -> Result<()> {
        self.pauses.fetch_add(1, Ordering::SeqCst);
        if self.state() == DebugState::Running {
            self.inner.locked().pause_requested = true;
            self.gdb.execute_quiet("-exec-interrupt").await?;
        }
        Ok(())
    }

    /// F7.
    pub async fn step_into(&self) -> Result<()> {
        if self.state() == DebugState::Running {
            return Ok(());
        }
        let _action = self.single_action()?;
        self.resume_or_ignore("-exec-step-instruction").await
    }

    /// F8.
    pub async fn step_over(&self) -> Result<()> {
        if self.state() == DebugState::Running {
            return Ok(());
        }
        let _action = self.single_action()?;
        // As in x64dbg, stepping over `rep movsb` finishes all its repetitions.
        if let Some(pc) = self.snapshot().map(|s| s.pc)
            && let Some(instruction) = self.instruction_at(pc).await
            && instruction.mnemonic.split_whitespace().nth(1).is_some()
            && matches!(
                instruction.mnemonic.split_whitespace().next(),
                Some("rep" | "repe" | "repz" | "repne" | "repnz")
            )
        {
            return self.continue_to(pc + instruction.len() as u64).await;
        }
        self.resume_or_ignore("-exec-next-instruction").await
    }

    /// F11 and F10: one source line, into or over calls (gdb's `step` and `next`). Without line
    /// information, gdb runs to the end of the function.
    pub async fn step_source(&self, over: bool) -> Result<()> {
        if self.state() == DebugState::Running {
            return Ok(());
        }
        let _action = self.single_action()?;
        self.resume_or_ignore(if over { "-exec-next" } else { "-exec-step" }).await
    }

    /// Shift+F9 and Ctrl+Alt+Shift+F9 when the program stopped on a signal: run, delivering the
    /// signal to it or dropping it (x64dbg: pass or swallow the exception). Otherwise F9.
    pub async fn run_signal(&self, pass: bool) -> Result<()> {
        let signal = match self.snapshot().map(|s| s.reason.clone()) {
            Some(StopReason::Signal(name)) if self.state() == DebugState::Paused => name,
            _ => return self.run().await,
        };
        let _action = self.single_action()?;
        let command = if pass { format!("signal {signal}") } else { "signal 0".to_owned() };
        self.resume_or_ignore(&format!("-interpreter-exec console {}", quote(&command))).await
    }

    /// F4: run until `address` is reached.
    pub async fn run_to(&self, address: u64) -> Result<()> {
        let _action = self.single_action()?;
        self.continue_to(address).await
    }

    /// Continues to `address` through a one-shot breakpoint of cutegdb's own.
    async fn continue_to(&self, address: u64) -> Result<()> {
        self.require_paused()?;
        let r = self.gdb.execute_quiet(&format!("-break-insert -t *0x{address:x}")).await?;
        let number = reported_number(&r.results);
        {
            let mut inner = self.inner.locked();
            inner.temporaries.extend(number);
            inner.internal.extend(number);
        }
        let result = self.resume("-exec-continue").await;
        // Not left armed for a later run when this one did not start.
        if result.is_err()
            && let Some(number) = number
        {
            let _ = self.gdb.execute_quiet(&format!("-break-delete {number}")).await;
            self.inner.locked().temporaries.retain(|n| *n != number);
        }
        result
    }

    /// Ctrl+F9: step over until the next instruction to execute is a return.
    pub async fn execute_till_return(&self) -> Result<()> {
        let pauses = self.pauses.load(Ordering::SeqCst);
        let _step_loop = self.begin_quiet(pauses).await?;
        let result = async {
            for _ in 0..MAX_TRACE_STEPS {
                let Some(snap) = self.step_and_wait("-exec-next-instruction").await? else { return Ok(()) };
                if self.cancelled() || snap.reason != StopReason::Step {
                    return Ok(());
                }
                if self.instruction_at(snap.pc).await.is_some_and(|i| i.kind == InsnKind::Ret) {
                    return Ok(());
                }
            }
            Ok(())
        }
        .await;
        self.end_quiet();
        result
    }

    /// Conditional tracing (x64dbg: Ctrl+Alt+F7 / Ctrl+Alt+F8): steps into or over instructions,
    /// recording each one, until `stop_condition` holds, a breakpoint or signal stops the debuggee,
    /// the trace is paused, or `max_steps` is reached. Returns the number of steps.
    pub async fn trace(&self, options: TraceOptions) -> Result<usize> {
        let pauses = self.pauses.load(Ordering::SeqCst);
        let command = if options.step_over { "-exec-next-instruction" } else { "-exec-step-instruction" };
        // A condition that can't be evaluated would otherwise count as false for every step.
        if let Some(condition) = &options.stop_condition {
            self.require_paused()?;
            self.evaluate(condition)
                .await
                .map_err(|e| DebugError::Invalid(format!("the trace condition cannot be evaluated: {e}")))?;
        }
        let _step_loop = self.begin_quiet(pauses).await?;
        {
            let mut inner = self.inner.locked();
            inner.trace.clear();
            inner.trace_steps = 0;
        }
        let result = async {
            let mut steps = 0;
            while steps < options.max_steps {
                let Some(before) = self.snapshot() else { break };
                let instruction = self.instruction_at(before.pc).await;
                let Some(after) = self.step_and_wait(command).await? else { break };
                steps += 1;
                // The instruction pointer changes at every step.
                let pc = before.arch.pc_register();
                let entry = TraceEntry {
                    address: before.pc,
                    bytes: instruction.as_ref().map(|i| i.bytes.clone()).unwrap_or_default(),
                    // As the CPU view shows it, so that the view and the export agree.
                    text: instruction.as_ref().map_or_else(
                        || "???".to_owned(),
                        |insn| {
                            let symbols = self.symbols();
                            let label = insn.target.and_then(|target| symbols.label(target));
                            let operands = display_operands(insn, label.as_deref(), before.arch);
                            if operands.is_empty() {
                                insn.mnemonic.clone()
                            } else {
                                format!("{} {operands}", insn.mnemonic)
                            }
                        },
                    ),
                    changes: changed_registers(&before.registers, &after.registers)
                        .into_iter()
                        .filter(|(name, _)| name != pc)
                        .collect(),
                };
                {
                    let mut inner = self.inner.locked();
                    inner.trace_steps = steps;
                    if inner.trace.len() < MAX_TRACE_ENTRIES {
                        inner.trace.push(entry);
                    }
                }
                if self.cancelled() || after.reason != StopReason::Step {
                    break;
                }
                if let Some(condition) = &options.stop_condition {
                    match self.evaluate(condition).await {
                        Ok(0) => {}
                        Ok(_) => break,
                        Err(e) => {
                            self.log(format!(
                                "Trace stopped at step {steps}: the condition could not be evaluated: {e}"
                            ));
                            break;
                        }
                    }
                }
            }
            Ok(steps)
        }
        .await;
        // Logged before the final pause is reported, as x64dbg does.
        if let Ok(steps) = &result {
            self.log(format!("Trace finished after {steps} steps!"));
        }
        self.end_quiet();
        result
    }

    /// Returns at the next stop, exit or state change, or after `timeout`.
    pub async fn wait_for_stop(&self, timeout: Duration) {
        let mut stops = self.stops.subscribe();
        let _ = tokio::time::timeout(timeout, stops.changed()).await;
    }

    /// Steps the current or last trace has taken; more than it keeps past `MAX_TRACE_ENTRIES`.
    pub fn trace_steps(&self) -> usize {
        self.inner.locked().trace_steps
    }

    pub fn trace_entries(&self) -> Vec<TraceEntry> {
        self.inner.locked().trace.clone()
    }

    /// Writes the last trace as text, one instruction per line; returns the number of entries.
    pub async fn export_trace(&self, path: &Path) -> Result<usize> {
        use std::fmt::Write as _;
        let (entries, arch) = {
            let inner = self.inner.locked();
            (inner.trace.clone(), inner.arch.unwrap_or(Arch::X86_64))
        };
        let mut text = String::new();
        for entry in &entries {
            let bytes: Vec<String> = entry.bytes.iter().map(|b| format!("{b:02X}")).collect();
            let changes: Vec<String> = entry.changes.iter().map(|(name, value)| format!("{name}={value:X}")).collect();
            let _ = writeln!(
                text,
                "{} | {} | {} | {}",
                arch.format_address(entry.address),
                bytes.join(" "),
                entry.text,
                changes.join(" ")
            );
        }
        let file = path.to_owned();
        tokio::task::spawn_blocking(move || std::fs::write(&file, text))
            .await
            .map_err(|e| DebugError::Invalid(e.to_string()))?
            .map_err(|e| DebugError::Invalid(format!("{}: {}", path.display(), io_message(&e))))?;
        Ok(entries.len())
    }

    /// Alt+F9: return from callees until execution is back inside the main executable.
    pub async fn run_to_user_code(&self) -> Result<()> {
        let pauses = self.pauses.load(Ordering::SeqCst);
        let Some(exe) = self.executable() else { return Err(DebugError::Invalid("no executable loaded".into())) };
        let _step_loop = self.begin_quiet(pauses).await?;
        let result = async {
            for _ in 0..4096 {
                let Some(snap) = self.snapshot() else { return Ok(()) };
                let in_user_code = self.symbols().module_at(snap.pc).is_some_and(|m| Path::new(&m.path) == exe);
                if in_user_code || self.cancelled() {
                    return Ok(());
                }
                let stopped = match self.step_and_wait("-exec-finish").await {
                    // gdb cannot unwind here. Before the entry point (the loader's first frames have
                    // no caller) the pending entry breakpoint is the next user code; elsewhere (PLT
                    // resolvers, prologues without CFI) single-step until unwinding works.
                    Err(DebugError::Mi(MiError::Gdb(_))) => {
                        let entry_pending = self.inner.locked().entry_breakpoint.is_some();
                        let command = if entry_pending { "-exec-continue" } else { "-exec-step-instruction" };
                        self.step_and_wait(command).await?
                    }
                    other => other?,
                };
                if stopped.is_none() {
                    return Ok(());
                }
            }
            Ok(())
        }
        .await;
        self.end_quiet();
        result
    }

    /// Ctrl+F2.
    pub async fn restart(&self) -> Result<()> {
        if self.executable().is_none() {
            return Err(DebugError::Invalid("no executable loaded".into()));
        }
        if self.inner.locked().remote {
            return Err(DebugError::Invalid("restarting is not supported for remote targets".into()));
        }
        let _lifecycle = self.lifecycle.lock().await;
        self.kill().await?;
        self.start_process().await
    }

    /// Alt+F2.
    pub async fn stop(&self) -> Result<()> {
        let _lifecycle = self.lifecycle.lock().await;
        // Nothing to stop: a loaded file stays loaded.
        if !matches!(self.state(), DebugState::Running | DebugState::Paused) {
            return Ok(());
        }
        self.kill().await?;
        self.log("Debugging stopped!");
        Ok(())
    }

    /// F2: returns whether a breakpoint exists at `address` afterwards.
    pub async fn toggle_breakpoint(&self, address: u64) -> Result<bool> {
        match self.breakpoint_at(address) {
            Some(existing) => {
                self.delete_breakpoint(existing.number).await?;
                let shown = self.arch().unwrap_or(Arch::X86_64).format_address(address);
                self.log(format!("Breakpoint at {shown} deleted!"));
                Ok(false)
            }
            None => self.set_breakpoint(address, false).await.map(|_| true),
        }
    }

    /// The code that runs for `address`: for a GNU indirect function (`strlen`, `memcpy`) the
    /// implementation its resolver picks, which gdb finds by calling the resolver as it does for
    /// `break strlen`; any other address is itself. Needs a paused process.
    pub async fn code_address(&self, address: u64) -> u64 {
        if !self.symbols().is_ifunc(address) || self.state() != DebugState::Paused {
            return address;
        }
        let call = format!("(unsigned long)((void *(*)(void))0x{address:x})()");
        match self.evaluate(&call).await {
            Ok(target) if target != 0 => target,
            _ => address,
        }
    }

    /// Software (`int3`) or hardware execution breakpoint; returns gdb's breakpoint number.
    pub async fn set_breakpoint(&self, address: u64, hardware: bool) -> Result<u32> {
        self.insert_breakpoint(address, hardware, false).await
    }

    /// A temporary breakpoint is deleted when it is hit, and before the next process starts.
    async fn insert_breakpoint(&self, address: u64, hardware: bool, temporary: bool) -> Result<u32> {
        // As in x64dbg, an address the process has not mapped is refused: gdb would accept it and
        // then fail every later step and run trying to write it.
        if self.state() == DebugState::Paused
            && self.gdb.execute_quiet(&format!("-data-read-memory-bytes 0x{address:x} 1")).await.is_err()
        {
            return Err(DebugError::Invalid(format!(
                "cannot set a breakpoint at {}: the address is not mapped",
                self.format_address(address)
            )));
        }
        let flags = format!("{}{}", if temporary { "-t " } else { "" }, if hardware { "-h " } else { "" });
        let r = self.gdb.execute_quiet(&format!("-break-insert {flags}*0x{address:x}")).await?;
        let number = self.store_reported_breakpoint(&r.results)?;
        if temporary {
            self.inner.locked().temporaries.push(number);
        }
        let shown = self.arch().unwrap_or(Arch::X86_64).format_address(address);
        let kind = match (temporary, hardware) {
            (false, false) => "Breakpoint",
            (false, true) => "Hardware breakpoint",
            (true, false) => "One-shot breakpoint",
            (true, true) => "One-shot hardware breakpoint",
        };
        self.log(format!("{kind} at {shown} set!"));
        self.mark_breakpoint_in_ida(address);
        Ok(number)
    }

    /// Hardware watchpoint on an lvalue such as `counter` or `*(unsigned int*)0x4010`.
    pub async fn set_watchpoint(&self, expression: &str, access: WatchAccess) -> Result<u32> {
        let flag = match access {
            WatchAccess::Write => "",
            WatchAccess::Read => "-r ",
            WatchAccess::ReadWrite => "-a ",
        };
        let r = self.gdb.execute_quiet(&format!("-break-watch --language c {flag}{}", quote(expression))).await?;
        let number = ["wpt", "hw-rwpt", "hw-awpt"]
            .iter()
            .find_map(|key| r.results.get(key))
            .and_then(|w| w.get_str("number"))
            .and_then(|n| n.parse().ok())
            .ok_or_else(|| DebugError::Invalid("gdb did not report the watchpoint".into()))?;
        // The watch result carries no details; take them from the breakpoint table.
        self.reload_breakpoints().await?;
        self.log(format!("Hardware watchpoint {number} ({expression}) set!"));
        Ok(number)
    }

    /// Breakpoint that logs a printf-style `format` with `args` and continues (gdb dprintf). It
    /// replaces any log breakpoint at `address`, as setting the log text of a breakpoint does in
    /// x64dbg. `shown` is the text as the user wrote it, which the breakpoint list shows.
    pub async fn set_log_breakpoint(
        &self,
        address: u64,
        format: &str,
        args: &[String],
        shown: Option<&str>,
    ) -> Result<u32> {
        let replaced = self.log_breakpoints_at(address);
        let mut command = format!("-dprintf-insert *0x{address:x} {}", quote(format));
        for arg in args {
            command.push(' ');
            command.push_str(&quote(arg));
        }
        let r = self.gdb.execute_quiet(&command).await?;
        let number = self.store_reported_breakpoint(&r.results)?;
        if let Some(text) = shown {
            self.inner.locked().log_texts.insert(number, text.to_owned());
        }
        for old in replaced {
            self.delete_breakpoint(old.number).await?;
        }
        let at = self.arch().unwrap_or(Arch::X86_64).format_address(address);
        self.log(format!("Log breakpoint at {at} set!"));
        Ok(number)
    }

    pub async fn delete_breakpoint(&self, number: u32) -> Result<()> {
        self.gdb.execute_quiet(&format!("-break-delete {number}")).await?;
        let was_deferred = {
            let mut inner = self.inner.locked();
            inner.breakpoints.remove(&number);
            let was_deferred = inner.deferred.remove(&number).is_some();
            inner.condition_texts.remove(&number);
            inner.log_texts.remove(&number);
            inner.one_shot.remove(&number);
            inner.internal.remove(&number);
            was_deferred
        };
        if was_deferred {
            self.sync_deferred().await;
        }
        self.emit(DebugEvent::BreakpointsChanged);
        Ok(())
    }

    pub async fn set_breakpoint_enabled(&self, number: u32, enabled: bool) -> Result<()> {
        // A deferred breakpoint is enabled for the user, and gdb could not insert it yet.
        if enabled && self.inner.locked().deferred.contains_key(&number) {
            return Ok(());
        }
        let command = if enabled { "-break-enable" } else { "-break-disable" };
        self.gdb.execute_quiet(&format!("{command} {number}")).await?;
        let was_deferred = {
            let mut inner = self.inner.locked();
            if let Some(bp) = inner.breakpoints.get_mut(&number) {
                bp.enabled = enabled;
            }
            inner.deferred.remove(&number).is_some()
        };
        if was_deferred {
            self.sync_deferred().await;
        }
        self.emit(DebugEvent::BreakpointsChanged);
        Ok(())
    }

    /// Before a new process starts: deletes temporary breakpoints left over from the previous one,
    /// and holds back breakpoints at fixed addresses. gdb refuses to resume while it cannot insert
    /// one, and a shared library is not mapped yet at the system breakpoint.
    async fn prepare_breakpoints_for_start(&self) {
        let (temporaries, fixed): (Vec<u32>, Vec<u32>) = {
            let mut inner = self.inner.locked();
            let fixed = inner
                .breakpoints
                .values()
                .filter(|b| b.enabled && matches!(b.kind, BreakpointKind::Software | BreakpointKind::Log))
                .filter(|b| b.location.starts_with("*0x"))
                .map(|b| b.number)
                .collect();
            (std::mem::take(&mut inner.temporaries), fixed)
        };
        for number in temporaries {
            // Already gone if it was hit.
            let _ = self.gdb.execute_quiet(&format!("-break-delete {number}")).await;
            self.inner.locked().breakpoints.remove(&number);
        }
        let symbols = self.symbols();
        for number in fixed {
            if self.gdb.execute_quiet(&format!("-break-disable {number}")).await.is_ok() {
                let mut inner = self.inner.locked();
                let module =
                    inner.breakpoints.get(&number).and_then(|b| symbols.module_at(b.address?)).map(|m| m.path.clone());
                inner.deferred.insert(number, module);
                if let Some(bp) = inner.breakpoints.get_mut(&number) {
                    bp.enabled = false;
                }
            }
        }
        self.sync_deferred().await;
    }

    /// Tells gdb which breakpoints to enable once their address is mapped (see `arm.py`).
    async fn sync_deferred(&self) {
        let (entries, arming) = {
            let inner = self.inner.locked();
            let entries: Vec<String> = inner
                .deferred
                .iter()
                .filter_map(|(n, module)| {
                    let address = inner.breakpoints.get(n)?.address?;
                    let module = module.as_deref().map_or_else(|| "None".to_owned(), python_string);
                    Some(format!("{n}: (0x{address:x}, {module})"))
                })
                .collect();
            (entries, inner.arming)
        };
        match arming {
            Some(false) => return,
            None if entries.is_empty() => return,
            None => {
                let command = format!(
                    "python import base64; exec(compile(base64.b64decode('{}').decode('utf-8'), 'cutegdb-arm.py', 'exec'), globals())",
                    crate::plugins::base64_encode(include_str!("arm.py").as_bytes())
                );
                let ready = self.gdb.console_quiet(&command).await.is_ok();
                self.inner.locked().arming = Some(ready);
                if !ready {
                    self.log("This gdb has no Python, so breakpoints in libraries are only armed at the next pause after the library loads");
                    return;
                }
            }
            Some(true) => {}
        }
        let command = format!("python _cutegdb_deferred.clear(); _cutegdb_deferred.update({{{}}})", entries.join(", "));
        if let Err(e) = self.gdb.console_quiet(&command).await {
            self.log(format!("Failed to hand held-back breakpoints to gdb: {e}"));
        }
    }

    /// Notes the breakpoints in gdb's "Cannot insert breakpoint 5." messages.
    fn note_gdb_line(&self, line: &str) {
        for prefix in
            ["Cannot insert breakpoint ", "Cannot insert hardware breakpoint ", "Could not insert hardware breakpoint "]
        {
            if let Some(rest) = line.trim().strip_prefix(prefix)
                && let Ok(number) = rest.trim_end_matches(['.', ':']).parse::<u32>()
            {
                self.inner.locked().uninsertable.insert(number);
            }
        }
    }

    /// A resume failed because gdb could not write some breakpoints: hold them back, like the
    /// breakpoints of a library that is not loaded yet, so that the next run works.
    async fn defer_uninsertable(&self) {
        let numbers = std::mem::take(&mut self.inner.locked().uninsertable);
        let any = !numbers.is_empty();
        for number in numbers {
            if self.gdb.execute_quiet(&format!("-break-disable {number}")).await.is_err() {
                continue;
            }
            let address = {
                let mut inner = self.inner.locked();
                inner.deferred.insert(number, None);
                let bp = inner.breakpoints.get_mut(&number);
                bp.and_then(|bp| {
                    bp.enabled = false;
                    bp.address
                })
            };
            let at = address.map_or_else(|| format!("number {number}"), |a| format!("at {}", self.format_address(a)));
            self.log(format!(
                "Breakpoint {at} could not be written into the process, so it is held back until its address is \
                 mapped. Run again to go on without it."
            ));
            self.emit(DebugEvent::BreakpointsChanged);
        }
        if any {
            self.sync_deferred().await;
        }
    }

    /// Enables the breakpoints held back at the start whose code is mapped now.
    async fn enable_mapped_breakpoints(&self, at_entry: bool) {
        let deferred: Vec<(u32, u64, Option<String>)> = {
            let inner = self.inner.locked();
            inner
                .deferred
                .iter()
                .filter_map(|(n, module)| Some((*n, inner.breakpoints.get(n)?.address?, module.clone())))
                .collect()
        };
        let symbols = self.symbols();
        let mut armed = false;
        for (number, address, module) in deferred {
            // In the module it was set in, not whatever is mapped at that address now.
            let in_place = module.is_none_or(|path| symbols.module_at(address).is_some_and(|m| m.path == path));
            let mapped =
                in_place && self.gdb.execute_quiet(&format!("-data-read-memory-bytes 0x{address:x} 1")).await.is_ok();
            if mapped && self.gdb.execute_quiet(&format!("-break-enable {number}")).await.is_ok() {
                let mut inner = self.inner.locked();
                inner.deferred.remove(&number);
                if let Some(bp) = inner.breakpoints.get_mut(&number) {
                    bp.enabled = true;
                }
                armed = true;
            } else if at_entry {
                self.log(format!(
                    "Breakpoint at {} is inactive until its module is loaded",
                    self.format_address(address)
                ));
            }
        }
        if armed {
            self.sync_deferred().await;
        }
    }

    /// gdb expression that must be true for the breakpoint to stop; an empty one removes the condition.
    pub async fn set_breakpoint_condition(&self, number: u32, condition: &str) -> Result<()> {
        let condition = condition.trim();
        let command = if condition.is_empty() {
            format!("-break-condition {number}")
        } else {
            format!("-break-condition {number} {}", quote(condition))
        };
        self.gdb.execute_quiet(&command).await?;
        if let Some(bp) = self.inner.locked().breakpoints.get_mut(&number) {
            bp.condition = (!condition.is_empty()).then(|| condition.to_owned());
        }
        self.emit(DebugEvent::BreakpointsChanged);
        Ok(())
    }

    /// Makes watchpoint `number` delete itself the first time it is hit.
    pub fn set_one_shot(&self, number: u32) {
        self.inner.locked().one_shot.insert(number);
    }

    /// Like `set_breakpoint_condition`, remembering `text`, the x64dbg expression that `condition`
    /// was translated from, as what to show and edit.
    pub async fn set_translated_condition(&self, number: u32, condition: &str, text: &str) -> Result<()> {
        self.set_breakpoint_condition(number, condition).await?;
        self.inner.locked().condition_texts.insert(number, (condition.trim().to_owned(), text.trim().to_owned()));
        self.emit(DebugEvent::BreakpointsChanged);
        Ok(())
    }

    /// Replaces the breakpoint table with gdb's `-break-list`.
    pub async fn reload_breakpoints(&self) -> Result<()> {
        let r = self.gdb.execute_quiet("-break-list").await?;
        let table = parse_breakpoint_table(&r.results);
        self.inner.locked().breakpoints = table.into_iter().map(|b| (b.number, b)).collect();
        self.emit(DebugEvent::BreakpointsChanged);
        Ok(())
    }

    fn store_reported_breakpoint(&self, results: &Tuple) -> Result<u32> {
        let bp = results
            .get("bkpt")
            .and_then(parse_breakpoint)
            .ok_or_else(|| DebugError::Invalid("gdb did not report the breakpoint".into()))?;
        let number = bp.number;
        self.inner.locked().breakpoints.insert(number, bp);
        self.emit(DebugEvent::BreakpointsChanged);
        Ok(number)
    }

    /// Reads target memory through the page cache; unreadable bytes are `None`.
    pub async fn read_memory(&self, address: u64, len: usize) -> Vec<Option<u8>> {
        let (missing, generation) = {
            let inner = self.inner.locked();
            (inner.memory.missing_pages(address, len), inner.memory.generation())
        };
        for base in missing.into_iter().take(256) {
            let page = match self.gdb.execute_quiet(&format!("-data-read-memory-bytes 0x{base:x} {PAGE_SIZE}")).await {
                Ok(r) => decode_memory_blocks(base, &r.results),
                Err(_) => vec![None; PAGE_SIZE],
            };
            // The debuggee ran since this read started; its pages would be stale.
            if !self.inner.locked().memory.insert_page_if_current(generation, base, page) {
                break;
            }
        }
        self.inner.locked().memory.read(address, len)
    }

    /// Pages of `[address, address + len)` that are not cached yet.
    pub fn missing_pages(&self, address: u64, len: usize) -> Vec<u64> {
        self.inner.locked().memory.missing_pages(address, len)
    }

    /// Re-reads registers and memory after the user modified the paused debuggee.
    pub async fn refresh(&self) -> Result<()> {
        self.refresh_snapshot(None).await
    }

    /// Shows what a gdb command typed by the user changed behind our back (`set $rax = 1`, `thread 2`).
    async fn refresh_if_changed(&self, stops: u64) -> Result<()> {
        let unchanged_since = |d: &Self| d.state() == DebugState::Paused && *d.stops.borrow() == stops;
        if !unchanged_since(self) {
            return Ok(());
        }
        let Some(shown) = self.snapshot() else { return Ok(()) };
        let current = self.read_registers(shown.thread_id).await?;
        let same = |a: &[Register], b: &[Register]| {
            a.len() == b.len() && a.iter().zip(b).all(|(a, b)| a.name == b.name && a.value == b.value)
        };
        if same(&shown.registers, &current) || !unchanged_since(self) {
            return Ok(());
        }
        let r = self.gdb.execute_quiet("-thread-info").await?;
        self.refresh_snapshot(r.results.get_str("current-thread-id").and_then(|id| id.parse().ok())).await
    }

    async fn refresh_snapshot(&self, thread_id: Option<u32>) -> Result<()> {
        self.require_paused()?;
        self.inner.locked().memory.clear();
        let thread_id = thread_id.or_else(|| self.snapshot().and_then(|s| s.thread_id));
        let registers = self.fetch_registers(thread_id).await?;
        let snapshot = {
            let mut inner = self.inner.locked();
            let Some(old) = inner.snapshot.clone() else { return Ok(()) };
            let register = |name: &str| registers.iter().find(|r| r.name == name).and_then(|r| r.value.as_u64());
            let snapshot = Arc::new(Snapshot {
                arch: old.arch,
                pc: register(old.arch.pc_register()).unwrap_or(old.pc),
                sp: register(old.arch.sp_register()).unwrap_or(old.sp),
                thread_id: thread_id.or(old.thread_id),
                reason: old.reason.clone(),
                registers,
            });
            inner.snapshot = Some(snapshot.clone());
            snapshot
        };
        self.emit(DebugEvent::Paused(snapshot));
        Ok(())
    }

    /// Frames of the current thread, innermost first.
    pub async fn call_stack(&self, depth: usize) -> Result<Vec<Frame>> {
        self.require_paused()?;
        let r = self.gdb.execute_quiet(&format!("-stack-list-frames 0 {}", depth.max(1) - 1)).await?;
        Ok(parse_frames(&r.results))
    }

    pub async fn threads(&self) -> Result<Vec<ThreadInfo>> {
        let r = self.gdb.execute_quiet("-thread-info").await?;
        Ok(parse_threads(&r.results))
    }

    /// Makes `id` the current thread; registers and the snapshot follow it.
    pub async fn select_thread(&self, id: u32) -> Result<()> {
        self.require_paused()?;
        self.gdb.execute_quiet(&format!("-thread-select {id}")).await?;
        self.refresh_snapshot(Some(id)).await
    }

    pub async fn memory_map(&self) -> Result<Vec<Mapping>> {
        Ok(parse_proc_mappings(&self.gdb.console_quiet("info proc mappings").await?))
    }

    pub async fn signals(&self) -> Result<Vec<SignalInfo>> {
        Ok(parse_signals(&self.gdb.console_quiet("info signals").await?))
    }

    /// gdb's `handle`: whether a signal pauses the debuggee, is reported, and is delivered to it.
    pub async fn set_signal_handling(&self, signal: &str, stop: bool, print: bool, pass: bool) -> Result<()> {
        if signal.is_empty() || !signal.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Err(DebugError::Invalid(format!("invalid signal name: {signal}")));
        }
        let command = format!(
            "handle {signal} {} {} {}",
            if stop { "stop" } else { "nostop" },
            if print { "print" } else { "noprint" },
            if pass { "pass" } else { "nopass" }
        );
        self.gdb.console_quiet(&command).await?;
        Ok(())
    }

    pub async fn process_id(&self) -> Result<Option<u32>> {
        let r = self.gdb.execute_quiet("-list-thread-groups").await?;
        Ok(parse_process_id(&r.results))
    }

    /// Open file descriptors of the (local) debuggee.
    pub async fn open_files(&self) -> Result<Vec<FileHandle>> {
        if self.inner.locked().remote {
            return Err(DebugError::Invalid("open files are only listed for processes on this machine".into()));
        }
        let pid = self.process_id().await?.ok_or_else(|| DebugError::Invalid("no running process".into()))?;
        tokio::task::spawn_blocking(move || crate::inspect::open_files(pid))
            .await
            .map_err(|e| DebugError::Invalid(e.to_string()))?
            .map_err(|e| DebugError::Invalid(format!("/proc/{pid}/fd: {e}")))
    }

    /// Bytes already in the cache, without talking to gdb.
    pub fn cached_memory(&self, address: u64, len: usize) -> Vec<Option<u8>> {
        self.inner.locked().memory.read(address, len)
    }

    /// Writes bytes into the paused debuggee; changes inside modules are recorded as patches.
    pub async fn write_memory(&self, address: u64, bytes: &[u8]) -> Result<()> {
        self.require_paused()?;
        if bytes.is_empty() {
            return Ok(());
        }
        let original: Option<Vec<u8>> = self.read_memory(address, bytes.len()).await.into_iter().collect();
        let original = original.ok_or_else(|| {
            DebugError::Invalid(format!("memory at {} is not readable", self.format_address(address)))
        })?;
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        self.gdb.execute_quiet(&format!("-data-write-memory-bytes 0x{address:x} {hex}")).await?;
        let patched = {
            let mut inner = self.inner.locked();
            inner.memory.write(address, bytes);
            inner.reference_cache.clear();
            let symbols = inner.symbols.clone();
            let mut patched = false;
            for (i, (&new, &old)) in bytes.iter().zip(&original).enumerate() {
                if let Some(location) = ModuleAddress::from_address(&symbols, address + i as u64) {
                    // The same byte again changes nothing.
                    if new == old {
                        continue;
                    }
                    Arc::make_mut(&mut inner.database).record_patch(location, old, new);
                    patched = true;
                }
            }
            patched
        };
        // Patches are kept with the program, to be written again in a later process.
        if patched {
            self.write_database();
        }
        self.emit(DebugEvent::MemoryWritten);
        self.emit(DebugEvent::AnnotationsChanged);
        Ok(())
    }

    /// The machine code for `text` placed at `address`, without writing it.
    pub fn encode(&self, address: u64, text: &str) -> Result<Vec<u8>> {
        let arch = self.arch().ok_or_else(|| DebugError::Invalid("no executable loaded".into()))?;
        let symbols = self.symbols();
        let database = self.inner.locked().database.clone();
        assemble(arch, text, address, &|name| resolve_name(&symbols, &database, name))
            .map_err(|e| DebugError::Invalid(e.to_string()))
    }

    /// `encode`, with GNU as run on a blocking thread rather than an async worker.
    async fn encode_blocking(&self, address: u64, text: &str) -> Result<Vec<u8>> {
        let arch = self.arch().ok_or_else(|| DebugError::Invalid("no executable loaded".into()))?;
        let (symbols, database, text) = (self.symbols(), self.inner.locked().database.clone(), text.to_owned());
        tokio::task::spawn_blocking(move || {
            assemble(arch, &text, address, &|name| resolve_name(&symbols, &database, name))
        })
        .await
        .map_err(|e| DebugError::Invalid(e.to_string()))?
        .map_err(|e| DebugError::Invalid(e.to_string()))
    }

    /// Assembles `text` at `address` (x64dbg: Space) and writes it; returns the number of bytes written.
    /// With `fill_nops`, the code is padded with NOPs to the end of the last instruction it overwrites.
    pub async fn assemble_at(&self, address: u64, text: &str, fill_nops: bool) -> Result<usize> {
        let arch = self.arch().ok_or_else(|| DebugError::Invalid("no executable loaded".into()))?;
        let mut bytes = self.encode_blocking(address, text).await?;
        let (mut replaced, mut count) = (0, 0);
        for old in self.disassemble(address, bytes.len()).await {
            if replaced >= bytes.len() {
                break;
            }
            replaced += old.len();
            count += 1;
        }
        // Longer code can end inside a following instruction; pad to the end of that one, or its
        // remaining bytes would be executed as something else.
        if fill_nops && arch != Arch::AArch64 && bytes.len() < replaced {
            bytes.resize(replaced, 0x90);
        }
        self.write_memory(address, &bytes).await?;
        if count > 1 {
            self.log(format!("The new code at {} replaced {count} instructions", self.format_address(address)));
        }
        Ok(bytes.len())
    }

    /// Reads `[start, end)` straight from gdb in large chunks (bypassing the page cache) and returns the
    /// readable blocks, merging adjacent ones so that searches can match across chunk boundaries.
    async fn read_range(&self, start: u64, end: u64) -> Vec<(u64, Vec<u8>)> {
        let mut blocks: Vec<(u64, Vec<u8>)> = Vec::new();
        let mut at = start;
        while at < end {
            let len = (end - at).min(READ_CHUNK);
            for (begin, bytes) in self.read_blocks(at, len).await {
                match blocks.last_mut() {
                    Some((previous, data)) if *previous + data.len() as u64 == begin => data.extend(bytes),
                    _ => blocks.push((begin, bytes)),
                }
            }
            at += len;
        }
        blocks
    }

    /// The readable parts of `[at, at + len)`, in one gdb read.
    async fn read_blocks(&self, at: u64, len: u64) -> Vec<(u64, Vec<u8>)> {
        let Ok(r) = self.gdb.execute_quiet(&format!("-data-read-memory-bytes 0x{at:x} {len}")).await else {
            return Vec::new();
        };
        r.results
            .get("memory")
            .into_iter()
            .flat_map(|m| m.items())
            .filter_map(|block| {
                Some((block.get_str("begin").and_then(parse_hex)?, decode_hex(block.get_str("contents")?)))
            })
            .collect()
    }

    /// Byte pattern search (x64dbg: Ctrl+B) in `range`, or in all readable memory; at most `limit` hits.
    ///
    /// Memory is read a chunk at a time, keeping the end of each chunk for matches that continue
    /// into the next one, also across adjacent mappings. F12 stops a long search; what was found
    /// until then is returned.
    pub async fn search_memory(
        &self,
        pattern: &Pattern,
        range: Option<std::ops::Range<u64>>,
        limit: usize,
    ) -> Result<Vec<u64>> {
        const REPORT_EVERY: Duration = Duration::from_secs(2);
        self.require_paused()?;
        let pauses = self.pauses.load(Ordering::SeqCst);
        if limit == 0 || pattern.is_empty() {
            return Ok(Vec::new());
        }
        // Readable mappings, joined where one ends where the next starts.
        let mut readable: Vec<(u64, u64)> = Vec::new();
        for m in self.memory_map().await.unwrap_or_default() {
            if !(m.perms.is_empty() || m.perms.starts_with('r')) || m.path == "[vvar]" || m.path == "[vvar_vclock]" {
                continue;
            }
            match readable.last_mut() {
                Some((_, end)) if *end == m.start => *end = m.end,
                _ => readable.push((m.start, m.end)),
            }
        }
        let ranges: Vec<(u64, u64)> = match range {
            // Only what is mapped: a range such as 0..FFFFFFFFFFFFFFFF would take forever otherwise.
            Some(range) if !readable.is_empty() => readable
                .iter()
                .map(|&(start, end)| (start.max(range.start), end.min(range.end)))
                .filter(|(start, end)| start < end)
                .collect(),
            // Some remote stubs have no memory map: read the range as given.
            Some(range) => vec![(range.start, range.end)],
            None if readable.is_empty() => {
                return Err(DebugError::Invalid("the target has no memory map; give a range to search".into()));
            }
            None => readable,
        };
        let total: u64 = ranges.iter().map(|(start, end)| end - start).sum();
        let (started, mut reported) = (std::time::Instant::now(), std::time::Instant::now());
        let mut done = 0u64;
        let mut found = Vec::new();
        for (start, end) in ranges {
            // The last bytes read, for a match that starts there and continues in the next block.
            let mut tail: Option<(u64, Vec<u8>)> = None;
            let mut at = start;
            while at < end {
                if self.pauses.load(Ordering::SeqCst) != pauses || self.state() != DebugState::Paused {
                    self.log(format!("Memory search stopped after {} of {} MB", done >> 20, total.div_ceil(1 << 20)));
                    return Ok(found);
                }
                let len = (end - at).min(READ_CHUNK);
                for (base, bytes) in self.read_blocks(at, len).await {
                    let (base, haystack) = match tail.take() {
                        Some((tail_base, mut joined)) if tail_base + joined.len() as u64 == base => {
                            joined.extend_from_slice(&bytes);
                            (tail_base, joined)
                        }
                        _ => (base, bytes),
                    };
                    found.extend(pattern.find_all(&haystack, base, limit - found.len()));
                    if found.len() >= limit {
                        return Ok(found);
                    }
                    let keep = (pattern.len() - 1).min(haystack.len());
                    let from = haystack.len() - keep;
                    tail = Some((base + from as u64, haystack[from..].to_vec()));
                }
                at += len;
                done += len;
                if started.elapsed() > REPORT_EVERY && reported.elapsed() > REPORT_EVERY {
                    reported = std::time::Instant::now();
                    self.log(format!(
                        "Searching memory: {} of {} MB, {} found so far (F12 stops)",
                        done >> 20,
                        total.div_ceil(1 << 20),
                        found.len()
                    ));
                }
            }
        }
        Ok(found)
    }

    /// Calls, jumps and data references in the executable code of `module`, from process memory.
    pub async fn module_references(&self, module: &str) -> Result<Arc<Vec<Reference>>> {
        self.require_paused()?;
        let arch = self.arch().ok_or_else(|| DebugError::Invalid("no executable loaded".into()))?;
        let (path, base, end, sections, got) = {
            let symbols = self.symbols();
            let found =
                symbols.module(module).ok_or_else(|| DebugError::Invalid(format!("unknown module {module}")))?;
            let sections: Vec<(u64, u64)> = found
                .code_sections
                .iter()
                .map(|&(start, stop)| (start.max(found.base), stop.min(found.end)))
                .filter(|(start, stop)| start < stop)
                .collect();
            (found.path.clone(), found.base, found.end, sections, found.got)
        };
        let key = (path.clone(), base);
        let stop = *self.stops.borrow();
        let cached = self.inner.locked().reference_cache.get(&key).map(|c| (c.references.clone(), c.code_hash, c.stop));
        if let Some((references, _, seen)) = &cached
            && *seen == stop
        {
            return Ok(references.clone());
        }
        // Without section headers (a stripped or packed file), the executable mappings.
        let code_ranges: Vec<(u64, u64)> = if sections.is_empty() {
            self.memory_map()
                .await?
                .into_iter()
                .filter(|m| m.path == path && m.perms.contains('x'))
                .map(|m| (m.start, m.end))
                .collect()
        } else {
            sections
        };
        let mut code = Vec::new();
        for (start, stop) in code_ranges {
            code.extend(self.read_range(start, stop).await);
        }
        let code_hash = {
            use std::hash::{Hash, Hasher};
            let mut hasher = std::collections::hash_map::DefaultHasher::new();
            code.hash(&mut hasher);
            hasher.finish()
        };
        let references = match cached {
            Some((references, hash, _)) if hash == code_hash => references,
            _ => {
                let references = tokio::task::spawn_blocking(move || {
                    let disassembler = Disassembler::new(arch).ok()?;
                    Some(
                        code.iter()
                            .flat_map(|(address, bytes)| disassembler.references(bytes, *address, base..end, got))
                            .collect::<Vec<_>>(),
                    )
                })
                .await
                .map_err(|e| DebugError::Invalid(e.to_string()))?
                .ok_or_else(|| DebugError::Invalid("disassembler unavailable".into()))?;
                Arc::new(references)
            }
        };
        self.inner
            .locked()
            .reference_cache
            .insert(key, CachedReferences { references: references.clone(), code_hash, stop });
        Ok(references)
    }

    /// Code in the same module that refers to `address` (x64dbg: X, cross references).
    pub async fn references_to(&self, address: u64) -> Result<Vec<Reference>> {
        let module =
            self.symbols().module_at(address).map(|m| m.name.clone()).ok_or_else(|| {
                DebugError::Invalid(format!("{} is not inside a module", self.format_address(address)))
            })?;
        let references = self.module_references(&module).await?;
        Ok(references.iter().filter(|r| r.to == address).copied().collect())
    }

    /// Instructions in `module` referring to strings (see `referenced_string`).
    pub async fn string_references(&self, module: &str) -> Result<Vec<StringReference>> {
        let references = self.module_references(module).await?;
        let mut strings = Vec::new();
        for reference in references.iter().filter(|r| r.kind == crate::disasm::ReferenceKind::Data) {
            // Indirect branches (`jmp [GOT slot]` in PLT stubs) read code pointers, whose bytes can
            // look like short strings.
            if self
                .instruction_at(reference.from)
                .await
                .is_some_and(|insn| matches!(insn.kind, InsnKind::Call | InsnKind::Jump | InsnKind::ConditionalJump))
            {
                continue;
            }
            let bytes: Vec<u8> = self.read_memory(reference.to, 512).await.into_iter().map_while(|b| b).collect();
            if let Some((text, wide)) = referenced_string(&bytes) {
                strings.push(StringReference { from: reference.from, to: reference.to, text, wide });
            }
        }
        Ok(strings)
    }

    /// Patched bytes of the current process, with their addresses.
    pub fn patches(&self) -> Vec<(u64, Patch)> {
        let inner = self.inner.locked();
        inner.database.patches.iter().filter_map(|p| Some((p.location.resolve(&inner.symbols)?, p.clone()))).collect()
    }

    /// Writes back the original byte of a patch; returns whether there was one at `address`.
    pub async fn restore_patch(&self, address: u64) -> Result<bool> {
        let original = self.patches().into_iter().find(|(a, _)| *a == address).map(|(_, p)| p.original);
        match original {
            Some(byte) => {
                self.write_memory(address, &[byte]).await?;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Writes back the original bytes of every patched byte in `range`, a run at a time; returns how
    /// many bytes were restored. Restoring part of a multi-byte patch would leave broken code.
    pub async fn restore_patches(&self, range: std::ops::Range<u64>) -> Result<usize> {
        let mut originals: Vec<(u64, u8)> =
            self.patches().into_iter().filter(|(a, _)| range.contains(a)).map(|(a, p)| (a, p.original)).collect();
        originals.sort_unstable();
        originals.dedup_by_key(|(a, _)| *a);
        let mut at = 0;
        while at < originals.len() {
            let start = originals[at].0;
            let mut bytes = vec![originals[at].1];
            while at + bytes.len() < originals.len() && originals[at + bytes.len()].0 == start + bytes.len() as u64 {
                bytes.push(originals[at + bytes.len()].1);
            }
            self.write_memory(start, &bytes).await?;
            at += bytes.len();
        }
        Ok(originals.len())
    }

    /// Saves a copy of the executable with this process's patches applied; reports the bytes
    /// written and those the file can't hold.
    pub async fn export_patches(&self, output: &Path) -> Result<ExportReport> {
        let (executable, module, patches) = {
            let inner = self.inner.locked();
            let executable =
                inner.executable.clone().ok_or_else(|| DebugError::Invalid("no executable loaded".into()))?;
            let module = inner
                .symbols
                .modules()
                .iter()
                .find(|m| Path::new(&m.path) == executable)
                .ok_or_else(|| DebugError::Invalid("the executable is not mapped".into()))?;
            if module.deleted {
                return Err(DebugError::Invalid(format!(
                    "{} was replaced on disk after the program started; restart it before saving patches",
                    executable.display()
                )));
            }
            let module = module.name.clone();
            (executable, module, inner.database.patches.clone())
        };
        if patches.is_empty() {
            return Err(DebugError::Invalid("this process has no patches".into()));
        }
        let output = output.to_owned();
        tokio::task::spawn_blocking(move || export_patched_file(&executable, &module, &patches, &output))
            .await
            .map_err(|e| DebugError::Invalid(e.to_string()))?
            .map_err(|e| DebugError::Invalid(e.to_string()))
    }

    /// Keeps the databases of programs opened from now on in `dir` instead of
    /// `$XDG_DATA_HOME/cutegdb/db`.
    pub fn set_database_dir(&self, dir: PathBuf) {
        self.inner.locked().database_dir = Some(dir);
    }

    /// Patched bytes from an earlier process or session that this process doesn't have.
    pub fn saved_patch_count(&self) -> usize {
        self.inner.locked().saved_patches.len()
    }

    /// Writes the saved patches into this process where its bytes are still the originals.
    /// Returns how many bytes now hold their patch, and why the others don't.
    pub async fn reapply_patches(&self) -> Result<(usize, Vec<String>)> {
        self.require_paused()?;
        let (saved, symbols) = {
            let inner = self.inner.locked();
            (inner.saved_patches.clone(), inner.symbols.clone())
        };
        let mut remaining = Vec::new();
        let mut problems = Vec::new();
        let mut writes: Vec<(u64, u8)> = Vec::new();
        let mut present = 0;
        for patch in saved {
            let place = format!("{}+{:X}", patch.location.module, patch.location.rva);
            let Some(address) = patch.location.resolve(&symbols) else {
                problems.push(format!("{place}: {} is not loaded", patch.location.module));
                remaining.push(patch);
                continue;
            };
            match self.read_memory(address, 1).await.first().copied().flatten() {
                Some(byte) if byte == patch.original => writes.push((address, patch.patched)),
                Some(byte) if byte == patch.patched => {
                    Arc::make_mut(&mut self.inner.locked().database).record_patch(
                        patch.location,
                        patch.original,
                        patch.patched,
                    );
                    present += 1;
                }
                Some(byte) => {
                    problems.push(format!("{place} holds {byte:02X}, not the original {:02X}", patch.original));
                    remaining.push(patch);
                }
                None => {
                    problems.push(format!("{place} can't be read"));
                    remaining.push(patch);
                }
            }
        }
        writes.sort_unstable();
        let mut at = 0;
        while at < writes.len() {
            let start = writes[at].0;
            let mut bytes = vec![writes[at].1];
            while at + bytes.len() < writes.len() && writes[at + bytes.len()].0 == start + bytes.len() as u64 {
                bytes.push(writes[at + bytes.len()].1);
            }
            self.write_memory(start, &bytes).await?;
            at += bytes.len();
        }
        self.inner.locked().saved_patches = remaining;
        self.save_database();
        Ok((writes.len() + present, problems))
    }

    pub fn comment_at(&self, address: u64) -> Option<String> {
        self.annotation(address, |db, location| db.comment(location).map(str::to_owned))
    }

    /// User label defined exactly at `address`.
    pub fn label_at(&self, address: u64) -> Option<String> {
        self.annotation(address, |db, location| db.label(location).map(str::to_owned))
    }

    pub fn is_bookmarked(&self, address: u64) -> bool {
        self.annotation(address, |db, location| db.is_bookmarked(location).then_some(())).is_some()
    }

    /// An empty comment removes it.
    pub fn set_comment(&self, address: u64, text: &str) -> Result<()> {
        self.update_database(address, |db, location| {
            db.set_comment(location, text);
            Ok(())
        })
    }

    /// An empty name removes the label. Names are unique and contain no whitespace.
    pub fn set_label(&self, address: u64, name: &str) -> Result<()> {
        let name = name.trim();
        if name.contains(char::is_whitespace) {
            return Err(DebugError::Invalid(format!("invalid label name: {name}")));
        }
        if !name.is_empty() && self.find_label(name).is_some_and(|existing| existing != address) {
            return Err(DebugError::Invalid(format!("label {name} already exists")));
        }
        self.update_database(address, |db, location| {
            db.set_label(location, name);
            Ok(())
        })
    }

    /// Returns whether `address` is bookmarked afterwards.
    pub fn toggle_bookmark(&self, address: u64) -> Result<bool> {
        self.update_database(address, |db, location| Ok(db.toggle_bookmark(location)))
    }

    pub fn find_label(&self, name: &str) -> Option<u64> {
        let inner = self.inner.locked();
        inner.database.find_label(name)?.resolve(&inner.symbols)
    }

    /// All annotations; locations resolve against `symbols()`.
    pub fn database(&self) -> Arc<Database> {
        self.inner.locked().database.clone()
    }

    fn format_address(&self, address: u64) -> String {
        self.arch().unwrap_or(Arch::X86_64).format_address(address)
    }

    fn annotation<T>(&self, address: u64, get: impl FnOnce(&Database, &ModuleAddress) -> Option<T>) -> Option<T> {
        let inner = self.inner.locked();
        let location = ModuleAddress::from_address(&inner.symbols, address)?;
        get(&inner.database, &location)
    }

    fn update_database<T>(
        &self,
        address: u64,
        change: impl FnOnce(&mut Database, ModuleAddress) -> Result<T>,
    ) -> Result<T> {
        let result = {
            let mut inner = self.inner.locked();
            let location = ModuleAddress::from_address(&inner.symbols, address).ok_or_else(|| {
                let shown = inner.arch.unwrap_or(Arch::X86_64).format_address(address);
                DebugError::Invalid(format!("{shown} is not inside a module"))
            })?;
            change(Arc::make_mut(&mut inner.database), location)?
        };
        self.save_database();
        Ok(result)
    }

    fn save_database(&self) {
        self.write_database();
        self.emit(DebugEvent::AnnotationsChanged);
    }

    /// Hands the database to the saver: annotations, the patches whether or not this process has
    /// them, and the breakpoints.
    fn write_database(&self) {
        let breakpoints = self.breakpoints_to_save();
        let (mut database, path) = {
            let mut inner = self.inner.locked();
            inner.written_breakpoints = breakpoints.clone();
            let mut database = Database::clone(&inner.database);
            for patch in &inner.saved_patches {
                if !database.patches.iter().any(|p| p.location == patch.location) {
                    database.patches.push(patch.clone());
                }
            }
            (database, inner.database_path.clone())
        };
        database.patches.sort_by(|a, b| a.location.cmp(&b.location));
        database.breakpoints = breakpoints;
        if let Some(path) = path {
            self.saver.save(path, database);
        }
    }

    /// Code breakpoints by module and offset, with those from the database still waiting for
    /// their module.
    fn breakpoints_to_save(&self) -> Vec<SavedBreakpoint> {
        let list = self.breakpoint_list();
        let inner = self.inner.locked();
        let mut saved: Vec<SavedBreakpoint> = list
            .iter()
            .filter(|b| b.is_code() && !b.temporary)
            .filter_map(|b| {
                Some(SavedBreakpoint {
                    location: ModuleAddress::from_address(&inner.symbols, b.address?)?,
                    hardware: b.kind == BreakpointKind::Hardware,
                    enabled: b.enabled,
                    condition: b.condition.clone().unwrap_or_default(),
                    condition_text: b.condition_text.clone().unwrap_or_default(),
                })
            })
            .collect();
        for pending in &inner.pending_breakpoints {
            if !saved.iter().any(|s| s.location == pending.location) {
                saved.push(pending.clone());
            }
        }
        saved.sort_by(|a, b| a.location.cmp(&b.location));
        saved
    }

    /// Saves the breakpoints if they differ from what the database has.
    fn save_breakpoints_if_changed(&self) {
        if self.inner.locked().database_path.is_none() {
            return;
        }
        let breakpoints = self.breakpoints_to_save();
        if breakpoints != self.inner.locked().written_breakpoints {
            self.write_database();
        }
    }

    /// Sets the breakpoints from the database whose module is loaded now.
    async fn restore_saved_breakpoints(&self) {
        let (pending, symbols) = {
            let inner = self.inner.locked();
            (inner.pending_breakpoints.clone(), inner.symbols.clone())
        };
        let mut restored = 0;
        for saved in pending {
            let Some(address) = saved.location.resolve(&symbols) else { continue };
            self.inner.locked().pending_breakpoints.retain(|p| p.location != saved.location);
            if self.breakpoint_at(address).is_some() {
                continue;
            }
            let number = match self.set_breakpoint(address, saved.hardware).await {
                Ok(number) => number,
                Err(e) => {
                    self.log(format!("The saved breakpoint at {} could not be set: {e}", self.format_address(address)));
                    continue;
                }
            };
            if !saved.condition.is_empty() {
                let text = if saved.condition_text.is_empty() { &saved.condition } else { &saved.condition_text };
                let _ = self.set_translated_condition(number, &saved.condition, text).await;
            }
            if !saved.enabled {
                let _ = self.set_breakpoint_enabled(number, false).await;
            }
            restored += 1;
        }
        if restored > 0 {
            self.log(format!("{restored} breakpoint(s) saved with the program were set again"));
        }
    }

    /// Writes what is waiting to be saved; for the window closing.
    pub fn flush_saves(&self) {
        self.saver.flush(Duration::from_secs(3));
    }

    pub async fn disassemble(&self, address: u64, count: usize) -> Vec<Instruction> {
        let Some(arch) = self.arch() else { return Vec::new() };
        let bytes = self.read_memory(address, count * arch.max_instruction_len()).await;
        let readable: Vec<u8> = bytes.iter().map_while(|b| *b).collect();
        Disassembler::new(arch).map(|d| d.disassemble(&readable, address, count)).unwrap_or_default()
    }

    pub async fn instruction_at(&self, address: u64) -> Option<Instruction> {
        self.disassemble(address, 1).await.into_iter().next()
    }

    /// Evaluates a gdb expression to a number (addresses, registers, symbols, arithmetic). The
    /// expression is C whatever language the debuggee is written in.
    pub async fn evaluate(&self, expression: &str) -> Result<u64> {
        let value = self.evaluate_text(expression).await?;
        parse_number(&value).ok_or_else(|| DebugError::Invalid(format!("not a number: {value}")))
    }

    /// Evaluates an assignment such as `$rax = 5` in the paused debuggee and shows its effect.
    pub async fn assign(&self, expression: &str) -> Result<()> {
        // gdb reports the new value in a form that need not be a number (`[ ZF PF ]`).
        self.evaluate_text(expression).await?;
        self.refresh().await
    }

    async fn evaluate_text(&self, expression: &str) -> Result<String> {
        let r =
            self.gdb.execute_quiet(&format!("-data-evaluate-expression --language c {}", quote(expression))).await?;
        Ok(r.results.get_str("value").unwrap_or_default().to_owned())
    }

    /// Runs a command typed by the user: `-mi-command` through MI, anything else as a gdb CLI command.
    pub async fn execute_user_command(&self, command: &str) -> Result<Option<String>> {
        if ends_gdb(command) {
            return Err(DebugError::Invalid("gdb would exit; to quit cutegdb, close its window".into()));
        }
        if command.starts_with('-') {
            let r = self.gdb.execute(command).await?;
            Ok((!r.results.is_empty()).then(|| format!("^done,{}", r.results)))
        } else {
            let stops = *self.stops.borrow();
            self.gdb.console(command).await?;
            // The command itself succeeded; its effect may have ended or resumed the debuggee.
            let _ = self.refresh_if_changed(stops).await;
            Ok(None)
        }
    }

    /// Injects the `cutegdb` Python plugin namespace once per gdb lifetime.
    async fn ensure_plugins(&self) -> Result<()> {
        if self.inner.locked().plugins_ready {
            return Ok(());
        }
        self.gdb.execute_quiet(crate::plugins::bootstrap_command()).await?;
        self.inner.locked().plugins_ready = true;
        Ok(())
    }

    /// Installs exactly the listed anti-anti-debug / anti-anti-VM plugins for the current process,
    /// removing any others. Call it again after each process starts, since a plugin's breakpoints
    /// are bound to the inferior's addresses.
    pub async fn set_active_plugins(&self, ids: &[String]) -> Result<()> {
        // The IDA Pro sync plugin runs in the front-end, not in gdb's Python.
        self.set_ida_sync(ids.iter().any(|id| id == "ida_sync"));
        let gdb_ids: Vec<String> = ids.iter().filter(|id| id.as_str() != "ida_sync").cloned().collect();
        self.ensure_plugins().await?;
        let output = self.gdb.console_quiet(&crate::plugins::activate_command(&gdb_ids)).await?;
        let active = crate::plugins::parse_active(&output);
        self.inner.locked().plugins_active = !active.is_empty();
        if active.is_empty() {
            self.log("Countermeasures: none active");
        } else {
            let names: Vec<&str> =
                active.iter().map(|id| crate::plugins::info(id).map_or(id.as_str(), |p| p.name)).collect();
            self.log(format!("Countermeasures active: {}", names.join(", ")));
        }
        Ok(())
    }

    /// Whether gdb still holds plugins installed by `set_active_plugins`; they outlive the process.
    pub fn has_active_plugins(&self) -> bool {
        self.inner.locked().plugins_active
    }

    /// How many checks each active plugin has neutralized so far, for the status view.
    pub async fn plugin_stats(&self) -> Result<Vec<(String, u64)>> {
        let mut stats = if self.inner.locked().plugins_ready {
            let output = self.gdb.console_quiet(crate::plugins::STATS_COMMAND).await?;
            crate::plugins::parse_stats(&output)
        } else {
            Vec::new()
        };
        if self.ida_sync.is_enabled() {
            stats.push(("ida_sync".to_owned(), self.ida_sync.count()));
        }
        Ok(stats)
    }

    fn require_paused(&self) -> Result<()> {
        match self.state() {
            DebugState::Paused => Ok(()),
            _ => Err(DebugError::Invalid("the debuggee is not paused".into())),
        }
    }

    /// Sends a resuming command. The state becomes Running before the command is sent, so no
    /// caller can act on a stale Paused state while gdb is already running the debuggee.
    async fn resume(&self, command: &str) -> Result<()> {
        // Paused → Running in one step, so two actions can't both resume the same stop.
        let (generation, quiet) = {
            let mut inner = self.inner.locked();
            if inner.state != DebugState::Paused || inner.closing {
                return Err(DebugError::Invalid("the debuggee is not paused".into()));
            }
            inner.state = DebugState::Running;
            inner.resume_generation += 1;
            // An F12 that landed while the last stop was being processed belongs to that run; left
            // set, it would make the next signal read "Program paused!".
            inner.pause_requested = false;
            (inner.resume_generation, inner.quiet)
        };
        if !quiet {
            self.emit(DebugEvent::State(DebugState::Running));
        }
        if let Err(e) = self.gdb.execute_quiet(command).await {
            // gdb rejected the command without resuming. Revert only what this resume set: the
            // process may have ended, or another action resumed it, in the meantime.
            let (reverted, quiet) = {
                let mut inner = self.inner.locked();
                let revert = inner.state == DebugState::Running && inner.resume_generation == generation;
                if revert {
                    inner.state = DebugState::Paused;
                }
                (revert, inner.quiet)
            };
            if reverted && !quiet {
                self.emit(DebugEvent::State(DebugState::Paused));
            }
            self.defer_uninsertable().await;
            return Err(e.into());
        }
        Ok(())
    }

    /// For F7, F8, F9 and F4: refused while a trace or other step loop runs, since its steps
    /// would race with this one. The guard is held until the resume has been sent.
    fn single_action(&self) -> Result<tokio::sync::MutexGuard<'_, ()>> {
        self.step_loop.try_lock().map_err(|_| {
            DebugError::Invalid(if self.inner.locked().quiet {
                "a trace or step loop is running; pause it (F12) first".into()
            } else {
                "the debuggee is not paused".into()
            })
        })
    }

    fn emit(&self, event: DebugEvent) {
        if matches!(event, DebugEvent::BreakpointsChanged) {
            self.save_breakpoints_if_changed();
        }
        // Mirror every user-visible pause to IDA. This is the single choke point
        // for the coalesced final-PC pause, so step loops sync once, not per step.
        if let DebugEvent::Paused(snapshot) = &event
            && self.ida_sync.is_enabled()
        {
            let symbols = self.symbols();
            if let Some(module) = symbols.module_at(snapshot.pc) {
                self.ida_sync.on_pause(&module.path, module.base, snapshot.pc);
            }
        }
        let _ = self.events.send(event);
    }

    /// Enables or disables the IDA Pro sync (the front-end "IDA Pro sync" plugin).
    pub fn set_ida_sync(&self, enabled: bool) {
        if self.ida_sync.set_enabled(enabled) {
            if enabled {
                self.log(format!("IDA Pro sync: connecting to {}…", self.ida_sync.endpoint()));
            } else {
                self.log("IDA Pro sync: disconnected");
            }
        }
    }

    /// Carries out a request that came from IDA over the sync connection.
    async fn handle_ida_request(&self, request: IdaRequest) {
        let result = match &request {
            IdaRequest::StepInto => self.step_into().await,
            IdaRequest::StepOver => self.step_over().await,
            // Only a paused process continues; `run` would also start a new one.
            IdaRequest::Continue => match self.require_paused() {
                Ok(()) => self.run().await,
                Err(e) => Err(e),
            },
            IdaRequest::Run => match self.state() {
                DebugState::Loaded | DebugState::Terminated => self.start().await,
                _ => Err(DebugError::Invalid("the program is already running".into())),
            },
            IdaRequest::Breakpoint { address, hardware, temporary } => {
                self.insert_breakpoint(*address, *hardware, *temporary).await.map(drop)
            }
            IdaRequest::SyncOff => {
                self.set_ida_sync(false);
                Ok(())
            }
            IdaRequest::Ignored(_) => {
                self.log(format!("IDA Pro sync: ignored {request}, which cutegdb does not carry out"));
                Ok(())
            }
        };
        if let Err(e) = result {
            self.log(format!("IDA Pro sync: could not {request}: {e}"));
        }
    }

    /// Marks a breakpoint address in IDA, if sync is on and the address is in a module.
    fn mark_breakpoint_in_ida(&self, address: u64) {
        if !self.ida_sync.is_enabled() {
            return;
        }
        let symbols = self.symbols();
        if let Some(module) = symbols.module_at(address) {
            self.ida_sync.on_breakpoint(module.base, address);
        }
    }

    fn log(&self, text: impl Into<String>) {
        self.emit(DebugEvent::Log(text.into()));
    }

    fn set_state(&self, state: DebugState) {
        let (changed, quiet) = {
            let mut inner = self.inner.locked();
            (std::mem::replace(&mut inner.state, state) != state, inner.quiet)
        };
        if changed && !quiet {
            self.emit(DebugEvent::State(state));
        }
    }

    /// Starts a step loop; it must hold the returned guard until after `end_quiet`.
    /// `pauses` is the F12 count read when the loop was asked for.
    async fn begin_quiet(&self, pauses: u64) -> Result<tokio::sync::MutexGuard<'_, ()>> {
        self.require_paused()?;
        let guard = self.step_loop.lock().await;
        // Another loop or the end of the process may have come first.
        self.require_paused()?;
        let mut inner = self.inner.locked();
        inner.loop_pauses = pauses;
        inner.quiet = true;
        drop(inner);
        self.emit(DebugEvent::State(DebugState::Running));
        Ok(guard)
    }

    /// Whether the running step loop has to end.
    fn cancelled(&self) -> bool {
        let inner = self.inner.locked();
        self.pauses.load(Ordering::SeqCst) != inner.loop_pauses || inner.closing
    }

    /// Ends a step loop and reports its final stop as a single pause.
    fn end_quiet(&self) {
        let (state, snapshot) = {
            let mut inner = self.inner.locked();
            if inner.closing {
                // `end_process` is waiting for this loop and reports the end itself.
                return;
            }
            inner.quiet = false;
            if let Some(snap) = inner.snapshot.clone() {
                inner.last_values = snap.registers.iter().map(|r| (r.name.clone(), r.value.clone())).collect();
                inner.last_values_thread = snap.thread_id;
            }
            (inner.state, inner.snapshot.clone())
        };
        self.emit(DebugEvent::State(state));
        if state == DebugState::Paused
            && let Some(snap) = snapshot
        {
            if let Some(message) = self.stop_message(&snap) {
                self.log(message);
            }
            self.emit(DebugEvent::Paused(snap));
        }
    }

    /// Sends a resuming command and waits until the resulting stop has been processed.
    async fn step_and_wait(&self, command: &str) -> Result<Option<Arc<Snapshot>>> {
        let mut stops = self.stops.subscribe();
        self.inner.locked().resume_error = None;
        match self.resume(command).await {
            // The process is being ended under the loop, which just stops.
            Err(_) if self.inner.locked().closing => return Ok(None),
            result => result?,
        }
        if stops.changed().await.is_err() {
            return Ok(None);
        }
        let resume_error = self.inner.locked().resume_error.take();
        if let Some(message) = resume_error {
            return Err(DebugError::Mi(MiError::Gdb(message)));
        }
        if self.state() != DebugState::Paused {
            return Ok(None);
        }
        Ok(self.snapshot())
    }

    /// A resume gdb had acknowledged with `^running` failed before the debuggee ran.
    fn on_resume_failed(&self, message: &str) {
        let (changed, quiet) = {
            let mut inner = self.inner.locked();
            // Any other late error, with nothing resuming, leaves the state alone.
            if inner.state != DebugState::Running {
                drop(inner);
                self.log(message.to_owned());
                return;
            }
            inner.resume_error = Some(message.to_owned());
            inner.pause_requested = false;
            inner.state = DebugState::Paused;
            (true, inner.quiet)
        };
        // Same ordering as a stop: state, then the counter, then events.
        self.stops.send_modify(|n| *n += 1);
        if changed && !quiet {
            self.emit(DebugEvent::State(DebugState::Paused));
        }
        self.log(message.to_owned());
    }

    async fn kill(&self) -> Result<()> {
        self.end_process("kill").await
    }

    /// Stops the debuggee and any step loop, then ends debugging it with gdb's `kill` or `detach`.
    async fn end_process(&self, command: &str) -> Result<()> {
        const PATIENCE: Duration = Duration::from_secs(5);
        const STEP_TIME: Duration = Duration::from_millis(250);
        let before = {
            let mut inner = self.inner.locked();
            inner.closing = true;
            inner.quiet = true;
            inner.pause_requested = inner.state == DebugState::Running;
            inner.state
        };
        // A step loop gives up after its current step. Killing the process under it would make the
        // next step fail and leave the session paused in a process that no longer exists. Held to
        // the end so that no other loop starts.
        let mut stops = self.stops.subscribe();
        let mut step_loop = tokio::time::timeout(STEP_TIME, self.step_loop.lock()).await;
        let result = async {
            // Only interrupt a process that keeps running: one that is already stopped would get
            // the signal when it is detached, and die from it.
            if self.state() == DebugState::Running {
                let _ = self.gdb.execute_quiet("-exec-interrupt").await;
            }
            // A loop between two steps sees `closing` (its next resume is refused) and ends; one in
            // a step ends once the interrupt stops it. Never end the process under it.
            if step_loop.is_err() {
                step_loop = tokio::time::timeout(PATIENCE, self.step_loop.lock()).await;
            }
            if self.state() == DebugState::Running {
                let _ = tokio::time::timeout(PATIENCE, stops.wait_for(|_| self.state() != DebugState::Running)).await;
            }
            if matches!(self.state(), DebugState::Running | DebugState::Paused)
                && let Err(e) = self.gdb.console_quiet(command).await
                // Fine if the process has ended in the meantime.
                && self.process_id().await.ok().flatten().is_some()
            {
                return Err(e.into());
            }
            self.inner.locked().clear_process();
            Ok(())
        }
        .await;
        let state = {
            let mut inner = self.inner.locked();
            inner.closing = false;
            inner.quiet = false;
            if result.is_ok() {
                inner.state = DebugState::Terminated;
            }
            inner.state
        };
        drop(step_loop);
        // Changes were not reported while `quiet` was set.
        if state != before || result.is_err() {
            self.emit(DebugEvent::State(state));
        }
        result
    }

    /// Returns whether the process may have ended without a stop, which `end_without_stop` checks.
    fn on_notify(&self, class: &str, results: &Tuple) -> bool {
        match class {
            "thread-group-started" => {
                let mut inner = self.inner.locked();
                inner.thread_groups.extend(results.get_str("id").map(str::to_owned));
                inner.pid = results.get_str("pid").and_then(|p| p.parse().ok()).or(inner.pid);
                return false;
            }
            // While paused, the process ended or was detached without a stop: a gdb command
            // (`kill`, `detach`) did it. While running, a process that dies reports a stop right
            // after this; `end_without_stop` waits for it.
            "thread-group-exited" => {
                let (gone, maybe) = {
                    let mut inner = self.inner.locked();
                    inner.thread_groups.remove(results.get_str("id").unwrap_or_default());
                    let last = !inner.closing && inner.thread_groups.is_empty();
                    let gone = last && inner.state == DebugState::Paused;
                    if gone {
                        inner.clear_process();
                    }
                    (gone, last && inner.state == DebugState::Running && results.get_str("exit-code").is_none())
                };
                if gone {
                    self.set_state(DebugState::Terminated);
                }
                return maybe;
            }
            // A gdb command or a plugin wrote to the debuggee.
            "memory-changed" => {
                let show = {
                    let mut inner = self.inner.locked();
                    inner.memory.clear();
                    inner.reference_cache.clear();
                    inner.state == DebugState::Paused && !inner.quiet
                };
                if show {
                    self.emit(DebugEvent::MemoryWritten);
                }
                return false;
            }
            _ => {}
        }
        let breakpoints_changed = {
            let mut inner = self.inner.locked();
            match class {
                "library-loaded" | "library-unloaded" | "thread-group-started" => {
                    inner.symbols_dirty = true;
                    false
                }
                // Also sent for hit-count updates while the debuggee runs.
                "breakpoint-created" | "breakpoint-modified" => match results.get("bkpt").and_then(parse_breakpoint) {
                    Some(bp) => {
                        // `arm.py` enabled a held-back breakpoint because its library was loaded.
                        if bp.enabled {
                            inner.deferred.remove(&bp.number);
                        }
                        inner.breakpoints.insert(bp.number, bp);
                        true
                    }
                    None => false,
                },
                "breakpoint-deleted" => results
                    .get_str("id")
                    .and_then(|id| id.parse::<u32>().ok())
                    .is_some_and(|id| inner.breakpoints.remove(&id).is_some()),
                _ => false,
            }
        };
        if breakpoints_changed {
            self.emit(DebugEvent::BreakpointsChanged);
        }
        false
    }

    /// The last process ended while running. One that died reports its stop at once; without a
    /// stop, a gdb command such as `kill` ended it, and the session must not stay Running.
    async fn end_without_stop(&self) {
        let stops = *self.stops.borrow();
        tokio::time::sleep(Duration::from_millis(300)).await;
        let gone = {
            let mut inner = self.inner.locked();
            let gone = *self.stops.borrow() == stops
                && inner.state == DebugState::Running
                && !inner.closing
                && inner.thread_groups.is_empty();
            if gone {
                inner.clear_process();
            }
            gone
        };
        if gone {
            self.set_state(DebugState::Terminated);
            self.stops.send_modify(|n| *n += 1);
            self.log("The process has ended");
        }
    }

    async fn on_stopped(&self, results: &Tuple) {
        // The program's output before it stopped is shown before the stop.
        if let Some(drained) = self.tty.drain() {
            let _ = tokio::time::timeout(Duration::from_millis(500), drained).await;
        }
        let reason = results.get_str("reason").unwrap_or_default();
        if reason.starts_with("exited") {
            let code = results.get_str("exit-code").and_then(|c| u64::from_str_radix(c, 8).ok()).unwrap_or(0);
            let (changed, quiet) = {
                let mut inner = self.inner.locked();
                inner.clear_process();
                (std::mem::replace(&mut inner.state, DebugState::Terminated) != DebugState::Terminated, inner.quiet)
            };
            // State first, then the stop counter, then events: waiters woken by the counter and
            // consumers of the events must both see the final state.
            self.stops.send_modify(|n| *n += 1);
            self.log(match results.get_str("signal-name") {
                Some(signal) => format!("Process terminated by signal {signal}"),
                None => format!("Process stopped with exit code 0x{code:X} ({code})"),
            });
            if changed && !quiet {
                self.emit(DebugEvent::State(DebugState::Terminated));
            }
            return;
        }

        let frame = results.get("frame");
        let bkptno = results.get_str("bkptno").and_then(|n| n.parse::<u32>().ok());
        let (arch, stop, refresh_symbols) = {
            let mut inner = self.inner.locked();
            let reported = frame.and_then(|f| f.get_str("arch"));
            let arch = match reported {
                Some(name) => Arch::from_gdb(name),
                None => inner.arch,
            };
            if inner.arch != arch {
                inner.register_names.clear();
            }
            let unsupported = match (arch, reported) {
                (None, Some(name)) if inner.unsupported_arch.as_deref() != Some(name) => {
                    inner.unsupported_arch = Some(name.to_owned());
                    Some(name.to_owned())
                }
                _ => None,
            };
            if let Some(name) = unsupported {
                self.log(format!(
                    "cutegdb cannot disassemble {name} code, so the CPU view stays empty. gdb's own commands still \
                     work in the command bar."
                ));
            }
            inner.arch = arch;
            let arch = arch.unwrap_or(Arch::X86_64);
            inner.memory.clear();
            let pause_requested = std::mem::take(&mut inner.pause_requested);
            let stop = if std::mem::take(&mut inner.expect_system_breakpoint) {
                StopReason::SystemBreakpoint
            } else if std::mem::take(&mut inner.expect_attach) {
                StopReason::Attach
            } else if std::mem::take(&mut inner.expect_connect) {
                StopReason::Connected
            } else if bkptno.is_some() && bkptno == inner.entry_breakpoint {
                inner.entry_breakpoint = None;
                StopReason::EntryBreakpoint
            } else if pause_requested && reason == "signal-received" {
                StopReason::Pause
            } else {
                match reason {
                    "breakpoint-hit" => StopReason::Breakpoint(bkptno.unwrap_or(0)),
                    "watchpoint-trigger" | "read-watchpoint-trigger" | "access-watchpoint-trigger" => {
                        let watch = ["wpt", "hw-rwpt", "hw-awpt"].iter().find_map(|key| results.get(key));
                        let value = results.get("value");
                        StopReason::Watchpoint {
                            number: watch.and_then(|w| w.get_str("number")).and_then(|n| n.parse().ok()).unwrap_or(0),
                            old: value.and_then(|v| v.get_str("old")).map(str::to_owned),
                            new: value.and_then(|v| v.get_str("new").or_else(|| v.get_str("value"))).map(str::to_owned),
                        }
                    }
                    "end-stepping-range" | "function-finished" | "location-reached" => StopReason::Step,
                    "signal-received" => StopReason::Signal(results.get_str("signal-name").unwrap_or("?").to_owned()),
                    other => StopReason::Other(other.to_owned()),
                }
            };
            let refresh = std::mem::take(&mut inner.symbols_dirty)
                || matches!(
                    stop,
                    StopReason::SystemBreakpoint
                        | StopReason::EntryBreakpoint
                        | StopReason::Attach
                        | StopReason::Connected
                );
            (arch, stop, refresh)
        };

        if refresh_symbols {
            self.refresh_symbols().await;
            self.enable_mapped_breakpoints(stop == StopReason::EntryBreakpoint).await;
            self.restore_saved_breakpoints().await;
        }
        let thread_id = results.get_str("thread-id").and_then(|t| t.parse().ok());
        let registers = self.fetch_registers(thread_id).await.unwrap_or_default();
        let register = |name: &str| registers.iter().find(|r| r.name == name).and_then(|r| r.value.as_u64());
        let pc = register(arch.pc_register())
            .or_else(|| frame.and_then(|f| f.get_str("addr")).and_then(parse_hex))
            .unwrap_or(0);
        let sp = register(arch.sp_register()).unwrap_or(0);
        let snapshot = Arc::new(Snapshot {
            arch,
            pc,
            sp,
            thread_id: results.get_str("thread-id").and_then(|t| t.parse().ok()),
            reason: stop.clone(),
            registers,
        });
        if matches!(stop, StopReason::SystemBreakpoint | StopReason::Connected) {
            self.set_entry_breakpoint(pc).await;
        }
        if let StopReason::Watchpoint { number, .. } = &stop
            && self.inner.locked().one_shot.contains(number)
            && self.delete_breakpoint(*number).await.is_ok()
        {
            self.log(format!("Memory breakpoint {number} was hit and removed; set it with restore 1 to keep it."));
        }

        let (changed, quiet) = {
            let mut inner = self.inner.locked();
            inner.snapshot = Some(snapshot.clone());
            (std::mem::replace(&mut inner.state, DebugState::Paused) != DebugState::Paused, inner.quiet)
        };
        // State first, then the stop counter, then events (see the exit case above).
        self.stops.send_modify(|n| *n += 1);
        if !quiet {
            if changed {
                self.emit(DebugEvent::State(DebugState::Paused));
            }
            if let Some(message) = self.stop_message(&snapshot) {
                self.log(message);
            }
            self.emit(DebugEvent::Paused(snapshot));
        }
    }

    fn stop_message(&self, snap: &Snapshot) -> Option<String> {
        let symbols = self.symbols();
        let address = snap.arch.format_address(snap.pc);
        // "<hello.add> (0000555555555149)", or the address alone.
        let place = match symbols.label(snap.pc) {
            Some(label) => format!("<{label}> ({address})"),
            None => address.clone(),
        };
        // INT3 is x86's breakpoint instruction.
        let software = if snap.arch == Arch::AArch64 { "Breakpoint" } else { "INT3 breakpoint" };
        Some(match &snap.reason {
            StopReason::SystemBreakpoint => "System breakpoint reached!".to_owned(),
            StopReason::EntryBreakpoint => {
                let module = symbols.module_at(snap.pc).map(|m| m.name.as_str()).unwrap_or("?");
                format!("{software} \"entry breakpoint\" at <{module}.EntryPoint> ({address})!")
            }
            StopReason::Breakpoint(number) => {
                let (hardware, internal) = {
                    let inner = self.inner.locked();
                    let hardware = inner.breakpoints.get(number).is_some_and(|b| b.kind == BreakpointKind::Hardware);
                    (hardware, inner.internal.contains(number))
                };
                if internal {
                    // Run to selection (F4) and the like, through a breakpoint of cutegdb's own.
                    format!("Reached {place}")
                } else if hardware {
                    format!("Hardware breakpoint (execute) at {place}!")
                } else {
                    format!("{software} at {place}!")
                }
            }
            StopReason::Watchpoint { number, old, new } => {
                let change = match (old, new) {
                    (Some(old), Some(new)) => format!(": {old} -> {new}"),
                    (None, Some(value)) => format!(": {value}"),
                    _ => String::new(),
                };
                format!("Hardware watchpoint {number} triggered at {place}{change}")
            }
            StopReason::Attach => "Attach breakpoint reached!".to_owned(),
            StopReason::Connected => format!("Connected to the remote target, stopped at {place}"),
            StopReason::Pause => "Program paused!".to_owned(),
            StopReason::Signal(name) => format!("Signal {name} at {place}"),
            // gdb gives no reason when a finish or return ends (Ctrl+F9, Alt+F9).
            StopReason::Other(reason) if reason.is_empty() => format!("Paused at {place}"),
            StopReason::Other(reason) => format!("Stopped ({reason}) at {place}"),
            StopReason::Step => return None,
        })
    }

    async fn refresh_symbols(&self) {
        let previous = self.symbols();
        let remote = self.inner.locked().remote;
        let table = match self.gdb.console_quiet("info proc mappings").await {
            Ok(text) => {
                let mappings = parse_proc_mappings(&text);
                // /proc/<pid>/map_files is this machine's; a remote pid means another process.
                let pid = if remote { None } else { parse_mappings_process(&text) };
                let reused = previous.clone();
                if mappings.is_empty() {
                    None
                } else {
                    tokio::task::spawn_blocking(move || SymbolTable::from_mappings(&mappings, &reused, pid)).await.ok()
                }
            }
            // Remote targets without /proc access keep the executable's static symbols.
            Err(_) => None,
        };
        let table = match table {
            Some(table) => Some(self.check_new_modules(table, &previous, remote).await),
            None => self.relocated_executable_symbols().await,
        };
        if let Some(table) = table {
            self.inner.locked().symbols = Arc::new(table);
            self.emit(DebugEvent::SymbolsChanged);
        }
    }

    /// Fills in what the files on this machine cannot say about modules new in `table`: the vdso's
    /// symbols come from memory, and on a remote target a local file whose build id differs from
    /// the one in the target's memory is a different file, so its symbols are not used.
    async fn check_new_modules(&self, mut table: SymbolTable, previous: &SymbolTable, remote: bool) -> SymbolTable {
        const MAX_VDSO: u64 = 1 << 20;
        let new: Vec<Arc<Module>> =
            table.modules().iter().filter(|m| !previous.modules().iter().any(|p| Arc::ptr_eq(p, m))).cloned().collect();
        for module in new {
            if module.path == "[vdso]" {
                let size = module.end.saturating_sub(module.base);
                if module.symbols().is_empty() && size <= MAX_VDSO {
                    let image: Option<Vec<u8>> =
                        self.read_memory(module.base, size as usize).await.into_iter().collect();
                    if let Some(image) = image {
                        table.replace(Module::from_image(&module.path, &image, module.base, module.end));
                    }
                }
                continue;
            }
            if !remote && !module.deleted {
                continue;
            }
            let header: Option<Vec<u8>> = self.read_memory(module.base, PAGE_SIZE).await.into_iter().collect();
            let running = header.as_deref().and_then(build_id_in_header);
            let same = match (&running, &module.build_id) {
                (Some(running), Some(file)) => running == file,
                // Nothing to compare: a remote file is trusted as before, a replaced one is not.
                _ => !module.deleted,
            };
            if same {
                continue;
            }
            self.log(if module.deleted {
                format!(
                    "{} was replaced on disk after the program started, so its symbols are not used until the \
                     program is restarted. Comments and labels are kept.",
                    module.path
                )
            } else {
                format!(
                    "{} on this machine is not the file the target runs (their build ids differ), so its \
                     symbols are not used.",
                    module.path
                )
            });
            let mut stripped = Module::new(&module.path, module.base, module.end, None, Vec::new());
            stripped.deleted = module.deleted;
            table.replace(stripped);
        }
        table
    }

    /// Without /proc mappings (QEMU's gdb stub), places the executable's symbols at the load address
    /// gdb resolved, found by comparing a symbol's static and runtime addresses.
    async fn relocated_executable_symbols(&self) -> Option<SymbolTable> {
        let executable = self.executable()?;
        let static_table = SymbolTable::from_executable(&executable);
        let module = static_table.modules().first()?.clone();
        let probe = ["main", "_start"]
            .into_iter()
            .find_map(|name| module.symbols().iter().find(|s| s.name == name).cloned())?;
        let runtime = self.evaluate(&format!("(unsigned long)&{}", probe.name)).await.ok()?;
        let bias = runtime.wrapping_sub(probe.address);
        let (path, base, end) = (module.path.clone(), module.base.wrapping_add(bias), module.end.wrapping_add(bias));
        let relocated = tokio::task::spawn_blocking(move || Module::load(&path, base, end)).await.ok()?;
        Some(SymbolTable::from_modules(vec![relocated]))
    }

    /// The entry point of the debugged executable in the running process.
    pub fn entry_point(&self) -> Option<u64> {
        let exe = self.executable()?;
        self.symbols().modules().iter().find(|m| Path::new(&m.path) == exe).and_then(|m| m.entry)
    }

    async fn set_entry_breakpoint(&self, pc: u64) {
        let Some(entry) = self.entry_point() else {
            self.log("Entry point not found; no entry breakpoint set");
            return;
        };
        if entry == pc {
            // Already there, e.g. a static executable started under a gdb stub.
            return;
        }
        match self.gdb.execute_quiet(&format!("-break-insert -t *0x{entry:x}")).await {
            Ok(r) => {
                let mut inner = self.inner.locked();
                inner.entry_breakpoint = reported_number(&r.results);
                let number = inner.entry_breakpoint;
                inner.internal.extend(number);
            }
            Err(e) => self.log(format!("Failed to set entry breakpoint: {e}")),
        }
    }

    async fn fetch_registers(&self, thread: Option<u32>) -> Result<Vec<Register>> {
        let registers = self.read_registers(thread).await?;
        let mut inner = self.inner.locked();
        // Inside step loops, keep comparing against the values from before the loop.
        if !inner.quiet {
            inner.last_values = registers.iter().map(|r| (r.name.clone(), r.value.clone())).collect();
            inner.last_values_thread = thread;
        }
        Ok(registers)
    }

    /// The registers of `thread`'s innermost frame (whatever frame `up` selected), marked as
    /// changed relative to the previous pause in the same thread.
    async fn read_registers(&self, thread: Option<u32>) -> Result<Vec<Register>> {
        if self.inner.locked().register_names.is_empty() {
            let r = self.gdb.execute_quiet("-data-list-register-names").await?;
            let names = r
                .results
                .get("register-names")
                .map(|v| v.items().map(|n| n.as_str().unwrap_or_default().to_owned()).collect())
                .unwrap_or_default();
            self.inner.locked().register_names = names;
        }
        let selector = thread.map(|t| format!("--thread {t} --frame 0 ")).unwrap_or_default();
        // Only the registers that are shown, by number; all of them for an architecture cutegdb
        // does not know.
        let numbers = {
            let inner = self.inner.locked();
            match inner.arch {
                Some(arch) => arch
                    .shown_registers(&inner.register_names)
                    .iter()
                    .map(|number| format!(" {number}"))
                    .collect::<String>(),
                None => String::new(),
            }
        };
        let r = self
            .gdb
            .execute_quiet(&format!("-data-list-register-values {selector}--skip-unavailable x{numbers}"))
            .await?;
        if !selector.is_empty() {
            // gdb (18) restores the selected frame lazily after `--thread`, and that sets the
            // language from the frame, in the middle of the next command: a `--language c`
            // expression then fails in a Rust program. Restoring it now avoids that.
            let _ = self.gdb.execute_quiet("-stack-info-frame").await;
        }
        let inner = self.inner.locked();
        let same_thread = inner.last_values_thread == thread;
        let mut registers = Vec::new();
        for item in r.results.get("register-values").into_iter().flat_map(|v| v.items()) {
            let Some(number) = item.get_str("number").and_then(|n| n.parse::<usize>().ok()) else { continue };
            let Some(name) = inner.register_names.get(number).filter(|n| !n.is_empty()).cloned() else { continue };
            let value = parse_value(item.get_str("value").unwrap_or_default());
            let old = inner.last_values.get(&name).filter(|_| same_thread);
            let changed = old.is_some_and(|old| *old != value);
            let changed_bits = match (old.and_then(RegValue::as_u64), value.as_u64()) {
                (Some(old), Some(new)) => old ^ new,
                _ => 0,
            };
            registers.push(Register { name, value, changed, changed_bits });
        }
        Ok(registers)
    }
}

/// The lines gdb prints when the debuggee stops, which cutegdb's own stop message replaces:
/// "Breakpoint 2, add (a=2, b=3) at hello.c:7", the frame, the source line, blank lines.
fn is_stop_banner(line: &str) -> bool {
    let text = line.trim();
    let numbered = |rest: Option<&str>| {
        rest.and_then(|r| r.split_once([',', ':']))
            .is_some_and(|(n, _)| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    };
    text.is_empty()
        || text == "Program stopped."
        || text == "Program received signal SIGINT, Interrupt."
        || text.starts_with("Run till exit from ")
        || ["Breakpoint ", "Temporary breakpoint ", "Hardware assisted breakpoint ", "Hardware watchpoint ", "Hardware read watchpoint ", "Hardware access (read/write) watchpoint "]
            .iter()
            .any(|prefix| numbered(text.strip_prefix(prefix)))
        || (text.starts_with("Thread ") && text.contains(" hit ") && (text.contains("reakpoint ") || text.contains("atchpoint ")))
        || ["Old value = ", "New value = ", "Value = "].iter().any(|prefix| text.starts_with(prefix))
        // A frame: "0x00007ffff7fe3d40 in ?? () from /lib64/ld-linux-x86-64.so.2".
        || (text.starts_with("0x") && text.contains(" in "))
        // A source line: "13\t    int x = add(2, 3);".
        || line.split_once('\t').is_some_and(|(n, _)| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// An I/O error as a sentence, without Rust's " (os error 2)".
fn io_message(error: &std::io::Error) -> String {
    let text = error.to_string();
    match text.rfind(" (os error ") {
        Some(at) if text.ends_with(')') => text[..at].to_owned(),
        _ => text,
    }
}

/// A Python string literal.
fn python_string(text: &str) -> String {
    let mut out = String::from("'");
    for c in text.chars() {
        match c {
            '\\' | '\'' => {
                out.push('\\');
                out.push(c);
            }
            c if (c as u32) < 0x20 || c == '\u{7f}' => out.push_str(&format!("\\x{:02x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('\'');
    out
}

/// Reports a background task that panicked, instead of leaving the window silently frozen.
fn supervise(task: tokio::task::JoinHandle<()>, what: &'static str, events: mpsc::UnboundedSender<DebugEvent>) {
    tokio::spawn(async move {
        if let Err(error) = task.await
            && error.is_panic()
        {
            let payload = error.into_panic();
            let reason = payload
                .downcast_ref::<&str>()
                .map(|s| s.to_string())
                .or_else(|| payload.downcast_ref::<String>().cloned())
                .unwrap_or_default();
            let _ = events.send(DebugEvent::Log(format!(
                "Internal error: cutegdb stopped processing {what} ({reason}). The views no longer update; \
                 save your work and restart cutegdb."
            )));
        }
    });
}

async fn event_loop(debugger: Weak<Debugger>, mut events: mpsc::UnboundedReceiver<Event>) {
    let (mut console, mut target, mut log) = (LineBuffer::default(), LineBuffer::default(), LineBuffer::default());
    let mut unrequested = LineBuffer::default();
    loop {
        let partial = !(console.is_empty() && target.is_empty() && log.is_empty() && unrequested.is_empty());
        let event = if partial {
            match tokio::time::timeout(PARTIAL_LINE_DELAY, events.recv()).await {
                Ok(event) => event,
                Err(_) => {
                    let Some(d) = debugger.upgrade() else { break };
                    [&mut console, &mut target, &mut log, &mut unrequested]
                        .into_iter()
                        .filter_map(LineBuffer::flush)
                        .for_each(|l| d.log(l));
                    continue;
                }
            }
        } else {
            events.recv().await
        };
        let (Some(event), Some(d)) = (event, debugger.upgrade()) else { break };
        match event {
            Event::Exec { class, results } => match class.as_str() {
                "running" => d.set_state(DebugState::Running),
                "stopped" => d.on_stopped(&results).await,
                _ => {}
            },
            Event::Notify { class, results } => {
                if d.on_notify(&class, &results) {
                    tokio::spawn(async move { d.end_without_stop().await });
                }
            }
            Event::Console(text) => console.push(&text).into_iter().for_each(|l| d.log(l)),
            // cutegdb words each stop itself (stop_message); gdb's banner would repeat it.
            Event::Unrequested(text) => {
                unrequested.push(&text).into_iter().filter(|l| !is_stop_banner(l)).for_each(|l| d.log(l))
            }
            Event::Target(text) => target.push(&text).into_iter().for_each(|l| d.log(l)),
            Event::Log(text) => log.push(&text).into_iter().for_each(|l| {
                d.note_gdb_line(&l);
                d.log(l)
            }),
            Event::Raw(text) => d.log(text),
            Event::LateResult { class: ResultClass::Error, results } => {
                d.on_resume_failed(results.get_str("msg").unwrap_or("resuming the debuggee failed"));
                d.defer_uninsertable().await;
            }
            Event::LateResult { .. } | Event::Status { .. } => {}
            Event::GdbExited => {
                d.inner.locked().quiet = false;
                d.set_state(DebugState::Terminated);
                d.stops.send_modify(|n| *n += 1);
                d.log("gdb exited");
                d.emit(DebugEvent::GdbExited);
                break;
            }
        }
    }
}

/// Address of a user label or symbol by the name it is displayed with. Labels come first, as in
/// the command bar's expressions, so a name means the same place wherever it is typed.
pub fn resolve_name(symbols: &SymbolTable, database: &Database, name: &str) -> Option<u64> {
    database.find_label(name).and_then(|label| label.resolve(symbols)).or_else(|| symbols.find(name))
}

/// Number of the breakpoint in a `-break-insert` result.
fn reported_number(results: &Tuple) -> Option<u32> {
    results.get("bkpt")?.get_str("number")?.parse().ok()
}

fn changed_registers(before: &[Register], after: &[Register]) -> Vec<(String, u64)> {
    after
        .iter()
        .filter_map(|register| {
            let new = register.value.as_u64()?;
            let old = before.iter().find(|r| r.name == register.name).and_then(|r| r.value.as_u64());
            (old != Some(new)).then(|| (register.name.clone(), new))
        })
        .collect()
}

fn decode_hex(contents: &str) -> Vec<u8> {
    contents
        .as_bytes()
        .chunks(2)
        .filter_map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
        .collect()
}

fn decode_memory_blocks(base: u64, results: &Tuple) -> Vec<Option<u8>> {
    let mut page = vec![None; PAGE_SIZE];
    for block in results.get("memory").into_iter().flat_map(|m| m.items()) {
        let (Some(begin), Some(contents)) = (block.get_str("begin").and_then(parse_hex), block.get_str("contents"))
        else {
            continue;
        };
        let Some(start) = begin.checked_sub(base) else { continue };
        for (i, pair) in contents.as_bytes().chunks(2).enumerate() {
            let byte = std::str::from_utf8(pair).ok().and_then(|s| u8::from_str_radix(s, 16).ok());
            if let Some(slot) = page.get_mut(start as usize + i) {
                *slot = byte;
            }
        }
    }
    page
}

/// Extracts a number from a gdb value such as `0x1139 <main>`, `{int (void)} 0x1139 <main>`, `65 'A'`
/// or `true`.
fn parse_number(value: &str) -> Option<u64> {
    value.split_whitespace().find_map(|t| parse_hex(t.trim_end_matches(|c: char| !c.is_ascii_hexdigit()))).or_else(
        || match value.split_whitespace().next()? {
            "true" => Some(1),
            "false" => Some(0),
            number => number.parse::<u64>().ok().or_else(|| number.parse::<i64>().ok().map(|v| v as u64)),
        },
    )
}

/// Whether a command typed for gdb would make it exit: `quit` and its aliases and abbreviations,
/// MI's `-gdb-exit`, or either wrapped in `-interpreter-exec`.
fn ends_gdb(command: &str) -> bool {
    let mut words = command.split_whitespace();
    match words.next().map(str::to_ascii_lowercase).as_deref() {
        Some("q" | "qui" | "quit" | "exi" | "exit" | "-gdb-exit") => true,
        Some("-interpreter-exec") => {
            let rest: Vec<&str> = words.skip(1).collect();
            ends_gdb(rest.join(" ").trim_matches(|c: char| c == '"' || c.is_whitespace()))
        }
        _ => false,
    }
}

/// Joins arguments for `-exec-arguments`, which gdb passes through a shell.
fn shell_join(args: &[String]) -> String {
    args.iter()
        .map(|a| {
            if !a.is_empty() && a.chars().all(|c| c.is_ascii_alphanumeric() || "-_./=:,+@%".contains(c)) {
                a.clone()
            } else {
                format!("'{}'", a.replace('\'', r"'\''"))
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gdb_stop_banners_are_recognised() {
        for line in [
            "",
            "Program stopped.",
            "Breakpoint 2, add (a=2, b=3) at /tmp/hello.c:7",
            "Temporary breakpoint 1, 0x0000555555555060 in _start ()",
            "Thread 2 \"worker\" hit Breakpoint 3, worker (arg=0x0) at t.c:9",
            "Hardware watchpoint 4: counter",
            "Old value = 1",
            "New value = 2",
            "0x00007ffff7fe3d40 in ?? () from /lib64/ld-linux-x86-64.so.2",
            "7\t{",
            "Program received signal SIGINT, Interrupt.",
        ] {
            assert!(is_stop_banner(line), "{line:?}");
        }
        for line in [
            "x=5",
            "a=2 b=3",
            "Breakpoint at 0000555555555149 set!",
            "[New Thread 0x7ffff7d8a6c0 (LWP 5)]",
            "Program received signal SIGSEGV, Segmentation fault.",
            "count\tvalue",
        ] {
            assert!(!is_stop_banner(line), "{line:?}");
        }
    }

    #[test]
    fn python_strings_are_quoted() {
        assert_eq!(python_string("/usr/lib/libc.so.6"), "'/usr/lib/libc.so.6'");
        assert_eq!(python_string("/tmp/it's\\x\n"), "'/tmp/it\\'s\\\\x\\x0a'");
    }

    #[test]
    fn parses_gdb_values_as_numbers() {
        assert_eq!(parse_number("0x555555555169 <main>"), Some(0x555555555169));
        assert_eq!(parse_number("{int (int, char **)} 0x555555555169 <main>"), Some(0x555555555169));
        assert_eq!(parse_number("(void *) 0x7fffffffe000"), Some(0x7fffffffe000));
        assert_eq!(parse_number("65 'A'"), Some(65));
        assert_eq!(parse_number("-1"), Some(u64::MAX));
        assert_eq!(parse_number("18446744073709551600"), Some(0xffff_ffff_ffff_fff0));
        assert_eq!((parse_number("true"), parse_number("false")), (Some(1), Some(0)));
        assert_eq!(parse_number("{a = 1}"), None);
    }

    #[test]
    fn decodes_partial_memory_blocks() {
        let cutegdb_mi::Record::Result { results, .. } = cutegdb_mi::parse_line(
            r#"^done,memory=[{begin="0x1002",offset="0x2",end="0x1004",contents="abcd"},{begin="0x1ffe",offset="0xffe",end="0x2000",contents="0102"}]"#,
        )
        .unwrap() else {
            panic!()
        };
        let page = decode_memory_blocks(0x1000, &results);
        assert_eq!(&page[..5], &[None, None, Some(0xab), Some(0xcd), None]);
        assert_eq!(&page[0xffe..], &[Some(1), Some(2)]);
    }

    #[test]
    fn shell_quotes_arguments() {
        let args = ["loop".to_owned(), "a b".to_owned(), "it's".to_owned(), String::new()];
        assert_eq!(shell_join(&args), r#"loop 'a b' 'it'\''s' ''"#);
    }

    #[test]
    fn commands_that_end_gdb_are_recognised() {
        for command in ["q", "quit", "QUIT 1", "qui", "exit", "exi", "-gdb-exit", "-interpreter-exec console \"quit\""]
        {
            assert!(ends_gdb(command), "{command}");
        }
        for command in ["queue-signal 2", "info registers", "-exec-continue", "-interpreter-exec console \"bt\"", ""] {
            assert!(!ends_gdb(command), "{command}");
        }
    }
}
