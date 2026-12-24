//! `DebugSession` QObject: exposes the debugger core to the Qt Widgets UI.
//!
//! Actions run asynchronously on a tokio runtime and report back through signals. Views read data
//! synchronously from the core's caches; a cache miss starts a fetch and `memoryChanged` follows.

use core::pin::Pin;
use cutegdb_cmd::{
    Command, HardwareAccess, LogPart, Script, ScriptStep, SearchScope, check_label_name, join_program_arguments,
    parse_command, parse_log_text, split_program_arguments, translate_assignment, translate_expression,
    translate_log_text, translate_value,
};
use cutegdb_core::expr::SessionResolver;
use cutegdb_core::{
    Arch, Breakpoint, BreakpointKind, CommentContext, Database, DebugError, DebugEvent, DebugState, Debugger,
    Disassembler, EdgeKind, FileHandle, Frame, InfoContext, InsnKind, Instruction, MAX_STRING_BYTES, Mapping,
    ModuleAddress, PAGE_SIZE, Pattern, PluginCategory, RegValue, SignalInfo, Snapshot, StopReason, SymbolTable,
    ThreadInfo, TraceOptions, WatchAccess, auto_comment, build_graph, describe_instruction, display_operands,
    plugin_catalog, resolve_address, resolve_name, string_at,
};
use cutegdb_mi::{GdbOptions, LockExt};
use cxx_qt::{CxxQtThread, CxxQtType, Threading};
use cxx_qt_lib::QString;
use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::future::Future;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[cxx_qt::bridge]
pub mod qobject {
    unsafe extern "C++" {
        include!("cxx-qt-lib/qstring.h");
        type QString = cxx_qt_lib::QString;
    }

    unsafe extern "C++" {
        include!("app.h");
        pub fn run_app(args: Vec<String>) -> i32;
    }

    /// One line of the disassembly view.
    struct DisasmRow {
        address: u64,
        size: u32,
        bytes: String,
        mnemonic: String,
        operands: String,
        /// `InsnKind` index (see `kind_code`); 255 for undecodable bytes.
        kind: u8,
        target: u64,
        has_target: bool,
        /// Symbol starting exactly at `address`.
        label: String,
        comment: String,
        /// `comment` is what cutegdb found the operands refer to, not the user's.
        auto_comment: bool,
    }

    /// One entry of the register view. Groups: 0 general, 1 flags register, 2 flag bits,
    /// 3 segments, 4 FPU/vector and other registers.
    struct RegisterRow {
        name: String,
        value: String,
        comment: String,
        changed: bool,
        group: u8,
    }

    /// A pointer-sized value in the stack view or the arguments pane.
    struct StackRow {
        address: u64,
        value: u64,
        readable: bool,
        name: String,
        comment: String,
    }

    struct BreakpointRow {
        number: u32,
        kind: String,
        address: u64,
        has_address: bool,
        /// Watched expression or location as written.
        location: String,
        label: String,
        enabled: bool,
        hits: u64,
        condition: String,
        log_text: String,
    }

    struct FrameRow {
        level: u32,
        address: u64,
        label: String,
        source: String,
    }

    struct ThreadRow {
        id: u32,
        lwp: u32,
        name: String,
        address: u64,
        label: String,
        current: bool,
        running: bool,
    }

    struct MapRow {
        start: u64,
        size: u64,
        perms: String,
        info: String,
    }

    struct SignalRow {
        name: String,
        stop: bool,
        print: bool,
        pass: bool,
        description: String,
    }

    struct HandleRow {
        fd: u32,
        target: String,
    }

    struct ModuleRow {
        name: String,
        path: String,
        base: u64,
        size: u64,
        entry: u64,
    }

    struct SymbolRow {
        address: u64,
        name: String,
        size: u64,
    }

    /// What the Assemble dialog shows while typing.
    struct Encoding {
        /// The number of bytes, or -1 when `error` says why the text does not assemble.
        size: i32,
        bytes: String,
        error: String,
    }

    /// A place in the program's source: the innermost frame of the call stack that has one.
    struct SourceLocation {
        /// Empty without line information.
        file: String,
        line: i32,
        /// The frame's level: 0 is where the program stopped, more is a caller.
        level: i32,
    }

    /// An expression's value as the dialogs that ask for one show it while it is typed.
    struct Evaluation {
        ok: bool,
        value: u64,
        /// The address and its label when `ok`, otherwise what is wrong.
        text: String,
    }

    struct PatchRow {
        address: u64,
        module: String,
        original: u8,
        patched: u8,
    }

    /// A comment, label or bookmark.
    struct AnnotationRow {
        address: u64,
        module: String,
        text: String,
    }

    /// One result in the References view.
    struct ReferenceRow {
        address: u64,
        disassembly: String,
        info: String,
    }

    /// A local process for the Attach dialog.
    struct ProcessRow {
        pid: u32,
        name: String,
        path: String,
    }

    struct TraceRow {
        address: u64,
        bytes: String,
        text: String,
        changes: String,
    }

    /// A basic block of the graph view; edge kinds: 0 unconditional, 1 taken, 2 not taken.
    struct GraphBlock {
        start: u64,
        text: String,
        edge_targets: Vec<u64>,
        edge_kinds: Vec<u8>,
        /// What each edge's target is called (`hello.add`, or its address).
        edge_labels: Vec<String>,
        /// Set on every block when part of the function could not be decoded.
        truncated: bool,
        /// Set with `truncated` while code it needs is still being read from the debuggee.
        loading: bool,
    }

    /// A built-in countermeasure plugin; category is 0 for anti-anti-debug, 1 for anti-anti-VM.
    struct PluginRow {
        id: String,
        name: String,
        category: i32,
        best_effort: bool,
        description: String,
    }

    /// How many checks an active plugin has neutralized.
    struct PluginStatRow {
        id: String,
        name: String,
        count: u64,
    }

    unsafe extern "RustQt" {
        #[qobject]
        type DebugSession = super::DebugSessionRust;

        #[qsignal]
        #[cxx_name = "logMessage"]
        fn log_message(self: Pin<&mut Self>, text: QString);

        /// Lines the program wrote, several at once when it writes quickly.
        #[qsignal]
        #[cxx_name = "programOutput"]
        fn program_output(self: Pin<&mut Self>, text: QString);

        /// 0 = terminated / no process, 1 = paused, 2 = running.
        #[qsignal]
        #[cxx_name = "stateChanged"]
        fn state_changed(self: Pin<&mut Self>, state: i32);

        #[qsignal]
        #[cxx_name = "restartAvailabilityChanged"]
        fn restart_availability_changed(self: Pin<&mut Self>);

        #[qsignal]
        #[cxx_name = "pauseAvailabilityChanged"]
        fn pause_availability_changed(self: Pin<&mut Self>);

        #[qsignal]
        fn paused(self: Pin<&mut Self>, pc: u64);

        #[qsignal]
        #[cxx_name = "memoryChanged"]
        fn memory_changed(self: Pin<&mut Self>);

        #[qsignal]
        #[cxx_name = "symbolsChanged"]
        fn symbols_changed(self: Pin<&mut Self>);

        #[qsignal]
        #[cxx_name = "breakpointsChanged"]
        fn breakpoints_changed(self: Pin<&mut Self>);

        #[qsignal]
        #[cxx_name = "gdbReady"]
        fn gdb_ready(self: Pin<&mut Self>, version: QString);

        /// gdb could not be started; `message` says which program and why.
        #[qsignal]
        #[cxx_name = "gdbFailed"]
        fn gdb_failed(self: Pin<&mut Self>, message: QString);

        /// `view`: 0 disassembly, 1 dump, 2 stack.
        #[qsignal]
        #[cxx_name = "gotoRequested"]
        fn goto_requested(self: Pin<&mut Self>, view: i32, address: u64);

        #[qsignal]
        #[cxx_name = "clearLogRequested"]
        fn clear_log_requested(self: Pin<&mut Self>);

        /// Call stack, threads, memory map, signals or handles data was re-read.
        #[qsignal]
        #[cxx_name = "viewsChanged"]
        fn views_changed(self: Pin<&mut Self>);

        #[qinvokable]
        #[cxx_name = "deleteBreakpoint"]
        fn delete_breakpoint(self: Pin<&mut Self>, number: u32);

        #[qinvokable]
        #[cxx_name = "setBreakpointEnabled"]
        fn set_breakpoint_enabled(self: Pin<&mut Self>, number: u32, enabled: bool);

        /// `condition` is an x64dbg expression; empty removes it.
        #[qinvokable]
        #[cxx_name = "setBreakpointCondition"]
        fn set_breakpoint_condition(self: Pin<&mut Self>, number: u32, condition: &QString);

        /// Sets the condition and log text of the code breakpoint at `address`, creating the
        /// breakpoint if there is none. Empty texts remove them.
        #[qinvokable]
        #[cxx_name = "editBreakpoint"]
        fn edit_breakpoint(self: Pin<&mut Self>, address: u64, condition: &QString, log_text: &QString);

        /// The log text of the breakpoint at `address`, as the user wrote it.
        #[cxx_name = "logTextAt"]
        fn log_text_at(self: &Self, address: u64) -> QString;

        #[qinvokable]
        #[cxx_name = "setHardwareBreakpoint"]
        fn set_hardware_breakpoint(self: Pin<&mut Self>, address: u64);

        #[qinvokable]
        #[cxx_name = "selectThread"]
        fn select_thread(self: Pin<&mut Self>, id: u32);

        #[qinvokable]
        #[cxx_name = "setSignalHandling"]
        fn set_signal_handling(self: Pin<&mut Self>, name: &QString, stop: bool, print: bool, pass: bool);

        /// 0 none, 1 enabled software, 2 disabled, 3 enabled hardware.
        #[cxx_name = "breakpointState"]
        fn breakpoint_state(self: &Self, address: u64) -> i32;

        /// gdb number of the code breakpoint at `address`, or 0.
        #[cxx_name = "breakpointNumberAt"]
        fn breakpoint_number_at(self: &Self, address: u64) -> u32;

        #[cxx_name = "breakpointRows"]
        fn breakpoint_rows(self: &Self) -> Vec<BreakpointRow>;

        #[cxx_name = "frameRows"]
        fn frame_rows(self: &Self) -> Vec<FrameRow>;

        #[cxx_name = "threadRows"]
        fn thread_rows(self: &Self) -> Vec<ThreadRow>;

        #[cxx_name = "memoryMapRows"]
        fn memory_map_rows(self: &Self) -> Vec<MapRow>;

        #[cxx_name = "signalRows"]
        fn signal_rows(self: &Self) -> Vec<SignalRow>;

        #[cxx_name = "handleRows"]
        fn handle_rows(self: &Self) -> Vec<HandleRow>;

        #[cxx_name = "moduleRows"]
        fn module_rows(self: &Self) -> Vec<ModuleRow>;

        #[cxx_name = "symbolRows"]
        fn symbol_rows(self: &Self, module: &QString) -> Vec<SymbolRow>;

        #[qinvokable]
        fn assemble(self: Pin<&mut Self>, address: u64, instruction: &QString, fill_nops: bool);

        /// An empty text removes the comment.
        #[qinvokable]
        #[cxx_name = "setComment"]
        fn set_comment(self: Pin<&mut Self>, address: u64, text: &QString);

        /// An empty name removes the label.
        /// Returns why `name` cannot be a label, or an empty string once it is being set.
        #[qinvokable]
        #[cxx_name = "setLabel"]
        fn set_label(self: Pin<&mut Self>, address: u64, name: &QString) -> QString;

        #[qinvokable]
        #[cxx_name = "toggleBookmark"]
        fn toggle_bookmark(self: Pin<&mut Self>, address: u64);

        /// `hex` is a byte string such as "90 90 CC".
        #[qinvokable]
        #[cxx_name = "writeBytes"]
        fn write_bytes(self: Pin<&mut Self>, address: u64, hex: &QString);

        #[qinvokable]
        #[cxx_name = "restorePatch"]
        fn restore_patch(self: Pin<&mut Self>, address: u64);

        /// Restores every patched byte in `[start, start + length)`.
        #[qinvokable]
        #[cxx_name = "restorePatches"]
        fn restore_patches(self: Pin<&mut Self>, start: u64, length: u64);

        #[qinvokable]
        #[cxx_name = "exportPatches"]
        fn export_patches(self: Pin<&mut Self>, path: &QString);

        /// Patched bytes from an earlier process or session that the current one doesn't have.
        #[cxx_name = "savedPatchCount"]
        fn saved_patch_count(self: &Self) -> i32;

        /// Writes them where the process still has the original bytes.
        #[qinvokable]
        #[cxx_name = "reapplyPatches"]
        fn reapply_patches(self: Pin<&mut Self>);

        #[cxx_name = "commentAt"]
        fn comment_at(self: &Self, address: u64) -> QString;

        #[cxx_name = "labelAt"]
        fn label_at(self: &Self, address: u64) -> QString;

        #[cxx_name = "isBookmarked"]
        fn is_bookmarked(self: &Self, address: u64) -> bool;

        #[cxx_name = "patchRows"]
        fn patch_rows(self: &Self) -> Vec<PatchRow>;

        /// For each of `length` bytes from `address`, whether it was patched.
        #[cxx_name = "patchedBytes"]
        fn patched_bytes(self: &Self, address: u64, length: i32) -> Vec<bool>;

        /// `kind`: 0 comments, 1 labels, 2 bookmarks.
        #[cxx_name = "annotationRows"]
        fn annotation_rows(self: &Self, kind: i32) -> Vec<AnnotationRow>;

        /// New results for the References view.
        #[qsignal]
        #[cxx_name = "referencesChanged"]
        fn references_changed(self: Pin<&mut Self>, title: QString);

        /// Ctrl+B: in the module containing `start`, or in all readable memory.
        #[qinvokable]
        #[cxx_name = "searchPattern"]
        fn search_pattern(self: Pin<&mut Self>, start: u64, pattern: &QString, whole_memory: bool);

        #[qinvokable]
        #[cxx_name = "findStringReferences"]
        fn find_string_references(self: Pin<&mut Self>, address: u64);

        #[qinvokable]
        #[cxx_name = "findReferencesTo"]
        fn find_references_to(self: Pin<&mut Self>, address: u64);

        #[cxx_name = "referenceRows"]
        fn reference_rows(self: &Self) -> Vec<ReferenceRow>;

        #[qinvokable]
        fn attach(self: Pin<&mut Self>, pid: u32);

        /// Returns whether the local program's terminal accepted the line or EOF for delivery.
        #[qinvokable]
        #[cxx_name = "sendInput"]
        fn send_input(self: Pin<&mut Self>, text: &QString, eof: bool) -> bool;

        #[cxx_name = "sourceLocation"]
        fn source_location(self: &Self) -> SourceLocation;

        /// cutegdb's version.
        #[cxx_name = "appVersion"]
        fn app_version(self: &Self) -> QString;

        /// The loaded program's path; empty without one.
        #[cxx_name = "executablePath"]
        fn executable_path(self: &Self) -> QString;

        /// The debugged process's id, or 0 without a process.
        #[cxx_name = "processId"]
        fn process_id(self: &Self) -> u32;

        /// The arguments the program starts with, quoted as a shell would need them.
        #[cxx_name = "programArguments"]
        fn program_arguments(self: &Self) -> QString;

        /// Changes them for the next start (x64dbg: File → Change Command Line).
        #[qinvokable]
        #[cxx_name = "setProgramArguments"]
        fn set_program_arguments(self: Pin<&mut Self>, arguments: &QString);

        #[qinvokable]
        fn detach(self: Pin<&mut Self>);

        /// `executable` may be empty.
        #[qinvokable]
        #[cxx_name = "connectRemote"]
        fn connect_remote(self: Pin<&mut Self>, address: &QString, executable: &QString);

        /// Local processes, newest first, excluding cutegdb itself.
        #[cxx_name = "processRows"]
        fn process_rows(self: &Self) -> Vec<ProcessRow>;

        #[qsignal]
        #[cxx_name = "traceChanged"]
        fn trace_changed(self: Pin<&mut Self>);

        /// Steps a running trace has taken, about twice a second.
        #[qsignal]
        #[cxx_name = "traceProgress"]
        fn trace_progress(self: Pin<&mut Self>, steps: u64);

        /// `line` is the 0-based line that runs next (-1 without a script).
        #[qsignal]
        #[cxx_name = "scriptStateChanged"]
        fn script_state_changed(self: Pin<&mut Self>, line: i32, running: bool);

        /// The script stopped at 0-based `line`, which runs again next time, because of `message`.
        #[qsignal]
        #[cxx_name = "scriptFailed"]
        fn script_failed(self: Pin<&mut Self>, line: i32, message: QString);

        /// A command-bar command has run; `ok` is false when it failed.
        #[qsignal]
        #[cxx_name = "commandFinished"]
        fn command_finished(self: Pin<&mut Self>, command: QString, ok: bool);

        /// `condition` is an x64dbg expression; empty traces until `max_steps`.
        #[qinvokable]
        fn trace(self: Pin<&mut Self>, over: bool, condition: &QString, max_steps: i32);

        #[cxx_name = "traceRows"]
        fn trace_rows(self: &Self) -> Vec<TraceRow>;

        #[qinvokable]
        #[cxx_name = "exportTrace"]
        fn export_trace(self: Pin<&mut Self>, path: &QString);

        /// Blocks of the function containing `address`, entry block first.
        #[cxx_name = "functionGraph"]
        fn function_graph(self: &Self, address: u64) -> Vec<GraphBlock>;

        /// Returns the parse error, or an empty string when the script was loaded.
        #[qinvokable]
        #[cxx_name = "loadScript"]
        fn load_script(self: Pin<&mut Self>, text: &QString) -> QString;

        /// Returns false while a worker still owns the displayed script.
        #[qinvokable]
        #[cxx_name = "unloadScript"]
        fn unload_script(self: Pin<&mut Self>) -> bool;

        #[qinvokable]
        #[cxx_name = "runScript"]
        fn run_script(self: Pin<&mut Self>, single_step: bool);

        #[qinvokable]
        #[cxx_name = "abortScript"]
        fn abort_script(self: Pin<&mut Self>);

        #[qinvokable]
        #[cxx_name = "executePython"]
        fn execute_python(self: Pin<&mut Self>, code: &QString);

        /// The built-in anti-anti-debug / anti-anti-VM plugins, for the Plugins menu.
        #[cxx_name = "pluginCatalog"]
        fn plugin_catalog(self: &Self) -> Vec<PluginRow>;

        /// Sets which plugins are enabled (comma-separated ids); applies them at once when paused,
        /// and automatically each time a new process reaches its entry point / is attached.
        #[qinvokable]
        #[cxx_name = "setEnabledPlugins"]
        fn set_enabled_plugins(self: Pin<&mut Self>, ids: &QString);

        #[qsignal]
        #[cxx_name = "pluginStatsChanged"]
        fn plugin_stats_changed(self: Pin<&mut Self>);

        #[qinvokable]
        #[cxx_name = "refreshPluginStats"]
        fn refresh_plugin_stats(self: Pin<&mut Self>);

        #[cxx_name = "pluginStatRows"]
        fn plugin_stat_rows(self: &Self) -> Vec<PluginStatRow>;

        #[qinvokable]
        fn start(self: Pin<&mut Self>);

        #[qinvokable]
        #[cxx_name = "openExecutable"]
        fn open_executable(self: Pin<&mut Self>, path: &QString, arguments: &QString);

        #[qinvokable]
        #[cxx_name = "executeCommand"]
        fn execute_command(self: Pin<&mut Self>, command: &QString);

        /// Sets a register, x64dbg flag (`_zf`) or memory (`qword:[rsp]`) to an x64dbg
        /// expression, as editing in the views does: only a mistake is logged.
        #[qinvokable]
        #[cxx_name = "setRegister"]
        fn set_register(self: Pin<&mut Self>, name: &QString, expression: &QString);

        /// Flips one flag of the register view (`ZF`, AArch64's `N`).
        #[qinvokable]
        #[cxx_name = "toggleFlag"]
        fn toggle_flag(self: Pin<&mut Self>, flag: &QString);

        #[qinvokable]
        #[cxx_name = "evaluateGoto"]
        fn evaluate_goto(self: Pin<&mut Self>, view: i32, expression: &QString);

        #[qinvokable]
        fn run(self: Pin<&mut Self>);

        #[qinvokable]
        fn pause(self: Pin<&mut Self>);

        #[qinvokable]
        #[cxx_name = "stepInto"]
        fn step_into(self: Pin<&mut Self>);

        #[qinvokable]
        #[cxx_name = "stepOver"]
        fn step_over(self: Pin<&mut Self>);

        /// F11 / F10: one source line, into or over calls.
        #[qinvokable]
        #[cxx_name = "stepSource"]
        fn step_source(self: Pin<&mut Self>, over: bool);

        /// Shift+F9 / Ctrl+Alt+Shift+F9: run, passing or dropping the signal the program stopped with.
        #[qinvokable]
        #[cxx_name = "runSignal"]
        fn run_signal(self: Pin<&mut Self>, pass: bool);

        #[qinvokable]
        #[cxx_name = "executeTillReturn"]
        fn execute_till_return(self: Pin<&mut Self>);

        #[qinvokable]
        #[cxx_name = "runToUserCode"]
        fn run_to_user_code(self: Pin<&mut Self>);

        #[qinvokable]
        #[cxx_name = "runToAddress"]
        fn run_to_address(self: Pin<&mut Self>, address: u64);

        #[qinvokable]
        fn restart(self: Pin<&mut Self>);

        #[qinvokable]
        fn stop(self: Pin<&mut Self>);

        /// Ends debugging before the window closes; returns once the debuggee has been let go.
        #[qinvokable]
        fn shutdown(self: Pin<&mut Self>);

        #[qinvokable]
        #[cxx_name = "toggleBreakpoint"]
        fn toggle_breakpoint(self: Pin<&mut Self>, address: u64);

        #[cxx_name = "currentAddress"]
        fn current_address(self: &Self) -> u64;

        #[cxx_name = "stackPointer"]
        fn stack_pointer(self: &Self) -> u64;

        #[cxx_name = "pointerSize"]
        fn pointer_size(self: &Self) -> i32;

        #[cxx_name = "debugState"]
        fn debug_state(self: &Self) -> i32;

        #[cxx_name = "canRestart"]
        fn can_restart(self: &Self) -> bool;

        #[cxx_name = "canPause"]
        fn can_pause(self: &Self) -> bool;

        #[cxx_name = "formatAddress"]
        fn format_address(self: &Self, address: u64) -> QString;

        fn label(self: &Self, address: u64) -> QString;

        #[cxx_name = "isBreakpoint"]
        fn is_breakpoint(self: &Self, address: u64) -> bool;

        #[cxx_name = "callingConvention"]
        fn calling_convention(self: &Self) -> QString;

        fn disassemble(self: &Self, address: u64, count: i32) -> Vec<DisasmRow>;

        /// The instruction at `address` as text that assembles back to it; empty if undecodable.
        #[cxx_name = "instructionText"]
        fn instruction_text(self: &Self, address: u64) -> QString;

        /// The machine code `instruction` would assemble to at `address`; nothing is written.
        fn encode(self: &Self, address: u64, instruction: &QString) -> Encoding;

        /// The number of bytes in a string of hex bytes, or -1 if it is not one.
        #[cxx_name = "hexByteCount"]
        fn hex_byte_count(self: &Self, hex: &QString) -> i32;

        /// Evaluates an x64dbg expression now, waiting up to a second for gdb.
        #[cxx_name = "evaluateExpression"]
        fn evaluate_expression(self: &Self, expression: &QString) -> Evaluation;

        /// Why `pattern` is not a byte pattern for Find Pattern; empty if it is one.
        #[cxx_name = "patternError"]
        fn pattern_error(self: &Self, pattern: &QString) -> QString;

        /// The instruction before `address`, or `address` itself while the bytes before it are
        /// still being read.
        #[cxx_name = "previousInstruction"]
        fn previous_instruction(self: &Self, address: u64) -> u64;

        /// Bytes as 0..=255, or -1 where unreadable or not fetched yet.
        #[cxx_name = "readMemory"]
        fn read_memory(self: &Self, address: u64, length: i32) -> Vec<i16>;

        fn registers(self: &Self) -> Vec<RegisterRow>;

        #[cxx_name = "stackRows"]
        fn stack_rows(self: &Self, address: u64, count: i32) -> Vec<StackRow>;

        #[cxx_name = "argumentRows"]
        fn argument_rows(self: &Self, count: i32) -> Vec<StackRow>;

        #[cxx_name = "instructionInfo"]
        fn instruction_info(self: &Self, address: u64) -> QString;
    }

    impl cxx_qt::Threading for DebugSession {}
}

use qobject::{
    AnnotationRow, BreakpointRow, DisasmRow, Encoding, Evaluation, FrameRow, GraphBlock, HandleRow, MapRow, ModuleRow,
    PatchRow, PluginRow, PluginStatRow, ProcessRow, ReferenceRow, RegisterRow, SignalRow, SourceLocation, StackRow,
    SymbolRow, ThreadRow, TraceRow,
};

const VIEW_DISASSEMBLY: i32 = 0;
const VIEW_DUMP: i32 = 1;
const VIEW_STACK: i32 = 2;

type Thread = CxxQtThread<qobject::DebugSession>;

pub struct DebugSessionRust {
    runtime: tokio::runtime::Runtime,
    debugger: Option<Arc<Debugger>>,
    disassembler: RefCell<Option<(Arch, Disassembler)>>,
    /// Pages with a fetch in flight, so repaints do not start duplicate reads.
    fetching: Arc<Mutex<HashSet<u64>>>,
    views: Arc<Mutex<ViewCache>>,
    references: References,
    connections: PendingConnections,
    searches: PendingSearches,
    script: ScriptState,
    script_abort: Arc<AtomicBool>,
    plugins: Arc<PluginSelection>,
    /// Last queried per-plugin neutralization counts, for the status dialog.
    plugin_stats: Arc<Mutex<Vec<(String, u64)>>>,
    /// Set when the window closes: gdb ending then is no reason to start a new one.
    closing: Arc<AtomicBool>,
    /// The last pause and state the window was told about. The views read these, not the
    /// debugger's live state, which step loops and traces change without announcing it: one
    /// frame could show registers from one step and the arrow at another.
    shown_snapshot: RefCell<Option<Arc<Snapshot>>>,
    shown_state: Cell<i32>,
}

/// Plugins the user has enabled; they are applied again to each new process.
#[derive(Default)]
struct PluginSelection {
    ids: Mutex<Vec<String>>,
    /// Changed while the debuggee was running; to be applied at the next pause.
    changed: AtomicBool,
    applying: tokio::sync::Mutex<()>,
}

impl PluginSelection {
    /// Makes gdb's active plugins match the selection.
    async fn apply(&self, debugger: &Debugger, thread: &Thread) {
        // One at a time, each with the selection of that moment: "Enable all" changes it several
        // times in a row, and the last state has to win.
        let _applying = self.applying.lock().await;
        let ids = self.ids.locked().clone();
        // Plugins of the previous process stay in gdb until they are replaced, also when the user
        // has disabled all of them since.
        if ids.is_empty() && !debugger.has_active_plugins() {
            return;
        }
        if let Err(e) = debugger.set_active_plugins(&ids).await {
            log_later(thread, format!("Failed to apply plugins: {e}"));
        }
    }
}

/// Only the Qt thread replaces these rows, together with the References tab's title.
#[derive(Default)]
struct References {
    rows: Vec<(u64, String, String)>,
}

impl References {
    fn publish(
        &mut self,
        pause: &Arc<Snapshot>,
        current: Option<Arc<Snapshot>>,
        rows: Vec<(u64, String, String)>,
    ) -> bool {
        if !current.is_some_and(|snapshot| Arc::ptr_eq(&snapshot, pause)) {
            return false;
        }
        self.rows = rows;
        true
    }
}

impl Default for DebugSessionRust {
    fn default() -> Self {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("cutegdb-rt")
            .enable_all()
            .build()
            .expect("failed to create tokio runtime");
        Self {
            runtime,
            debugger: None,
            disassembler: RefCell::new(None),
            fetching: Arc::default(),
            views: Arc::default(),
            references: References::default(),
            connections: PendingConnections::default(),
            searches: PendingSearches::default(),
            script: ScriptState::default(),
            script_abort: Arc::default(),
            plugins: Arc::default(),
            plugin_stats: Arc::default(),
            closing: Arc::default(),
            shown_snapshot: RefCell::new(None),
            shown_state: Cell::new(0),
        }
    }
}

fn log_later(thread: &Thread, text: impl Into<String>) {
    let text = text.into();
    let _ = thread.queue(move |obj| obj.log_message(QString::from(text.as_str())));
}

fn state_code(state: DebugState) -> i32 {
    match state {
        DebugState::Paused => 1,
        DebugState::Running => 2,
        DebugState::NoTarget | DebugState::Loaded | DebugState::Terminated => 0,
    }
}

fn kind_code(kind: InsnKind) -> u8 {
    match kind {
        InsnKind::Normal => 0,
        InsnKind::Call => 1,
        InsnKind::Jump => 2,
        InsnKind::ConditionalJump => 3,
        InsnKind::Ret => 4,
        InsnKind::Interrupt => 5,
        InsnKind::Nop => 6,
        InsnKind::PushPop => 7,
    }
}

impl qobject::DebugSession {
    fn start(self: Pin<&mut Self>) {
        let thread = self.qt_thread();
        let plugins = self.rust().plugins.clone();
        let closing = self.rust().closing.clone();
        self.rust().runtime.spawn(async move {
            // gdb can crash; a new one is started then, with the same program loaded, so that the
            // window stays usable. One that keeps dying right after starting is given up on.
            let mut reload: Option<(std::path::PathBuf, Vec<String>)> = None;
            let mut quick_exits = 0;
            loop {
                let started = std::time::Instant::now();
                let ended = run_gdb(&thread, &plugins, reload.take()).await;
                let Some(previous) = ended else { return };
                if closing.load(Ordering::SeqCst) {
                    return;
                }
                quick_exits = if started.elapsed() < Duration::from_secs(10) { quick_exits + 1 } else { 0 };
                if quick_exits >= 3 {
                    return log_later(
                        &thread,
                        "gdb keeps exiting right after it starts, so no new one is started. Restart cutegdb.",
                    );
                }
                reload = previous
                    .executable()
                    .filter(|_| !previous.is_attached())
                    .map(|path| (path, previous.program_args()));
                log_later(
                    &thread,
                    match &reload {
                        Some((path, _)) => format!(
                            "gdb ended unexpectedly. Starting a new gdb and loading {} again; press F9 to run it.",
                            path.display()
                        ),
                        None => "gdb ended unexpectedly. Starting a new gdb.".to_owned(),
                    },
                );
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        });
    }
}

/// Says once, at the start, what will not work with this gdb and these tools.
async fn report_missing_tools(debugger: &Debugger, thread: &Thread) {
    static REPORTED: AtomicBool = AtomicBool::new(false);
    if REPORTED.swap(true, Ordering::SeqCst) {
        return;
    }
    if debugger.gdb().console_quiet("python print(1)").await.is_err() {
        log_later(
            thread,
            "This GDB has no Python, so the anti-debug plugins are unavailable and breakpoints in libraries are \
             armed only at the next pause after the library loads.",
        );
    }
    let in_path = |tool: &str| {
        std::env::var_os("PATH").is_some_and(|path| std::env::split_paths(&path).any(|dir| dir.join(tool).is_file()))
    };
    if !in_path("as") {
        log_later(thread, "GNU as was not found, so assembling (Space) will not work. Install binutils to use it.");
    }
}

/// Starts gdb and passes its events to the window until it exits. Returns the debugger whose gdb
/// exited, or None if gdb could not be started or the session is going away.
async fn run_gdb(
    thread: &Thread,
    plugins: &Arc<PluginSelection>,
    reload: Option<(std::path::PathBuf, Vec<String>)>,
) -> Option<Arc<Debugger>> {
    let (thread, plugins) = (thread.clone(), plugins.clone());
    // A replacement gdb gets a separate cache. Tasks from the old session can
    // never publish into the new one, including independent Signals queries.
    let views = Arc::new(Mutex::new(ViewCache::default()));
    let options = GdbOptions::default();
    let (debugger, mut events) = match Debugger::spawn(options.clone()).await {
        Ok(pair) => pair,
        Err(e) => {
            let reason = match &e {
                DebugError::Mi(cutegdb_mi::MiError::Io(io)) if io.kind() == std::io::ErrorKind::NotFound => {
                    "it is not installed".to_owned()
                }
                other => other.to_string(),
            };
            let message = format!(
                "cutegdb could not start {}: {reason}.\n\nInstall GDB (Debian, Ubuntu and Kali: sudo apt install gdb, \
                 or gdb-multiarch for other architectures), or set CUTEGDB_GDB to the GDB to use, then start \
                 cutegdb again.",
                options.program
            );
            log_later(&thread, message.replace("\n\n", " "));
            let _ = thread.queue(move |obj| obj.gdb_failed(QString::from(message.as_str())));
            return None;
        }
    };
    report_missing_tools(&debugger, &thread).await;
    let version = debugger
        .gdb()
        .console_quiet("show version")
        .await
        .ok()
        .and_then(|v| v.lines().next().map(str::to_owned))
        .unwrap_or_default();
    let shared = debugger.clone();
    let session_views = views.clone();
    let _ = thread.queue(move |mut obj| {
        obj.as_mut().rust_mut().debugger = Some(shared);
        obj.as_mut().rust_mut().views = session_views;
        *obj.rust().shown_snapshot.borrow_mut() = None;
        obj.rust().shown_state.set(state_code(DebugState::Terminated));
        obj.as_mut().log_message(QString::from(version.as_str()));
        obj.as_mut().views_changed();
        obj.gdb_ready(QString::from(version.as_str()));
    });
    // The IDA Pro sync plugin needs no inferior, so connect as soon as gdb
    // is up; the anti-* plugins are applied later, once a process is stopped.
    if plugins.ids.locked().iter().any(|id| id == "ida_sync") {
        debugger.set_ida_sync(true);
    }
    if let Some((path, args)) = reload {
        let (debugger, thread) = (debugger.clone(), thread.clone());
        tokio::spawn(async move {
            if let Err(e) = debugger.load(&path, &args).await {
                log_later(&thread, format!("Failed to load {} again: {e}", path.display()));
            }
        });
    }
    // The Signals tab can be set up before the program runs, as in x64dbg.
    {
        let (debugger, views, thread) = (debugger.clone(), views.clone(), thread.clone());
        tokio::spawn(async move {
            if let Ok(signals) = debugger.signals().await {
                views.locked().signals = signals;
                let _ = thread.queue(|obj| obj.views_changed());
            }
        });
    }
    // An event taken while collecting program output, to be handled next.
    let mut next: Option<DebugEvent> = None;
    loop {
        let event = match next.take() {
            Some(event) => event,
            None => match events.recv().await {
                Some(event) => event,
                None => break,
            },
        };
        // Lines that are already waiting go to the window together: one update per line made a
        // program that prints a lot freeze the window.
        if let DebugEvent::Output(first) = event {
            let mut lines = vec![first];
            while lines.len() < 5000 {
                match events.try_recv() {
                    Ok(DebugEvent::Output(line)) => lines.push(line),
                    Ok(other) => {
                        next = Some(other);
                        break;
                    }
                    Err(_) => break,
                }
            }
            let text = lines.join("\n");
            let _ = thread.queue(move |obj| obj.program_output(QString::from(text.as_str())));
            continue;
        }
        let gdb_exited = matches!(event, DebugEvent::GdbExited);
        match &event {
            DebugEvent::Paused(snapshot) => {
                let generation = views.locked().begin_refresh();
                tokio::spawn(refresh_views(debugger.clone(), views.clone(), thread.clone(), generation));
                // A new process is now stopped with libc mapped but its own code not run:
                // install the user's enabled countermeasures before it continues.
                // A static executable starts at its entry point, so its first stop is
                // the only one before its code runs.
                let new_process =
                    matches!(snapshot.reason, StopReason::EntryBreakpoint | StopReason::Attach | StopReason::Connected)
                        || (snapshot.reason == StopReason::SystemBreakpoint
                            && debugger.entry_point() == Some(snapshot.pc));
                if plugins.changed.swap(false, Ordering::SeqCst) || new_process {
                    let (plugins, debugger, thread) = (plugins.clone(), debugger.clone(), thread.clone());
                    tokio::spawn(async move { plugins.apply(&debugger, &thread).await });
                }
            }
            DebugEvent::State(DebugState::Terminated | DebugState::Loaded | DebugState::NoTarget)
            | DebugEvent::GdbExited => {
                views.locked().clear_process();
                let _ = thread.queue(|obj| obj.views_changed());
            }
            _ => {}
        }
        let _ = thread.queue(move |mut obj| match event {
            DebugEvent::Log(text) => obj.log_message(QString::from(text.as_str())),
            DebugEvent::Output(text) => obj.program_output(QString::from(text.as_str())),
            DebugEvent::State(state) => {
                obj.rust().shown_state.set(state_code(state));
                if state_code(state) == 0 {
                    *obj.rust().shown_snapshot.borrow_mut() = None;
                    obj.as_mut().rust_mut().references.rows.clear();
                }
                obj.state_changed(state_code(state))
            }
            DebugEvent::Paused(snapshot) => {
                let pc = snapshot.pc;
                *obj.rust().shown_snapshot.borrow_mut() = Some(snapshot);
                obj.paused(pc)
            }
            DebugEvent::SymbolsChanged => obj.symbols_changed(),
            DebugEvent::MemorySearch(started) => {
                obj.as_mut().rust_mut().searches.update(started);
                obj.pause_availability_changed();
            }
            DebugEvent::BreakpointsChanged => obj.breakpoints_changed(),
            DebugEvent::AnnotationsChanged | DebugEvent::MemoryWritten => obj.memory_changed(),
            DebugEvent::GdbExited => {
                obj.as_mut().rust_mut().searches = PendingSearches::default();
                // The debugger can exit while ordinary state notifications are suppressed.
                if obj.rust().shown_state.replace(0) != 0 {
                    *obj.rust().shown_snapshot.borrow_mut() = None;
                    obj.as_mut().rust_mut().references.rows.clear();
                    obj.as_mut().state_changed(0);
                }
                obj.pause_availability_changed();
            }
        });
        if gdb_exited {
            return Some(debugger);
        }
    }
    None
}

impl qobject::DebugSession {
    fn open_executable(self: Pin<&mut Self>, path: &QString, arguments: &QString) {
        let path = path.to_string();
        let args = split_program_arguments(&arguments.to_string());
        self.spawn_action(move |d| async move {
            d.load(Path::new(&path), &args).await?;
            d.start().await
        });
    }

    fn execute_command(self: Pin<&mut Self>, command: &QString) {
        let text = command.to_string();
        if text.trim().is_empty() {
            return;
        }
        let thread = self.qt_thread();
        let Some(debugger) = self.rust().debugger.clone() else { return log_later(&thread, "gdb is not running") };
        log_later(&thread, format!("> {}", text.trim()));
        let views = self.rust().views.clone();
        self.rust().runtime.spawn(async move {
            let resolver = SessionResolver::new(&debugger);
            let command = parse_command(&text, &resolver);
            let ok = match run_command(&debugger, &resolver, command, &thread).await {
                Ok(Some(message)) => {
                    log_later(&thread, message);
                    true
                }
                Ok(None) => true,
                Err(e) => {
                    log_later(&thread, format!("Error: {e}"));
                    false
                }
            };
            // gdb's `handle SIGUSR1 nostop`: the Signals tab shows the new setting.
            if text.trim_start().to_ascii_lowercase().starts_with("handle ")
                && let Ok(signals) = debugger.signals().await
            {
                views.locked().signals = signals;
                let _ = thread.queue(|obj| obj.views_changed());
            }
            let _ = thread.queue(move |mut obj| {
                obj.as_mut().breakpoints_changed();
                obj.command_finished(QString::from(text.as_str()), ok);
            });
        });
    }

    fn set_register(self: Pin<&mut Self>, name: &QString, expression: &QString) {
        let Some(shown) = self.current_snapshot() else { return };
        let (register, value) = (name.to_string(), expression.to_string());
        self.spawn_action(move |d| async move {
            let resolver = SessionResolver::new(&d);
            let expression = translate_assignment(&register, &value, &resolver)
                .map_err(|e| DebugError::Invalid(format!("{register}={value}: {e}")))?;
            d.assign_in_snapshot(&shown, &expression).await
        });
    }

    fn toggle_flag(self: Pin<&mut Self>, flag: &QString) {
        let Some(shown) = self.current_snapshot() else { return };
        let flag = flag.to_string();
        let arch = shown.arch;
        let Some(&(_, bit)) = arch.flag_bits().iter().find(|(name, _)| name.eq_ignore_ascii_case(&flag)) else {
            return;
        };
        let register = arch.flags_register();
        // A flags type cannot be cast, but arithmetic turns it into a number.
        let expression = format!("${register} = (unsigned int)((${register} + 0) ^ {:#x})", 1u64 << bit);
        self.spawn_action(move |d| async move { d.assign_in_snapshot(&shown, &expression).await });
    }

    fn evaluate_goto(self: Pin<&mut Self>, view: i32, expression: &QString) {
        let text = expression.to_string();
        let thread = self.qt_thread();
        let Some(debugger) = self.rust().debugger.clone() else { return log_later(&thread, "gdb is not running") };
        self.rust().runtime.spawn(async move {
            let resolver = SessionResolver::new(&debugger);
            match evaluate(&debugger, &resolver, &text).await {
                Ok(address) => {
                    let _ = thread.queue(move |obj| obj.goto_requested(view, address));
                }
                Err(e) => log_later(&thread, format!("Invalid expression \"{text}\": {e}")),
            }
        });
    }

    fn run(self: Pin<&mut Self>) {
        self.spawn_action(|d| async move { d.run().await });
    }

    fn pause(self: Pin<&mut Self>) {
        self.spawn_action(|d| async move { d.pause().await });
    }

    fn can_pause(&self) -> bool {
        self.rust().searches.can_pause(self.debug_state())
    }

    fn step_into(self: Pin<&mut Self>) {
        self.spawn_action(|d| async move { d.step_into().await });
    }

    fn step_over(self: Pin<&mut Self>) {
        self.spawn_action(|d| async move { d.step_over().await });
    }

    fn step_source(self: Pin<&mut Self>, over: bool) {
        self.spawn_action(move |d| async move { d.step_source(over).await });
    }

    fn run_signal(self: Pin<&mut Self>, pass: bool) {
        self.spawn_action(move |d| async move { d.run_signal(pass).await });
    }

    fn execute_till_return(self: Pin<&mut Self>) {
        self.spawn_action(|d| async move { d.execute_till_return().await });
    }

    fn run_to_user_code(self: Pin<&mut Self>) {
        self.spawn_action(|d| async move { d.run_to_user_code().await });
    }

    fn run_to_address(self: Pin<&mut Self>, address: u64) {
        self.spawn_action(move |d| async move { d.run_to(address).await });
    }

    fn restart(self: Pin<&mut Self>) {
        self.spawn_action(|d| async move { d.restart().await });
    }

    fn stop(self: Pin<&mut Self>) {
        self.spawn_action(|d| async move { d.stop().await });
    }

    fn shutdown(self: Pin<&mut Self>) {
        self.rust().closing.store(true, Ordering::SeqCst);
        let Some(debugger) = self.rust().debugger.clone() else { return };
        self.rust().script_abort.store(true, Ordering::SeqCst);
        self.rust().runtime.block_on(async {
            // Never keep the window open for a gdb that does not answer.
            let _ = tokio::time::timeout(Duration::from_secs(10), debugger.shutdown()).await;
        });
        debugger.flush_saves();
    }

    fn toggle_breakpoint(self: Pin<&mut Self>, address: u64) {
        self.spawn_action(move |d| async move { d.toggle_breakpoint(address).await.map(|_| ()) });
    }

    fn current_address(&self) -> u64 {
        self.current_snapshot().map_or(0, |s| s.pc)
    }

    fn stack_pointer(&self) -> u64 {
        self.current_snapshot().map_or(0, |s| s.sp)
    }

    fn pointer_size(&self) -> i32 {
        self.arch().pointer_size() as i32
    }

    fn debug_state(&self) -> i32 {
        if self.rust().debugger.is_none() { 0 } else { self.rust().shown_state.get() }
    }

    fn can_restart(&self) -> bool {
        let Some(debugger) = &self.rust().debugger else { return false };
        self.rust().connections.can_restart(debugger.executable().is_some(), debugger.is_attached())
    }

    fn format_address(&self, address: u64) -> QString {
        QString::from(self.arch().format_address(address).as_str())
    }

    fn label(&self, address: u64) -> QString {
        let label = self.rust().debugger.as_ref().and_then(|d| d.symbols().label(address)).unwrap_or_default();
        QString::from(label.as_str())
    }

    fn is_breakpoint(&self, address: u64) -> bool {
        self.rust().debugger.as_ref().is_some_and(|d| d.breakpoints().contains(&address))
    }

    fn calling_convention(&self) -> QString {
        QString::from(match self.arch() {
            Arch::X86_64 => "Default (SysV x64)",
            Arch::X86 => "Default (cdecl)",
            Arch::AArch64 => "Default (AAPCS64)",
        })
    }

    fn disassemble(&self, address: u64, count: i32) -> Vec<DisasmRow> {
        let Some(debugger) = self.rust().debugger.clone() else { return Vec::new() };
        let Some(arch) = debugger.arch() else { return Vec::new() };
        let count = count.max(0) as usize;
        let max_len = arch.max_instruction_len();
        let bytes = self.bytes(&debugger, address, count * max_len);
        let symbols = debugger.symbols();
        let database = debugger.database();
        let mut rows = Vec::with_capacity(count);
        let mut offset = 0usize;
        while rows.len() < count {
            let at = address.wrapping_add(offset as u64);
            let readable: Vec<u8> =
                bytes.get(offset..).unwrap_or_default().iter().take(max_len).map_while(|b| *b).collect();
            let decoded = if readable.is_empty() {
                None
            } else {
                self.with_disassembler(arch, |d| d.disassemble(&readable, at, 1).into_iter().next()).flatten()
            };
            match decoded {
                Some(insn) => {
                    offset += insn.len();
                    let mut row = disasm_row(&insn, &symbols, &database, arch);
                    if row.comment.is_empty()
                        && let Some(comment) = self.auto_comment(&debugger, &insn, &symbols, &database, arch)
                    {
                        row.comment = comment;
                        row.auto_comment = true;
                    }
                    rows.push(row);
                }
                None => {
                    let byte = bytes.get(offset).copied().flatten();
                    offset += 1;
                    rows.push(DisasmRow {
                        address: at,
                        size: 1,
                        bytes: byte.map_or_else(|| "??".to_owned(), |b| format!("{b:02X}")),
                        mnemonic: "???".to_owned(),
                        operands: String::new(),
                        kind: 255,
                        target: 0,
                        has_target: false,
                        label: display_label(&symbols, &database, at),
                        comment: user_comment(&symbols, &database, at),
                        auto_comment: false,
                    });
                }
            }
        }
        rows
    }

    fn encode(&self, address: u64, instruction: &QString) -> Encoding {
        let failed = |error: String| Encoding { size: -1, bytes: String::new(), error };
        let Some(debugger) = self.rust().debugger.clone() else { return failed("gdb is not running".into()) };
        match debugger.encode(address, &instruction.to_string()) {
            Ok(bytes) => Encoding {
                size: i32::try_from(bytes.len()).unwrap_or(i32::MAX),
                bytes: bytes.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(" "),
                error: String::new(),
            },
            Err(e) => failed(e.to_string()),
        }
    }

    fn evaluate_expression(&self, expression: &QString) -> Evaluation {
        let failed = |text: String| Evaluation { ok: false, value: 0, text };
        let Some(debugger) = self.rust().debugger.clone() else { return failed("gdb is not running".into()) };
        let text = expression.to_string();
        if text.trim().is_empty() {
            return failed(String::new());
        }
        let resolver = SessionResolver::new(&debugger);
        let evaluated = self.rust().runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(1), evaluate(&debugger, &resolver, &text)).await
        });
        match evaluated {
            Ok(Ok(value)) => {
                let arch = debugger.arch().unwrap_or(Arch::X86_64);
                let label = display_label(&debugger.symbols(), &debugger.database(), value);
                Evaluation {
                    ok: true,
                    value,
                    text: format!("{} {label}", arch.format_address(value)).trim_end().to_owned(),
                }
            }
            Ok(Err(e)) => failed(e),
            Err(_) => failed("gdb did not answer in time".into()),
        }
    }

    fn pattern_error(&self, pattern: &QString) -> QString {
        match Pattern::parse(&pattern.to_string()) {
            Ok(_) => QString::default(),
            Err(e) => QString::from(e.as_str()),
        }
    }

    fn hex_byte_count(&self, hex: &QString) -> i32 {
        parse_hex_bytes(&hex.to_string()).map_or(-1, |bytes| i32::try_from(bytes.len()).unwrap_or(i32::MAX))
    }

    fn instruction_text(&self, address: u64) -> QString {
        let Some(debugger) = self.rust().debugger.clone() else { return QString::default() };
        let Some(arch) = debugger.arch() else { return QString::default() };
        let bytes: Vec<u8> =
            self.bytes(&debugger, address, arch.max_instruction_len()).into_iter().map_while(|b| b).collect();
        let insn = self.with_disassembler(arch, |d| d.disassemble(&bytes, address, 1).into_iter().next()).flatten();
        let Some(insn) = insn else { return QString::default() };
        let (symbols, database) = (debugger.symbols(), debugger.database());
        // Several functions can have the same name; only use one that leads back to the target.
        let label = insn
            .target
            .and_then(|target| database.target_label(&symbols, target))
            .filter(|label| resolve_address(label, &|name| resolve_name(&symbols, &database, name)) == insn.target);
        let operands = display_operands(&insn, label.as_deref(), arch);
        QString::from(format!("{} {operands}", insn.mnemonic).trim_end())
    }

    fn previous_instruction(&self, address: u64) -> u64 {
        const WINDOW: u64 = 64;
        let Some(debugger) = self.rust().debugger.clone() else { return address.saturating_sub(1) };
        let arch = self.arch();
        if arch == Arch::AArch64 {
            return address.saturating_sub(4);
        }
        let start = address.saturating_sub(WINDOW);
        let pending = !debugger.missing_pages(start, (address - start) as usize).is_empty();
        let bytes = self.bytes(&debugger, start, (address - start) as usize);
        // Guessing before the bytes arrive would leave the view on a wrong instruction boundary
        // for good. `address` itself says "not yet"; the view scrolls when memory arrives.
        if pending {
            return address;
        }
        let readable = bytes.iter().rev().take_while(|b| b.is_some()).count();
        let code: Vec<u8> = bytes[bytes.len() - readable..].iter().map(|b| b.unwrap_or_default()).collect();
        self.with_disassembler(arch, |d| d.previous_instruction(&code, address))
            .flatten()
            .unwrap_or_else(|| address.saturating_sub(1))
    }

    fn read_memory(&self, address: u64, length: i32) -> Vec<i16> {
        let Some(debugger) = self.rust().debugger.clone() else { return vec![-1; length.max(0) as usize] };
        self.bytes(&debugger, address, length.max(0) as usize).iter().map(|b| b.map_or(-1, i16::from)).collect()
    }

    fn registers(&self) -> Vec<RegisterRow> {
        let Some(debugger) = self.rust().debugger.clone() else { return Vec::new() };
        let Some(snapshot) = self.current_snapshot() else { return Vec::new() };
        let arch = snapshot.arch;
        let symbols = debugger.symbols();
        let find = |name: &str| snapshot.registers.iter().find(|r| r.name == name);
        let mut rows = Vec::new();

        for name in arch.general_registers() {
            if let Some(reg) = find(name) {
                let value = reg.value.as_u64().unwrap_or_default();
                rows.push(RegisterRow {
                    name: name.to_uppercase(),
                    value: arch.format_address(value),
                    comment: symbols.label(value).unwrap_or_default(),
                    changed: reg.changed,
                    group: 0,
                });
            }
        }
        if let Some(flags) = find(arch.flags_register()) {
            let value = flags.value.as_u64().unwrap_or_default();
            let name = if arch == Arch::X86_64 { "RFLAGS".to_owned() } else { flags.name.to_uppercase() };
            rows.push(RegisterRow {
                name,
                value: arch.format_address(value),
                comment: String::new(),
                changed: flags.changed,
                group: 1,
            });
            for (flag, bit) in arch.flag_bits() {
                rows.push(RegisterRow {
                    name: (*flag).to_owned(),
                    value: ((value >> bit) & 1).to_string(),
                    comment: String::new(),
                    // Only the flags that changed, not all of them when one did.
                    changed: (flags.changed_bits >> bit) & 1 == 1,
                    group: 2,
                });
            }
        }
        for name in arch.segment_registers() {
            if let Some(reg) = find(name) {
                rows.push(RegisterRow {
                    name: name.to_uppercase(),
                    value: format!("{:04X}", reg.value.as_u64().unwrap_or_default()),
                    comment: String::new(),
                    changed: reg.changed,
                    group: 3,
                });
            }
        }
        // The rest of what is read at each stop: x87, SSE/AVX, AVX-512 masks, FS/GS bases.
        for reg in &snapshot.registers {
            let name = reg.name.as_str();
            if arch.general_registers().contains(&name)
                || arch.segment_registers().contains(&name)
                || [arch.flags_register(), arch.pc_register(), arch.sp_register()].contains(&name)
            {
                continue;
            }
            let value = match &reg.value {
                RegValue::Int(v) => format!("{v:X}"),
                RegValue::Wide(v) => format!("{v:032X}"),
                RegValue::Text(t) => t.clone(),
            };
            rows.push(RegisterRow {
                name: reg.name.to_uppercase(),
                value,
                comment: String::new(),
                changed: reg.changed,
                group: 4,
            });
        }
        rows
    }

    fn stack_rows(&self, address: u64, count: i32) -> Vec<StackRow> {
        let Some(debugger) = self.rust().debugger.clone() else { return Vec::new() };
        let arch = self.arch();
        let size = arch.pointer_size();
        let symbols = debugger.symbols();
        (0..count.max(0) as u64)
            .map(|i| {
                let at = address.wrapping_add(i * size as u64);
                let value = self.read_pointer(&debugger, at, size);
                let comment = value
                    .and_then(|v| match symbols.label(v) {
                        Some(label) if self.is_return_address(&debugger, arch, v) => Some(format!("return to {label}")),
                        Some(label) => Some(label),
                        None => self.value_comment(&debugger, &symbols, v),
                    })
                    .unwrap_or_default();
                StackRow {
                    address: at,
                    value: value.unwrap_or(0),
                    readable: value.is_some(),
                    name: String::new(),
                    comment,
                }
            })
            .collect()
    }

    fn argument_rows(&self, count: i32) -> Vec<StackRow> {
        let Some(debugger) = self.rust().debugger.clone() else { return Vec::new() };
        let Some(snapshot) = self.current_snapshot() else { return Vec::new() };
        let symbols = debugger.symbols();
        let register = |name: &str| snapshot.register(name).and_then(RegValue::as_u64);
        (0..count.max(0) as usize)
            .map(|i| {
                let (name, value) = match snapshot.arch {
                    Arch::X86_64 => {
                        const REGS: [&str; 6] = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"];
                        match REGS.get(i) {
                            Some(reg) => ((*reg).to_owned(), register(reg)),
                            None => {
                                // [rsp] holds the return address at function entry.
                                let offset = 8 * (i - 5) as u64;
                                (format!("[rsp+{offset:X}]"), self.read_pointer(&debugger, snapshot.sp + offset, 8))
                            }
                        }
                    }
                    Arch::X86 => {
                        let offset = 4 * (i + 1) as u64;
                        (format!("[esp+{offset:X}]"), self.read_pointer(&debugger, snapshot.sp + offset, 4))
                    }
                    Arch::AArch64 if i < 8 => (format!("x{i}"), register(&format!("x{i}"))),
                    Arch::AArch64 => {
                        let offset = 8 * (i - 8) as u64;
                        (format!("[sp+{offset:X}]"), self.read_pointer(&debugger, snapshot.sp + offset, 8))
                    }
                };
                StackRow {
                    address: i as u64 + 1,
                    value: value.unwrap_or(0),
                    readable: value.is_some(),
                    name,
                    comment: value.and_then(|v| self.value_comment(&debugger, &symbols, v)).unwrap_or_default(),
                }
            })
            .collect()
    }

    fn instruction_info(&self, address: u64) -> QString {
        let Some(debugger) = self.rust().debugger.clone() else { return QString::default() };
        // Nothing to say about code of an architecture cutegdb cannot decode.
        let Some(arch) = debugger.arch() else { return QString::default() };
        let symbols = debugger.symbols();
        let bytes = self.bytes(&debugger, address, arch.max_instruction_len());
        let readable: Vec<u8> = bytes.iter().map_while(|b| *b).collect();
        let mut lines = Vec::new();
        if let Some(insn) =
            self.with_disassembler(arch, |d| d.disassemble(&readable, address, 1).into_iter().next()).flatten()
        {
            let snapshot = self.current_snapshot();
            let register = |name: &str| snapshot.as_ref().and_then(|s| s.register(name)).and_then(RegValue::as_u64);
            let memory = |at: u64, size: usize| self.read_pointer(&debugger, at, size);
            let label = |at: u64| symbols.label(at);
            lines =
                describe_instruction(&insn, &InfoContext { arch, register: &register, memory: &memory, label: &label });
            if let Some(comment) = self.auto_comment(&debugger, &insn, &symbols, &debugger.database(), arch) {
                lines.push(comment);
            }
        }
        lines.push(match symbols.label(address) {
            Some(label) => format!("{} {label}", arch.format_address(address)),
            None => arch.format_address(address),
        });
        QString::from(lines.join("\n").as_str())
    }

    fn delete_breakpoint(self: Pin<&mut Self>, number: u32) {
        self.spawn_action(move |d| async move { d.delete_breakpoint(number).await });
    }

    fn set_breakpoint_enabled(self: Pin<&mut Self>, number: u32, enabled: bool) {
        self.spawn_action(move |d| async move { d.set_breakpoint_enabled(number, enabled).await });
    }

    fn set_breakpoint_condition(self: Pin<&mut Self>, number: u32, condition: &QString) {
        let text = condition.to_string();
        self.spawn_action(move |d| async move { set_breakpoint_condition(&d, number, &text).await });
    }

    fn edit_breakpoint(self: Pin<&mut Self>, address: u64, condition: &QString, log_text: &QString) {
        let (condition, log_text) = (condition.to_string(), log_text.to_string());
        self.spawn_action(move |d| async move { d.edit_breakpoint(address, &condition, &log_text).await });
    }

    fn log_text_at(&self, address: u64) -> QString {
        let text = self
            .rust()
            .debugger
            .as_ref()
            .and_then(|d| d.log_breakpoints_at(address).into_iter().find_map(|bp| bp.log_text));
        QString::from(text.unwrap_or_default().as_str())
    }

    fn set_hardware_breakpoint(self: Pin<&mut Self>, address: u64) {
        self.spawn_action(move |d| async move { d.set_breakpoint(address, true).await.map(|_| ()) });
    }

    fn select_thread(self: Pin<&mut Self>, id: u32) {
        self.spawn_action(move |d| async move { d.select_thread(id).await });
    }

    fn set_signal_handling(self: Pin<&mut Self>, name: &QString, stop: bool, print: bool, pass: bool) {
        let name = name.to_string();
        let views = self.rust().views.clone();
        let thread = self.qt_thread();
        self.spawn_action(move |d| async move {
            d.set_signal_handling(&name, stop, print, pass).await?;
            views.locked().signals = d.signals().await?;
            let _ = thread.queue(|obj| obj.views_changed());
            Ok(())
        });
    }

    fn breakpoint_state(&self, address: u64) -> i32 {
        match self.rust().debugger.as_ref().and_then(|d| d.breakpoint_state_at(address)) {
            None => 0,
            Some((false, _)) => 2,
            Some((true, true)) => 3,
            Some((true, false)) => 1,
        }
    }

    fn breakpoint_number_at(&self, address: u64) -> u32 {
        self.rust().debugger.as_ref().and_then(|d| d.breakpoint_at(address)).map_or(0, |bp| bp.number)
    }

    fn breakpoint_rows(&self) -> Vec<BreakpointRow> {
        let Some(debugger) = self.rust().debugger.clone() else { return Vec::new() };
        let symbols = debugger.symbols();
        debugger
            .breakpoint_list()
            .into_iter()
            .map(|bp| (shown_condition(&bp), bp))
            .map(|(condition, mut bp)| {
                // A watchpoint set on an address shows that address and its label.
                if matches!(bp.kind, BreakpointKind::Watchpoint(_)) && bp.address.is_none() {
                    bp.address = watched_address(&bp.location);
                }
                (condition, bp)
            })
            .map(|(condition, bp)| BreakpointRow {
                number: bp.number,
                kind: match &bp.kind {
                    BreakpointKind::Software if bp.temporary => "Software (one-shot)".to_owned(),
                    BreakpointKind::Hardware if bp.temporary => "Hardware (one-shot)".to_owned(),
                    BreakpointKind::Software => "Software".to_owned(),
                    BreakpointKind::Hardware => "Hardware".to_owned(),
                    BreakpointKind::Watchpoint(WatchAccess::Write) => "Watch (write)".to_owned(),
                    BreakpointKind::Watchpoint(WatchAccess::Read) => "Watch (read)".to_owned(),
                    BreakpointKind::Watchpoint(WatchAccess::ReadWrite) => "Watch (access)".to_owned(),
                    BreakpointKind::Log => "Log".to_owned(),
                    BreakpointKind::Other(other) => other.clone(),
                },
                address: bp.address.unwrap_or(0),
                has_address: bp.address.is_some(),
                label: bp.address.and_then(|a| symbols.label(a)).unwrap_or_default(),
                location: bp.location,
                enabled: bp.enabled,
                hits: bp.hits,
                condition,
                log_text: bp.log_text.unwrap_or_default(),
            })
            .collect()
    }

    fn frame_rows(&self) -> Vec<FrameRow> {
        let symbols = self.symbol_table();
        self.rust()
            .views
            .locked()
            .frames
            .iter()
            .map(|frame| FrameRow {
                level: frame.level,
                address: frame.address,
                label: symbols.label(frame.address).or_else(|| frame.function.clone()).unwrap_or_default(),
                source: match (&frame.file, frame.line) {
                    (Some(file), Some(line)) => format!("{}:{line}", file.rsplit('/').next().unwrap_or(file)),
                    _ => String::new(),
                },
            })
            .collect()
    }

    fn thread_rows(&self) -> Vec<ThreadRow> {
        let symbols = self.symbol_table();
        self.rust()
            .views
            .locked()
            .threads
            .iter()
            .map(|thread| ThreadRow {
                id: thread.id,
                lwp: thread.lwp.unwrap_or(0),
                name: thread.name.clone().unwrap_or_default(),
                address: thread.address.unwrap_or(0),
                label: thread
                    .address
                    .and_then(|a| symbols.label(a))
                    .or_else(|| thread.function.clone())
                    .unwrap_or_default(),
                current: thread.current,
                running: thread.running,
            })
            .collect()
    }

    fn memory_map_rows(&self) -> Vec<MapRow> {
        self.rust()
            .views
            .locked()
            .map
            .iter()
            .map(|m| MapRow {
                start: m.start,
                size: m.end.saturating_sub(m.start),
                perms: m.perms.clone(),
                info: m.path.clone(),
            })
            .collect()
    }

    fn signal_rows(&self) -> Vec<SignalRow> {
        self.rust()
            .views
            .locked()
            .signals
            .iter()
            .map(|s| SignalRow {
                name: s.name.clone(),
                stop: s.stop,
                print: s.print,
                pass: s.pass,
                description: s.description.clone(),
            })
            .collect()
    }

    fn handle_rows(&self) -> Vec<HandleRow> {
        let views = self.rust().views.locked();
        views.handles.iter().map(|h| HandleRow { fd: h.fd, target: h.target.clone() }).collect()
    }

    fn module_rows(&self) -> Vec<ModuleRow> {
        self.symbol_table()
            .modules()
            .iter()
            .map(|m| ModuleRow {
                name: m.name.clone(),
                path: m.path.clone(),
                base: m.base,
                size: m.end.saturating_sub(m.base),
                entry: m.entry.unwrap_or(0),
            })
            .collect()
    }

    fn symbol_rows(&self, module: &QString) -> Vec<SymbolRow> {
        let symbols = self.symbol_table();
        let name = module.to_string();
        symbols
            .module(&name)
            .map(|m| {
                m.symbols()
                    .iter()
                    .map(|s| SymbolRow { address: s.address, name: s.name.clone(), size: s.size })
                    .collect()
            })
            .unwrap_or_default()
    }

    fn assemble(self: Pin<&mut Self>, address: u64, instruction: &QString, fill_nops: bool) {
        let text = instruction.to_string();
        self.spawn_action(move |d| async move { d.assemble_at(address, &text, fill_nops).await.map(|_| ()) });
    }

    fn set_comment(self: Pin<&mut Self>, address: u64, text: &QString) {
        let text = text.to_string();
        self.spawn_action(move |d| async move { d.set_comment(address, &text) });
    }

    fn set_label(self: Pin<&mut Self>, address: u64, name: &QString) -> QString {
        let name = name.to_string().trim().to_owned();
        let Some(debugger) = self.rust().debugger.clone() else { return QString::from("gdb is not running") };
        if !name.is_empty()
            && let Err(reason) = check_label_name(&name, &SessionResolver::new(&debugger))
        {
            return QString::from(reason.as_str());
        }
        self.spawn_action(move |d| async move { d.set_label(address, &name) });
        QString::default()
    }

    fn toggle_bookmark(self: Pin<&mut Self>, address: u64) {
        self.spawn_action(move |d| async move { d.toggle_bookmark(address).map(|_| ()) });
    }

    fn write_bytes(self: Pin<&mut Self>, address: u64, hex: &QString) {
        let text = hex.to_string();
        self.spawn_action(move |d| async move {
            let bytes =
                parse_hex_bytes(&text).ok_or_else(|| DebugError::Invalid(format!("invalid hex bytes: {text}")))?;
            d.write_memory(address, &bytes).await
        });
    }

    fn restore_patch(self: Pin<&mut Self>, address: u64) {
        self.spawn_action(move |d| async move { d.restore_patch(address).await.map(|_| ()) });
    }

    fn restore_patches(self: Pin<&mut Self>, start: u64, length: u64) {
        let thread = self.qt_thread();
        self.spawn_action(move |d| async move {
            let restored = d.restore_patches(start..start.saturating_add(length)).await?;
            let at = d.arch().unwrap_or(Arch::X86_64).format_address(start);
            log_later(&thread, format!("Restored {restored} patched byte(s) at {at}"));
            Ok(())
        });
    }

    fn export_patches(self: Pin<&mut Self>, path: &QString) {
        let path = path.to_string();
        let thread = self.qt_thread();
        self.spawn_action(move |d| async move {
            let report = d.export_patches(Path::new(&path)).await?;
            let mut message = format!("{} patched byte(s) written to {path}", report.written);
            if !report.skipped.is_empty() {
                message += &format!("; {} not written: {}", report.skipped.len(), report.skipped.join(", "));
            }
            log_later(&thread, message);
            Ok(())
        });
    }

    fn saved_patch_count(&self) -> i32 {
        self.rust().debugger.as_ref().map_or(0, |d| d.saved_patch_count() as i32)
    }

    fn reapply_patches(self: Pin<&mut Self>) {
        let thread = self.qt_thread();
        self.spawn_action(move |d| async move {
            let (written, problems) = d.reapply_patches().await?;
            let mut message = format!("Reapplied {written} patched byte(s)");
            if !problems.is_empty() {
                message += &format!("; {} not: {}", problems.len(), problems.join(", "));
            }
            log_later(&thread, message);
            Ok(())
        });
    }

    fn comment_at(&self, address: u64) -> QString {
        let text = self.rust().debugger.as_ref().and_then(|d| d.comment_at(address)).unwrap_or_default();
        QString::from(text.as_str())
    }

    fn label_at(&self, address: u64) -> QString {
        let text = self.rust().debugger.as_ref().and_then(|d| d.label_at(address)).unwrap_or_default();
        QString::from(text.as_str())
    }

    fn is_bookmarked(&self, address: u64) -> bool {
        self.rust().debugger.as_ref().is_some_and(|d| d.is_bookmarked(address))
    }

    fn patched_bytes(&self, address: u64, length: i32) -> Vec<bool> {
        let length = length.max(0) as usize;
        let mut patched = vec![false; length];
        if let Some(debugger) = self.rust().debugger.as_ref() {
            for (at, _) in debugger.patches() {
                if let Some(offset) = at.checked_sub(address).filter(|&offset| offset < length as u64) {
                    patched[offset as usize] = true;
                }
            }
        }
        patched
    }

    fn patch_rows(&self) -> Vec<PatchRow> {
        let Some(debugger) = self.rust().debugger.clone() else { return Vec::new() };
        debugger
            .patches()
            .into_iter()
            .map(|(address, patch)| PatchRow {
                address,
                module: patch.location.module,
                original: patch.original,
                patched: patch.patched,
            })
            .collect()
    }

    fn annotation_rows(&self, kind: i32) -> Vec<AnnotationRow> {
        let Some(debugger) = self.rust().debugger.clone() else { return Vec::new() };
        let symbols = debugger.symbols();
        let database = debugger.database();
        let row = |location: &ModuleAddress, text: String| {
            Some(AnnotationRow { address: location.resolve(&symbols)?, module: location.module.clone(), text })
        };
        match kind {
            0 => database.comments.iter().filter_map(|c| row(&c.location, c.text.clone())).collect(),
            1 => database.labels.iter().filter_map(|l| row(&l.location, l.text.clone())).collect(),
            _ => database
                .bookmarks
                .iter()
                .filter_map(|location| {
                    let address = location.resolve(&symbols)?;
                    row(location, display_label(&symbols, &database, address))
                })
                .collect(),
        }
    }

    fn search_pattern(self: Pin<&mut Self>, start: u64, pattern: &QString, whole_memory: bool) {
        let text = pattern.to_string();
        let scope = if whole_memory { SearchScope::AllMemory } else { SearchScope::Module };
        let thread = self.qt_thread();
        let Some(debugger) = self.rust().debugger.clone() else { return log_later(&thread, "gdb is not running") };
        self.rust().runtime.spawn(async move {
            let resolver = SessionResolver::new(&debugger);
            let search = find_pattern(&debugger, &resolver, start, &text, scope);
            let result = publish_references(&debugger, &thread, search).await;
            log_later(&thread, result.unwrap_or_else(|e| format!("Error: {e}")));
        });
    }

    fn find_string_references(self: Pin<&mut Self>, address: u64) {
        let thread = self.qt_thread();
        let Some(debugger) = self.rust().debugger.clone() else { return log_later(&thread, "gdb is not running") };
        self.rust().runtime.spawn(async move {
            let resolver = SessionResolver::new(&debugger);
            let search = find_string_references(&debugger, &resolver, address);
            let result = publish_references(&debugger, &thread, search).await;
            log_later(&thread, result.unwrap_or_else(|e| format!("Error: {e}")));
        });
    }

    fn find_references_to(self: Pin<&mut Self>, address: u64) {
        let thread = self.qt_thread();
        let Some(debugger) = self.rust().debugger.clone() else { return log_later(&thread, "gdb is not running") };
        self.rust().runtime.spawn(async move {
            let resolver = SessionResolver::new(&debugger);
            let search = find_references_to(&debugger, &resolver, address);
            let result = publish_references(&debugger, &thread, search).await;
            log_later(&thread, result.unwrap_or_else(|e| format!("Error: {e}")));
        });
    }

    fn trace(self: Pin<&mut Self>, over: bool, condition: &QString, max_steps: i32) {
        let text = condition.to_string();
        let thread = self.qt_thread();
        self.spawn_action(move |d| async move {
            let stop_condition = if text.trim().is_empty() {
                None
            } else {
                Some(
                    translate_value(&text, &SessionResolver::new(&d))
                        .map_err(|e| DebugError::Invalid(e.to_string()))?,
                )
            };
            let options = TraceOptions { step_over: over, max_steps: max_steps.max(1) as usize, stop_condition };
            trace_with_progress(&d, options, &thread).await
        });
    }

    fn trace_rows(&self) -> Vec<TraceRow> {
        let Some(debugger) = self.rust().debugger.clone() else { return Vec::new() };
        debugger
            .trace_entries()
            .into_iter()
            .map(|entry| TraceRow {
                address: entry.address,
                bytes: entry.bytes.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(" "),
                changes: entry.changes_text(),
                text: entry.text,
            })
            .collect()
    }

    fn export_trace(self: Pin<&mut Self>, path: &QString) {
        let path = path.to_string();
        let thread = self.qt_thread();
        self.spawn_action(move |d| async move {
            let count = d.export_trace(Path::new(&path)).await?;
            log_later(&thread, format!("{count} trace entries written to {path}"));
            Ok(())
        });
    }

    fn function_graph(&self, address: u64) -> Vec<GraphBlock> {
        let Some(debugger) = self.rust().debugger.clone() else { return Vec::new() };
        let Some(arch) = debugger.arch() else { return Vec::new() };
        let symbols = debugger.symbols();
        let database = debugger.database();
        let Some(module) = symbols.module_at(address) else { return Vec::new() };
        let (entry, within) = match module.symbol_at(address) {
            Some((symbol, _)) if symbol.size > 0 => (symbol.address, symbol.address..symbol.address + symbol.size),
            _ => (address, module.base..module.end),
        };
        let read =
            |at: u64, len: usize| -> Vec<u8> { self.bytes(&debugger, at, len).into_iter().map_while(|b| b).collect() };
        let Some(graph) = self.with_disassembler(arch, |d| build_graph(d, entry, within, 5000, &read)) else {
            return Vec::new();
        };
        let mut blocks: Vec<GraphBlock> = graph
            .blocks
            .iter()
            .map(|block| {
                let mut lines = Vec::new();
                let label = display_label(&symbols, &database, block.start);
                if !label.is_empty() {
                    lines.push(format!("{label}:"));
                }
                for insn in &block.instructions {
                    let row = disasm_row(insn, &symbols, &database, arch);
                    lines.push(format!("{}  {} {}", arch.format_address(insn.address), row.mnemonic, row.operands));
                }
                GraphBlock {
                    start: block.start,
                    truncated: graph.truncated,
                    loading: graph.truncated && !self.rust().fetching.locked().is_empty(),
                    text: lines.join("\n"),
                    edge_targets: block.edges.iter().map(|(target, _)| *target).collect(),
                    edge_labels: block
                        .edges
                        .iter()
                        .map(|(target, _)| {
                            symbols
                                .label(*target)
                                .or_else(|| Some(display_label(&symbols, &database, *target)).filter(|l| !l.is_empty()))
                                .unwrap_or_else(|| arch.format_address(*target))
                        })
                        .collect(),
                    edge_kinds: block
                        .edges
                        .iter()
                        .map(|(_, kind)| match kind {
                            EdgeKind::Unconditional => 0,
                            EdgeKind::Taken => 1,
                            EdgeKind::NotTaken => 2,
                        })
                        .collect(),
                }
            })
            .collect();
        blocks.sort_by_key(|block| block.start != graph.entry);
        blocks
    }

    fn unload_script(self: Pin<&mut Self>) -> bool {
        self.rust_mut().script.unload()
    }

    fn load_script(mut self: Pin<&mut Self>, text: &QString) -> QString {
        if let Err(error) = self.as_mut().rust_mut().script.load(&text.to_string()) {
            return QString::from(error.as_str());
        }
        self.script_state_changed(0, false);
        QString::default()
    }

    fn run_script(mut self: Pin<&mut Self>, single_step: bool) {
        let thread = self.qt_thread();
        let Some(debugger) = self.rust().debugger.clone() else { return log_later(&thread, "gdb is not running") };
        let Some(mut script) = self.as_mut().rust_mut().script.begin() else { return };
        let abort = self.rust().script_abort.clone();
        abort.store(false, Ordering::SeqCst);
        self.rust().runtime.spawn(async move {
            let outcome = run_script_steps(&debugger, &mut script, &abort, single_step, &thread).await;
            if let Err((line, message)) = &outcome {
                log_later(&thread, format!("Script error on line {}: {message}", line + 1));
            }
            // Stay busy until Qt receives the final update, so it cannot land on a later script.
            let _ = thread.queue(move |mut obj| {
                let line = if script.is_finished() { -1 } else { script.next_line() as i32 };
                obj.as_mut().rust_mut().script = ScriptState::Loaded(script);
                match outcome {
                    Ok(()) => obj.script_state_changed(line, false),
                    Err((line, message)) => obj.script_failed(line as i32, QString::from(message.as_str())),
                }
            });
        });
    }

    fn abort_script(self: Pin<&mut Self>) {
        self.rust().script_abort.store(true, Ordering::SeqCst);
    }

    fn execute_python(self: Pin<&mut Self>, code: &QString) {
        let code = code.to_string();
        self.spawn_action(move |d| async move {
            match d.execute_user_command(&format!("python {code}")).await {
                // gdb has already logged the exception with its type and traceback.
                Err(e) if e.to_string().contains("Error occurred in Python") => Ok(()),
                result => result.map(|_| ()),
            }
        });
    }

    fn plugin_catalog(&self) -> Vec<PluginRow> {
        plugin_catalog()
            .iter()
            .map(|p| PluginRow {
                id: p.id.to_owned(),
                name: p.name.to_owned(),
                category: match p.category {
                    PluginCategory::AntiDebug => 0,
                    PluginCategory::AntiVm => 1,
                    PluginCategory::Integration => 2,
                },
                best_effort: p.best_effort,
                description: p.description.to_owned(),
            })
            .collect()
    }

    fn set_enabled_plugins(self: Pin<&mut Self>, ids: &QString) {
        let ids: Vec<String> =
            ids.to_string().split(',').map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned).collect();
        let ida_sync = ids.iter().any(|id| id == "ida_sync");
        let plugins = self.rust().plugins.clone();
        *plugins.ids.locked() = ids;
        let Some(debugger) = self.rust().debugger.clone() else { return };
        // The IDA Pro sync client runs in-process; toggle it now, even with no target.
        debugger.set_ida_sync(ida_sync);
        // The gdb-python countermeasures need a stopped inferior: apply now when there is one,
        // otherwise at the next pause or when the next process starts.
        match debugger.state() {
            DebugState::Paused => {
                let thread = self.qt_thread();
                self.rust().runtime.spawn(async move { plugins.apply(&debugger, &thread).await });
            }
            DebugState::Running => plugins.changed.store(true, Ordering::SeqCst),
            DebugState::NoTarget | DebugState::Loaded | DebugState::Terminated => {}
        }
    }

    fn refresh_plugin_stats(self: Pin<&mut Self>) {
        let thread = self.qt_thread();
        let Some(debugger) = self.rust().debugger.clone() else { return };
        let store = self.rust().plugin_stats.clone();
        self.rust().runtime.spawn(async move {
            if let Ok(stats) = debugger.plugin_stats().await {
                *store.locked() = stats;
                let _ = thread.queue(|obj| obj.plugin_stats_changed());
            }
        });
    }

    fn plugin_stat_rows(&self) -> Vec<PluginStatRow> {
        self.rust()
            .plugin_stats
            .locked()
            .iter()
            .map(|(id, count)| PluginStatRow {
                id: id.clone(),
                name: cutegdb_core::plugin_info(id).map_or_else(|| id.clone(), |p| p.name.to_owned()),
                count: *count,
            })
            .collect()
    }

    fn attach(self: Pin<&mut Self>, pid: u32) {
        self.spawn_connection(move |d| async move { d.attach(pid).await });
    }

    fn source_location(&self) -> SourceLocation {
        let views = self.rust().views.locked();
        views
            .frames
            .iter()
            .find_map(|frame| match (&frame.file, frame.line) {
                (Some(file), Some(line)) => Some(SourceLocation {
                    file: file.clone(),
                    line: i32::try_from(line).unwrap_or(i32::MAX),
                    level: i32::try_from(frame.level).unwrap_or(i32::MAX),
                }),
                _ => None,
            })
            .unwrap_or(SourceLocation { file: String::new(), line: 0, level: 0 })
    }

    fn app_version(&self) -> QString {
        QString::from(env!("CARGO_PKG_VERSION"))
    }

    fn send_input(self: Pin<&mut Self>, text: &QString, eof: bool) -> bool {
        let thread = self.qt_thread();
        let Some(debugger) = self.rust().debugger.clone() else {
            log_later(&thread, "gdb is not running");
            return false;
        };
        // The terminal echoes what is typed, so it shows in the log like a console would.
        let bytes = if eof { vec![0x04] } else { format!("{}\n", text).into_bytes() };
        if let Err(e) = debugger.write_input(&bytes) {
            log_later(&thread, format!("Failed to send input to the program: {e}"));
            return false;
        }
        true
    }

    fn executable_path(&self) -> QString {
        let path = self.rust().debugger.as_ref().and_then(|d| d.executable()).unwrap_or_default();
        QString::from(path.to_string_lossy().as_ref())
    }

    fn process_id(&self) -> u32 {
        self.rust().debugger.as_ref().and_then(|d| d.pid()).unwrap_or(0)
    }

    fn program_arguments(&self) -> QString {
        let args = self.rust().debugger.as_ref().map(|d| d.program_args()).unwrap_or_default();
        QString::from(join_program_arguments(&args).as_str())
    }

    fn set_program_arguments(self: Pin<&mut Self>, arguments: &QString) {
        let args = split_program_arguments(&arguments.to_string());
        self.spawn_action(move |d| async move { d.set_program_args(&args).await });
    }

    fn detach(self: Pin<&mut Self>) {
        self.spawn_action(|d| async move { d.detach().await });
    }

    fn connect_remote(self: Pin<&mut Self>, address: &QString, executable: &QString) {
        let address = address.to_string();
        let executable = executable.to_string();
        self.spawn_connection(move |d| async move {
            let executable = (!executable.trim().is_empty()).then(|| std::path::PathBuf::from(executable.trim()));
            d.connect_remote(address.trim(), executable.as_deref()).await
        });
    }

    fn process_rows(&self) -> Vec<ProcessRow> {
        let own = std::process::id();
        let Ok(entries) = std::fs::read_dir("/proc") else { return Vec::new() };
        let mut rows: Vec<ProcessRow> = entries
            .filter_map(|entry| {
                let pid: u32 = entry.ok()?.file_name().to_str()?.parse().ok()?;
                if pid == own {
                    return None;
                }
                let name = std::fs::read_to_string(format!("/proc/{pid}/comm")).ok()?.trim().to_owned();
                let path = std::fs::read_link(format!("/proc/{pid}/exe"))
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default();
                Some(ProcessRow { pid, name, path })
            })
            .collect();
        rows.sort_by_key(|row| std::cmp::Reverse(row.pid));
        rows
    }

    fn reference_rows(&self) -> Vec<ReferenceRow> {
        self.rust()
            .references
            .rows
            .iter()
            .map(|(address, info, disassembly)| ReferenceRow {
                address: *address,
                disassembly: disassembly.clone(),
                info: info.clone(),
            })
            .collect()
    }

    fn symbol_table(&self) -> Arc<SymbolTable> {
        self.rust().debugger.as_ref().map(|d| d.symbols()).unwrap_or_default()
    }

    fn arch(&self) -> Arch {
        self.rust().debugger.as_ref().and_then(|d| d.arch()).unwrap_or(Arch::X86_64)
    }

    fn current_snapshot(&self) -> Option<Arc<Snapshot>> {
        self.rust().debugger.as_ref()?;
        self.rust().shown_snapshot.borrow().clone()
    }

    fn with_disassembler<T>(&self, arch: Arch, f: impl FnOnce(&Disassembler) -> T) -> Option<T> {
        let mut slot = self.rust().disassembler.borrow_mut();
        if slot.as_ref().is_none_or(|(cached, _)| *cached != arch) {
            *slot = Disassembler::new(arch).ok().map(|d| (arch, d));
        }
        slot.as_ref().map(|(_, d)| f(d))
    }

    /// Cached bytes, starting a background fetch for pages that are not cached yet.
    fn bytes(&self, debugger: &Arc<Debugger>, address: u64, len: usize) -> Vec<Option<u8>> {
        let missing = debugger.missing_pages(address, len);
        if !missing.is_empty() {
            let fresh: Vec<u64> = {
                let mut fetching = self.rust().fetching.locked();
                missing.into_iter().filter(|page| fetching.insert(*page)).collect()
            };
            if !fresh.is_empty() {
                let (debugger, fetching, thread) = (debugger.clone(), self.rust().fetching.clone(), self.qt_thread());
                self.rust().runtime.spawn(async move {
                    for page in &fresh {
                        debugger.read_memory(*page, PAGE_SIZE).await;
                    }
                    fetching.locked().retain(|page| !fresh.contains(page));
                    let _ = thread.queue(|obj| obj.memory_changed());
                });
            }
        }
        debugger.cached_memory(address, len)
    }

    /// Memory for comments: read from the debuggee inside a module, otherwise only what is cached,
    /// so that a number that only looks like an address doesn't send gdb looking.
    fn comment_memory(
        &self,
        debugger: &Arc<Debugger>,
        symbols: &SymbolTable,
        address: u64,
        len: usize,
    ) -> Vec<Option<u8>> {
        if symbols.module_at(address).is_some() {
            self.bytes(debugger, address, len)
        } else {
            debugger.cached_memory(address, len)
        }
    }

    fn auto_comment(
        &self,
        debugger: &Arc<Debugger>,
        insn: &Instruction,
        symbols: &SymbolTable,
        database: &Database,
        arch: Arch,
    ) -> Option<String> {
        let memory = |at: u64, len: usize| self.comment_memory(debugger, symbols, at, len);
        let symbol = |at: u64| Some(display_label(symbols, database, at)).filter(|label| !label.is_empty());
        auto_comment(insn, &CommentContext { arch, memory: &memory, symbol: &symbol })
    }

    /// A label, or else the string, for a value in the stack or the arguments.
    fn value_comment(&self, debugger: &Arc<Debugger>, symbols: &SymbolTable, value: u64) -> Option<String> {
        symbols.label(value).or_else(|| string_at(&self.comment_memory(debugger, symbols, value, MAX_STRING_BYTES)))
    }

    fn read_pointer(&self, debugger: &Arc<Debugger>, address: u64, size: usize) -> Option<u64> {
        let bytes: Option<Vec<u8>> = self.bytes(debugger, address, size).into_iter().collect();
        Some(bytes?.iter().rev().fold(0u64, |acc, b| (acc << 8) | u64::from(*b)))
    }

    /// Whether the instruction just before `address` is a call, i.e. `address` is a return address.
    fn is_return_address(&self, debugger: &Arc<Debugger>, arch: Arch, address: u64) -> bool {
        if arch == Arch::AArch64 {
            return false;
        }
        let Some(start) = address.checked_sub(16) else { return false };
        let bytes = self.bytes(debugger, start, 16);
        let readable = bytes.iter().rev().take_while(|b| b.is_some()).count();
        let code: Vec<u8> = bytes[bytes.len() - readable..].iter().map(|b| b.unwrap_or_default()).collect();
        let code_start = address - code.len() as u64;
        self.with_disassembler(arch, |d| {
            let previous = d.previous_instruction(&code, address)?;
            d.disassemble(&code[(previous - code_start) as usize..], previous, 1).into_iter().next()
        })
        .flatten()
        .is_some_and(|insn| insn.kind == InsnKind::Call)
    }

    fn connection_started(mut self: Pin<&mut Self>) {
        self.as_mut().rust_mut().connections.begin();
        self.restart_availability_changed();
    }

    fn spawn_connection<F, Fut>(mut self: Pin<&mut Self>, action: F)
    where
        F: FnOnce(Arc<Debugger>) -> Fut + Send + 'static,
        Fut: Future<Output = Result<(), DebugError>> + Send + 'static,
    {
        // Disable the action synchronously when the dialog is accepted, before scheduling gdb.
        let pending = PendingConnection(self.qt_thread());
        self.as_mut().connection_started();
        self.spawn_action(move |d| async move {
            let _pending = pending;
            action(d).await
        });
    }

    fn spawn_action<F, Fut>(&self, action: F)
    where
        F: FnOnce(Arc<Debugger>) -> Fut + Send + 'static,
        Fut: Future<Output = Result<(), DebugError>> + Send + 'static,
    {
        let thread = self.qt_thread();
        let Some(debugger) = self.rust().debugger.clone() else { return log_later(&thread, "gdb is not running") };
        self.rust().runtime.spawn(async move {
            let result = action(debugger).await;
            let _ = thread.queue(move |mut obj| {
                if let Err(e) = result {
                    obj.as_mut().log_message(QString::from(e.to_string().as_str()));
                }
                obj.breakpoints_changed();
            });
        });
    }
}

/// A command, script and dialog can be searching concurrently. F12 remains
/// available until the last search has finished, even though the target is paused.
#[derive(Default)]
struct PendingSearches(usize);

impl PendingSearches {
    fn update(&mut self, started: bool) {
        if started {
            self.0 += 1;
        } else {
            self.0 -= 1;
        }
    }

    fn can_pause(&self, state: i32) -> bool {
        state == state_code(DebugState::Running) || (state == state_code(DebugState::Paused) && self.0 != 0)
    }
}

/// Only the Qt thread updates this count. Several requests can be queued on the debugger's
/// lifecycle lock, so one failure cannot re-enable Restart while another is still pending.
#[derive(Default)]
struct PendingConnections(usize);

impl PendingConnections {
    fn begin(&mut self) {
        self.0 += 1;
    }

    fn finish(&mut self) {
        self.0 -= 1;
    }

    fn can_restart(&self, program: bool, attached: bool) -> bool {
        self.0 == 0 && program && !attached
    }
}

/// Balance the request on errors, early returns and cancellation as well as success.
struct PendingConnection(Thread);

impl Drop for PendingConnection {
    fn drop(&mut self) {
        let _ = self.0.queue(|mut obj| {
            obj.as_mut().rust_mut().connections.finish();
            obj.restart_availability_changed();
        });
    }
}

/// Data behind the call stack, threads, memory map, signals and handles views.
#[derive(Default)]
struct ViewCache {
    generation: u64,
    frames: Vec<Frame>,
    threads: Vec<ThreadInfo>,
    map: Vec<Mapping>,
    signals: Vec<SignalInfo>,
    handles: Vec<FileHandle>,
}

impl ViewCache {
    fn begin_refresh(&mut self) -> u64 {
        self.generation += 1;
        self.generation
    }

    fn clear_process(&mut self) {
        self.begin_refresh();
        self.frames.clear();
        self.threads.clear();
        self.map.clear();
        self.handles.clear();
    }

    // Check the ticket and swap the data under the same lock as invalidation.
    // Signal settings belong to gdb and survive switching the process.
    fn publish(
        &mut self,
        generation: u64,
        frames: Vec<Frame>,
        threads: Vec<ThreadInfo>,
        map: Vec<Mapping>,
        handles: Vec<FileHandle>,
    ) -> bool {
        if self.generation != generation {
            return false;
        }
        self.frames = frames;
        self.threads = threads;
        self.map = map;
        self.handles = handles;
        true
    }
}

/// Re-reads the view data after a pause. Queries fail harmlessly if the debuggee resumed meanwhile.
async fn refresh_views(debugger: Arc<Debugger>, views: Arc<Mutex<ViewCache>>, thread: Thread, generation: u64) {
    let frames = debugger.call_stack(256).await.unwrap_or_default();
    let threads = debugger.threads().await.unwrap_or_default();
    let map = debugger.memory_map().await.unwrap_or_default();
    let handles = debugger.open_files().await.unwrap_or_default();
    if views.locked().publish(generation, frames, threads, map, handles) {
        let _ = thread.queue(|obj| obj.views_changed());
    }
}

/// User label at `address`, otherwise the symbol starting exactly there.
fn display_label(symbols: &SymbolTable, database: &Database, address: u64) -> String {
    ModuleAddress::for_annotation(symbols, address)
        .and_then(|location| database.label(&location).map(str::to_owned))
        .or_else(|| symbols.label(address).filter(|l| !l.contains('+')))
        .unwrap_or_default()
}

fn user_comment(symbols: &SymbolTable, database: &Database, address: u64) -> String {
    ModuleAddress::for_annotation(symbols, address)
        .and_then(|location| database.comment(&location).map(str::to_owned))
        .unwrap_or_default()
}

fn disasm_row(insn: &Instruction, symbols: &SymbolTable, database: &Database, arch: Arch) -> DisasmRow {
    let label = insn.target.and_then(|target| database.target_label(symbols, target));
    DisasmRow {
        address: insn.address,
        size: insn.len() as u32,
        bytes: insn.bytes.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(" "),
        mnemonic: insn.mnemonic.clone(),
        operands: display_operands(insn, label.as_deref(), arch),
        kind: kind_code(insn.kind),
        target: insn.target.unwrap_or(0),
        has_target: insn.target.is_some(),
        label: display_label(symbols, database, insn.address),
        comment: user_comment(symbols, database, insn.address),
        auto_comment: false,
    }
}

/// "90 90 cc", "9090CC" → bytes.
fn parse_hex_bytes(text: &str) -> Option<Vec<u8>> {
    let digits: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    if digits.is_empty() || !digits.len().is_multiple_of(2) {
        return None;
    }
    (0..digits.len()).step_by(2).map(|i| u8::from_str_radix(digits.get(i..i + 2)?, 16).ok()).collect()
}

async fn evaluate(debugger: &Debugger, resolver: &SessionResolver, expression: &str) -> Result<u64, String> {
    let gdb_expression = translate_value(expression, resolver).map_err(|e| e.to_string())?;
    debugger.evaluate(&gdb_expression).await.map_err(|e| e.to_string())
}

/// Like `evaluate`, for an address code runs at: a GNU indirect function such as `strlen`
/// becomes the implementation it resolves to, where a breakpoint is hit.
async fn code_address(debugger: &Debugger, resolver: &SessionResolver, expression: &str) -> Result<u64, String> {
    let address = evaluate(debugger, resolver, expression).await?;
    Ok(debugger.code_address(address).await)
}

async fn goto(
    debugger: &Debugger,
    resolver: &SessionResolver,
    thread: &Thread,
    view: i32,
    expression: &str,
) -> Result<Option<String>, String> {
    let address = evaluate(debugger, resolver, expression).await?;
    let _ = thread.queue(move |obj| obj.goto_requested(view, address));
    Ok(None)
}

/// Only a successfully loaded script can be started. While it runs the worker owns it.
#[derive(Default)]
enum ScriptState {
    #[default]
    Editing,
    Loaded(Script),
    Running,
}

impl ScriptState {
    fn unload(&mut self) -> bool {
        if matches!(self, Self::Running) {
            return false;
        }
        *self = Self::Editing;
        true
    }

    fn load(&mut self, text: &str) -> Result<(), String> {
        if !self.unload() {
            return Err("a script is running".into());
        }
        *self = Self::Loaded(Script::parse(text).map_err(|e| e.to_string())?);
        Ok(())
    }

    fn begin(&mut self) -> Option<Script> {
        let mut script = match std::mem::replace(self, Self::Running) {
            Self::Loaded(script) => script,
            other => {
                *self = other;
                return None;
            }
        };
        if script.is_finished() {
            script.reset();
        }
        Some(script)
    }
}

// Menus, commands and scripts all publish the same progress and completion signals.
// Poll the timer alongside the trace so a late tick cannot outlive the trace.
async fn trace_with_progress(debugger: &Debugger, options: TraceOptions, thread: &Thread) -> Result<(), DebugError> {
    let trace = debugger.trace(options);
    tokio::pin!(trace);
    let result = loop {
        tokio::select! {
            biased;
            result = &mut trace => break result,
            () = tokio::time::sleep(Duration::from_millis(500)) => {
                let steps = debugger.trace_steps() as u64;
                let _ = thread.queue(move |obj| obj.trace_progress(steps));
            }
        }
    };
    let _ = thread.queue(|obj| obj.trace_changed());
    result.map(|_| ())
}

// Consecutive literal logs need no target I/O. Send one Qt event with the latest
// line and all the text, including blank lines, before any other command can run.
#[derive(Default)]
struct ScriptBatch {
    logs: Option<(usize, String)>,
    actions: usize,
}

impl ScriptBatch {
    fn log(&mut self, line: usize, text: String) {
        if let Some((last, pending)) = &mut self.logs {
            *last = line;
            pending.push('\n');
            pending.push_str(&text);
        } else {
            self.logs = Some((line, text));
        }
    }

    fn flush(&mut self, thread: &Thread) {
        if let Some((line, text)) = self.logs.take() {
            let _ = thread.queue(move |mut obj| {
                obj.as_mut().script_state_changed(line as i32, true);
                obj.log_message(QString::from(text.as_str()));
            });
        }
    }

    fn full(&self) -> bool {
        self.actions >= 256 || self.logs.as_ref().is_some_and(|(_, text)| text.len() >= 32 * 1024)
    }

    async fn checkpoint(&mut self, thread: &Thread) -> bool {
        let burst = self.logs.is_some();
        self.flush(thread);
        self.actions = 0;
        // Bound the number of outstanding events even for a mix of logs and
        // non-log actions. An async yield alone wouldn't wait for a slow UI.
        let (done, received) = tokio::sync::oneshot::channel();
        let _ = thread.queue(move |_| {
            let _ = done.send(());
        });
        if received.await.is_err() {
            return false;
        }
        if burst {
            // Qt renders pending log text on a 30 ms timer. Give input and
            // that timer time to run even if Qt accepts every batch immediately.
            tokio::time::sleep(Duration::from_millis(4)).await;
        }
        true
    }
}

/// Runs script lines until the script finishes, pauses, fails or is aborted (or after one host action
/// when `single_step`).
async fn run_script_steps(
    debugger: &Arc<Debugger>,
    script: &mut Script,
    abort: &AtomicBool,
    single_step: bool,
    thread: &Thread,
) -> Result<(), (usize, String)> {
    // A line the host could not carry out runs again next time.
    let failed = |script: &mut Script, line: usize, message: String| {
        script.retry(line);
        (line, message)
    };
    // Built again only when the symbols or labels changed.
    let mut resolver: Option<(Arc<SymbolTable>, Arc<Database>, SessionResolver)> = None;
    let mut current_resolver = || {
        let (symbols, database) = (debugger.symbols(), debugger.database());
        let fresh = resolver.as_ref().is_some_and(|(s, d, _)| Arc::ptr_eq(s, &symbols) && Arc::ptr_eq(d, &database));
        if !fresh {
            resolver = Some((symbols, database, SessionResolver::new(debugger)));
        }
        resolver.as_ref().map(|(_, _, r)| r.clone()).expect("just built")
    };
    let mut batch = ScriptBatch::default();
    loop {
        if abort.load(Ordering::SeqCst) {
            batch.flush(thread);
            log_later(thread, "Script aborted");
            return Ok(());
        }
        let step = script.step();
        if !matches!(&step, Ok(ScriptStep::Command { .. })) {
            batch.flush(thread);
        }
        let step = step.map_err(|e| (e.line, e.message))?;
        match step {
            ScriptStep::Busy => {
                tokio::task::yield_now().await;
                continue;
            }
            ScriptStep::Finished => {
                log_later(thread, "Script finished");
                return Ok(());
            }
            ScriptStep::Paused { line } => {
                log_later(thread, format!("Script paused at line {}", line + 1));
                return Ok(());
            }
            ScriptStep::Command { line, text } => {
                let resolver = current_resolver();
                let command = parse_command(&text, &resolver);
                match command {
                    Command::Log(text) if !text.contains(['{', '}']) && debugger.state() != DebugState::Running => {
                        batch.log(line, text);
                    }
                    command => {
                        batch.flush(thread);
                        let _ = thread.queue(move |obj| obj.script_state_changed(line as i32, true));
                        match run_command(debugger, &resolver, command, thread).await {
                            Ok(Some(message)) => log_later(thread, message),
                            Ok(None) => {}
                            Err(e) => return Err(failed(script, line, e)),
                        }
                        wait_until_stopped(debugger, abort).await;
                    }
                }
            }
            ScriptStep::Compare { line, left, right } => {
                let resolver = current_resolver();
                let left = evaluate(debugger, &resolver, &left).await.map_err(|e| failed(script, line, e))?;
                let right = evaluate(debugger, &resolver, &right).await.map_err(|e| failed(script, line, e))?;
                script.set_comparison(left, right);
            }
        }
        if single_step {
            batch.flush(thread);
            return Ok(());
        }
        batch.actions += 1;
        if batch.full() && !batch.checkpoint(thread).await {
            return Ok(()); // The window has gone away.
        }
    }
}

/// Scripts continue once a resumed debuggee has stopped again or exited, however long it runs.
/// A line that didn't resume it goes on at once: sleeping after each one made a script of ten
/// thousand steps spend minutes asleep.
async fn wait_until_stopped(debugger: &Debugger, abort: &AtomicBool) {
    while debugger.state() == DebugState::Running && !abort.load(Ordering::SeqCst) {
        debugger.wait_for_stop(Duration::from_millis(100)).await;
    }
}

/// A title such as `Pattern "55 48": 2 result(s)` and the rows for the References view.
type Found = (String, Vec<(u64, String)>);

async fn find_pattern(
    debugger: &Debugger,
    resolver: &SessionResolver,
    start: u64,
    pattern_text: &str,
    scope: SearchScope,
) -> Result<Found, String> {
    let pattern = Pattern::parse(pattern_text)?;
    let range = match scope {
        SearchScope::AllMemory => None,
        SearchScope::Module => {
            let module = resolver.symbols.module_at(start).ok_or("the start address is not inside a module")?;
            Some(module.base..module.end)
        }
        SearchScope::FirstFrom => {
            let map = debugger.memory_map().await.map_err(|e| e.to_string())?;
            let region =
                map.iter().find(|m| (m.start..m.end).contains(&start)).ok_or("the start address is not mapped")?;
            Some(start..region.end)
        }
    };
    let limit = if scope == SearchScope::FirstFrom { 1 } else { 10_000 };
    let hits = debugger.search_memory(&pattern, range, limit).await.map_err(|e| e.to_string())?;
    let rows: Vec<(u64, String)> = hits.iter().map(|&a| (a, resolver.symbols.label(a).unwrap_or_default())).collect();
    Ok((format!("Pattern \"{pattern_text}\": {} result(s)", rows.len()), rows))
}

async fn find_string_references(
    debugger: &Debugger,
    resolver: &SessionResolver,
    address: u64,
) -> Result<Found, String> {
    let module = resolver.symbols.module_at(address).ok_or("the address is not inside a module")?.name.clone();
    let strings = debugger.string_references(&module).await.map_err(|e| e.to_string())?;
    let rows: Vec<(u64, String)> = strings.iter().map(|r| (r.from, format!("\"{}\"", r.text))).collect();
    Ok((format!("String references in {module}: {} result(s)", rows.len()), rows))
}

async fn find_references_to(debugger: &Debugger, resolver: &SessionResolver, address: u64) -> Result<Found, String> {
    let references = debugger.references_to(address).await.map_err(|e| e.to_string())?;
    let rows: Vec<(u64, String)> = references
        .iter()
        .map(|r| (r.from, format!("{:?} {}", r.kind, resolver.symbols.label(r.from).unwrap_or_default())))
        .collect();
    Ok((format!("References to {}: {} result(s)", describe_address(resolver, address), rows.len()), rows))
}

/// Stores search results for the References view and returns their title. Their instructions are
/// read and disassembled here, not while the window draws them: ten thousand results took the
/// window tens of seconds, each fetched page redrawing them all.
async fn publish_references(
    debugger: &Debugger,
    thread: &Thread,
    search: impl Future<Output = Result<Found, String>>,
) -> Result<String, String> {
    let pause = debugger.snapshot().ok_or("the debuggee is not paused")?;
    let (title, rows) = search.await?;
    let Some(described) = describe_references(debugger, &pause, rows).await else { return Ok(title) };
    let shown = title.clone();
    let _ = thread.queue(move |mut obj| {
        // A process may have exited or stopped again during disassembly, or
        // while the result was queued. Never reopen the tab with stale rows.
        let current =
            obj.rust().debugger.as_ref().filter(|d| d.state() == DebugState::Paused).and_then(|d| d.snapshot());
        if obj.as_mut().rust_mut().references.publish(&pause, current, described) {
            obj.references_changed(QString::from(shown.as_str()));
        }
    });
    Ok(title)
}

/// Adds each result's instruction, as the CPU view shows it (`call hello.add`).
async fn describe_references(
    debugger: &Debugger,
    pause: &Arc<Snapshot>,
    rows: Vec<(u64, String)>,
) -> Option<Vec<(u64, String, String)>> {
    let arch = pause.arch;
    let mut code = Vec::with_capacity(rows.len());
    for (address, _) in &rows {
        if debugger.state() != DebugState::Paused || !Arc::ptr_eq(&debugger.snapshot()?, pause) {
            return None;
        }
        let bytes: Vec<u8> =
            debugger.read_memory(*address, arch.max_instruction_len()).await.into_iter().map_while(|b| b).collect();
        code.push(bytes);
    }
    // Capstone's handle can't be held across an await.
    let Ok(disassembler) = Disassembler::new(arch) else {
        return Some(rows.into_iter().map(|(address, info)| (address, info, String::new())).collect());
    };
    let (symbols, database) = (debugger.symbols(), debugger.database());
    let mut described = Vec::with_capacity(rows.len());
    for ((address, info), bytes) in rows.into_iter().zip(code) {
        let disassembly = disassembler
            .disassemble(&bytes, address, 1)
            .into_iter()
            .next()
            .map(|insn| {
                let row = disasm_row(&insn, &symbols, &database, arch);
                if row.operands.is_empty() { row.mnemonic } else { format!("{} {}", row.mnemonic, row.operands) }
            })
            .unwrap_or_else(|| "???".to_owned());
        described.push((address, info, disassembly));
    }
    Some(described)
}

/// `0000555555555149 <hello.add>`.
fn describe_address(resolver: &SessionResolver, address: u64) -> String {
    match resolver.symbols.label(address) {
        Some(label) => format!("{} <{label}>", resolver.arch.format_address(address)),
        None => resolver.arch.format_address(address),
    }
}

async fn set_breakpoints_enabled(
    debugger: &Debugger,
    numbers: Vec<u32>,
    enabled: bool,
) -> Result<Option<String>, String> {
    let count = numbers.len();
    for number in numbers {
        debugger.set_breakpoint_enabled(number, enabled).await.map_err(|e| e.to_string())?;
    }
    Ok(Some(format!("{count} breakpoint(s) {}", if enabled { "enabled" } else { "disabled" })))
}

/// The code and log breakpoints at the address `target` names, or all of them without one. An
/// address without any is an error.
async fn breakpoints_for(
    debugger: &Debugger,
    resolver: &SessionResolver,
    target: Option<String>,
) -> Result<Vec<u32>, String> {
    let address = match target {
        Some(expression) => Some(code_address(debugger, resolver, &expression).await?),
        None => None,
    };
    let numbers: Vec<u32> = debugger
        .breakpoint_list()
        .into_iter()
        .filter(|b| b.is_code() || b.kind == BreakpointKind::Log)
        .filter(|b| address.is_none_or(|a| b.address == Some(a)))
        .map(|b| b.number)
        .collect();
    match address {
        Some(a) if numbers.is_empty() => Err(format!("No breakpoint at {}", resolver.arch.format_address(a))),
        _ => Ok(numbers),
    }
}

/// x64dbg's log text with its `{format:expression}` placeholders filled in.
async fn format_log(debugger: &Debugger, resolver: &SessionResolver, text: &str) -> Result<String, String> {
    let mut out = String::new();
    for part in parse_log_text(text).map_err(|e| e.to_string())? {
        let (format, expression) = match part {
            LogPart::Text(text) => {
                out.push_str(&text);
                continue;
            }
            LogPart::Value { format, expression } => (format, expression),
        };
        let value = evaluate(debugger, resolver, &expression).await?;
        let width = resolver.arch.pointer_size();
        match format {
            'd' if width == 4 => out.push_str(&(value as u32 as i32).to_string()),
            'd' => out.push_str(&(value as i64).to_string()),
            'u' => out.push_str(&value.to_string()),
            'p' => out.push_str(&format!("{value:0w$X}", w = width * 2)),
            'a' => {
                out.push_str(&resolver.arch.format_address(value));
                if let Some(label) = debugger.database().target_label(&resolver.symbols, value) {
                    out.push_str(&format!(" <{label}>"));
                }
            }
            's' => {
                let bytes: Vec<u8> = debugger.read_memory(value, 512).await.into_iter().map_while(|b| b).collect();
                let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
                let text = String::from_utf8_lossy(&bytes[..end]);
                out.push('"');
                out.push_str(&text.escape_debug().to_string());
                out.push('"');
            }
            'i' => {
                let instruction = debugger
                    .instruction_at(value)
                    .await
                    .ok_or_else(|| format!("no instruction at {}", resolver.arch.format_address(value)))?;
                out.push_str(&instruction.text());
            }
            _ => out.push_str(&format!("{value:X}")),
        }
    }
    Ok(out)
}

/// Sets the condition `text` (an x64dbg expression), or removes it when `text` is empty.
async fn set_breakpoint_condition(debugger: &Debugger, number: u32, text: &str) -> Result<(), DebugError> {
    let text = text.trim();
    let shown = debugger.breakpoint_list().iter().find(|bp| bp.number == number).map(shown_condition);
    if shown.as_deref() == Some(text) {
        // Confirmed without a change. A condition set by a gdb command is shown in gdb's syntax,
        // which would not mean the same as an x64dbg expression.
        return Ok(());
    }
    if text.is_empty() {
        return debugger.set_breakpoint_condition(number, "").await;
    }
    let condition =
        translate_expression(text, &SessionResolver::new(debugger)).map_err(|e| DebugError::Invalid(e.to_string()))?;
    debugger.set_translated_condition(number, &condition, text).await
}

/// A breakpoint's condition as the user entered it.
fn shown_condition(bp: &Breakpoint) -> String {
    bp.condition_text.as_ref().or(bp.condition.as_ref()).cloned().unwrap_or_default()
}

/// The address a watchpoint expression such as `*(unsigned int*)0x4010` watches.
fn watched_address(expression: &str) -> Option<u64> {
    let mut addresses = expression
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter_map(|word| word.strip_prefix("0x").and_then(|hex| u64::from_str_radix(hex, 16).ok()));
    let first = addresses.next()?;
    addresses.next().is_none().then_some(first)
}

/// Whether a watchpoint's expression refers to `address`, as in `*(unsigned int*)0x4010`.
fn watches_address(expression: &str, address: u64) -> bool {
    expression
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .any(|word| word.strip_prefix("0x").and_then(|hex| u64::from_str_radix(hex, 16).ok()) == Some(address))
}

/// The two hardware kinds have different MI representations. Watchpoints usually have
/// no `addr` and record the watched address in `what`.
fn matches_hardware(bp: &Breakpoint, address: Option<u64>) -> bool {
    match bp.kind {
        BreakpointKind::Hardware => address.is_none_or(|a| bp.address == Some(a)),
        BreakpointKind::Watchpoint(_) => {
            address.is_none_or(|a| bp.address == Some(a) || watches_address(&bp.location, a))
        }
        _ => false,
    }
}

async fn hardware_breakpoints_for(
    debugger: &Debugger,
    resolver: &SessionResolver,
    target: Option<String>,
) -> Result<Vec<u32>, String> {
    let address = match target {
        Some(expression) => Some(code_address(debugger, resolver, &expression).await?),
        None => None,
    };
    let numbers: Vec<_> =
        debugger.breakpoint_list().into_iter().filter(|bp| matches_hardware(bp, address)).map(|bp| bp.number).collect();
    if let Some(a) = address
        && numbers.is_empty()
    {
        return Err(format!("No hardware breakpoint at {}", resolver.arch.format_address(a)));
    }
    Ok(numbers)
}

/// Execution breakpoints use a debug register directly; data access becomes a watchpoint on the
/// `size` bytes at `address`.
async fn set_hardware_breakpoint(
    debugger: &Debugger,
    address: u64,
    access: HardwareAccess,
    size: usize,
) -> Result<(), DebugError> {
    let data_type = match size {
        1 => "unsigned char",
        2 => "unsigned short",
        4 => "unsigned int",
        _ => "unsigned long long",
    };
    let lvalue = format!("*({data_type}*)0x{address:x}");
    match access {
        HardwareAccess::Execute => debugger.set_breakpoint(address, true).await.map(|_| ()),
        HardwareAccess::Write => debugger.set_watchpoint(&lvalue, WatchAccess::Write).await.map(|_| ()),
        HardwareAccess::Read => debugger.set_watchpoint(&lvalue, WatchAccess::Read).await.map(|_| ()),
        HardwareAccess::ReadWrite => debugger.set_watchpoint(&lvalue, WatchAccess::ReadWrite).await.map(|_| ()),
    }
}

/// x64dbg's memory breakpoint: a watchpoint on the pointer-sized value at `address`, which is
/// deleted when it is hit unless `restore` is set. Execution is an execution breakpoint.
async fn set_memory_breakpoint(
    debugger: &Debugger,
    resolver: &SessionResolver,
    address: u64,
    access: HardwareAccess,
    restore: bool,
) -> Result<Option<String>, String> {
    let watch = match access {
        HardwareAccess::Execute => {
            debugger.set_execution_watchpoint(address, restore).await.map_err(|e| e.to_string())?;
            return Ok(None);
        }
        HardwareAccess::Write => WatchAccess::Write,
        HardwareAccess::Read => WatchAccess::Read,
        HardwareAccess::ReadWrite => WatchAccess::ReadWrite,
    };
    let data_type = if resolver.arch.pointer_size() == 4 { "unsigned int" } else { "unsigned long long" };
    let number =
        debugger.set_watchpoint(&format!("*({data_type}*)0x{address:x}"), watch).await.map_err(|e| e.to_string())?;
    if !restore {
        debugger.set_one_shot(number);
    }
    Ok(Some(format!(
        "Memory breakpoint {number} watches the {} bytes at {}{}. (gdb watches a few bytes through a debug register, not \
         the whole page as x64dbg does.)",
        resolver.arch.pointer_size(),
        resolver.arch.format_address(address),
        if restore { "" } else { " until it is hit" }
    )))
}

async fn run_command(
    debugger: &Arc<Debugger>,
    resolver: &SessionResolver,
    command: Command,
    thread: &Thread,
) -> Result<Option<String>, String> {
    // Commands from both the command bar and scripts start on a worker thread.
    let _pending = if matches!(&command, Command::Attach(_) | Command::ConnectRemote { .. }) {
        thread.queue(|obj| obj.connection_started()).ok().map(|()| PendingConnection(thread.clone()))
    } else {
        None
    };
    let done = |result: Result<(), DebugError>| result.map(|_| None).map_err(|e| e.to_string());
    match command {
        Command::Run(None) => done(debugger.run().await),
        Command::Run(Some(expression)) => {
            let address = code_address(debugger, resolver, &expression).await?;
            done(debugger.run_to(address).await)
        }
        Command::Pause => done(debugger.pause().await),
        Command::StepInto => done(debugger.step_into().await),
        Command::StepOver => done(debugger.step_over().await),
        Command::ExecuteTillReturn => done(debugger.execute_till_return().await),
        Command::RunToUserCode => done(debugger.run_to_user_code().await),
        Command::Stop => done(debugger.stop().await),
        Command::Attach(expression) => {
            let pid = evaluate(debugger, resolver, &expression).await?;
            let pid = u32::try_from(pid).map_err(|_| format!("invalid process id {pid:#x}"))?;
            // As in x64dbg, the number is hex; a decimal id from ps or top is easily typed as is.
            let text = expression.trim();
            if !Path::new(&format!("/proc/{pid}")).exists()
                && text.bytes().all(|b| b.is_ascii_digit())
                && Path::new(&format!("/proc/{text}")).exists()
            {
                return Err(format!(
                    "there is no process {pid} (0x{pid:x}): numbers are hex, as in x64dbg. For process {text}, write attach .{text}"
                ));
            }
            done(debugger.attach(pid).await)
        }
        Command::Detach => done(debugger.detach().await),
        Command::Trace { over, condition, max_steps } => {
            let stop_condition = translate_value(&condition, resolver).map_err(|e| e.to_string())?;
            // x64dbg's default maximum trace count.
            let max_steps = match max_steps {
                Some(expression) => evaluate(debugger, resolver, &expression).await? as usize,
                None => 50_000,
            };
            let options = TraceOptions { step_over: over, max_steps, stop_condition: Some(stop_condition) };
            done(trace_with_progress(debugger, options, thread).await)
        }
        Command::ConnectRemote { address, executable } => {
            done(debugger.connect_remote(&address, executable.as_deref().map(Path::new)).await)
        }
        Command::Restart => done(debugger.restart().await),
        Command::Start { path, arguments } => {
            let args = split_program_arguments(&arguments.unwrap_or_default());
            debugger.load(Path::new(&path), &args).await.map_err(|e| e.to_string())?;
            done(debugger.start().await)
        }
        Command::SetBreakpoint(expression) => {
            let address = code_address(debugger, resolver, &expression).await?;
            if debugger.breakpoints().contains(&address) {
                return Ok(Some(format!("Breakpoint already set at {}!", resolver.arch.format_address(address))));
            }
            done(debugger.toggle_breakpoint(address).await.map(|_| ()))
        }
        // Code and log breakpoints, which x64dbg keeps as one breakpoint.
        Command::DeleteBreakpoint(target) => {
            let numbers = breakpoints_for(debugger, resolver, target).await?;
            let count = numbers.len();
            for number in numbers {
                debugger.delete_breakpoint(number).await.map_err(|e| e.to_string())?;
            }
            Ok(Some(format!("{count} breakpoint(s) deleted")))
        }
        Command::EnableBreakpoint(ref target) | Command::DisableBreakpoint(ref target) => {
            let numbers = match target {
                Some(_) => breakpoints_for(debugger, resolver, target.clone()).await?,
                None => debugger.breakpoint_list().iter().map(|b| b.number).collect(),
            };
            set_breakpoints_enabled(debugger, numbers, matches!(command, Command::EnableBreakpoint(_))).await
        }
        Command::EnableHardwareBreakpoint(ref target) | Command::DisableHardwareBreakpoint(ref target) => {
            let numbers = hardware_breakpoints_for(debugger, resolver, target.clone()).await?;
            set_breakpoints_enabled(debugger, numbers, matches!(command, Command::EnableHardwareBreakpoint(_))).await
        }
        Command::SetHardwareBreakpoint { address, access, size } => {
            let address = code_address(debugger, resolver, &address).await?;
            done(set_hardware_breakpoint(debugger, address, access, size).await)
        }
        Command::SetMemoryBreakpoint { address, access, restore } => {
            let address = evaluate(debugger, resolver, &address).await?;
            set_memory_breakpoint(debugger, resolver, address, access, restore).await
        }
        Command::DeleteHardwareBreakpoint(target) | Command::DeleteMemoryBreakpoint(target) => {
            for number in hardware_breakpoints_for(debugger, resolver, target).await? {
                debugger.delete_breakpoint(number).await.map_err(|e| e.to_string())?;
            }
            Ok(None)
        }
        Command::SetBreakpointCondition { address, condition } => {
            let address = code_address(debugger, resolver, &address).await?;
            let bp = debugger
                .breakpoint_at(address)
                .ok_or_else(|| format!("No breakpoint at {}", resolver.arch.format_address(address)))?;
            set_breakpoint_condition(debugger, bp.number, &condition).await.map_err(|e| e.to_string())?;
            Ok(Some(format!("Breakpoint {} condition set", bp.number)))
        }
        Command::SetBreakpointLog { address, text } => {
            let address = code_address(debugger, resolver, &address).await?;
            let (format, args) = translate_log_text(&text, resolver).map_err(|e| e.to_string())?;
            done(debugger.set_log_breakpoint(address, &format!("{format}\n"), &args, Some(&text)).await.map(|_| ()))
        }
        Command::SetComment { address, text } => {
            let address = evaluate(debugger, resolver, &address).await?;
            debugger.set_comment(address, &text).map_err(|e| e.to_string())?;
            Ok(Some(format!("Comment set at {}", resolver.arch.format_address(address))))
        }
        Command::DeleteComment(address) => {
            let address = evaluate(debugger, resolver, &address).await?;
            done(debugger.set_comment(address, ""))
        }
        Command::SetLabel { address, name } => {
            let address = evaluate(debugger, resolver, &address).await?;
            debugger.set_label(address, &name).map_err(|e| e.to_string())?;
            Ok(Some(format!("Label \"{name}\" set at {}", resolver.arch.format_address(address))))
        }
        Command::DeleteLabel(address) => {
            let address = evaluate(debugger, resolver, &address).await?;
            done(debugger.set_label(address, ""))
        }
        Command::SetBookmark(address) => {
            let address = evaluate(debugger, resolver, &address).await?;
            if !debugger.is_bookmarked(address) {
                debugger.toggle_bookmark(address).map_err(|e| e.to_string())?;
            }
            Ok(None)
        }
        Command::DeleteBookmark(address) => {
            let address = evaluate(debugger, resolver, &address).await?;
            if debugger.is_bookmarked(address) {
                debugger.toggle_bookmark(address).map_err(|e| e.to_string())?;
            }
            Ok(None)
        }
        Command::Assemble { address, instruction, fill_nops } => {
            let address = evaluate(debugger, resolver, &address).await?;
            done(debugger.assemble_at(address, &instruction, fill_nops).await.map(|_| ()))
        }
        Command::FindPattern { start, pattern, scope } => {
            let search = async {
                let start = evaluate(debugger, resolver, &start).await?;
                find_pattern(debugger, resolver, start, &pattern, scope).await
            };
            publish_references(debugger, thread, search).await.map(Some)
        }
        Command::StringReferences(target) => {
            let search = async {
                let address = match target {
                    Some(expression) => evaluate(debugger, resolver, &expression).await?,
                    None => debugger.snapshot().map(|s| s.pc).ok_or("the debuggee is not paused")?,
                };
                find_string_references(debugger, resolver, address).await
            };
            publish_references(debugger, thread, search).await.map(Some)
        }
        Command::FindReferences(expression) => {
            let search = async {
                let address = evaluate(debugger, resolver, &expression).await?;
                find_references_to(debugger, resolver, address).await
            };
            publish_references(debugger, thread, search).await.map(Some)
        }
        Command::GotoDisassembly(expression) => goto(debugger, resolver, thread, VIEW_DISASSEMBLY, &expression).await,
        Command::GotoDump(expression) => goto(debugger, resolver, thread, VIEW_DUMP, &expression).await,
        Command::GotoStack(expression) => goto(debugger, resolver, thread, VIEW_STACK, &expression).await,
        Command::Assign { target, value } => {
            let expression = translate_assignment(&target, &value, resolver).map_err(|e| e.to_string())?;
            done(debugger.assign(&expression).await)
        }
        Command::Evaluate(expression) => {
            let value = evaluate(debugger, resolver, &expression).await?;
            let signed = if resolver.arch.pointer_size() == 4 { i64::from(value as u32 as i32) } else { value as i64 };
            let decimal = if signed < 0 { format!("{value}, {signed}") } else { format!("{value}") };
            let label = debugger
                .database()
                .target_label(&resolver.symbols, value)
                .map(|l| format!(" <{l}>"))
                .unwrap_or_default();
            Ok(Some(format!("{expression}: {value:X} ({decimal}){label}")))
        }
        Command::ClearLog => {
            let _ = thread.queue(|obj| obj.clear_log_requested());
            Ok(None)
        }
        Command::Log(text) => format_log(debugger, resolver, &text).await.map(Some),
        Command::Skip => {
            let pc = evaluate(debugger, resolver, "cip").await?;
            let instruction =
                debugger.instruction_at(pc).await.ok_or_else(|| format!("skip: no instruction at {pc:X}"))?;
            done(debugger.assign(&format!("$pc = 0x{:x}", pc + instruction.len() as u64)).await)
        }
        Command::Refused(message) => Err(message),
        Command::Gdb(line) => debugger.execute_user_command(&line).await.map_err(|e| e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn script_batches_keep_blank_lines_and_bound_both_work_and_text() {
        let mut batch = ScriptBatch::default();
        batch.log(0, "one".into());
        batch.log(1, String::new());
        batch.log(7, "three".into());
        assert_eq!(batch.logs.take(), Some((7, "one\n\nthree".into())));
        batch.log(8, "a".repeat(32 * 1024 - 1));
        assert!(!batch.full());
        batch.log(9, String::new());
        assert!(batch.full());
        batch.logs = None;
        batch.actions = 255;
        assert!(!batch.full());
        batch.actions += 1;
        assert!(batch.full());
    }

    #[test]
    fn pause_action_tracks_searches_even_while_paused() {
        let mut searches = PendingSearches::default();
        let paused = state_code(DebugState::Paused);
        assert!(!searches.can_pause(paused));
        assert!(searches.can_pause(state_code(DebugState::Running)));
        searches.update(true);
        assert!(searches.can_pause(paused));
        assert!(!searches.can_pause(state_code(DebugState::Terminated)));
        searches.update(true);
        searches.update(false);
        assert!(searches.can_pause(paused), "another search is still active");
        searches.update(false);
        assert!(!searches.can_pause(paused));
    }

    #[test]
    fn delayed_search_cannot_replace_results_from_another_stop() {
        let pause = Arc::new(Snapshot {
            arch: Arch::X86_64,
            pc: 42,
            sp: 24,
            thread_id: Some(1),
            reason: StopReason::Pause,
            registers: vec![],
        });
        let mut references = References::default();
        let rows = vec![(42, "first".into(), "nop".into())];
        assert!(references.publish(&pause, Some(pause.clone()), rows));
        let later = Arc::new((*pause).clone()); // Even the same PC can belong to another stop.
        assert!(!references.publish(&pause, Some(later), vec![]));
        assert_eq!(references.rows[0].1, "first");
        references.rows.clear();
        assert!(!references.publish(&pause, None, vec![(42, "obsolete".into(), "nop".into())]));
        assert!(references.rows.is_empty());
    }

    #[test]
    fn stale_views_cannot_publish_after_exit_or_another_pause() {
        let views = Arc::new(Mutex::new(ViewCache::default()));
        let generation = views.locked().begin_refresh();
        let (release, pending) = std::sync::mpsc::channel();
        let worker = views.clone();
        let delayed = std::thread::spawn(move || {
            let frames = vec![Frame { level: 0, address: 42, function: None, file: None, line: None }];
            let threads = vec![ThreadInfo {
                id: 1,
                lwp: None,
                target_id: "old".into(),
                name: None,
                address: Some(42),
                function: None,
                running: false,
                current: true,
            }];
            let map = vec![Mapping { start: 1, end: 99, offset: 0, perms: "r--".into(), path: "old".into() }];
            let handles = pending.recv().unwrap();
            worker.locked().publish(generation, frames, threads, map, handles)
        });
        views.locked().clear_process();
        release.send(vec![FileHandle { fd: 9, target: "old".into() }]).unwrap();
        assert!(!delayed.join().unwrap());
        let mut cache = views.locked();
        assert!(
            cache.frames.is_empty() && cache.threads.is_empty() && cache.map.is_empty() && cache.handles.is_empty()
        );
        let previous = cache.begin_refresh();
        let latest = cache.begin_refresh();
        let handles = vec![FileHandle { fd: 10, target: "new".into() }];
        assert!(cache.publish(latest, vec![], vec![], vec![], handles));
        assert!(!cache.publish(previous, vec![], vec![], vec![], vec![]));
        assert_eq!(cache.handles[0].target, "new");
        cache.clear_process();
        assert!(cache.handles.is_empty());
    }

    #[test]
    fn restart_waits_for_all_connections_and_a_local_program() {
        let mut pending = PendingConnections::default();
        assert!(!pending.can_restart(false, false));
        assert!(pending.can_restart(true, false));
        pending.begin();
        pending.begin();
        assert!(!pending.can_restart(true, false));
        pending.finish();
        assert!(!pending.can_restart(true, false), "another connection is still queued");
        pending.finish();
        assert!(!pending.can_restart(true, true), "attached and remote targets cannot restart");
        assert!(pending.can_restart(true, false), "after failure or detach a local program can restart");
    }

    #[test]
    fn failed_load_and_unload_leave_no_runnable_script() {
        let mut state = ScriptState::default();
        state.load("log old").unwrap();
        let mut finished = state.begin().unwrap();
        assert!(matches!(finished.step(), Ok(ScriptStep::Command { .. })));
        assert!(finished.is_finished());
        state = ScriptState::Loaded(finished);
        assert!(state.load("jmp missing").is_err());
        assert!(state.begin().is_none());
        state.load("log new").unwrap();
        assert!(state.unload());
        assert!(state.begin().is_none());
    }

    #[test]
    fn running_script_cannot_be_replaced_or_reentered() {
        let mut state = ScriptState::default();
        state.load("log first\nlog second").unwrap();
        let mut running = state.begin().unwrap();
        assert!(!state.unload());
        assert!(state.load("log another").is_err());
        assert!(state.begin().is_none());
        assert!(matches!(running.step(), Ok(ScriptStep::Command { line: 0, .. })));
        state = ScriptState::Loaded(running);
        let mut resumed = state.begin().unwrap();
        assert_eq!(resumed.step().unwrap(), ScriptStep::Command { line: 1, text: "log second".into() });
        state = ScriptState::Loaded(resumed);
        assert_eq!(state.begin().unwrap().next_line(), 0);
    }

    #[test]
    fn watchpoints_are_matched_by_their_exact_address() {
        assert!(watches_address("*(unsigned int*)0x4010", 0x4010));
        assert!(watches_address("-location *(unsigned char*)0x7FFE4010", 0x7ffe_4010));
        assert!(!watches_address("*(unsigned int*)0x40108", 0x4010));
        assert!(!watches_address("counter", 0x4010));
    }

    #[test]
    fn hardware_commands_target_execute_and_data_breakpoints_only() {
        let mut bp = Breakpoint {
            kind: BreakpointKind::Software,
            number: 1,
            address: Some(0x4010),
            location: "*0x4010".into(),
            enabled: true,
            temporary: false,
            hits: 0,
            ignore_count: 0,
            condition: None,
            condition_text: None,
            log_text: None,
        };
        for kind in [BreakpointKind::Software, BreakpointKind::Log] {
            bp.kind = kind;
            assert!(!matches_hardware(&bp, None));
            assert!(!matches_hardware(&bp, Some(0x4010)));
        }
        bp.kind = BreakpointKind::Hardware;
        assert!(matches_hardware(&bp, None));
        assert!(matches_hardware(&bp, Some(0x4010)));
        assert!(!matches_hardware(&bp, Some(0x4020)));
        bp.address = None;
        bp.location = "*(unsigned int*)0x4020".into();
        for access in [WatchAccess::Read, WatchAccess::Write, WatchAccess::ReadWrite] {
            bp.kind = BreakpointKind::Watchpoint(access);
            assert!(matches_hardware(&bp, None));
            assert!(matches_hardware(&bp, Some(0x4020)));
            assert!(!matches_hardware(&bp, Some(0x4010)));
        }
    }

    #[test]
    fn watched_addresses_are_read_from_the_expression() {
        assert_eq!(watched_address("*(unsigned long long*)0x7ffe4010"), Some(0x7ffe_4010));
        assert_eq!(watched_address("-location *(unsigned char*)0x10"), Some(0x10));
        assert_eq!(watched_address("counter"), None);
        assert_eq!(watched_address("*(int*)0x10 + *(int*)0x20"), None);
    }
}
