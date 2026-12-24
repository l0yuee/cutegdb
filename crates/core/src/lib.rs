//! Debugger core: target state, registers, memory, symbols and disassembly on top of GDB/MI.

mod arch;
mod assembler;
mod breakpoints;
mod database;
mod debugger;
mod disasm;
pub mod expr;
mod format;
mod graph;
mod ida_sync;
mod insn_info;
mod inspect;
pub mod log;
mod memory;
mod plugins;
mod pty;
mod registers;
mod search;
mod symbols;
mod util;

pub use arch::Arch;
pub use assembler::{AsmError, assemble, resolve_address};
pub use breakpoints::{Breakpoint, BreakpointKind, WatchAccess, parse_breakpoint, parse_breakpoint_table};
pub use database::{
    Annotation, DATABASE_VERSION, Database, ExportReport, ModuleAddress, OpenProblem, Patch, SavedBreakpoint,
    database_path, database_path_in, database_path_of, default_database_dir, export_patched_file, file_offset,
    legacy_database_path,
};
pub use debugger::{
    DebugError, DebugEvent, DebugState, Debugger, Snapshot, StopReason, TraceEntry, TraceOptions, resolve_name,
};
pub use disasm::{Disassembler, InsnKind, Instruction, Reference, ReferenceKind};
pub use format::{display_operands, format_operands};
pub use graph::{Block, EdgeKind, FunctionGraph, build_graph};
pub use ida_sync::{IdaRequest, RetSyncClient, RetSyncConfig};
pub use insn_info::{
    CommentContext, InfoContext, MAX_STRING_BYTES, auto_comment, describe_instruction, jump_taken, string_at,
};
pub use inspect::{
    FileHandle, Frame, SignalInfo, ThreadInfo, parse_frames, parse_process_id, parse_signals, parse_threads,
};
pub use memory::{MemoryCache, PAGE_SIZE};
pub use plugins::{PluginCategory, PluginInfo, catalog as plugin_catalog, info as plugin_info};
pub use registers::{RegValue, Register, parse_value};
pub use search::{FoundString, Pattern, StringReference, find_strings, referenced_string};
pub use symbols::{Mapping, Module, Symbol, SymbolTable, parse_proc_mappings};
