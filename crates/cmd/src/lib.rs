//! x64dbg command-bar syntax: expressions and commands, translated for gdb.

mod command;
mod expr;
mod log;
mod script;

pub use command::{
    Command, HardwareAccess, SearchScope, check_label_name, join_program_arguments, parse_command,
    split_program_arguments,
};
pub use expr::{
    ExprError, Resolver, is_gdb_command_word, is_register, looks_like_expression, translate_assignment,
    translate_expression, translate_value,
};
pub use log::{LogPart, parse_log_text, translate_log_text};
pub use script::{Script, ScriptError, ScriptStep};
