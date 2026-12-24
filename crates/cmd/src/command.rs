//! x64dbg commands recognised in the command bar; anything else is passed to gdb.

use crate::expr::{Resolver, looks_like_expression, translate_assignment, translate_expression};

/// A parsed command-bar line. Expression arguments stay in x64dbg syntax; translate them with
/// `translate_expression` when executing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// `run [addr]`: continue, or run until `addr`.
    Run(Option<String>),
    Pause,
    StepInto,
    StepOver,
    ExecuteTillReturn,
    RunToUserCode,
    /// `ticnd condition[, maxsteps]` (into) / `tocnd condition[, maxsteps]` (over).
    Trace {
        over: bool,
        condition: String,
        max_steps: Option<String>,
    },
    Start {
        path: String,
        arguments: Option<String>,
    },
    /// `attach pid`; like every x64dbg number the pid is hex (`.1234` for decimal).
    Attach(String),
    Detach,
    /// `remote host:port[, executable]`.
    ConnectRemote {
        address: String,
        executable: Option<String>,
    },
    Stop,
    Restart,
    SetBreakpoint(String),
    /// No address means all breakpoints.
    DeleteBreakpoint(Option<String>),
    EnableBreakpoint(Option<String>),
    DisableBreakpoint(Option<String>),
    /// `bph address[, r|w|x][, size]`.
    SetHardwareBreakpoint {
        address: String,
        access: HardwareAccess,
        size: usize,
    },
    DeleteHardwareBreakpoint(Option<String>),
    EnableHardwareBreakpoint(Option<String>),
    DisableHardwareBreakpoint(Option<String>),
    /// `bpm address[, restore][, a|r|w|x]`; without `restore` it is deleted when it is hit.
    SetMemoryBreakpoint {
        address: String,
        access: HardwareAccess,
        restore: bool,
    },
    DeleteMemoryBreakpoint(Option<String>),
    /// `bpcond address, condition`; the condition is an x64dbg expression.
    SetBreakpointCondition {
        address: String,
        condition: String,
    },
    /// `bplog address, text` with `{expression}` placeholders.
    SetBreakpointLog {
        address: String,
        text: String,
    },
    /// `cmt address, text`.
    SetComment {
        address: String,
        text: String,
    },
    DeleteComment(String),
    /// `lbl address, name`.
    SetLabel {
        address: String,
        name: String,
    },
    DeleteLabel(String),
    SetBookmark(String),
    DeleteBookmark(String),
    /// `asm address, "instruction"[, fillnop]`.
    Assemble {
        address: String,
        instruction: String,
        fill_nops: bool,
    },
    /// `find start, pattern` / `findall start, pattern` / `findallmem start, pattern`.
    FindPattern {
        start: String,
        pattern: String,
        scope: SearchScope,
    },
    /// `strref [address]`: string references in the module containing the address (default: cip).
    StringReferences(Option<String>),
    /// `reffind address`: code referring to the address.
    FindReferences(String),
    GotoDisassembly(String),
    GotoDump(String),
    GotoStack(String),
    Assign {
        target: String,
        value: String,
    },
    Evaluate(String),
    ClearLog,
    Log(String),
    /// `skip`: move cip past the current instruction without executing it.
    Skip,
    /// A line that must not be passed to gdb, because there it means something else; the
    /// message says why.
    Refused(String),
    Gdb(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchScope {
    /// From the start address to the end of its memory region; first match only.
    FirstFrom,
    /// The module containing the start address.
    Module,
    /// All readable memory.
    AllMemory,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HardwareAccess {
    Execute,
    Write,
    Read,
    ReadWrite,
}

impl HardwareAccess {
    /// x64dbg's `bph` type letters: `x` execute, `w` write, `r` (or `a`) read/write, as x86 debug
    /// registers cannot watch reads alone.
    fn parse(text: &str) -> Option<HardwareAccess> {
        match text.to_ascii_lowercase().as_str() {
            "x" | "e" => Some(HardwareAccess::Execute),
            "w" => Some(HardwareAccess::Write),
            "r" | "a" | "rw" => Some(HardwareAccess::ReadWrite),
            _ => None,
        }
    }

    /// x64dbg's `bpm` type letters: `a` access (read or write), `r` read, `w` write, `x` execute.
    fn parse_memory(text: &str) -> Option<HardwareAccess> {
        match text.to_ascii_lowercase().as_str() {
            "r" => Some(HardwareAccess::Read),
            "a" | "rw" => Some(HardwareAccess::ReadWrite),
            other => HardwareAccess::parse(other),
        }
    }
}

/// x64dbg commands whose names gdb also has. A line that does not fit the x64dbg form is gdb's
/// (`run arg1 arg2`, `find start, end, value`, `dump memory file start end`, `set var x = 1`).
const SHARED_WITH_GDB: [&str; 10] =
    ["run", "r", "find", "dump", "set", "attach", "detach", "remote", "restart", "stop"];

pub fn parse_command(line: &str, resolver: &impl Resolver) -> Command {
    let line = line.trim();
    let (name, rest) = match line.find(char::is_whitespace) {
        Some(i) => (&line[..i], line[i..].trim()),
        None => (line, ""),
    };
    let lower = name.to_ascii_lowercase();
    let args = split_args(rest);
    let is_expr = |text: &str| translate_expression(text, resolver).is_ok();
    // A line that does not fit its x64dbg command: gdb's own command of the same name, or else an
    // error saying what is wrong with it. Passing an x64dbg-only command to gdb would only say
    // "Undefined command".
    let shared = SHARED_WITH_GDB.contains(&lower.as_str());
    let bad = |usage: &str| {
        if shared {
            return Command::Gdb(line.to_owned());
        }
        let reason =
            args.iter().find_map(|arg| translate_expression(arg, resolver).err().map(|e| format!("\"{arg}\": {e}")));
        Command::Refused(match (args.is_empty(), reason) {
            (false, Some(reason)) => format!("{name}: {reason}. Usage: {usage}"),
            _ => format!("Usage: {usage}"),
        })
    };
    let with_expr = |make: fn(String) -> Command, usage: &str| match args.as_slice() {
        [arg] if is_expr(arg) => make(arg.clone()),
        _ => bad(usage),
    };
    let optional_expr = |make: fn(Option<String>) -> Command, usage: &str| match args.as_slice() {
        [] => make(None),
        [arg] if is_expr(arg) => make(Some(arg.clone())),
        _ => bad(usage),
    };
    let address_and_text = |make: fn(String, String) -> Command, usage: &str| match args.as_slice() {
        [address, text] if is_expr(address) => make(address.clone(), text.clone()),
        _ => bad(usage),
    };
    // x64dbg's arithmetic commands: `inc rax`, `add rax, 10`, `xor [rsp], ff`.
    let arithmetic = |operator: &str| match args.as_slice() {
        [target, value]
            if translate_assignment(target, &format!("({target}){operator}({value})"), resolver).is_ok() =>
        {
            Command::Assign { target: target.clone(), value: format!("({target}){operator}({value})") }
        }
        _ => bad(&format!("{name} destination, value")),
    };
    let unary = |value: fn(&str) -> String| match args.as_slice() {
        [target] if translate_assignment(target, &value(target), resolver).is_ok() => {
            Command::Assign { target: target.clone(), value: value(target) }
        }
        _ => bad(&format!("{name} destination")),
    };

    match lower.as_str() {
        "run" | "go" | "r" | "g" => optional_expr(Command::Run, "run [address to run to]"),
        "pause" if args.is_empty() => Command::Pause,
        "stepinto" | "sti" if args.is_empty() => Command::StepInto,
        "stepover" | "sto" | "st" if args.is_empty() => Command::StepOver,
        "stepout" | "rtr" if args.is_empty() => Command::ExecuteTillReturn,
        "runtousercode" | "rtu" if args.is_empty() => Command::RunToUserCode,
        "stepinto" | "sti" | "stepover" | "sto" | "st" | "stepout" | "rtr" | "runtousercode" | "rtu" | "pause" => {
            Command::Refused(format!("{name} takes no arguments"))
        }
        "traceintoconditional" | "ticnd" | "traceoverconditional" | "tocnd" => {
            let over = matches!(lower.as_str(), "traceoverconditional" | "tocnd");
            match args.as_slice() {
                [condition] if is_expr(condition) => Command::Trace { over, condition: condition.clone(), max_steps: None },
                [condition, max] if is_expr(condition) && is_expr(max) => {
                    Command::Trace { over, condition: condition.clone(), max_steps: Some(max.clone()) }
                }
                _ => bad(&format!("{name} condition[, maximum steps]")),
            }
        }
        "initdebug" | "initdbg" | "init" => match args.as_slice() {
            [path, rest @ ..] if rest.len() <= 1 => Command::Start { path: path.clone(), arguments: rest.first().cloned() },
            _ => Command::Refused(format!("Usage: {name} path[, \"arguments\"]")),
        },
        "stopdebug" | "stop" | "dbgstop" if args.is_empty() => Command::Stop,
        "attachdebugger" | "attach" => with_expr(Command::Attach, "attach pid (hex, or .1234 for decimal)"),
        "detachdebugger" | "detach" if args.is_empty() => Command::Detach,
        "remote" | "connect" => match args.as_slice() {
            [address] if address.contains(':') => Command::ConnectRemote { address: address.clone(), executable: None },
            [address, executable] if address.contains(':') => {
                Command::ConnectRemote { address: address.clone(), executable: Some(executable.clone()) }
            }
            _ => bad(&format!("{name} host:port[, executable]")),
        },
        "restart" if args.is_empty() => Command::Restart,
        "setbpx" | "bp" | "bpx" => with_expr(Command::SetBreakpoint, "bp address"),
        "deletebpx" | "bpc" | "bc" => optional_expr(Command::DeleteBreakpoint, "bc [address]"),
        "enablebpx" | "bpe" | "be" => {
            optional_expr(Command::EnableBreakpoint, &format!("{name} [address]"))
        }
        "disablebpx" | "bpd" | "bd" => {
            optional_expr(Command::DisableBreakpoint, &format!("{name} [address]"))
        }
        "enablehardwarebreakpoint" | "bphe" | "bphwe" => {
            optional_expr(Command::EnableHardwareBreakpoint, &format!("{name} [address]"))
        }
        "disablehardwarebreakpoint" | "bphd" | "bphwd" => {
            optional_expr(Command::DisableHardwareBreakpoint, &format!("{name} [address]"))
        }
        "sethardwarebreakpoint" | "bph" | "bphws" => match args.as_slice() {
            [address, rest @ ..] if is_expr(address) && rest.len() <= 2 => {
                let access = rest.first().map_or(Some(HardwareAccess::Execute), |t| HardwareAccess::parse(t));
                let size = rest.get(1).map_or(Some(1), |s| s.parse::<usize>().ok().filter(|n| matches!(n, 1 | 2 | 4 | 8)));
                match (access, size) {
                    (Some(access), Some(size)) => Command::SetHardwareBreakpoint { address: address.clone(), access, size },
                    _ => Command::Refused(format!("Usage: {name} address[, r|w|x[, 1|2|4|8]]")),
                }
            }
            _ => bad(&format!("{name} address[, r|w|x[, 1|2|4|8]]")),
        },
        "deletehardwarebreakpoint" | "bphc" | "bphwc" => optional_expr(Command::DeleteHardwareBreakpoint, "bphc [address]"),
        "setmemorybpx" | "membp" | "bpm" => match args.as_slice() {
            [address, rest @ ..] if is_expr(address) && rest.len() <= 2 => {
                // The optional restore flag (0 or 1) precedes the type.
                let is_flag = |s: &String| matches!(s.as_str(), "0" | "1");
                let (restore, kind) = match rest {
                    [] => (false, None),
                    [flag] if is_flag(flag) => (flag == "1", None),
                    [kind] => (false, Some(kind.as_str())),
                    [flag, kind] if is_flag(flag) => (flag == "1", Some(kind.as_str())),
                    _ => (false, Some("")),
                };
                match kind.map_or(Some(HardwareAccess::ReadWrite), HardwareAccess::parse_memory) {
                    Some(access) => Command::SetMemoryBreakpoint { address: address.clone(), access, restore },
                    None => Command::Refused(format!("Usage: {name} address[, restore 0|1][, a|r|w|x]")),
                }
            }
            _ => bad(&format!("{name} address[, restore 0|1][, a|r|w|x]")),
        },
        "deletememorybpx" | "membpc" | "bpmc" => optional_expr(Command::DeleteMemoryBreakpoint, "bpmc [address]"),
        "enablememorybreakpoint" | "membpe" | "bpme" | "disablememorybreakpoint" | "membpd" | "bpmd" => Command::Refused(
            format!("{name}: memory breakpoints are enabled and disabled in the Breakpoints view; bpmc deletes one"),
        ),
        "setbreakpointcondition" | "bpcond" | "bpcnd" => match args.as_slice() {
            [address, condition] if is_expr(address) => {
                Command::SetBreakpointCondition { address: address.clone(), condition: condition.clone() }
            }
            _ => bad(&format!("{name} address, condition")),
        },
        "setbreakpointlog" | "bplog" | "bpl" => {
            address_and_text(|address, text| Command::SetBreakpointLog { address, text }, &format!("{name} address, \"text {{rax}}\""))
        }
        "commentset" | "cmt" | "cmtset" => {
            address_and_text(|address, text| Command::SetComment { address, text }, &format!("{name} address, \"text\""))
        }
        "commentdel" | "cmtc" | "cmtdel" => with_expr(Command::DeleteComment, &format!("{name} address")),
        "labelset" | "lbl" | "lblset" => match args.as_slice() {
            [address, label] if is_expr(address) => match check_label_name(label, resolver) {
                Ok(()) => Command::SetLabel { address: address.clone(), name: label.clone() },
                Err(reason) => Command::Refused(format!("{name}: {reason}")),
            },
            _ => bad(&format!("{name} address, name")),
        },
        "labeldel" | "lblc" | "lbldel" => with_expr(Command::DeleteLabel, &format!("{name} address")),
        "bookmarkset" | "bookmark" => with_expr(Command::SetBookmark, &format!("{name} address")),
        "bookmarkdel" | "bookmarkc" => with_expr(Command::DeleteBookmark, &format!("{name} address")),
        "asm" => match args.as_slice() {
            [address, instruction] if is_expr(address) => {
                Command::Assemble { address: address.clone(), instruction: instruction.clone(), fill_nops: false }
            }
            [address, instruction, fill] if is_expr(address) => {
                Command::Assemble { address: address.clone(), instruction: instruction.clone(), fill_nops: fill != "0" }
            }
            _ => bad("asm address, \"instruction\"[, fill with nops 0|1]"),
        },
        "find" | "findall" | "findallmem" | "findmemall" => {
            let scope = match lower.as_str() {
                "find" => SearchScope::FirstFrom,
                "findall" => SearchScope::Module,
                _ => SearchScope::AllMemory,
            };
            // gdb's own `find start, end, value...` takes three or more arguments.
            match args.as_slice() {
                [start, pattern] if is_expr(start) => match cutegdb_core::Pattern::parse(pattern) {
                    Ok(_) => Command::FindPattern { start: start.clone(), pattern: pattern.clone(), scope },
                    Err(_) if shared => Command::Gdb(line.to_owned()),
                    Err(e) => Command::Refused(format!("{name}: {e}")),
                },
                _ => bad(&format!("{name} start, \"48 8B ?? ??\"")),
            }
        }
        "strref" | "refstr" => optional_expr(Command::StringReferences, &format!("{name} [address in the module]")),
        "reffind" | "findref" | "ref" => with_expr(Command::FindReferences, &format!("{name} address")),
        // In gdb these delete and disable every breakpoint.
        "disasm" | "dis" | "d" => match args.as_slice() {
            [] => Command::GotoDisassembly("cip".into()),
            [arg] if is_expr(arg) => Command::GotoDisassembly(arg.clone()),
            _ => Command::Refused(format!(
                "{name}: \"{rest}\" is not an address. gdb's delete and disable have to be typed in full."
            )),
        },
        // gdb's `ret` would pop the debuggee's current frame.
        "ret" => Command::Refused(
            "ret is a script statement. To run to the return, use Ctrl+F9 or rtr; gdb's return has to be typed in full."
                .into(),
        ),
        // gdb would exit, leaving cutegdb without a debugger.
        "q" | "quit" | "exit" => Command::Refused("To quit cutegdb, close its window.".into()),
        // gdb's `skip` with no argument skips the current function when stepping.
        "skip" if args.is_empty() => Command::Skip,
        "dump" => with_expr(Command::GotoDump, "dump address"),
        "sdump" => with_expr(Command::GotoStack, "sdump address"),
        "mov" | "set" => match args.as_slice() {
            [target, value] => match translate_assignment(target, value, resolver) {
                Ok(_) => Command::Assign { target: target.clone(), value: value.clone() },
                Err(_) if shared => Command::Gdb(line.to_owned()),
                Err(e) => Command::Refused(format!("{name}: {e}. Usage: {name} register or [address], value")),
            },
            _ => bad(&format!("{name} register or [address], value")),
        },
        "inc" => unary(|target| format!("({target})+1")),
        "dec" => unary(|target| format!("({target})-1")),
        "neg" => unary(|target| format!("-({target})")),
        "not" => unary(|target| format!("~({target})")),
        "add" => arithmetic("+"),
        "sub" => arithmetic("-"),
        "mul" => arithmetic("*"),
        "div" => arithmetic("/"),
        "and" => arithmetic("&"),
        "or" => arithmetic("|"),
        "xor" => arithmetic("^"),
        "shl" | "sal" => arithmetic("<<"),
        "shr" => arithmetic(">>"),
        "cls" | "lc" | "lclr" if args.is_empty() => Command::ClearLog,
        "log" => Command::Log(log_text(rest)),
        _ => fallback(line, resolver),
    }
}

/// The text of `log "a {rax}"`: the quoted part, or several quoted parts joined by spaces
/// (`log "a" "b"`), or the line as typed.
fn log_text(rest: &str) -> String {
    let rest = rest.trim();
    if !rest.starts_with('"') {
        return rest.to_owned();
    }
    let mut parts = Vec::new();
    let mut remaining = rest;
    while let Some(after) = remaining.strip_prefix('"') {
        let Some(end) = after.find('"') else { return rest.trim_matches('"').to_owned() };
        parts.push(&after[..end]);
        remaining = after[end + 1..].trim_start();
    }
    if remaining.is_empty() { parts.join(" ") } else { rest.to_owned() }
}

/// A label must be a name that cannot be read as anything else in an expression: not a number
/// (`10`, `dead`), not a register (`rax`), and made of name characters only.
pub fn check_label_name(name: &str, resolver: &impl Resolver) -> Result<(), String> {
    let valid = name.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '@'));
    if !valid {
        return Err(format!("\"{name}\" is not a name: use letters, digits, _ . and @, starting with a letter or _"));
    }
    if name.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("\"{name}\" would be read as the hex number {}", name.to_ascii_uppercase()));
    }
    if crate::expr::is_register(resolver.arch(), name) {
        return Err(format!("\"{name}\" is a register"));
    }
    Ok(())
}

fn fallback(line: &str, resolver: &impl Resolver) -> Command {
    if let Some((target, value)) = compound_assignment(line)
        && translate_assignment(&target, &value, resolver).is_ok()
    {
        return Command::Assign { target, value };
    }
    if let Some((target, value)) = split_assignment(line) {
        if translate_assignment(target, value, resolver).is_ok() {
            return Command::Assign { target: target.trim().to_owned(), value: value.trim().to_owned() };
        }
        // `zf=1`: x64dbg names flags with an underscore.
        let flag = format!("_{}", target.trim());
        if crate::expr::is_register(resolver.arch(), &flag) && !crate::expr::is_register(resolver.arch(), target.trim())
        {
            return Command::Refused(format!("Flags are written {flag}, as in x64dbg: {flag}={}", value.trim()));
        }
    }
    if looks_like_expression(line, resolver) {
        return Command::Evaluate(line.to_owned());
    }
    Command::Gdb(line.to_owned())
}

/// `rax += 10` → (`rax`, `(rax)+(10)`); `rax++` → (`rax`, `(rax)+1`).
fn compound_assignment(line: &str) -> Option<(String, String)> {
    let line = line.trim();
    for (suffix, operator) in [("++", "+"), ("--", "-")] {
        if let Some(target) = line.strip_suffix(suffix).filter(|t| !t.trim().is_empty()) {
            let target = target.trim();
            return Some((target.to_owned(), format!("({target}){operator}1")));
        }
    }
    for operator in ["<<", ">>", "+", "-", "*", "/", "%", "&", "|", "^"] {
        let assign = format!("{operator}=");
        if let Some(at) = line.find(&assign) {
            let (target, value) = (line[..at].trim(), line[at + assign.len()..].trim());
            // `a <<= b` is not `a < (<= b)`, and `==` is a comparison.
            if target.is_empty() || value.is_empty() || value.starts_with('=') || target.ends_with(['<', '>']) {
                continue;
            }
            return Some((target.to_owned(), format!("({target}){operator}({value})")));
        }
    }
    None
}

/// Splits `lhs = rhs` at a lone `=` (not part of `==`, `!=`, `<=`, `>=`).
fn split_assignment(line: &str) -> Option<(&str, &str)> {
    let bytes = line.as_bytes();
    let pos = (0..bytes.len()).find(|&i| {
        bytes[i] == b'='
            && !matches!(i.checked_sub(1).map(|p| bytes[p]), Some(b'=' | b'!' | b'<' | b'>'))
            && bytes.get(i + 1) != Some(&b'=')
    })?;
    Some((&line[..pos], &line[pos + 1..]))
}

/// Splits comma-separated arguments, ignoring commas inside brackets, parentheses and quotes.
fn split_args(text: &str) -> Vec<String> {
    if text.is_empty() {
        return Vec::new();
    }
    let mut args = Vec::new();
    let (mut depth, mut quoted, mut current) = (0i32, false, String::new());
    for c in text.chars() {
        match c {
            '"' => quoted = !quoted,
            '[' | '(' if !quoted => depth += 1,
            ']' | ')' if !quoted => depth -= 1,
            ',' if !quoted && depth == 0 => {
                args.push(std::mem::take(&mut current));
                continue;
            }
            _ => {}
        }
        current.push(c);
    }
    args.push(current);
    args.into_iter().map(|a| a.trim().trim_matches('"').to_owned()).collect()
}

/// Splits a program's argument string like a shell does: at whitespace, except inside single or
/// double quotes. A backslash escapes the next character outside single quotes.
pub fn split_program_arguments(text: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut current: Option<String> = None;
    let mut quote = None;
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        match (c, quote) {
            (c, Some(open)) if c == open => quote = None,
            ('\'' | '"', None) => {
                quote = Some(c);
                // `''` is an argument, though an empty one.
                current.get_or_insert_default();
            }
            ('\\', None | Some('"')) => current.get_or_insert_default().push(chars.next().unwrap_or('\\')),
            (c, None) if c.is_whitespace() => args.extend(current.take()),
            (c, _) => current.get_or_insert_default().push(c),
        }
    }
    args.extend(current);
    args
}

/// The inverse of `split_program_arguments`: arguments quoted where needed, for showing and editing.
pub fn join_program_arguments(args: &[String]) -> String {
    args.iter()
        .map(|arg| {
            if !arg.is_empty() && arg.chars().all(|c| c.is_ascii_alphanumeric() || "-_./=:,+@%".contains(c)) {
                arg.clone()
            } else {
                format!("'{}'", arg.replace('\'', "'\\''"))
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::expr::tests::Fake;

    #[test]
    fn program_arguments_survive_joining_and_splitting() {
        let args: Vec<String> = ["plain", "two words", "", "it's", "back\\slash", "\"quoted\"", "--flag=1"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let joined = join_program_arguments(&args);
        assert_eq!(split_program_arguments(&joined), args, "{joined}");
        assert_eq!(join_program_arguments(&["a".into(), "b c".into()]), "a 'b c'");
    }
    use cutegdb_core::Arch;

    fn parse(line: &str) -> Command {
        parse_command(line, &Fake(Arch::X86_64))
    }

    fn some(s: &str) -> Option<String> {
        Some(s.to_owned())
    }

    #[test]
    fn debug_control() {
        assert_eq!(parse("run"), Command::Run(None));
        assert_eq!(parse("g"), Command::Run(None));
        assert_eq!(parse("run main+4"), Command::Run(some("main+4")));
        assert_eq!(parse("run arg1 arg2"), Command::Gdb("run arg1 arg2".into()));
        assert_eq!(parse("pause"), Command::Pause);
        assert_eq!(parse("sti"), Command::StepInto);
        assert_eq!(parse("StepOver"), Command::StepOver);
        assert_eq!(parse("st"), Command::StepOver);
        assert_eq!(parse("rtr"), Command::ExecuteTillReturn);
        assert_eq!(parse("rtu"), Command::RunToUserCode);
        assert_eq!(parse("stop"), Command::Stop);
        assert_eq!(parse("restart"), Command::Restart);
        assert_eq!(
            parse(r#"init "/bin/ls", "-la /tmp""#),
            Command::Start { path: "/bin/ls".into(), arguments: some("-la /tmp") }
        );
    }

    #[test]
    fn breakpoints_and_navigation() {
        assert_eq!(parse("bp main"), Command::SetBreakpoint("main".into()));
        assert_eq!(parse("bpx 401000"), Command::SetBreakpoint("401000".into()));
        assert_eq!(parse("bc"), Command::DeleteBreakpoint(None));
        assert_eq!(parse("bc main"), Command::DeleteBreakpoint(some("main")));
        assert_eq!(parse("bpe main"), Command::EnableBreakpoint(some("main")));
        assert_eq!(parse("bpd"), Command::DisableBreakpoint(None));
        assert_eq!(parse("d rip"), Command::GotoDisassembly("rip".into()));
        assert_eq!(parse("disasm [rsp]"), Command::GotoDisassembly("[rsp]".into()));
        assert_eq!(parse("dump rsp+8"), Command::GotoDump("rsp+8".into()));
        assert_eq!(parse("sdump rsp"), Command::GotoStack("rsp".into()));
        assert_eq!(parse("dump memory out.bin 0 16"), Command::Gdb("dump memory out.bin 0 16".into()));
    }

    #[test]
    fn hardware_memory_conditional_and_log_breakpoints() {
        use HardwareAccess::*;
        let hw = |address: &str, access, size| Command::SetHardwareBreakpoint { address: address.into(), access, size };
        assert_eq!(parse("bph main"), hw("main", Execute, 1));
        assert_eq!(parse("bph rsp+8, w, 8"), hw("rsp+8", Write, 8));
        assert_eq!(parse("SetHardwareBreakpoint 401000, r, 4"), hw("401000", ReadWrite, 4));
        assert!(matches!(parse("bph main, z"), Command::Refused(_)));
        assert!(matches!(parse("bph main, w, 3"), Command::Refused(_)));
        assert_eq!(parse("bphc"), Command::DeleteHardwareBreakpoint(None));
        assert_eq!(parse("bphwc main"), Command::DeleteHardwareBreakpoint(some("main")));

        let mem =
            |address: &str, access, restore| Command::SetMemoryBreakpoint { address: address.into(), access, restore };
        assert_eq!(parse("bpm rsp"), mem("rsp", ReadWrite, false));
        assert_eq!(parse("bpm rsp, 1, w"), mem("rsp", Write, true));
        assert_eq!(parse("bpm rsp, 0"), mem("rsp", ReadWrite, false));
        assert_eq!(parse("bpm rsp, x"), mem("rsp", Execute, false));
        assert_eq!(parse("bpm main, 0, x"), mem("main", Execute, false));
        assert_eq!(parse("bpm main, 1, x"), mem("main", Execute, true));
        assert_eq!(parse("bpm rsp, r"), mem("rsp", Read, false), "bpm's r is read only, unlike bph's");
        assert_eq!(parse("bpm rsp, 1, a"), mem("rsp", ReadWrite, true));
        assert!(matches!(parse("bpm rsp, 2, w"), Command::Refused(_)));
        assert_eq!(parse("bpmc rsp"), Command::DeleteMemoryBreakpoint(some("rsp")));

        assert_eq!(
            parse("bpcond main, rax==5"),
            Command::SetBreakpointCondition { address: "main".into(), condition: "rax==5".into() }
        );
        assert_eq!(
            parse(r#"bplog add, "a={rdi}, b={d:rsi}""#),
            Command::SetBreakpointLog { address: "add".into(), text: "a={rdi}, b={d:rsi}".into() }
        );
        assert!(matches!(parse("bplog add"), Command::Refused(_)));
        for name in ["bphe", "bphwe", "EnableHardwareBreakpoint"] {
            assert_eq!(parse(name), Command::EnableHardwareBreakpoint(None));
            assert_eq!(parse(&format!("{name} main")), Command::EnableHardwareBreakpoint(some("main")));
        }
        for name in ["bphd", "bphwd", "DisableHardwareBreakpoint"] {
            assert_eq!(parse(name), Command::DisableHardwareBreakpoint(None));
            assert_eq!(parse(&format!("{name} main")), Command::DisableHardwareBreakpoint(some("main")));
        }
    }

    #[test]
    fn annotations_and_assembling() {
        assert_eq!(
            parse(r#"cmt main, "entry, sort of""#),
            Command::SetComment { address: "main".into(), text: "entry, sort of".into() }
        );
        assert_eq!(parse("cmtc main"), Command::DeleteComment("main".into()));
        assert_eq!(parse("lbl rip, my_label"), Command::SetLabel { address: "rip".into(), name: "my_label".into() });
        assert!(matches!(parse(r#"lbl rip, "two words""#), Command::Refused(_)));
        for bad in ["10", "dead", "rax", "a+b", "_zf"] {
            assert!(matches!(parse(&format!("lbl rip, {bad}")), Command::Refused(_)), "{bad}");
        }
        assert_eq!(parse("lbl rip, my_label2"), Command::SetLabel { address: "rip".into(), name: "my_label2".into() });
        assert_eq!(parse("lblc rip"), Command::DeleteLabel("rip".into()));
        assert_eq!(parse("bookmark main+4"), Command::SetBookmark("main+4".into()));
        assert_eq!(parse("bookmarkc main+4"), Command::DeleteBookmark("main+4".into()));
        let asm = |instruction: &str, fill_nops| Command::Assemble {
            address: "rip".into(),
            instruction: instruction.into(),
            fill_nops,
        };
        assert_eq!(parse(r#"asm rip, "mov eax, 1""#), asm("mov eax, 1", false));
        assert_eq!(parse(r#"asm rip, "nop", 1"#), asm("nop", true));
        assert_eq!(parse(r#"asm rip, "nop", 0"#), asm("nop", false));
        assert!(matches!(parse("asm rip"), Command::Refused(_)));
    }

    #[test]
    fn conditional_tracing() {
        assert_eq!(parse("ticnd rax==5"), Command::Trace { over: false, condition: "rax==5".into(), max_steps: None });
        assert_eq!(
            parse("TraceOverConditional byte:[cip]==C3, .100"),
            Command::Trace { over: true, condition: "byte:[cip]==C3".into(), max_steps: some(".100") }
        );
        assert!(matches!(parse("tocnd"), Command::Refused(_)));
    }

    #[test]
    fn attach_detach_and_remote() {
        assert_eq!(parse("attach 1a2b"), Command::Attach("1a2b".into()));
        assert_eq!(parse("attach .6699"), Command::Attach(".6699".into()));
        assert_eq!(parse("detach"), Command::Detach);
        assert_eq!(
            parse("remote localhost:1234"),
            Command::ConnectRemote { address: "localhost:1234".into(), executable: None }
        );
        assert_eq!(
            parse(r#"remote 127.0.0.1:1234, "/tmp/my prog""#),
            Command::ConnectRemote { address: "127.0.0.1:1234".into(), executable: some("/tmp/my prog") }
        );
        assert_eq!(parse("remote nonsense"), Command::Gdb("remote nonsense".into()));
    }

    #[test]
    fn x64dbg_commands_report_their_own_errors() {
        let refused = |line: &str| match parse(line) {
            Command::Refused(message) => message,
            other => panic!("{line}: {other:?}"),
        };
        assert_eq!(refused("bp nosuch"), "bp: \"nosuch\": unknown identifier \"nosuch\". Usage: bp address");
        assert_eq!(refused("bp"), "Usage: bp address");
        assert!(refused("cmt main").starts_with("Usage: cmt address"));
        assert_eq!(refused("sti 5"), "sti takes no arguments");
        assert!(refused("findall main, 4 8").contains("not whole bytes"));
        // Lone gdb commands run as gdb commands even where they are also registers or symbols.
        assert_eq!(parse("si"), Command::Gdb("si".into()));
        assert_eq!(parse("step"), Command::Gdb("step".into()));
    }

    #[test]
    fn arithmetic_commands_and_compound_assignments() {
        let assign = |target: &str, value: &str| Command::Assign { target: target.into(), value: value.into() };
        assert_eq!(parse("inc rax"), assign("rax", "(rax)+1"));
        assert_eq!(parse("dec [rsp]"), assign("[rsp]", "([rsp])-1"));
        assert_eq!(parse("add rax, 10"), assign("rax", "(rax)+(10)"));
        assert_eq!(parse("xor eax, eax"), assign("eax", "(eax)^(eax)"));
        assert_eq!(parse("shl rcx, 2"), assign("rcx", "(rcx)<<(2)"));
        assert_eq!(parse("not rdx"), assign("rdx", "~(rdx)"));
        assert!(matches!(parse("add rax"), Command::Refused(_)));
        assert_eq!(parse("rax+=1"), assign("rax", "(rax)+(1)"));
        assert_eq!(parse("rax <<= 2"), assign("rax", "(rax)<<(2)"));
        assert_eq!(parse("rax++"), assign("rax", "(rax)+1"));
        assert_eq!(parse("rcx--"), assign("rcx", "(rcx)-1"));
        assert_eq!(parse("rax==1"), Command::Evaluate("rax==1".into()));
    }

    #[test]
    fn log_text_is_unquoted() {
        assert_eq!(parse(r#"log "rax={rax}""#), Command::Log("rax={rax}".into()));
        assert_eq!(parse(r#"log "a" "b""#), Command::Log("a b".into()));
        assert_eq!(parse("log plain {rcx}"), Command::Log("plain {rcx}".into()));
        assert_eq!(parse(r#"log "unterminated"#), Command::Log("unterminated".into()));
    }

    #[test]
    fn searches() {
        let find = |start: &str, pattern: &str, scope| Command::FindPattern {
            start: start.into(),
            pattern: pattern.into(),
            scope,
        };
        assert_eq!(parse("find rip, 55 48 89 E5"), find("rip", "55 48 89 E5", SearchScope::FirstFrom));
        assert_eq!(parse("findall main, E8????????"), find("main", "E8????????", SearchScope::Module));
        assert_eq!(parse("findallmem 0, 4?"), find("0", "4?", SearchScope::AllMemory));
        assert_eq!(parse("find rip, zz"), Command::Gdb("find rip, zz".into()));
        assert_eq!(parse("find &counter, +100, 5"), Command::Gdb("find &counter, +100, 5".into()));
        assert_eq!(parse("strref"), Command::StringReferences(None));
        assert_eq!(parse("strref main"), Command::StringReferences(some("main")));
        assert_eq!(parse("reffind add"), Command::FindReferences("add".into()));
    }

    #[test]
    fn assignments_and_expressions() {
        assert_eq!(parse("zf=1"), Command::Refused("Flags are written _zf, as in x64dbg: _zf=1".into()));
        let assign = |t: &str, v: &str| Command::Assign { target: t.into(), value: v.into() };
        assert_eq!(parse("mov rax, 5"), assign("rax", "5"));
        assert_eq!(parse("rax=5"), assign("rax", "5"));
        assert_eq!(parse("[rsp+8] = main"), assign("[rsp+8]", "main"));
        assert!(matches!(parse("mov [rsp, 1"), Command::Refused(_)));
        assert_eq!(parse("rax==5"), Command::Evaluate("rax==5".into()));
        assert_eq!(parse("rax"), Command::Evaluate("rax".into()));
        assert_eq!(parse("main+10"), Command::Evaluate("main+10".into()));
    }

    #[test]
    fn x64dbg_words_never_become_other_gdb_commands() {
        for line in ["d", "dis", "DISASM"] {
            assert_eq!(parse(line), Command::GotoDisassembly("cip".into()), "{line}");
        }
        for line in ["d breakpoints", "dis display 1", "d 1 2", "ret", "RET 4", "q", "quit", "exit", "Quit 1"] {
            assert!(matches!(parse(line), Command::Refused(_)), "{line}");
        }
        assert_eq!(parse("skip"), Command::Skip);
        // Spelled out, they are gdb's.
        for line in ["delete", "delete 2", "disable", "return", "skip function add"] {
            assert_eq!(parse(line), Command::Gdb(line.into()), "{line}");
        }
    }

    #[test]
    fn gdb_passthrough() {
        for line in ["info registers", "bt", "c", "x/4x $sp", "set pagination off", "set var counter = 3", "p counter"]
        {
            assert_eq!(parse(line), Command::Gdb(line.into()), "{line}");
        }
    }

    #[test]
    fn log_commands() {
        assert_eq!(parse("cls"), Command::ClearLog);
        assert_eq!(parse(r#"log "hello world""#), Command::Log("hello world".into()));
    }

    #[test]
    fn program_arguments_keep_quoted_whitespace() {
        assert_eq!(split_program_arguments("  -la   /tmp "), ["-la", "/tmp"]);
        assert_eq!(
            split_program_arguments(r#"-m 'two words' "a \" b" c\ d x'y z'"#),
            ["-m", "two words", "a \" b", "c d", "xy z"]
        );
        assert_eq!(split_program_arguments(r"'' '\n'"), ["", r"\n"]);
        assert!(split_program_arguments("  ").is_empty());
    }

    #[test]
    fn argument_splitting() {
        assert_eq!(split_args(r#"[rsp, 1], "a, b", c"#), ["[rsp, 1]", "a, b", "c"]);
        assert_eq!(split_assignment("rax = 1"), Some(("rax ", " 1")));
        assert_eq!(split_assignment("rax == 1"), None);
        assert_eq!(split_assignment("rax >= 1"), None);
    }
}
