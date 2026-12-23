//! x64dbg expressions (hex numbers by default, `[ptr]` dereferences, `module.symbol` labels)
//! translated into gdb expressions.

use cutegdb_core::Arch;

pub trait Resolver {
    fn arch(&self) -> Arch;
    /// Resolves `module.symbol`, `module.EntryPoint` or a bare symbol name to an address.
    fn symbol(&self, name: &str) -> Option<u64>;
    /// The load address of a module by name (`hello`, `libc`).
    fn module_base(&self, _name: &str) -> Option<u64> {
        None
    }
}

/// x86 flags by x64dbg name (`_zf`) and bit number in eflags.
const FLAGS: [(&str, u32); 9] =
    [("_cf", 0), ("_pf", 2), ("_af", 4), ("_zf", 6), ("_sf", 7), ("_tf", 8), ("_if", 9), ("_df", 10), ("_of", 11)];

fn flag_bit(arch: Arch, name: &str) -> Option<u32> {
    if arch == Arch::AArch64 {
        return None;
    }
    let lower = name.to_ascii_lowercase();
    FLAGS.iter().find(|(flag, _)| *flag == lower).map(|(_, bit)| *bit)
}

/// gdb commands that are also register or libc names (`si`, `step`, `kill`), so that a lone one
/// typed in the command bar is run rather than shown as a value.
const GDB_COMMAND_WORDS: [&str; 64] = [
    "si",
    "ni",
    "s",
    "n",
    "c",
    "u",
    "f",
    "p",
    "l",
    "i",
    "x",
    "b",
    "step",
    "next",
    "stepi",
    "nexti",
    "cont",
    "continue",
    "finish",
    "until",
    "advance",
    "jump",
    "call",
    "print",
    "list",
    "info",
    "show",
    "set",
    "delete",
    "disable",
    "enable",
    "watch",
    "rwatch",
    "awatch",
    "break",
    "tbreak",
    "catch",
    "display",
    "undisplay",
    "frame",
    "up",
    "down",
    "backtrace",
    "bt",
    "where",
    "thread",
    "signal",
    "shell",
    "echo",
    "file",
    "kill",
    "start",
    "starti",
    "run",
    "attach",
    "detach",
    "core",
    "target",
    "monitor",
    "inferior",
    "checkpoint",
    "record",
    "help",
    "pwd",
];

/// Whether `name` is a register or flag in x64dbg's expressions.
pub fn is_register(arch: Arch, name: &str) -> bool {
    register(arch, name).is_some() || flag_bit(arch, name).is_some()
}

/// Whether a lone word is a gdb command to run rather than a value to show.
pub fn is_gdb_command_word(word: &str) -> bool {
    GDB_COMMAND_WORDS.contains(&word.to_ascii_lowercase().as_str())
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ExprError {
    #[error("empty expression")]
    Empty,
    #[error("unexpected character '{0}'")]
    BadChar(char),
    #[error("invalid number \"{0}\"")]
    BadNumber(String),
    #[error("unknown identifier \"{0}\"")]
    Unknown(String),
    #[error("unbalanced brackets")]
    Unbalanced,
    #[error("unknown size \"{0}\"")]
    BadSize(String),
    #[error("malformed expression")]
    Malformed,
    #[error("unknown format \"{0}\"; use x, d, u, p, s, a or i")]
    BadFormat(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Word(String),
    Op(&'static str),
    Open,
    Close,
    BracketOpen,
    BracketClose,
    Colon,
    /// Opened by `fs:[` / `gs:[`, which add the segment base; never produced by `tokenize`.
    SegmentOpen,
}

/// Longest operators first so `<<` wins over `<`.
const OPERATORS: [&str; 20] =
    ["<<", ">>", "==", "!=", "<=", ">=", "&&", "||", "+", "-", "*", "/", "%", "&", "|", "^", "~", "!", "<", ">"];
const UNARY: [&str; 4] = ["-", "+", "~", "!"];

fn tokenize(text: &str) -> Result<Vec<Token>, ExprError> {
    let is_word = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '$' | '@');
    let mut tokens = Vec::new();
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
        if c.is_whitespace() {
            rest = &rest[c.len_utf8()..];
            continue;
        }
        if is_word(c) {
            let mut end = 0;
            loop {
                end += rest[end..].find(|ch: char| !is_word(ch)).unwrap_or(rest.len() - end);
                // C++ and Rust paths (`ns::add`); a single colon is x64dbg's `dword:[...]`.
                if rest[end..].starts_with("::") && rest[end + 2..].starts_with(is_word) {
                    end += 2;
                    continue;
                }
                break;
            }
            tokens.push(Token::Word(rest[..end].to_owned()));
            rest = &rest[end..];
            continue;
        }
        let (token, len) = match c {
            '(' => (Token::Open, 1),
            ')' => (Token::Close, 1),
            '[' => (Token::BracketOpen, 1),
            ']' => (Token::BracketClose, 1),
            ':' => (Token::Colon, 1),
            _ => match OPERATORS.iter().find(|op| rest.starts_with(**op)) {
                Some(op) => (Token::Op(op), op.len()),
                None => return Err(ExprError::BadChar(c)),
            },
        };
        tokens.push(token);
        rest = &rest[len..];
    }
    Ok(tokens)
}

/// Translates an x64dbg expression into an equivalent gdb expression, for use where gdb parses it
/// in the debuggee's own language (breakpoint conditions, log breakpoints).
pub fn translate_expression(text: &str, resolver: &impl Resolver) -> Result<String, ExprError> {
    translate(text, resolver, false)
}

/// Translates an x64dbg expression into a C expression that computes like x64dbg: every operand is
/// unsigned and as wide as a pointer. Plain C would truncate `ffffffff+1` to 32 bits and
/// sign-extend `eax`.
pub fn translate_value(text: &str, resolver: &impl Resolver) -> Result<String, ExprError> {
    translate(text, resolver, true)
}

fn translate(text: &str, resolver: &impl Resolver, typed: bool) -> Result<String, ExprError> {
    let tokens = tokenize(text)?;
    if tokens.is_empty() {
        return Err(ExprError::Empty);
    }
    let arch = resolver.arch();
    let mut out = String::new();
    let mut expect_operand = true;
    let mut open: Vec<Token> = Vec::new();
    let mut i = 0;
    while i < tokens.len() {
        match &tokens[i] {
            Token::Word(word) => {
                if !expect_operand {
                    return Err(ExprError::Malformed);
                }
                if tokens.get(i + 1) == Some(&Token::Colon) {
                    match tokens.get(i + 2) {
                        // `fs:[0x28]`: the thread's segment base, which gdb has as $fs_base.
                        Some(Token::BracketOpen) if matches!(word.to_ascii_lowercase().as_str(), "fs" | "gs") => {
                            if arch != Arch::X86_64 {
                                return Err(ExprError::BadSize(word.clone()));
                            }
                            let base = word.to_ascii_lowercase();
                            out.push_str(&format!(
                                "{}(unsigned long)${base}_base + (",
                                dereference(pointer_type(arch), typed)
                            ));
                            open.push(Token::SegmentOpen);
                        }
                        Some(Token::BracketOpen) => {
                            out.push_str(&dereference(size_type(word, arch)?, typed));
                            open.push(Token::BracketOpen);
                        }
                        // `hello:main`, `hello:$1149` (an offset from the module's base).
                        Some(Token::Word(symbol)) => {
                            let base = resolver.module_base(word).ok_or_else(|| ExprError::Unknown(word.clone()))?;
                            let address = match symbol.strip_prefix('$') {
                                Some(offset) => base.wrapping_add(
                                    u64::from_str_radix(offset, 16)
                                        .map_err(|_| ExprError::BadNumber(symbol.clone()))?,
                                ),
                                None => resolver
                                    .symbol(&format!("{word}.{symbol}"))
                                    .ok_or_else(|| ExprError::Unknown(format!("{word}:{symbol}")))?,
                            };
                            out.push_str(&format!("0x{address:x}{}", if typed { "ul" } else { "" }));
                            expect_operand = false;
                        }
                        _ => return Err(ExprError::Malformed),
                    }
                    i += 3;
                    continue;
                }
                out.push_str(&translate_word(word, resolver, typed)?);
                expect_operand = false;
            }
            Token::Op(op) => {
                if expect_operand {
                    if !UNARY.contains(op) {
                        return Err(ExprError::Malformed);
                    }
                    // `- -1` must not become C's `--`.
                    if out.ends_with(['-', '+']) && matches!(*op, "-" | "+") {
                        out.push(' ');
                    }
                    out.push_str(op);
                } else {
                    out.push_str(&format!(" {op} "));
                    expect_operand = true;
                }
            }
            Token::Open => {
                if !expect_operand {
                    return Err(ExprError::Malformed);
                }
                out.push('(');
                open.push(Token::Open);
            }
            Token::BracketOpen => {
                if !expect_operand {
                    return Err(ExprError::Malformed);
                }
                out.push_str(&dereference(pointer_type(arch), typed));
                open.push(Token::BracketOpen);
            }
            closing @ (Token::Close | Token::BracketClose) => {
                let popped = open.pop();
                let matches = match closing {
                    Token::Close => popped == Some(Token::Open),
                    _ => matches!(popped, Some(Token::BracketOpen | Token::SegmentOpen)),
                };
                if !matches {
                    return Err(ExprError::Unbalanced);
                }
                if expect_operand {
                    return Err(ExprError::Malformed);
                }
                out.push_str(if popped == Some(Token::SegmentOpen) { "))" } else { ")" });
            }
            Token::Colon | Token::SegmentOpen => return Err(ExprError::Malformed),
        }
        i += 1;
    }
    if !open.is_empty() {
        return Err(ExprError::Unbalanced);
    }
    if expect_operand {
        return Err(ExprError::Malformed);
    }
    Ok(out)
}

/// Translates `target = value`; `target` must be a register or a memory dereference.
pub fn translate_assignment(target: &str, value: &str, resolver: &impl Resolver) -> Result<String, ExprError> {
    let target = target.trim();
    // `_zf = 1` sets one bit of eflags.
    if let Some(bit) = flag_bit(resolver.arch(), target) {
        let value = translate_value(value, resolver)?;
        return Ok(format!(
            "$eflags = (unsigned int)((($eflags + 0) & ~{:#x}) | ((({value}) & 1) << {bit}))",
            1u64 << bit
        ));
    }
    let target_register = register(resolver.arch(), target);
    if target_register.is_none() && !target.ends_with(']') {
        return Err(ExprError::Malformed);
    }
    let value = translate_value(value, resolver)?;
    // gdb only converts values of the same size to a flags register.
    let value =
        if target_register.as_deref().is_some_and(is_flags) { format!("(unsigned int)({value})") } else { value };
    Ok(format!("{} = {value}", translate_expression(target, resolver)?))
}

fn dereference(data_type: &str, typed: bool) -> String {
    let widen = if typed && data_type != "unsigned long long" { "(unsigned long)" } else { "" };
    format!("{widen}*({data_type}*)(")
}

fn is_flags(register: &str) -> bool {
    matches!(register, "eflags" | "cpsr")
}

/// A gdb register as an unsigned pointer-sized value; gdb's own types are mostly signed.
fn register_value(name: &str) -> String {
    if is_flags(name) {
        // A flags type cannot be cast, but arithmetic turns it into a number.
        return format!("(unsigned long)(${name} + 0)");
    }
    let extended = name.strip_prefix('r').and_then(|rest| rest.strip_prefix(|c: char| c.is_ascii_digit()));
    let narrow = match name {
        "al" | "bl" | "cl" | "dl" | "ah" | "bh" | "ch" | "dh" | "sil" | "dil" | "bpl" | "spl" => "(unsigned char)",
        "ax" | "bx" | "cx" | "dx" | "si" | "di" | "bp" | "sp" => "(unsigned short)",
        _ if extended.is_some_and(|rest| rest.ends_with('l')) => "(unsigned char)",
        _ if extended.is_some_and(|rest| rest.ends_with('w')) => "(unsigned short)",
        _ if extended.is_some_and(|rest| rest.ends_with('d')) => "(unsigned int)",
        _ if name.len() == 3 && name.starts_with('e') => "(unsigned int)",
        _ if name.strip_prefix('w').is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit())) => {
            "(unsigned int)"
        }
        _ => "",
    };
    format!("(unsigned long){narrow}${name}")
}

/// Whether command-bar input should be evaluated as an expression rather than sent to gdb.
///
/// A lone word made only of the letters a–f (`c`, `b`, `dead`) is a valid x64dbg hex number but far
/// more likely a gdb command, so it only counts when it names a register or symbol. A lone gdb
/// command (`si`, `step`, `kill`) is a command even when it is also a register or a libc symbol:
/// otherwise what it does would change once libc is loaded.
pub fn looks_like_expression(text: &str, resolver: &impl Resolver) -> bool {
    if translate_expression(text, resolver).is_err() {
        return false;
    }
    match tokenize(text).as_deref() {
        Ok([Token::Word(word)]) => {
            !is_gdb_command_word(word)
                && (register(resolver.arch(), word).is_some()
                    || flag_bit(resolver.arch(), word).is_some()
                    || resolver.symbol(word).is_some()
                    || resolver.module_base(word).is_some()
                    || word.chars().any(|c| c.is_ascii_digit())
                    || word.starts_with('$'))
        }
        _ => true,
    }
}

fn translate_word(word: &str, resolver: &impl Resolver, typed: bool) -> Result<String, ExprError> {
    let suffix = if typed { "ul" } else { "" };
    if let Some(reg) = register(resolver.arch(), word) {
        return Ok(if typed {
            register_value(&reg)
        } else if reg == "sp" && resolver.arch() != Arch::AArch64 {
            // gdb's $sp is the whole stack pointer; x86's sp is its low 16 bits.
            "(unsigned short)$sp".to_owned()
        } else {
            format!("${reg}")
        });
    }
    if let Some(bit) = flag_bit(resolver.arch(), word) {
        return Ok(format!("((($eflags + 0) >> {bit}) & 1)"));
    }
    if let Some(decimal) = word.strip_prefix('.') {
        return match decimal.parse::<u64>() {
            Ok(v) => Ok(format!("{v}{suffix}")),
            Err(_) => Err(ExprError::BadNumber(word.to_owned())),
        };
    }
    if let Some(hex) = word.strip_prefix("0x").or_else(|| word.strip_prefix("0X")) {
        return match u64::from_str_radix(hex, 16) {
            Ok(_) => Ok(format!("0x{}{suffix}", hex.to_ascii_lowercase())),
            Err(_) => Err(ExprError::BadNumber(word.to_owned())),
        };
    }
    if word.starts_with('$') {
        return Ok(word.to_owned());
    }
    if let Some(address) = resolver.symbol(word) {
        return Ok(format!("0x{address:x}{suffix}"));
    }
    // `hello::main`, x64dbg's other spelling of hello.main.
    if let Some((module, symbol)) = word.split_once("::")
        && resolver.module_base(module).is_some()
        && let Some(address) = resolver.symbol(&format!("{module}.{symbol}"))
    {
        return Ok(format!("0x{address:x}{suffix}"));
    }
    // A bare module name is its base address.
    if let Some(address) = resolver.module_base(word) {
        return Ok(format!("0x{address:x}{suffix}"));
    }
    if word.chars().all(|c| c.is_ascii_hexdigit()) {
        return match u64::from_str_radix(word, 16) {
            Ok(_) => Ok(format!("0x{}{suffix}", word.to_ascii_lowercase())),
            Err(_) => Err(ExprError::BadNumber(word.to_owned())),
        };
    }
    if word.starts_with(|c: char| c.is_ascii_digit()) {
        return Err(ExprError::BadNumber(word.to_owned()));
    }
    Err(ExprError::Unknown(word.to_owned()))
}

fn pointer_type(arch: Arch) -> &'static str {
    if arch.pointer_size() == 4 { "unsigned int" } else { "unsigned long long" }
}

fn size_type(size: &str, arch: Arch) -> Result<&'static str, ExprError> {
    Ok(match size.to_ascii_lowercase().as_str() {
        "byte" | "1" => "unsigned char",
        "word" | "2" => "unsigned short",
        "dword" | "4" => "unsigned int",
        "qword" | "8" => "unsigned long long",
        "ptr" => pointer_type(arch),
        _ => return Err(ExprError::BadSize(size.to_owned())),
    })
}

/// Maps an x64dbg register name to gdb's name for it on `arch`.
fn register(arch: Arch, name: &str) -> Option<String> {
    const X86_COMMON: [&str; 32] = [
        "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp", "eip", "ax", "bx", "cx", "dx", "si", "di", "bp", "sp",
        "al", "bl", "cl", "dl", "ah", "bh", "ch", "dh", "eflags", "cs", "ds", "es", "fs", "gs", "ss",
    ];
    const X86_64_ONLY: [&str; 13] =
        ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "rip", "sil", "dil", "bpl", "spl"];

    let lower = name.to_ascii_lowercase();
    match lower.as_str() {
        "cip" => return Some("pc".into()),
        "csp" if arch == Arch::AArch64 => return Some("sp".into()),
        "csp" => return Some(if arch == Arch::X86_64 { "rsp" } else { "esp" }.into()),
        _ => {}
    }
    match arch {
        Arch::X86_64 | Arch::X86 => {
            let wide = arch == Arch::X86_64;
            let generic = |r64: &str, r32: &str| Some(if wide { r64 } else { r32 }.to_owned());
            match lower.as_str() {
                "cax" => return generic("rax", "eax"),
                "cbx" => return generic("rbx", "ebx"),
                "ccx" => return generic("rcx", "ecx"),
                "cdx" => return generic("rdx", "edx"),
                "csi" => return generic("rsi", "esi"),
                "cdi" => return generic("rdi", "edi"),
                "cbp" => return generic("rbp", "ebp"),
                "cflags" | "rflags" | "flags" => return Some("eflags".into()),
                _ => {}
            }
            if X86_COMMON.contains(&lower.as_str()) || (wide && X86_64_ONLY.contains(&lower.as_str())) {
                return Some(lower);
            }
            if wide {
                // r8..r15 with d/w/b suffixes; gdb calls the byte form r8l.
                let digits = lower.strip_prefix('r')?;
                let split = digits.find(|c: char| !c.is_ascii_digit()).unwrap_or(digits.len());
                let n: u32 = digits[..split].parse().ok()?;
                if !(8..=15).contains(&n) {
                    return None;
                }
                return match &digits[split..] {
                    "" | "d" | "w" => Some(lower),
                    "b" => Some(format!("r{n}l")),
                    _ => None,
                };
            }
            None
        }
        Arch::AArch64 => match lower.as_str() {
            "sp" | "pc" | "cpsr" => Some(lower),
            "fp" => Some("x29".into()),
            "lr" => Some("x30".into()),
            _ => {
                let n: u32 = lower.strip_prefix(['x', 'w'])?.parse().ok()?;
                (n <= 30).then_some(lower)
            }
        },
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub struct Fake(pub Arch);

    impl Resolver for Fake {
        fn arch(&self) -> Arch {
            self.0
        }

        fn symbol(&self, name: &str) -> Option<u64> {
            match name {
                "main" | "hello.main" => Some(0x401000),
                "add" => Some(0x401100),
                "hello.EntryPoint" => Some(0x400f00),
                "ns::add" | "app.ns::add" => Some(0x402000),
                _ => None,
            }
        }

        fn module_base(&self, name: &str) -> Option<u64> {
            (name == "hello").then_some(0x400000)
        }
    }

    fn tr(arch: Arch, text: &str) -> Result<String, ExprError> {
        translate_expression(text, &Fake(arch))
    }

    fn ok(text: &str) -> String {
        tr(Arch::X86_64, text).unwrap_or_else(|e| panic!("{text}: {e}"))
    }

    #[test]
    fn numbers_registers_and_operators() {
        assert_eq!(ok("rax"), "$rax");
        assert_eq!(ok("RAX"), "$rax");
        assert_eq!(ok("cip"), "$pc");
        assert_eq!(ok("csp"), "$rsp");
        assert_eq!(ok("sp"), "(unsigned short)$sp", "x86's 16-bit sp, not gdb's whole stack pointer");
        assert_eq!(tr(Arch::AArch64, "csp").unwrap(), "$sp");
        assert_eq!(ok("eax+1"), "$eax + 0x1");
        assert_eq!(ok("401000"), "0x401000");
        assert_eq!(ok("0X1F"), "0x1f");
        assert_eq!(ok(".100"), "100");
        assert_eq!(ok("0x10*2"), "0x10 * 0x2");
        assert_eq!(ok("-1"), "-0x1");
        assert_eq!(ok("~rax & ff"), "~$rax & 0xff");
        assert_eq!(ok("(rax+1)<<2"), "($rax + 0x1) << 0x2");
        assert_eq!(ok("r8b + r15d"), "$r8l + $r15d");
        assert_eq!(ok("$_exitcode"), "$_exitcode");
    }

    #[test]
    fn x64dbg_forms_of_flags_modules_sizes_and_segments() {
        assert_eq!(ok("_zf"), "((($eflags + 0) >> 6) & 1)");
        assert_eq!(ok("_CF"), "((($eflags + 0) >> 0) & 1)");
        assert!(tr(Arch::AArch64, "_zf").is_err());
        assert_eq!(ok("hello"), "0x400000");
        assert_eq!(ok("hello+1149"), "0x400000 + 0x1149");
        assert_eq!(ok("hello:main"), "0x401000");
        assert_eq!(ok("hello:$1149"), "0x401149");
        assert_eq!(ok("hello::main"), "0x401000");
        assert!(tr(Arch::X86_64, "nope:main").is_err());
        assert_eq!(ok("1:[rax]"), "*(unsigned char*)($rax)");
        assert_eq!(ok("8:[rsp+8]"), "*(unsigned long long*)($rsp + 0x8)");
        assert_eq!(ok("fs:[28]"), "*(unsigned long long*)((unsigned long)$fs_base + (0x28))");
        assert_eq!(ok("gs:[rax+8]+1"), "*(unsigned long long*)((unsigned long)$gs_base + ($rax + 0x8)) + 0x1");
        assert!(tr(Arch::X86, "fs:[0]").is_err());
        assert_eq!(
            translate_assignment("_zf", "1", &Fake(Arch::X86_64)).unwrap(),
            "$eflags = (unsigned int)((($eflags + 0) & ~0x40) | (((0x1ul) & 1) << 6))"
        );
    }

    #[test]
    fn repeated_unary_operators_stay_operators() {
        assert_eq!(ok("--5"), "- -0x5");
        assert_eq!(ok("- -1"), "- -0x1");
        assert_eq!(ok("++1"), "+ +0x1");
        assert_eq!(ok("-~1"), "-~0x1");
        assert_eq!(ok("1--1"), "0x1 - -0x1");
    }

    #[test]
    fn lone_gdb_commands_are_not_values() {
        let fake = Fake(Arch::X86_64);
        for word in ["si", "step", "kill", "next", "SI"] {
            assert!(!looks_like_expression(word, &fake), "{word}");
        }
        for word in ["rax", "di", "_zf", "hello", "main", "401000", "$_exitcode"] {
            assert!(looks_like_expression(word, &fake), "{word}");
        }
        assert!(looks_like_expression("si+1", &fake), "an expression using si");
    }

    #[test]
    fn cpp_paths_are_one_name() {
        assert_eq!(ok("ns::add"), "0x402000");
        assert_eq!(ok("app.ns::add+4"), "0x402000 + 0x4");
        assert!(tr(Arch::X86_64, "ns:").is_err());
        assert!(tr(Arch::X86_64, "ns::").is_err());
    }

    #[test]
    fn dereferences_and_symbols() {
        assert_eq!(ok("[rsp]"), "*(unsigned long long*)($rsp)");
        assert_eq!(tr(Arch::X86, "[esp+4]").unwrap(), "*(unsigned int*)($esp + 0x4)");
        assert_eq!(ok("byte:[rip+2]"), "*(unsigned char*)($rip + 0x2)");
        assert_eq!(ok("dword:[[rsp]]"), "*(unsigned int*)(*(unsigned long long*)($rsp))");
        assert_eq!(ok("main+10"), "0x401000 + 0x10");
        assert_eq!(ok("hello.main"), "0x401000");
        assert_eq!(ok("hello.EntryPoint"), "0x400f00");
        // A symbol wins over the identical hex number.
        assert_eq!(ok("add"), "0x401100");
        assert_eq!(ok("dead"), "0xdead");
    }

    #[test]
    fn values_are_unsigned_and_pointer_sized() {
        let value = |arch, text| translate_value(text, &Fake(arch)).unwrap();
        assert_eq!(value(Arch::X86_64, "ffffffff+1"), "0xfffffffful + 0x1ul");
        assert_eq!(value(Arch::X86_64, ".16 << 20"), "16ul << 0x20ul");
        assert_eq!(value(Arch::X86_64, "main"), "0x401000ul");
        assert_eq!(value(Arch::X86_64, "rax > rbx"), "(unsigned long)$rax > (unsigned long)$rbx");
        assert_eq!(value(Arch::X86_64, "eax"), "(unsigned long)(unsigned int)$eax");
        assert_eq!(
            value(Arch::X86_64, "ax + al"),
            "(unsigned long)(unsigned short)$ax + (unsigned long)(unsigned char)$al"
        );
        assert_eq!(value(Arch::X86_64, "r9"), "(unsigned long)$r9");
        assert_eq!(value(Arch::X86_64, "r10d"), "(unsigned long)(unsigned int)$r10d");
        assert_eq!(value(Arch::X86_64, "r10w"), "(unsigned long)(unsigned short)$r10w");
        assert_eq!(value(Arch::X86_64, "r10b"), "(unsigned long)(unsigned char)$r10l");
        assert_eq!(value(Arch::X86_64, "eflags & 40"), "(unsigned long)($eflags + 0) & 0x40ul");
        assert_eq!(value(Arch::X86_64, "[rsp]"), "*(unsigned long long*)((unsigned long)$rsp)");
        assert_eq!(value(Arch::X86_64, "byte:[cip]"), "(unsigned long)*(unsigned char*)((unsigned long)$pc)");
        assert_eq!(value(Arch::AArch64, "w1 + x1"), "(unsigned long)(unsigned int)$w1 + (unsigned long)$x1");
    }

    #[test]
    fn architecture_specific_registers() {
        assert_eq!(tr(Arch::X86, "cax").unwrap(), "$eax");
        assert_eq!(tr(Arch::X86, "r8"), Err(ExprError::Unknown("r8".into())));
        assert_eq!(tr(Arch::X86, "rax"), Err(ExprError::Unknown("rax".into())));
        assert_eq!(tr(Arch::AArch64, "x0+w1").unwrap(), "$x0 + $w1");
        assert_eq!(tr(Arch::AArch64, "lr").unwrap(), "$x30");
        assert_eq!(tr(Arch::AArch64, "[sp]").unwrap(), "*(unsigned long long*)($sp)");
        assert_eq!(tr(Arch::AArch64, "x31"), Err(ExprError::Unknown("x31".into())));
    }

    #[test]
    fn errors() {
        assert_eq!(tr(Arch::X86_64, ""), Err(ExprError::Empty));
        assert_eq!(tr(Arch::X86_64, "rax rbx"), Err(ExprError::Malformed));
        assert_eq!(tr(Arch::X86_64, "rax +"), Err(ExprError::Malformed));
        assert_eq!(tr(Arch::X86_64, "* rax"), Err(ExprError::Malformed));
        assert_eq!(tr(Arch::X86_64, "[rax"), Err(ExprError::Unbalanced));
        assert_eq!(tr(Arch::X86_64, "rax)"), Err(ExprError::Unbalanced));
        assert_eq!(tr(Arch::X86_64, "(rax]"), Err(ExprError::Unbalanced));
        assert_eq!(tr(Arch::X86_64, "[]"), Err(ExprError::Malformed));
        assert_eq!(tr(Arch::X86_64, "foo"), Err(ExprError::Unknown("foo".into())));
        assert_eq!(tr(Arch::X86_64, "4x"), Err(ExprError::BadNumber("4x".into())));
        assert_eq!(tr(Arch::X86_64, ".1a"), Err(ExprError::BadNumber(".1a".into())));
        assert_eq!(tr(Arch::X86_64, "zmm:[rax]"), Err(ExprError::BadSize("zmm".into())));
        assert_eq!(tr(Arch::X86_64, "1#2"), Err(ExprError::BadChar('#')));
    }

    #[test]
    fn assignments() {
        let f = Fake(Arch::X86_64);
        assert_eq!(translate_assignment("rax", "5", &f).unwrap(), "$rax = 0x5ul");
        assert_eq!(
            translate_assignment("[rsp+8]", "main", &f).unwrap(),
            "*(unsigned long long*)($rsp + 0x8) = 0x401000ul"
        );
        assert_eq!(translate_assignment("eflags", "246", &f).unwrap(), "$eflags = (unsigned int)(0x246ul)");
        assert_eq!(translate_assignment("main", "1", &f), Err(ExprError::Malformed));
    }

    #[test]
    fn expression_detection_for_the_command_bar() {
        let f = Fake(Arch::X86_64);
        for expr in ["rax", "add", "1234", "0x10", "rax+1", "[rsp]", "dead+1", "$pc"] {
            assert!(looks_like_expression(expr, &f), "{expr} should be an expression");
        }
        for cmd in ["c", "b", "dead", "bt", "info registers", "x/4x $sp", "p counter", "next"] {
            assert!(!looks_like_expression(cmd, &f), "{cmd} should go to gdb");
        }
    }
}
