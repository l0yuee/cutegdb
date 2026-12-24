//! The x64dbg "info box": what the selected instruction touches, evaluated against the paused state.

use crate::arch::Arch;
use crate::disasm::{InsnKind, Instruction, base_mnemonic};

pub struct InfoContext<'a> {
    pub arch: Arch,
    /// Full-width register value by gdb name (`rax`, `eflags`, `x0`).
    pub register: &'a dyn Fn(&str) -> Option<u64>,
    /// Little-endian value of `size` bytes at an address.
    pub memory: &'a dyn Fn(u64, usize) -> Option<u64>,
    pub label: &'a dyn Fn(u64) -> Option<String>,
}

/// Info box lines: jump condition, memory operands, registers used and the branch destination.
pub fn describe_instruction(insn: &Instruction, ctx: &InfoContext) -> Vec<String> {
    let mut lines = Vec::new();
    let mnemonic = base_mnemonic(&insn.mnemonic);
    if insn.kind == InsnKind::ConditionalJump
        && let Some(taken) = branch_taken(mnemonic, insn, ctx)
    {
        lines.push(if taken { "Jump is taken" } else { "Jump is not taken" }.to_owned());
    }

    let next = insn.address.wrapping_add(insn.len() as u64);
    let mut indirect_destination = None;
    for operand in memory_operands(&insn.operands) {
        let Some(address) = effective_address(operand.expression, next, ctx) else { continue };
        let shown = ctx.arch.format_address(address);
        if mnemonic == "lea" || mnemonic == "nop" || mnemonic.starts_with("prefetch") {
            lines.push(format!("{}={shown}", operand.text));
            continue;
        }
        let size =
            operand.size.or_else(|| aarch64_access_size(mnemonic, &insn.operands)).unwrap_or(ctx.arch.pointer_size());
        match read_value(ctx, address, size) {
            Some(value) => {
                if matches!(insn.kind, InsnKind::Call | InsnKind::Jump) && insn.target.is_none() {
                    indirect_destination = u64::from_str_radix(&value, 16).ok();
                }
                lines.push(format!("{}=[{shown}]={value}", operand.text));
            }
            None => lines.push(format!("{}=[{shown}]=???", operand.text)),
        }
    }

    let mut seen: Vec<&str> = Vec::new();
    for token in insn.operands.split(|c: char| !c.is_ascii_alphanumeric()) {
        if token.is_empty() || seen.contains(&token) {
            continue;
        }
        if let Some(value) = register_value(ctx, token) {
            seen.push(token);
            lines.push(format!("{token}={value:X}"));
        }
    }

    // `call rax`, `br x16`, `jmp qword ptr [rip + ...]`: where they go now.
    let indirect = matches!(insn.kind, InsnKind::Call | InsnKind::Jump) && insn.target.is_none();
    let destination = insn
        .target
        .or(indirect_destination)
        .or_else(|| indirect.then(|| register_value(ctx, insn.operands.trim())).flatten());
    if let Some(target) = destination {
        let label = (ctx.label)(target).map(|l| format!(" {l}")).unwrap_or_default();
        lines.push(format!("Destination: {}{label}", ctx.arch.format_address(target)));
    }
    lines
}

/// The value of `size` bytes at `address` in hex, read 8 bytes at a time for vector and 80-bit
/// operands.
fn read_value(ctx: &InfoContext, address: u64, size: usize) -> Option<String> {
    if size <= 8 {
        return (ctx.memory)(address, size).map(|value| format!("{value:X}"));
    }
    let mut chunks = Vec::new();
    for offset in (0..size).step_by(8) {
        let len = (size - offset).min(8);
        chunks.push(format!("{:0width$X}", (ctx.memory)(address + offset as u64, len)?, width = len * 2));
    }
    chunks.reverse();
    Some(chunks.concat())
}

/// How many bytes an AArch64 load or store moves per register: `ldrb` 1, `ldrh` 2, `ldrsw` 4,
/// and otherwise the width of the first register (`w` 4, `x` 8, `q` 16).
fn aarch64_access_size(mnemonic: &str, operands: &str) -> Option<usize> {
    let suffix = mnemonic.strip_prefix("ldr").or_else(|| mnemonic.strip_prefix("str")).or_else(|| {
        mnemonic
            .strip_prefix("ldur")
            .or_else(|| mnemonic.strip_prefix("stur"))
            .or_else(|| mnemonic.strip_prefix("ldp"))
            .or_else(|| mnemonic.strip_prefix("stp"))
    })?;
    match suffix {
        "b" | "sb" => return Some(1),
        "h" | "sh" => return Some(2),
        "sw" => return Some(4),
        _ => {}
    }
    match operands.trim_start().chars().next()? {
        'w' | 's' => Some(4),
        'x' | 'd' => Some(8),
        'q' => Some(16),
        'b' => Some(1),
        'h' => Some(2),
        _ => None,
    }
}

/// Whether a conditional branch is taken in the current state: x86 flags and rCX (`loop`,
/// `j*cxz`), AArch64 NZCV and the tested register (`cbz`, `tbnz`).
fn branch_taken(mnemonic: &str, insn: &Instruction, ctx: &InfoContext) -> Option<bool> {
    if ctx.arch == Arch::AArch64 {
        return aarch64_branch_taken(mnemonic, &insn.operands, ctx);
    }
    let count = register_value(ctx, if ctx.arch == Arch::X86 { "ecx" } else { "rcx" });
    // LOOPcc has an opcode and a rel8 after the prefixes. The address size
    // selects the counter, even when the displacement itself happens to be 0x67.
    let remaining = || {
        let narrow = matches!(insn.bytes.as_slice(), [prefixes @ .., _, _] if prefixes.contains(&0x67));
        let mask = match (ctx.arch, narrow) {
            (Arch::X86, true) => u64::from(u16::MAX),
            (Arch::X86, false) | (Arch::X86_64, true) => u64::from(u32::MAX),
            _ => u64::MAX,
        };
        count.map(|c| c.wrapping_sub(1) & mask != 0)
    };
    if mnemonic == "loop" {
        return remaining();
    }
    let flags = (ctx.register)("eflags")?;
    let zf = (flags >> 6) & 1 == 1;
    match mnemonic {
        "loope" | "loopz" => remaining().map(|r| r && zf),
        "loopne" | "loopnz" => remaining().map(|r| r && !zf),
        _ => jump_taken(mnemonic, flags, count),
    }
}

fn aarch64_branch_taken(mnemonic: &str, operands: &str, ctx: &InfoContext) -> Option<bool> {
    let parts: Vec<&str> = operands.split(',').map(str::trim).collect();
    // GDB does not need to include the architectural zero registers in the snapshot.
    let tested_value = |name: &str| match name {
        "wzr" | "xzr" => Some(0),
        _ => register_value(ctx, name),
    };
    match mnemonic {
        "cbz" | "cbnz" => {
            let zero = tested_value(parts.first()?)? == 0;
            return Some(zero == (mnemonic == "cbz"));
        }
        "tbz" | "tbnz" => {
            let register = *parts.first()?;
            let number = parts.get(1)?.trim_start_matches('#');
            let bit = match number.strip_prefix("0x").or_else(|| number.strip_prefix("0X")) {
                Some(hex) => u32::from_str_radix(hex, 16).ok()?,
                None => number.parse().ok()?,
            };
            if register.starts_with('w') && bit >= 32 {
                return None;
            }
            let clear = tested_value(register)?.checked_shr(bit)? & 1 == 0;
            return Some(clear == (mnemonic == "tbz"));
        }
        _ => {}
    }
    let condition = mnemonic.strip_prefix("b.")?;
    let flags = (ctx.register)("cpsr")?;
    let bit = |n: u32| (flags >> n) & 1 == 1;
    let (n, z, c, v) = (bit(31), bit(30), bit(29), bit(28));
    Some(match condition {
        "eq" => z,
        "ne" => !z,
        "cs" | "hs" => c,
        "cc" | "lo" => !c,
        "mi" => n,
        "pl" => !n,
        "vs" => v,
        "vc" => !v,
        "hi" => c && !z,
        "ls" => !c || z,
        "ge" => n == v,
        "lt" => n != v,
        "gt" => !z && n == v,
        "le" => z || n != v,
        "al" | "nv" => true,
        _ => return None,
    })
}

/// Whether an x86 conditional jump is taken for the given flags (and rCX for the `j*cxz` family).
pub fn jump_taken(mnemonic: &str, flags: u64, count: Option<u64>) -> Option<bool> {
    let bit = |n: u32| (flags >> n) & 1 == 1;
    let (cf, pf, zf, sf, of) = (bit(0), bit(2), bit(6), bit(7), bit(11));
    Some(match mnemonic {
        "je" | "jz" => zf,
        "jne" | "jnz" => !zf,
        "ja" | "jnbe" => !cf && !zf,
        "jae" | "jnb" | "jnc" => !cf,
        "jb" | "jnae" | "jc" => cf,
        "jbe" | "jna" => cf || zf,
        "jg" | "jnle" => !zf && sf == of,
        "jge" | "jnl" => sf == of,
        "jl" | "jnge" => sf != of,
        "jle" | "jng" => zf || sf != of,
        "js" => sf,
        "jns" => !sf,
        "jo" => of,
        "jno" => !of,
        "jp" | "jpe" => pf,
        "jnp" | "jpo" => !pf,
        "jcxz" => count? & 0xffff == 0,
        "jecxz" => count? & 0xffff_ffff == 0,
        "jrcxz" => count? == 0,
        _ => return None,
    })
}

/// What an automatic comment may look at.
pub struct CommentContext<'a> {
    pub arch: Arch,
    /// Bytes at an address; `None` where they are not known (yet).
    pub memory: &'a dyn Fn(u64, usize) -> Vec<Option<u8>>,
    /// A label for an address where a symbol or user label starts (`hello.main`).
    pub symbol: &'a dyn Fn(u64) -> Option<String>,
}

/// How many bytes a string in a comment may span.
pub const MAX_STRING_BYTES: usize = 512;

/// x64dbg's automatic comment for an instruction: the string (`"x=%d\n"`), symbol (`hello.main`)
/// or import (`&libc.puts`) one of its operands refers to.
pub fn auto_comment(insn: &Instruction, ctx: &CommentContext) -> Option<String> {
    referenced_addresses(insn, ctx.arch)
        .into_iter()
        .find_map(|(address, loaded)| describe_reference(address, loaded, ctx))
}

/// Addresses an instruction names outright (rip-relative or absolute memory operands and
/// immediates other than its branch destination), each with whether it reads what is there.
fn referenced_addresses(insn: &Instruction, arch: Arch) -> Vec<(u64, bool)> {
    let mnemonic = base_mnemonic(&insn.mnemonic);
    let next = insn.address.wrapping_add(insn.len() as u64);
    let (no_register, no_memory, no_label) = (|_: &str| None, |_: u64, _: usize| None, |_: u64| None);
    let ctx = InfoContext { arch, register: &no_register, memory: &no_memory, label: &no_label };
    let address_only = mnemonic == "lea" || mnemonic == "nop" || mnemonic.starts_with("prefetch");
    let mut found = Vec::new();
    for part in split_top_level(&insn.operands) {
        let part = part.trim();
        if part.contains('[') {
            if let Some(operand) = memory_operands(part).into_iter().next()
                && let Some(address) = effective_address(operand.expression, next, &ctx)
            {
                found.push((address, !address_only));
            }
            continue;
        }
        let number = part.strip_prefix('#').unwrap_or(part);
        let Some(value) = number.strip_prefix("0x").and_then(|hex| u64::from_str_radix(hex, 16).ok()) else { continue };
        if insn.target == Some(value) {
            continue;
        }
        // AArch64's `ldr x0, #0x4010` loads from that address.
        let loaded = arch == Arch::AArch64 && mnemonic.starts_with("ldr");
        found.push((value, loaded));
    }
    found
}

fn describe_reference(address: u64, loaded: bool, ctx: &CommentContext) -> Option<String> {
    if let Some(symbol) = (ctx.symbol)(address) {
        return Some(symbol);
    }
    if loaded {
        let size = ctx.arch.pointer_size();
        let bytes: Option<Vec<u8>> = (ctx.memory)(address, size).into_iter().collect();
        let pointer = bytes.map(|bytes| bytes.iter().rev().fold(0u64, |acc, b| (acc << 8) | u64::from(*b)));
        if let Some(symbol) = pointer.and_then(ctx.symbol) {
            return Some(format!("&{symbol}"));
        }
    }
    string_at(&(ctx.memory)(address, MAX_STRING_BYTES))
}

/// The text of a NUL-terminated string in `bytes`, quoted as x64dbg shows it: `"x=%d\n"`, or
/// `L"..."` for UTF-16. `None` unless it is at least two printable characters, ending inside the
/// known bytes or running past `MAX_STRING_BYTES` (then shown with `...`).
pub fn string_at(bytes: &[Option<u8>]) -> Option<String> {
    let known: Vec<u8> = bytes.iter().map_while(|b| *b).collect();
    let printable = |c: char| !c.is_control() || matches!(c, '\n' | '\r' | '\t');
    if known.len() >= 4 && known[1] == 0 && known[3] == 0 && known[0] != 0 && known[2] != 0 {
        let units: Vec<u16> = known.as_chunks::<2>().0.iter().map(|pair| u16::from_le_bytes(*pair)).collect();
        let end = units.iter().position(|&u| u == 0);
        let complete = end.is_some();
        if complete || known.len() >= MAX_STRING_BYTES {
            let text = String::from_utf16(&units[..end.unwrap_or(units.len())]).ok()?;
            if text.chars().count() >= 2 && text.chars().all(printable) {
                return Some(quote("L", &text, complete));
            }
        }
        return None;
    }
    let end = known.iter().position(|&b| b == 0);
    let complete = end.is_some();
    // It runs into bytes not read yet, or that can't be read: no telling where it ends.
    if !complete && known.len() < MAX_STRING_BYTES {
        return None;
    }
    let raw = &known[..end.unwrap_or(known.len())];
    let text = match std::str::from_utf8(raw) {
        Ok(text) => text,
        // Cut in the middle of a character.
        Err(e) if !complete && e.error_len().is_none() => std::str::from_utf8(&raw[..e.valid_up_to()]).ok()?,
        Err(_) => return None,
    };
    (text.chars().count() >= 2 && text.chars().all(printable)).then(|| quote("", text, complete))
}

fn quote(prefix: &str, text: &str, complete: bool) -> String {
    let mut quoted = format!("{prefix}\"");
    for c in text.chars() {
        match c {
            '\n' => quoted.push_str("\\n"),
            '\r' => quoted.push_str("\\r"),
            '\t' => quoted.push_str("\\t"),
            '"' => quoted.push_str("\\\""),
            '\\' => quoted.push_str("\\\\"),
            c => quoted.push(c),
        }
    }
    quoted.push('"');
    if !complete {
        quoted.push_str("...");
    }
    quoted
}

struct MemoryOperand<'a> {
    text: &'a str,
    size: Option<usize>,
    expression: &'a str,
}

fn memory_operands(operands: &str) -> Vec<MemoryOperand<'_>> {
    split_top_level(operands)
        .into_iter()
        .filter_map(|part| {
            let (open, close) = (part.find('[')?, part.rfind(']')?);
            let prefix = part[..open].trim();
            // Segment overrides (fs:[...]) need the segment base, which gdb does not expose here.
            if prefix.ends_with(':') {
                return None;
            }
            let size = match prefix.split_whitespace().next() {
                None => None,
                Some("byte") => Some(1),
                Some("word") => Some(2),
                Some("dword") => Some(4),
                Some("fword") => Some(6),
                Some("qword" | "mmword") => Some(8),
                Some("xword" | "tbyte") => Some(10),
                Some("xmmword") => Some(16),
                Some("ymmword") => Some(32),
                Some("zmmword") => Some(64),
                // A far pointer (`jmp ptr [rax]`).
                Some("ptr") => Some(6),
                Some(_) => return None,
            };
            Some(MemoryOperand { text: part.trim(), size, expression: &part[open + 1..close] })
        })
        .collect()
}

fn split_top_level(text: &str) -> Vec<&str> {
    let (mut parts, mut depth, mut start) = (Vec::new(), 0i32, 0);
    for (i, c) in text.char_indices() {
        match c {
            '[' => depth += 1,
            ']' => depth -= 1,
            ',' if depth == 0 => {
                parts.push(&text[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(&text[start..]);
    parts
}

fn effective_address(expression: &str, next: u64, ctx: &InfoContext) -> Option<u64> {
    let normalized = expression.replace(" - ", " + -").replace(", ", "+").replace(" + ", "+").replace('#', "");
    // With an address-size prefix (0x67), 64-bit code addresses through 32-bit registers.
    let narrow = ctx.arch == Arch::X86_64
        && normalized.split(['+', '*', '-']).any(|term| {
            subregister(ctx.arch, term.trim()).is_some_and(|(_, _, mask)| mask == 0xffff_ffff) || term.trim() == "eip"
        });
    let mut total: u64 = 0;
    for term in normalized.split('+') {
        let term = term.trim();
        let (negative, term) = match term.strip_prefix('-') {
            Some(rest) => (true, rest.trim()),
            None => (false, term),
        };
        let value = match term.split_once('*') {
            Some((a, b)) => operand_value(a, next, ctx)?.wrapping_mul(operand_value(b, next, ctx)?),
            None => operand_value(term, next, ctx)?,
        };
        total = if negative { total.wrapping_sub(value) } else { total.wrapping_add(value) };
    }
    Some(if ctx.arch == Arch::X86 || narrow { total & 0xffff_ffff } else { total })
}

fn operand_value(term: &str, next: u64, ctx: &InfoContext) -> Option<u64> {
    let term = term.trim();
    if term.is_empty() {
        return None;
    }
    if term == "rip" || term == "eip" {
        return Some(next);
    }
    if let Some(hex) = term.strip_prefix("0x") {
        return u64::from_str_radix(hex, 16).ok();
    }
    if term.chars().all(|c| c.is_ascii_digit()) {
        return term.parse().ok();
    }
    register_value(ctx, term)
}

/// Register value including x86 sub-registers (eax, ax, al, ah, r8d, ...) and AArch64 w-registers.
fn register_value(ctx: &InfoContext, name: &str) -> Option<u64> {
    if let Some(value) = (ctx.register)(name) {
        return Some(value);
    }
    let (parent, shift, mask) = subregister(ctx.arch, name)?;
    Some(((ctx.register)(&parent)? >> shift) & mask)
}

fn subregister(arch: Arch, name: &str) -> Option<(String, u32, u64)> {
    match arch {
        Arch::AArch64 => {
            let n: u32 = name.strip_prefix('w')?.parse().ok()?;
            (n <= 30).then(|| (format!("x{n}"), 0, 0xffff_ffff))
        }
        Arch::X86 | Arch::X86_64 => {
            let wide = arch == Arch::X86_64;
            let full = |stem: &str| format!("{}{stem}", if wide { "r" } else { "e" });
            if wide && let Some(rest) = name.strip_prefix('r') {
                let digits = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
                if digits > 0 {
                    let mask = match &rest[digits..] {
                        "d" => 0xffff_ffff,
                        "w" => 0xffff,
                        "b" | "l" => 0xff,
                        _ => return None,
                    };
                    return Some((format!("r{}", &rest[..digits]), 0, mask));
                }
            }
            match name {
                "eax" | "ebx" | "ecx" | "edx" | "esi" | "edi" | "ebp" | "esp" if wide => {
                    Some((full(&name[1..]), 0, 0xffff_ffff))
                }
                "ax" | "bx" | "cx" | "dx" | "si" | "di" | "bp" | "sp" => Some((full(name), 0, 0xffff)),
                "al" | "bl" | "cl" | "dl" => Some((full(&format!("{}x", &name[..1])), 0, 0xff)),
                "ah" | "bh" | "ch" | "dh" => Some((full(&format!("{}x", &name[..1])), 8, 0xff)),
                "sil" | "dil" | "bpl" | "spl" if wide => Some((full(&name[..2]), 0, 0xff)),
                _ => None,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn comment(
        insn: &Instruction,
        arch: Arch,
        memory: &HashMap<u64, Vec<u8>>,
        symbols: &[(u64, &str)],
    ) -> Option<String> {
        let read = |at: u64, len: usize| -> Vec<Option<u8>> {
            (0..len as u64)
                .map(|i| {
                    let at = at + i;
                    memory
                        .iter()
                        .find_map(|(base, bytes)| at.checked_sub(*base).and_then(|o| bytes.get(o as usize).copied()))
                })
                .collect()
        };
        let symbol = |at: u64| symbols.iter().find(|(a, _)| *a == at).map(|(_, name)| (*name).to_owned());
        auto_comment(insn, &CommentContext { arch, memory: &read, symbol: &symbol })
    }

    #[test]
    fn operands_are_commented_with_strings_symbols_and_imports() {
        let mut memory = HashMap::new();
        memory.insert(0x2004, b"x=%d\n\0".to_vec());
        memory.insert(0x3000, 0x7000u64.to_le_bytes().to_vec());
        memory.insert(0x4000, b"w\0i\0d\0e\0\0\0".to_vec());
        let symbols = [(0x1149, "hello.main"), (0x7000, "libc.puts"), (0x5000, "hello.counter")];
        let at = |mnemonic: &str, operands: &str, kind, target| Instruction {
            address: 0x1000,
            bytes: vec![0; 7],
            mnemonic: mnemonic.into(),
            operands: operands.into(),
            kind,
            target,
        };
        // 0x1007 + 0xffd = 0x2004.
        let lea = at("lea", "rdi, [rip + 0xffd]", InsnKind::Normal, None);
        assert_eq!(comment(&lea, Arch::X86_64, &memory, &symbols).as_deref(), Some("\"x=%d\\n\""));
        let lea_main = at("lea", "rdi, [rip + 0x142]", InsnKind::Normal, None);
        assert_eq!(comment(&lea_main, Arch::X86_64, &memory, &symbols).as_deref(), Some("hello.main"));
        let got = at("call", "qword ptr [rip + 0x1ff9]", InsnKind::Call, None);
        assert_eq!(comment(&got, Arch::X86_64, &memory, &symbols).as_deref(), Some("&libc.puts"));
        let load = at("mov", "eax, dword ptr [rip + 0x3ff9]", InsnKind::Normal, None);
        assert_eq!(comment(&load, Arch::X86_64, &memory, &symbols).as_deref(), Some("hello.counter"));
        let immediate = at("mov", "edi, 0x2004", InsnKind::Normal, None);
        assert_eq!(comment(&immediate, Arch::X86, &memory, &symbols).as_deref(), Some("\"x=%d\\n\""));
        let wide = at("push", "0x4000", InsnKind::Normal, None);
        assert_eq!(comment(&wide, Arch::X86, &memory, &symbols).as_deref(), Some("L\"wide\""));
        let adr = at("adr", "x0, #0x2004", InsnKind::Normal, None);
        assert_eq!(comment(&adr, Arch::AArch64, &memory, &symbols).as_deref(), Some("\"x=%d\\n\""));
        // The branch destination is named in the operands already; small numbers are not addresses.
        let call = at("call", "0x1149", InsnKind::Call, Some(0x1149));
        assert_eq!(comment(&call, Arch::X86_64, &memory, &symbols), None);
        let small = at("mov", "eax, 0x10", InsnKind::Normal, None);
        assert_eq!(comment(&small, Arch::X86_64, &memory, &symbols), None);
        // Registers aren't known here.
        let register = at("mov", "eax, dword ptr [rbx + 0x10]", InsnKind::Normal, None);
        assert_eq!(comment(&register, Arch::X86_64, &memory, &symbols), None);
    }

    #[test]
    fn only_whole_printable_strings_are_shown() {
        let known = |bytes: &[u8]| bytes.iter().map(|&b| Some(b)).collect::<Vec<_>>();
        assert_eq!(string_at(&known(b"say \"hi\"\t\\\0")).as_deref(), Some("\"say \\\"hi\\\"\\t\\\\\""));
        assert_eq!(string_at(&known("héllo\0".as_bytes())).as_deref(), Some("\"héllo\""));
        // Too short, binary, or running into memory not read yet.
        assert_eq!(string_at(&known(b"a\0")), None);
        assert_eq!(string_at(&known(b"\x04\x60\x55\x55\0")), None);
        assert_eq!(string_at(&known(b"UH\x89\xe5\0")), None);
        let mut unfinished = known(b"abc");
        unfinished.push(None);
        assert_eq!(string_at(&unfinished), None);
        // Longer than the limit: cut, with an ellipsis.
        let long = known(&[b'a'; MAX_STRING_BYTES]);
        assert_eq!(string_at(&long), Some(format!("\"{}\"...", "a".repeat(MAX_STRING_BYTES))));
    }

    fn insn(mnemonic: &str, operands: &str, kind: InsnKind, target: Option<u64>) -> Instruction {
        Instruction {
            address: 0x1000,
            bytes: vec![0; 4],
            mnemonic: mnemonic.into(),
            operands: operands.into(),
            kind,
            target,
        }
    }

    fn describe(arch: Arch, regs: &[(&str, u64)], instruction: &Instruction) -> Vec<String> {
        let regs: HashMap<&str, u64> = regs.iter().copied().collect();
        let register = |n: &str| regs.get(n).copied();
        let memory = |a: u64, size: usize| (a == 0x7fff_ffff_dff8 && size == 8).then_some(0x2a);
        let label = |a: u64| (a == 0x401000).then(|| "hello.main".to_owned());
        describe_instruction(instruction, &InfoContext { arch, register: &register, memory: &memory, label: &label })
    }

    const REGS: [(&str, u64); 4] =
        [("rax", 0x1122_3344_5566_7788), ("rbp", 0x7fff_ffff_e000), ("rcx", 2), ("eflags", 0x246)];

    #[test]
    fn memory_operands_and_registers() {
        let lines = describe(Arch::X86_64, &REGS, &insn("mov", "qword ptr [rbp - 8], rax", InsnKind::Normal, None));
        assert_eq!(lines, ["qword ptr [rbp - 8]=[00007FFFFFFFDFF8]=2A", "rbp=7FFFFFFFE000", "rax=1122334455667788"]);

        let lines =
            describe(Arch::X86_64, &REGS, &insn("mov", "eax, dword ptr [rcx*8 + 0x10]", InsnKind::Normal, None));
        assert_eq!(lines, ["dword ptr [rcx*8 + 0x10]=[0000000000000020]=???", "eax=55667788", "rcx=2"]);

        let lines = describe(Arch::X86_64, &REGS, &insn("lea", "rax, [rip + 0x10]", InsnKind::Normal, None));
        assert_eq!(lines, ["[rip + 0x10]=0000000000001014", "rax=1122334455667788"]);

        let lines = describe(Arch::X86_64, &REGS, &insn("mov", "byte ptr fs:[0x28], al", InsnKind::Normal, None));
        assert_eq!(lines, ["al=88"]);

        let lines = describe(Arch::X86_64, &REGS, &insn("movzx", "ecx, ah", InsnKind::Normal, None));
        assert_eq!(lines, ["ecx=2", "ah=77"]);
    }

    #[test]
    fn branches() {
        let lines = describe(Arch::X86_64, &REGS, &insn("je", "0x401000", InsnKind::ConditionalJump, Some(0x401000)));
        assert_eq!(lines, ["Jump is taken", "Destination: 0000000000401000 hello.main"]);
        let lines = describe(Arch::X86_64, &REGS, &insn("jne", "0x2000", InsnKind::ConditionalJump, Some(0x2000)));
        assert_eq!(lines, ["Jump is not taken", "Destination: 0000000000002000"]);
    }

    #[test]
    fn aarch64_operands() {
        let regs = [("sp", 0x7fff_ffff_dfe8), ("x0", 5)];
        let lines = describe(Arch::AArch64, &regs, &insn("ldr", "x0, [sp, #0x10]", InsnKind::Normal, None));
        assert_eq!(lines, ["[sp, #0x10]=[00007FFFFFFFDFF8]=2A", "x0=5", "sp=7FFFFFFFDFE8"]);
    }

    /// Memory where every byte holds its address's low byte.
    fn counting(regs: &[(&str, u64)], arch: Arch, instruction: &Instruction) -> Vec<String> {
        let regs: HashMap<&str, u64> = regs.iter().copied().collect();
        let register = |n: &str| regs.get(n).copied();
        let memory = |a: u64, size: usize| {
            Some((0..size).rev().fold(0u64, |value, i| (value << 8) | (a.wrapping_add(i as u64) & 0xff)))
        };
        let label = |_: u64| None;
        describe_instruction(instruction, &InfoContext { arch, register: &register, memory: &memory, label: &label })
    }

    #[test]
    fn access_sizes_follow_the_instruction() {
        let regs = [("x1", 0x1000), ("x0", 0)];
        let lines = counting(&regs, Arch::AArch64, &insn("ldrb", "w0, [x1]", InsnKind::Normal, None));
        assert_eq!(lines[0], "[x1]=[0000000000001000]=0");
        let lines = counting(&regs, Arch::AArch64, &insn("ldrh", "w0, [x1, #2]", InsnKind::Normal, None));
        assert_eq!(lines[0], "[x1, #2]=[0000000000001002]=302");
        let lines = counting(&regs, Arch::AArch64, &insn("ldr", "w0, [x1, #4]", InsnKind::Normal, None));
        assert_eq!(lines[0], "[x1, #4]=[0000000000001004]=7060504");
        let regs = [("rax", 0x2000)];
        let lines = counting(&regs, Arch::X86_64, &insn("movups", "xmm0, xmmword ptr [rax]", InsnKind::Normal, None));
        assert_eq!(lines[0], "xmmword ptr [rax]=[0000000000002000]=0F0E0D0C0B0A09080706050403020100");
        let lines = counting(&regs, Arch::X86_64, &insn("fld", "xword ptr [rax]", InsnKind::Normal, None));
        assert_eq!(lines[0], "xword ptr [rax]=[0000000000002000]=09080706050403020100");
    }

    #[test]
    fn a_32_bit_address_in_64_bit_code_stays_32_bits() {
        let regs = [("rax", 0x1_0000_0000)];
        let lines = counting(&regs, Arch::X86_64, &insn("mov", "ecx, dword ptr [eax - 4]", InsnKind::Normal, None));
        assert_eq!(lines[0], "dword ptr [eax - 4]=[00000000FFFFFFFC]=FFFEFDFC");
    }

    #[test]
    fn indirect_branches_show_where_they_go() {
        let regs = [("rax", 0x401000), ("rip", 0x1000)];
        let lines = describe(Arch::X86_64, &regs, &insn("call", "rax", InsnKind::Call, None));
        assert_eq!(lines.last().unwrap(), "Destination: 0000000000401000 hello.main");
        let regs = [("rbp", 0x7fff_ffff_e000)];
        let lines = describe(Arch::X86_64, &regs, &insn("jmp", "qword ptr [rbp - 8]", InsnKind::Jump, None));
        assert_eq!(lines.last().unwrap(), "Destination: 000000000000002A");
    }

    #[test]
    fn loops_prefixed_jumps_and_aarch64_conditions() {
        let with = |regs: &[(&str, u64)], arch, mnemonic: &str, operands: &str| {
            describe(arch, regs, &insn(mnemonic, operands, InsnKind::ConditionalJump, Some(0x2000)))[0].clone()
        };
        assert_eq!(with(&[("rcx", 2), ("eflags", 0)], Arch::X86_64, "loop", "0x2000"), "Jump is taken");
        assert_eq!(with(&[("rcx", 1), ("eflags", 0)], Arch::X86_64, "loop", "0x2000"), "Jump is not taken");
        assert_eq!(with(&[("rcx", 2), ("eflags", 0)], Arch::X86_64, "loope", "0x2000"), "Jump is not taken");
        assert_eq!(with(&[("rcx", 2), ("eflags", 1 << 6)], Arch::X86_64, "bnd je", "0x2000"), "Jump is taken");
        const Z: u64 = 1 << 30;
        const N: u64 = 1 << 31;
        assert_eq!(with(&[("cpsr", Z)], Arch::AArch64, "b.eq", "#0x2000"), "Jump is taken");
        assert_eq!(with(&[("cpsr", N)], Arch::AArch64, "b.ge", "#0x2000"), "Jump is not taken");
        assert_eq!(with(&[("cpsr", 0)], Arch::AArch64, "b.gt", "#0x2000"), "Jump is taken");
        assert_eq!(with(&[("x3", 0)], Arch::AArch64, "cbz", "x3, #0x2000"), "Jump is taken");
        assert_eq!(with(&[("x3", 8)], Arch::AArch64, "tbnz", "w3, #3, #0x2000"), "Jump is taken");
        assert_eq!(with(&[("x3", 8)], Arch::AArch64, "tbz", "w3, #3, #0x2000"), "Jump is not taken");
    }

    #[test]
    fn loop_uses_the_decoded_address_size_and_wraps_its_counter() {
        for (arch, reg, high) in [(Arch::X86_64, "rcx", 1u64 << 32), (Arch::X86, "ecx", 1 << 16)] {
            let decoder = crate::Disassembler::new(arch).unwrap();
            let check = |bytes: &[u8], count, zf: bool, taken| {
                let insn = decoder.disassemble(bytes, 0x1000, 1).remove(0);
                let lines = describe(arch, &[(reg, count), ("eflags", u64::from(zf) << 6)], &insn);
                let expected = if taken { "Jump is taken" } else { "Jump is not taken" };
                assert_eq!(lines[0], expected, "{arch:?} {bytes:x?} count={count:#x}");
            };
            check(&[0xe2, 0x67], high + 1, false, true);
            check(&[0x66, 0xe2, 0xfe], high + 1, false, true);
            check(&[0x67, 0xe2, 0xfe], high + 1, false, false);
            check(&[0x67, 0xe2, 0xfe], high, false, true);
            check(&[0x66, 0x67, 0xe1, 0xfe], high + 1, true, false);
            check(&[0x67, 0xe1, 0xfe], 2, true, true);
            check(&[0x67, 0xe0, 0xfe], high + 1, false, false);
            check(&[0x67, 0xe0, 0xfe], 2, true, false);
            check(&[0x67, 0xe0, 0xfe], 2, false, true);
        }
    }

    #[test]
    fn aarch64_zero_register_branches_need_no_snapshot_values() {
        let decoder = crate::Disassembler::new(Arch::AArch64).unwrap();
        for (word, mnemonic, register, expected) in [
            (0x36f8_005fu32, "tbz", "wzr", "Jump is taken"),
            (0xb7f8_005f, "tbnz", "xzr", "Jump is not taken"),
            (0xb400_005f, "cbz", "xzr", "Jump is taken"),
            (0x3500_005f, "cbnz", "wzr", "Jump is not taken"),
        ] {
            let insn = decoder.disassemble(&word.to_le_bytes(), 0x1000, 1).remove(0);
            assert_eq!(insn.mnemonic, mnemonic);
            assert!(insn.operands.starts_with(register), "{insn:?}");
            assert_eq!(describe(Arch::AArch64, &[], &insn)[0], expected, "{insn:?}");
        }
    }

    #[test]
    fn aarch64_bit_tests_accept_decimal_and_hexadecimal_indices() {
        let decoder = crate::Disassembler::new(Arch::AArch64).unwrap();
        for (opcode, bit) in [(0x36, 31), (0xb7, 63)] {
            let insn = decoder.disassemble(&[0x43, 0, 0xf8, opcode], 0x1000, 1).remove(0);
            for value in [0, 1u64 << bit] {
                let lines = describe(Arch::AArch64, &[("x3", value)], &insn);
                let taken = (value == 0) == (opcode == 0x36);
                assert_eq!(lines[0], if taken { "Jump is taken" } else { "Jump is not taken" }, "{insn:?}");
            }
        }
        let ctx = InfoContext {
            arch: Arch::AArch64,
            register: &|name| (name == "x3").then_some(1 << 31),
            memory: &|_, _| None,
            label: &|_| None,
        };
        let check = |ops| aarch64_branch_taken("tbnz", ops, &ctx);
        assert_eq!(check("w3, #31, #0x1008"), Some(true));
        assert_eq!(check("w3, #0x1f, #0x1008"), Some(true));
        assert_eq!(check("w3, #0x20, #0x1008"), None);
        assert_eq!(check("x3, #0x40, #0x1008"), None);
        assert_eq!(check("x3, #0xzz, #0x1008"), None);
    }

    #[test]
    fn jump_conditions() {
        const ZF: u64 = 1 << 6;
        const SF: u64 = 1 << 7;
        const OF: u64 = 1 << 11;
        const CF: u64 = 1;
        assert_eq!(jump_taken("jz", ZF, None), Some(true));
        assert_eq!(jump_taken("jg", 0, None), Some(true));
        assert_eq!(jump_taken("jg", SF, None), Some(false));
        assert_eq!(jump_taken("jge", SF | OF, None), Some(true));
        assert_eq!(jump_taken("jl", SF, None), Some(true));
        assert_eq!(jump_taken("jle", ZF, None), Some(true));
        assert_eq!(jump_taken("ja", CF, None), Some(false));
        assert_eq!(jump_taken("jbe", CF, None), Some(true));
        assert_eq!(jump_taken("jrcxz", 0, Some(0)), Some(true));
        assert_eq!(jump_taken("jecxz", 0, Some(0x1_0000_0000)), Some(true));
        assert_eq!(jump_taken("jrcxz", 0, None), None);
        assert_eq!(jump_taken("jmp", 0, None), None);
    }
}
