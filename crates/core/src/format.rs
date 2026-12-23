//! Operand text in x64dbg's style.

use crate::arch::Arch;
use crate::disasm::{Instruction, base_mnemonic};

/// Operands of `insn` as the disassembly shows them. Direct branch destinations are shown by
/// `target_label` when given, like x64dbg's `call hello.add`. The label goes in after formatting,
/// which would take the space out of `std::map<int, int>`.
pub fn display_operands(insn: &Instruction, target_label: Option<&str>, arch: Arch) -> String {
    let formatted = format_instruction_operands(&insn.mnemonic, &insn.operands, insn.address, insn.len(), arch);
    let Some((target, label)) = insn.target.zip(target_label) else { return formatted };
    [format!("#0x{target:x}"), format!("0x{target:x}"), format!("{target:X}")]
        .iter()
        .find_map(|text| replace_token(&formatted, text, label))
        .unwrap_or(formatted)
}

/// `text` with the first occurrence of `token` that is a whole word replaced by `with`.
fn replace_token(text: &str, token: &str, with: &str) -> Option<String> {
    let is_word = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.');
    text.match_indices(token).find_map(|(at, _)| {
        let before = text[..at].chars().next_back();
        let after = text[at + token.len()..].chars().next();
        (!before.is_some_and(is_word) && !after.is_some_and(is_word))
            .then(|| format!("{}{with}{}", &text[..at], &text[at + token.len()..]))
    })
}

/// Rewrites capstone's Intel-syntax operands the way x64dbg displays them: hex numbers in upper
/// case without `0x`, no spaces after commas or around `+`/`-`, explicit `ds:`/`ss:` segments on
/// memory operands and rip-relative references resolved to absolute addresses.
pub fn format_operands(operands: &str, address: u64, len: usize, arch: Arch) -> String {
    format_instruction_operands("", operands, address, len, arch)
}

/// Like `format_operands`, for an instruction whose mnemonic matters to its operands: string
/// instructions address `[rdi]` through `es:`, far jumps take an `fword`, and a negative
/// immediate is shown as the operand-sized value it stands for (`FFFFFFFFFFFFFF80`).
pub fn format_instruction_operands(mnemonic: &str, operands: &str, address: u64, len: usize, arch: Arch) -> String {
    if arch == Arch::AArch64 {
        return operands.to_owned();
    }
    let base = base_mnemonic(mnemonic);
    let resolved = resolve_rip_relative(operands, address.wrapping_add(len as u64));
    // GAS spells capstone's 80-bit `xword` as `tbyte`.
    let resolved = replace_words(&resolved, "xword", "tbyte");
    let resolved = if matches!(base, "jmp" | "call" | "ljmp" | "lcall") && resolved.starts_with("ptr [") {
        format!("fword {resolved}")
    } else {
        resolved
    };
    let string_destination = is_string_instruction(base) && !resolved.contains("mm");
    let segmented = add_default_segments(&resolved, string_destination);
    let sized = widen_negative_immediates(&segmented, base, arch);
    let compact = sized.replace(", ", ",").replace(" + ", "+").replace(" - ", "-");
    format_hex_numbers(&compact)
}

fn is_string_instruction(mnemonic: &str) -> bool {
    matches!(
        mnemonic,
        "movsb"
            | "movsw"
            | "movsd"
            | "movsq"
            | "cmpsb"
            | "cmpsw"
            | "cmpsd"
            | "cmpsq"
            | "scasb"
            | "scasw"
            | "scasd"
            | "scasq"
            | "stosb"
            | "stosw"
            | "stosd"
            | "stosq"
            | "insb"
            | "insw"
            | "insd"
    )
}

/// Every whole-word `word` in `text` replaced by `with`.
fn replace_words(text: &str, word: &str, with: &str) -> String {
    let mut out = text.to_owned();
    while let Some(next) = replace_token(&out, word, with) {
        out = next;
    }
    out
}

/// Splits operands at the commas between them, not those inside brackets.
fn split_operands(text: &str) -> Vec<&str> {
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

/// The size in bytes of an integer register or memory operand, if `operand` is one.
fn operand_size(operand: &str) -> Option<u32> {
    let operand = operand.trim().to_ascii_lowercase();
    for (word, size) in [("byte ptr", 1), ("word ptr", 2), ("dword ptr", 4), ("qword ptr", 8)] {
        if operand.starts_with(word) {
            return Some(size);
        }
    }
    let name = operand.as_str();
    if let Some(rest) = name.strip_prefix('r').filter(|r| r.starts_with(|c: char| c.is_ascii_digit())) {
        let digits = rest.trim_end_matches(|c: char| c.is_ascii_alphabetic());
        digits.parse::<u8>().ok()?;
        return match &rest[digits.len()..] {
            "" => Some(8),
            "d" => Some(4),
            "w" => Some(2),
            "b" | "l" => Some(1),
            _ => None,
        };
    }
    match name {
        "rax" | "rbx" | "rcx" | "rdx" | "rsi" | "rdi" | "rbp" | "rsp" | "rip" => Some(8),
        "eax" | "ebx" | "ecx" | "edx" | "esi" | "edi" | "ebp" | "esp" | "eip" => Some(4),
        "ax" | "bx" | "cx" | "dx" | "si" | "di" | "bp" | "sp" => Some(2),
        "al" | "bl" | "cl" | "dl" | "ah" | "bh" | "ch" | "dh" | "sil" | "dil" | "bpl" | "spl" => Some(1),
        _ => None,
    }
}

/// `add rsp, -0x80` → `add rsp, 0xffffffffffffff80`, as wide as the first operand (or the stack
/// slot for `push`), which is how x64dbg shows immediates.
fn widen_negative_immediates(text: &str, mnemonic: &str, arch: Arch) -> String {
    let operands = split_operands(text);
    let size = match mnemonic {
        "push" => Some(arch.pointer_size() as u32),
        _ => operands.first().and_then(|first| operand_size(first)),
    };
    let Some(size) = size else { return text.to_owned() };
    let mask = if size >= 8 { u64::MAX } else { (1u64 << (size * 8)) - 1 };
    let widened: Vec<String> = operands
        .iter()
        .enumerate()
        .map(|(index, operand)| {
            let trimmed = operand.trim_start();
            let negative = trimmed.strip_prefix('-').and_then(|number| match number.strip_prefix("0x") {
                Some(hex) => u64::from_str_radix(hex, 16).ok(),
                None => number.parse::<u64>().ok(),
            });
            match negative {
                Some(value) if index > 0 || mnemonic == "push" => {
                    let space = &operand[..operand.len() - trimmed.len()];
                    format!("{space}0x{:x}", value.wrapping_neg() & mask)
                }
                _ => (*operand).to_owned(),
            }
        })
        .collect();
    widened.join(",")
}

/// `[rip + 0x10]` → `[0x<next + 0x10>]`, `[rip]` → `[0x<next>]`.
fn resolve_rip_relative(text: &str, next: u64) -> String {
    const PREFIX: &str = "[rip ";
    let text = &text.replace("[rip]", &format!("[0x{next:x}]"));
    let mut out = String::with_capacity(text.len());
    let mut rest = text.as_str();
    while let Some(pos) = rest.find(PREFIX) {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + PREFIX.len()..];
        let resolved = (|| {
            let (negative, tail) = match after.as_bytes().first()? {
                b'+' => (false, after[1..].trim_start()),
                b'-' => (true, after[1..].trim_start()),
                _ => return None,
            };
            let end = tail.find(']')?;
            let number = &tail[..end];
            let displacement = match number.strip_prefix("0x") {
                Some(hex) => u64::from_str_radix(hex, 16).ok()?,
                None => number.parse().ok()?,
            };
            let target = if negative { next.wrapping_sub(displacement) } else { next.wrapping_add(displacement) };
            let consumed = after.len() - tail.len() + end + 1;
            Some((format!("[0x{target:x}]"), consumed))
        })();
        match resolved {
            Some((replacement, consumed)) => {
                out.push_str(&replacement);
                rest = &after[consumed..];
            }
            None => {
                out.push_str(PREFIX);
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// `qword ptr [rbp - 8]` → `qword ptr ss:[rbp - 8]`; operands with an explicit segment are kept.
/// The segment follows the base register: `[rbp*2]` has none, so it is `ds:`. String instructions
/// (`string_destination`) write through `es:[rdi]`.
fn add_default_segments(text: &str, string_destination: bool) -> String {
    const PTR: &str = "ptr [";
    let mut out = String::with_capacity(text.len() + 8);
    let mut rest = text;
    while let Some(pos) = rest.find(PTR) {
        out.push_str(&rest[..pos + "ptr ".len()]);
        let inner = &rest[pos + PTR.len()..];
        let register: String = inner.chars().take_while(char::is_ascii_alphanumeric).collect();
        let is_base = !inner[register.len()..].starts_with('*');
        let segment = match register.as_str() {
            "rdi" | "edi" | "di" if string_destination && inner[register.len()..].starts_with(']') => "es:[",
            "rsp" | "rbp" | "esp" | "ebp" if is_base => "ss:[",
            _ => "ds:[",
        };
        out.push_str(segment);
        rest = inner;
    }
    out.push_str(rest);
    out
}

/// `0xe2` → `E2`, leaving hex digits inside identifiers alone.
fn format_hex_numbers(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let (mut copied, mut i) = (0, 0);
    while i < bytes.len() {
        let at_boundary = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || matches!(bytes[i - 1], b'_' | b'.'));
        if at_boundary
            && bytes[i] == b'0'
            && bytes.get(i + 1) == Some(&b'x')
            && bytes.get(i + 2).is_some_and(u8::is_ascii_hexdigit)
        {
            let end = (i + 2..bytes.len()).find(|&j| !bytes[j].is_ascii_hexdigit()).unwrap_or(bytes.len());
            out.push_str(&text[copied..i]);
            out.push_str(&text[i + 2..end].to_ascii_uppercase());
            copied = end;
            i = end;
        } else {
            i += 1;
        }
    }
    out.push_str(&text[copied..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn x64dbg_operand_style() {
        let f = |ops: &str| format_operands(ops, 0x1000, 4, Arch::X86_64);
        assert_eq!(f("rbp, rsp"), "rbp,rsp");
        assert_eq!(f("rsp, 0xfffffffffffffff0"), "rsp,FFFFFFFFFFFFFFF0");
        assert_eq!(f("qword ptr [rbp - 8], rax"), "qword ptr ss:[rbp-8],rax");
        assert_eq!(f("eax, dword ptr [rcx*8 + 0x10]"), "eax,dword ptr ds:[rcx*8+10]");
        assert_eq!(f("word ptr cs:[rax + rax]"), "word ptr cs:[rax+rax]");
        assert_eq!(f("hello.add"), "hello.add");
        assert_eq!(f("hello.x0x1"), "hello.x0x1");
        assert_eq!(format_operands("byte ptr [esp + 4], 0x7f", 0, 5, Arch::X86), "byte ptr ss:[esp+4],7F");
        assert_eq!(format_operands("x0, #0x10", 0, 4, Arch::AArch64), "x0, #0x10");
    }

    #[test]
    fn resolves_rip_relative_operands() {
        assert_eq!(format_operands("rdi, [rip + 0xe2]", 0x1074, 7, Arch::X86_64), "rdi,[115D]");
        assert_eq!(format_operands("qword ptr [rip + 0x2f3f]", 0x107b, 6, Arch::X86_64), "qword ptr ds:[3FC0]");
        assert_eq!(format_operands("qword ptr [rip - 0x10]", 0x2000, 4, Arch::X86_64), "qword ptr ds:[1FF4]");
        assert_eq!(format_operands("eax, dword ptr [rip + 8]", 0x2000, 6, Arch::X86_64), "eax,dword ptr ds:[200E]");
        assert_eq!(format_operands("[rip + rax]", 0, 4, Arch::X86_64), "[rip+rax]");
        assert_eq!(format_operands("rax, qword ptr [rip]", 0x1000, 7, Arch::X86_64), "rax,qword ptr ds:[1007]");
    }

    #[test]
    fn operands_that_gas_reads_back_the_same() {
        let f = |mnemonic: &str, ops: &str| format_instruction_operands(mnemonic, ops, 0x1000, 4, Arch::X86_64);
        assert_eq!(f("movsb", "byte ptr [rdi], byte ptr [rsi]"), "byte ptr es:[rdi],byte ptr ds:[rsi]");
        assert_eq!(f("rep stosd", "dword ptr [rdi], eax"), "dword ptr es:[rdi],eax");
        assert_eq!(f("cmpsb", "byte ptr [rsi], byte ptr [rdi]"), "byte ptr ds:[rsi],byte ptr es:[rdi]");
        assert_eq!(
            f("movsd", "xmm0, qword ptr [rdi]"),
            "xmm0,qword ptr ds:[rdi]",
            "SSE movsd is not a string instruction"
        );
        assert_eq!(f("mov", "eax, dword ptr [rdi]"), "eax,dword ptr ds:[rdi]");
        assert_eq!(f("fld", "xword ptr [rax]"), "tbyte ptr ds:[rax]");
        assert_eq!(f("jmp", "ptr [rax]"), "fword ptr ds:[rax]");
        assert_eq!(f("call", "ptr [rax]"), "fword ptr ds:[rax]");
        assert_eq!(f("mov", "rax, qword ptr [rbp*2 + 0x10]"), "rax,qword ptr ds:[rbp*2+10]");
        assert_eq!(f("mov", "rax, qword ptr [rbp + rax*2]"), "rax,qword ptr ss:[rbp+rax*2]");
        assert_eq!(f("add", "rsp, -0x80"), "rsp,FFFFFFFFFFFFFF80");
        assert_eq!(f("add", "eax, -1"), "eax,FFFFFFFF");
        assert_eq!(f("add", "ax, -1"), "ax,FFFF");
        assert_eq!(f("add", "r8d, -2"), "r8d,FFFFFFFE");
        assert_eq!(f("cmp", "byte ptr [rax], -0x80"), "byte ptr ds:[rax],80");
        assert_eq!(f("imul", "eax, ecx, -3"), "eax,ecx,FFFFFFFD");
        assert_eq!(f("push", "-1"), "FFFFFFFFFFFFFFFF");
        assert_eq!(format_instruction_operands("push", "-1", 0, 2, Arch::X86), "FFFFFFFF");
        assert_eq!(f("mov", "qword ptr [rbp - 8], rax"), "qword ptr ss:[rbp-8],rax", "displacements stay signed");
    }

    #[test]
    fn labels_go_in_after_formatting() {
        use crate::disasm::InsnKind;
        let call = Instruction {
            address: 0x1000,
            bytes: vec![0xe8, 0, 0, 0, 0],
            mnemonic: "call".into(),
            operands: "0x2000".into(),
            kind: InsnKind::Call,
            target: Some(0x2000),
        };
        assert_eq!(
            display_operands(&call, Some("app.std::map<int, int>::insert"), Arch::X86_64),
            "app.std::map<int, int>::insert"
        );
        assert_eq!(display_operands(&call, None, Arch::X86_64), "2000");
        let branch = Instruction { operands: "#0x2000".into(), ..call };
        assert_eq!(display_operands(&branch, Some("app.f"), Arch::AArch64), "app.f");
    }
}
