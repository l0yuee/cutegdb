//! x64dbg-style assembly ("Space" in the disassembly) on top of GNU `as`.
//!
//! The text is rewritten for GAS (hex numbers by default, labels resolved), and direct branch targets
//! become offsets from a label at the start of the code, so GAS computes displacements and picks
//! short jumps itself without a linker. The machine code is read from the object's `.text` section.

use crate::arch::Arch;
use object::{Object, ObjectSection};
use std::process::Command;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AsmError {
    #[error("{0}")]
    Invalid(String),
    #[error("assembler not available: {0}")]
    Tool(String),
}

/// Assembles one instruction (or several separated by `;`) as it would be placed at `address`.
/// `resolve` maps symbol names such as `hello.add` to addresses.
pub fn assemble(
    arch: Arch,
    text: &str,
    address: u64,
    resolve: &dyn Fn(&str) -> Option<u64>,
) -> Result<Vec<u8>, AsmError> {
    let statements: Vec<String> = text
        .split([';', '\n'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .enumerate()
        .map(|(index, s)| match arch {
            // Every AArch64 instruction is 4 bytes, so each statement's address is known.
            Arch::AArch64 => prepare_aarch64(s, address, address.wrapping_add(4 * index as u64), resolve),
            _ => prepare_statement(arch, s, address, resolve),
        })
        .collect::<Result<_, _>>()?;
    if statements.is_empty() {
        return Err(AsmError::Invalid("nothing to assemble".into()));
    }
    let (tool, flags, header): (&str, &[&str], &str) = match arch {
        Arch::X86_64 => ("as", &["--64"], ".intel_syntax noprefix\n.code64\n"),
        Arch::X86 => ("as", &["--32"], ".intel_syntax noprefix\n.code32\n"),
        Arch::AArch64 => ("aarch64-linux-gnu-as", &[], ""),
    };

    let dir = private_dir().map_err(|e| AsmError::Tool(e.to_string()))?;
    let source = dir.join("input.s");
    let object_path = dir.join("input.o");
    let program = format!("{header}.text\n__cutegdb_start:\n{}\n", statements.join("\n"));
    let result = (|| {
        std::fs::write(&source, program).map_err(|e| AsmError::Tool(e.to_string()))?;
        let output = Command::new(tool)
            .args(flags)
            .arg("-o")
            .arg(&object_path)
            .arg(&source)
            .output()
            .map_err(|e| AsmError::Tool(format!("{tool}: {e}")))?;
        let stderr = String::from_utf8_lossy(&output.stderr);
        // GAS warns, and still succeeds, when it changes what was written, such as shortening an
        // immediate that does not fit. Writing that code would silently do something else.
        if !output.status.success() || stderr.contains("Warning: ") {
            return Err(AsmError::Invalid(gas_message(&stderr)));
        }
        let data = std::fs::read(&object_path).map_err(|e| AsmError::Tool(e.to_string()))?;
        let file = object::File::parse(&*data).map_err(|e| AsmError::Tool(e.to_string()))?;
        let text_section = file.section_by_name(".text").ok_or_else(|| AsmError::Tool("no .text section".into()))?;
        if file.sections().any(|s| s.relocations().next().is_some()) {
            return Err(AsmError::Invalid("unresolved symbol".into()));
        }
        let bytes = text_section.data().map_err(|e| AsmError::Tool(e.to_string()))?.to_vec();
        // GAS can turn one statement into more (a literal pool, a far branch veneer); the
        // addresses computed for the statements after it would be wrong, and the rest
        // overwrites code nobody asked to change.
        if arch == Arch::AArch64 && bytes.len() != 4 * statements.len() {
            return Err(AsmError::Invalid("each statement must be a single instruction".into()));
        }
        if bytes.is_empty() { Err(AsmError::Invalid("no code produced".into())) } else { Ok(bytes) }
    })();
    let _ = std::fs::remove_dir_all(&dir);
    result
}

/// A new directory for one run of the assembler, created exclusively and readable only by the
/// user. A name that exists already, made by another run or planted by another user, is skipped,
/// so nobody else can put files where the assembler reads and writes.
fn private_dir() -> std::io::Result<std::path::PathBuf> {
    use std::os::unix::fs::DirBuilderExt;
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    for _ in 0..100 {
        let name = format!("cutegdb-asm-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
        let dir = std::env::temp_dir().join(name);
        match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::new(std::io::ErrorKind::AlreadyExists, "no free name for a temporary directory"))
}

/// First error line from GAS, or else its first warning, without the `file:line:` prefix.
fn gas_message(stderr: &str) -> String {
    let first = |kind: &str| stderr.lines().find_map(|l| l.split_once(kind).map(|(_, m)| m.trim().to_owned()));
    first("Error: ").or_else(|| first("Warning: ")).unwrap_or_else(|| stderr.trim().to_owned())
}

/// Instruction prefixes written before the mnemonic.
const PREFIXES: [&str; 11] =
    ["lock", "rep", "repe", "repz", "repne", "repnz", "xacquire", "xrelease", "bnd", "notrack", "data16"];

fn prepare_statement(
    arch: Arch,
    statement: &str,
    address: u64,
    resolve: &dyn Fn(&str) -> Option<u64>,
) -> Result<String, AsmError> {
    let (mnemonic, operands) = match statement.split_once(char::is_whitespace) {
        Some((m, o)) => (m.to_ascii_lowercase(), o.trim()),
        None => (statement.to_ascii_lowercase(), ""),
    };
    // Accept instructions only. GAS directives can read files (.incbin), emit arbitrary bytes
    // (.byte/.fill) or loop (.rept), and a label (`x: .incbin "f"`) or a comment can put one after
    // the start of the statement.
    let is_mnemonic = !mnemonic.starts_with('.')
        && mnemonic.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '{' | '}'));
    let has_syntax = operands.starts_with([':', '=']) || operands.contains(['"', '\n', '\r', '\\']);
    if !is_mnemonic || has_syntax || operands.contains("/*") || operands.contains("*/") {
        return Err(AsmError::Invalid("only instructions are allowed, not assembler directives or labels".into()));
    }

    let is_x86 = arch != Arch::AArch64;
    let is_prefix = PREFIXES.contains(&mnemonic.as_str()) || mnemonic.starts_with('{'); // `{vex} vaddps ...`
    if is_x86 && is_prefix && !operands.is_empty() {
        let statement = prepare_statement(arch, operands, address, resolve)?;
        // GAS no longer knows MPX's `bnd`, which does nothing on processors without MPX.
        return Ok(if mnemonic == "bnd" { statement } else { format!("{mnemonic} {statement}") });
    }
    if let Some(operands) = rewrite_branch_target(arch, &mnemonic, operands, address, resolve) {
        return Ok(format!("{mnemonic} {operands}"));
    }
    if !is_x86 {
        return Ok(format!("{mnemonic} {operands}"));
    }
    let mut operands = convert_words(operands, resolve);
    if arch == Arch::X86_64 && mnemonic != "movabs" {
        operands = rewrite_absolute_memory(&operands, address);
    }
    Ok(format!("{mnemonic} {operands}"))
}

/// x64dbg operand syntax to GAS: bare hex words become `0x` numbers, `.123` decimals lose the dot,
/// and resolvable symbols become their address. Registers never consist only of hex digits.
fn convert_words(operands: &str, resolve: &dyn Fn(&str) -> Option<u64>) -> String {
    let is_word = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '@' | '$');
    let mut out = String::with_capacity(operands.len() + 8);
    let mut rest = operands;
    while let Some(start) = rest.find(is_word) {
        out.push_str(&rest[..start]);
        let tail = &rest[start..];
        let end = tail.find(|c: char| !is_word(c)).unwrap_or(tail.len());
        let word = &tail[..end];
        let replacement = if let Some(decimal) =
            word.strip_prefix('.').filter(|d| !d.is_empty() && d.chars().all(|c| c.is_ascii_digit()))
        {
            decimal.to_owned()
        } else if word.eq_ignore_ascii_case("tword") || word.eq_ignore_ascii_case("xword") {
            // x64dbg's and capstone's names for GAS's 80-bit `tbyte`.
            "tbyte".to_owned()
        } else if word.starts_with("0x") || word.starts_with("0X") || is_reserved(word) {
            word.to_owned()
        } else if let Some(address) = resolve(word) {
            format!("0x{address:x}")
        } else if word.chars().all(|c| c.is_ascii_hexdigit()) {
            format!("0x{word}")
        } else {
            word.to_owned()
        };
        out.push_str(&replacement);
        rest = &tail[end..];
    }
    out.push_str(rest);
    out
}

/// Registers and operand keywords of Intel syntax. The debuggee may have symbols of the same name
/// (a global called `ptr`), which must not replace them.
fn is_reserved(word: &str) -> bool {
    const WORDS: [&str; 66] = [
        "byte", "word", "dword", "fword", "qword", "tbyte", "oword", "mmword", "xmmword", "ymmword", "zmmword", "ptr",
        "offset", "short", "near", "far", "flat", "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "rip", "eax",
        "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp", "eip", "ax", "bx", "cx", "dx", "si", "di", "bp", "sp", "al",
        "bl", "cl", "dl", "ah", "bh", "ch", "dh", "sil", "dil", "bpl", "spl", "cs", "ds", "es", "fs", "gs", "ss", "st",
        "riz", "eiz", "rel", "abs",
    ];
    let lower = word.to_ascii_lowercase();
    if WORDS.contains(&lower.as_str()) {
        return true;
    }
    // r8..r31 with an operand size, and the numbered register files.
    let numbered = |prefix: &str, suffixes: &[&str]| {
        lower.strip_prefix(prefix).is_some_and(|rest| {
            let digits = rest.trim_end_matches(|c: char| c.is_ascii_alphabetic());
            digits.parse::<u8>().is_ok_and(|n| n < 32) && suffixes.contains(&&rest[digits.len()..])
        })
    };
    numbered("r", &["", "d", "w", "b", "l"])
        || ["xmm", "ymm", "zmm", "mm", "tmm", "bnd", "cr", "dr", "k", "st"].iter().any(|prefix| numbered(prefix, &[""]))
}

/// Address written as a symbol, a hex number, or either of them plus a hex offset, which is how the
/// disassembly labels branch targets (`hello.main+1E`).
pub fn resolve_address(text: &str, resolve: &dyn Fn(&str) -> Option<u64>) -> Option<u64> {
    let number = |text: &str| {
        let digits = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")).unwrap_or(text);
        // `from_str_radix` would also accept a sign.
        digits.chars().all(|c| c.is_ascii_hexdigit()).then(|| u64::from_str_radix(digits, 16).ok()).flatten()
    };
    let text = text.trim();
    let single = |text: &str| resolve(text).or_else(|| number(text));
    single(text).or_else(|| {
        let at = text.rfind(['+', '-'])?;
        let (base, offset) = (single(text[..at].trim())?, number(text[at + 1..].trim())?);
        Some(if text[at..].starts_with('+') { base.wrapping_add(offset) } else { base.wrapping_sub(offset) })
    })
}

/// An AArch64 statement for GAS. `start` is where the code goes, `pc` where this statement goes.
/// Immediates are hex like everywhere else in cutegdb (`#10` is 0x10), and the targets that the
/// disassembly shows as addresses (`adr x0, #0x4008`, `ldr x1, #0x4010`, `adrp x2, #0x5000`)
/// mean those addresses rather than offsets.
fn prepare_aarch64(
    statement: &str,
    start: u64,
    pc: u64,
    resolve: &dyn Fn(&str) -> Option<u64>,
) -> Result<String, AsmError> {
    let checked = prepare_statement(Arch::AArch64, statement, start, resolve)?;
    let (mnemonic, operands) = match statement.split_once(char::is_whitespace) {
        Some((m, o)) => (m.to_ascii_lowercase(), o.trim()),
        None => (statement.to_ascii_lowercase(), ""),
    };
    if operands.contains('=') {
        return Err(AsmError::Invalid(
            "`=` literals need a literal pool, which cutegdb does not place; load the value with mov/movk".into(),
        ));
    }
    if rewrite_branch_target(Arch::AArch64, &mnemonic, operands, start, resolve).is_some() {
        return Ok(checked);
    }
    let (first, target) = match operands.rsplit_once(',') {
        Some((first, target)) => (first.trim(), target.trim()),
        None => ("", operands),
    };
    let address = || resolve_address(target.trim_start_matches('#'), resolve);
    match mnemonic.as_str() {
        "adrp" => {
            let target = address().ok_or_else(|| AsmError::Invalid(format!("unknown address {target}")))?;
            let register = aarch64_x_register(first)
                .ok_or_else(|| AsmError::Invalid(format!("adrp needs an X register, not {first}")))?;
            let pages = (target >> 12).wrapping_sub(pc >> 12) as i64;
            if !(-(1 << 20)..1 << 20).contains(&pages) {
                return Err(AsmError::Invalid(format!("0x{target:x} is out of adrp's reach")));
            }
            let imm = pages as u64 & 0x1f_ffff;
            let word = 0x9000_0000 | ((imm & 3) << 29) | ((imm >> 2) << 5) | register;
            return Ok(format!(".inst 0x{word:08x}"));
        }
        // Literal loads have exactly two operands. In a post-indexed load the final
        // immediate is the writeback offset, with the address in an earlier operand.
        "adr" | "ldr" | "ldrsw" | "prfm"
            if !operands.contains(['[', ']']) && !first.contains(',') && !first.is_empty() =>
        {
            if let Some(target) = address() {
                return Ok(format!("{mnemonic} {first}, {}", from_start(target, start)));
            }
        }
        _ => {}
    }
    Ok(format!("{mnemonic} {}", hex_immediates(operands)))
}

/// `x0`..`x30` and `xzr` as their register number.
fn aarch64_x_register(name: &str) -> Option<u64> {
    let name = name.trim().to_ascii_lowercase();
    if name == "xzr" {
        return Some(31);
    }
    let number: u64 = name.strip_prefix('x')?.parse().ok()?;
    (number <= 30).then_some(number)
}

/// `#10` → `#0x10`: AArch64 immediates follow the rest of cutegdb, where numbers are hex.
/// Shift amounts (`lsl #12`) stay decimal, as the disassembly shows them; so do floating-point
/// immediates (`#1.5`) and numbers already written `0x...`.
fn hex_immediates(operands: &str) -> String {
    const SHIFTS: [&str; 13] =
        ["lsl", "lsr", "asr", "ror", "msl", "uxtb", "uxth", "uxtw", "uxtx", "sxtb", "sxth", "sxtw", "sxtx"];
    let mut out = String::with_capacity(operands.len() + 8);
    let mut rest = operands;
    while let Some(hash) = rest.find('#') {
        out.push_str(&rest[..=hash]);
        let before = rest[..hash].trim_end().to_ascii_lowercase();
        rest = &rest[hash + 1..];
        if SHIFTS.iter().any(|shift| before.ends_with(shift)) {
            continue;
        }
        if let Some(stripped) = rest.strip_prefix('-') {
            out.push('-');
            rest = stripped;
        }
        let end = rest.find(|c: char| !(c.is_ascii_alphanumeric() || c == '.' || c == '_')).unwrap_or(rest.len());
        let word = &rest[..end];
        let is_hex = !word.is_empty()
            && word.chars().all(|c| c.is_ascii_hexdigit())
            && word.starts_with(|c: char| c.is_ascii_digit());
        if is_hex && !word.starts_with("0x") {
            out.push_str("0x");
        }
        out.push_str(word);
        rest = &rest[end..];
    }
    out.push_str(rest);
    out
}

/// `address` relative to the start of the assembled code, which GAS can compute with.
fn from_start(target: u64, address: u64) -> String {
    if target >= address {
        format!("__cutegdb_start+0x{:x}", target - address)
    } else {
        format!("__cutegdb_start-0x{:x}", address - target)
    }
}

/// `jmp 0x401000` → `jmp __cutegdb_start+0x...`: relative to the start label, GAS resolves the
/// displacement locally and chooses the shortest encoding. `None` when there is no direct target.
fn rewrite_branch_target(
    arch: Arch,
    mnemonic: &str,
    operands: &str,
    address: u64,
    resolve: &dyn Fn(&str) -> Option<u64>,
) -> Option<String> {
    match arch {
        Arch::X86 | Arch::X86_64 => {
            if !(mnemonic.starts_with('j') || mnemonic == "call" || mnemonic.starts_with("loop"))
                || is_reserved(operands)
            {
                return None;
            }
            let (distance, target) = match operands.split_once(char::is_whitespace) {
                Some((word, rest)) if word.eq_ignore_ascii_case("short") => ("short ", rest),
                _ => ("", operands),
            };
            let target = resolve_address(target, resolve)?;
            Some(format!("{distance}{}", from_start(target, address)))
        }
        Arch::AArch64 => {
            let last_operand = matches!(mnemonic, "cbz" | "cbnz" | "tbz" | "tbnz");
            if !(last_operand || mnemonic == "b" || mnemonic == "bl" || mnemonic.starts_with("b.")) {
                return None;
            }
            let (before, target) = match operands.rfind(',') {
                Some(comma) if last_operand => operands.split_at(comma + 1),
                _ => ("", operands),
            };
            let target = resolve_address(target.trim().trim_start_matches('#'), resolve)?;
            Some(format!("{before}{}", from_start(target, address)))
        }
    }
}

/// `[0x555555558010]` → `[rip+__cutegdb_start+0x...]`. The disassembly shows rip-relative operands by
/// their address, and 64-bit code can hardly encode them otherwise. Operands relative to the fs/gs
/// base and addresses out of reach keep their absolute form.
fn rewrite_absolute_memory(operands: &str, address: u64) -> String {
    let rewrite = || {
        let open = operands.find('[')?;
        let close = open + operands[open..].find(']')?;
        let segment = operands[..open].trim_end().to_ascii_lowercase();
        if segment.ends_with("fs:") || segment.ends_with("gs:") {
            return None;
        }
        let inside = operands[open + 1..close].trim();
        if !inside.starts_with("0x") {
            return None;
        }
        let target = resolve_address(inside, &|_| None)?;
        const REACH: u64 = i32::MAX as u64 - 0x1000;
        (target.abs_diff(address) <= REACH)
            .then(|| format!("{}[rip+{}]{}", &operands[..open], from_start(target, address), &operands[close + 1..]))
    };
    rewrite().unwrap_or_else(|| operands.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asm(arch: Arch, text: &str, address: u64) -> Result<Vec<u8>, AsmError> {
        let resolve = |name: &str| (name == "hello.add").then_some(0x1149);
        assemble(arch, text, address, &resolve)
    }

    #[test]
    fn x86_64_instructions() {
        assert_eq!(asm(Arch::X86_64, "mov rax, 1", 0).unwrap(), [0x48, 0xc7, 0xc0, 0x01, 0x00, 0x00, 0x00]);
        assert_eq!(asm(Arch::X86_64, "mov eax, 10", 0).unwrap(), [0xb8, 0x10, 0x00, 0x00, 0x00], "numbers are hex");
        assert_eq!(asm(Arch::X86_64, "mov eax, .10", 0).unwrap(), [0xb8, 0x0a, 0x00, 0x00, 0x00]);
        assert_eq!(asm(Arch::X86_64, "nop; ret", 0).unwrap(), [0x90, 0xc3]);
        assert_eq!(asm(Arch::X86_64, "push rbp", 0).unwrap(), [0x55]);
        assert_eq!(asm(Arch::X86_64, "mov qword ptr ss:[rbp-8], rax", 0).unwrap(), [0x48, 0x89, 0x45, 0xf8]);
    }

    /// Instructions whose displayed text GAS used to reject or read differently.
    #[test]
    fn awkward_displayed_instructions_assemble_back() {
        use crate::disasm::Disassembler;
        use crate::format::display_operands;
        let cases: [(Arch, &[u8]); 20] = [
            (Arch::X86_64, &[0xa4]),                                  // movsb
            (Arch::X86_64, &[0xf3, 0xa4]),                            // rep movsb
            (Arch::X86_64, &[0xab]),                                  // stosd
            (Arch::X86_64, &[0xae]),                                  // scasb
            (Arch::X86_64, &[0xa6]),                                  // cmpsb
            (Arch::X86_64, &[0xac]),                                  // lodsb
            (Arch::X86_64, &[0xdb, 0x28]),                            // fld tbyte ptr [rax]
            (Arch::X86_64, &[0xff, 0x28]),                            // jmp far
            (Arch::X86_64, &[0xff, 0x18]),                            // call far
            (Arch::X86_64, &[0x48, 0x83, 0xc4, 0x80]),                // add rsp, -0x80
            (Arch::X86_64, &[0x83, 0xc0, 0xff]),                      // add eax, -1
            (Arch::X86_64, &[0x66, 0x83, 0xc0, 0xff]),                // add ax, -1
            (Arch::X86_64, &[0x6a, 0xff]),                            // push -1
            (Arch::X86_64, &[0x48, 0x6b, 0xc1, 0xfd]),                // imul rax, rcx, -3
            (Arch::X86_64, &[0x48, 0x8b, 0x04, 0x6d, 0x10, 0, 0, 0]), // [rbp*2 + 0x10]
            (Arch::X86_64, &[0x48, 0x8b, 0x05, 0, 0, 0, 0]),          // [rip]
            (Arch::X86_64, &[0x0f, 0x10, 0x04, 0x6d, 0, 0, 0, 0]),    // movups xmm0, [rbp*2]
            (Arch::X86_64, &[0x3e, 0xff, 0xe0]),                      // notrack jmp rax
            (Arch::X86, &[0x6a, 0xff]),                               // push -1
            (Arch::X86, &[0xff, 0x28]),                               // jmp far
        ];
        for (arch, bytes) in cases {
            let d = Disassembler::new(arch).unwrap();
            let insn = d.disassemble(bytes, 0x1000, 1).remove(0);
            let text = format!("{} {}", insn.mnemonic, display_operands(&insn, None, arch)).trim_end().to_owned();
            let assembled = asm(arch, &text, 0x1000).unwrap_or_else(|e| panic!("{text}: {e}"));
            assert!(assembled.len() <= bytes.len(), "{text}: {assembled:02x?}");
            let again = d.disassemble(&assembled, 0x1000, 1).remove(0);
            let shown = format!("{} {}", again.mnemonic, display_operands(&again, None, arch)).trim_end().to_owned();
            assert_eq!(shown, text, "{bytes:02x?}");
        }
        // `bnd` is dropped: GAS rejects it, and without MPX it does nothing.
        assert_eq!(asm(Arch::X86_64, "bnd jmp 1006", 0x1000).unwrap(), [0xeb, 0x04]);
        assert_eq!(asm(Arch::X86_64, "fld tword ptr ds:[rax]", 0).unwrap(), [0xdb, 0x28]);
    }

    #[test]
    fn branches_use_the_placement_address() {
        assert_eq!(asm(Arch::X86_64, "call 1005", 0x1000).unwrap(), [0xe8, 0x00, 0x00, 0x00, 0x00]);
        assert_eq!(asm(Arch::X86_64, "jmp 1000", 0x1000).unwrap(), [0xeb, 0xfe], "short jump when it fits");
        assert_eq!(asm(Arch::X86_64, "je 0x1010", 0x1000).unwrap(), [0x74, 0x0e]);
        assert_eq!(asm(Arch::X86_64, "call hello.add", 0x1176).unwrap(), [0xe8, 0xce, 0xff, 0xff, 0xff]);
        assert_eq!(asm(Arch::X86_64, "jmp 401000", 0x400000).unwrap(), [0xe9, 0xfb, 0x0f, 0x00, 0x00]);
    }

    #[test]
    fn branches_accept_the_displayed_labels() {
        assert_eq!(asm(Arch::X86_64, "jmp hello.add+7", 0x1149).unwrap(), [0xeb, 0x05]);
        assert_eq!(asm(Arch::X86_64, "jmp short hello.add", 0x1149).unwrap(), [0xeb, 0xfe]);
        assert_eq!(asm(Arch::X86_64, "call hello.add-9", 0x1140).unwrap(), [0xe8, 0xfb, 0xff, 0xff, 0xff]);
        assert_eq!(asm(Arch::X86_64, "call rax", 0x1140).unwrap(), [0xff, 0xd0]);
        assert_eq!(asm(Arch::X86_64, "jmp qword ptr ds:[rax+8]", 0x1140).unwrap(), [0xff, 0x60, 0x08]);
        assert_eq!(asm(Arch::AArch64, "tbz w0, #3, #0x4008", 0x4000).unwrap(), [0x40, 0x00, 0x18, 0x36]);
        assert_eq!(asm(Arch::AArch64, "cbz x0, hello.add+3", 0x1144).unwrap(), [0x40, 0x00, 0x00, 0xb4]);
    }

    #[test]
    fn absolute_memory_operands_are_rip_relative() {
        assert_eq!(
            asm(Arch::X86_64, "lea rdi,[555555556004]", 0x555555555150).unwrap(),
            [0x48, 0x8d, 0x3d, 0xad, 0x0e, 0, 0]
        );
        assert_eq!(
            asm(Arch::X86_64, "mov eax,dword ptr ds:[555555558010]", 0x555555555150).unwrap(),
            [0x8b, 0x05, 0xba, 0x2e, 0, 0]
        );
        // An immediate after the displacement moves the end of the instruction.
        assert_eq!(
            asm(Arch::X86_64, "cmp dword ptr ds:[555555555000],5", 0x555555555150).unwrap(),
            [0x83, 0x3d, 0xa9, 0xfe, 0xff, 0xff, 0x05]
        );
        assert_eq!(
            asm(Arch::X86_64, "call qword ptr ds:[hello.add+7]", 0x1150).unwrap(),
            [0xff, 0x15, 0xfa, 0xff, 0xff, 0xff]
        );
        // Thread-local storage and 32-bit code address memory absolutely.
        assert_eq!(
            asm(Arch::X86_64, "mov rax,qword ptr fs:[28]", 0x1000).unwrap(),
            [0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0, 0, 0]
        );
        assert_eq!(
            asm(Arch::X86, "mov ecx,dword ptr ds:[804a010]", 0x8049000).unwrap(),
            [0x8b, 0x0d, 0x10, 0xa0, 0x04, 0x08]
        );
    }

    #[test]
    fn prefixes_and_keywords_are_not_numbers_or_symbols() {
        assert_eq!(asm(Arch::X86_64, "lock add dword ptr ds:[rax],1", 0).unwrap(), [0xf0, 0x83, 0x00, 0x01]);
        assert_eq!(asm(Arch::X86_64, "lock dec dword ptr [rax]", 0).unwrap(), [0xf0, 0xff, 0x08]);
        assert_eq!(asm(Arch::X86_64, "{load} add eax, ecx", 0).unwrap(), [0x03, 0xc1]);
        assert_eq!(asm(Arch::X86_64, "lock adc dword ptr [rax], 10", 0).unwrap(), [0xf0, 0x83, 0x10, 0x10]);
        let everything = |_: &str| Some(0x1149);
        assert_eq!(assemble(Arch::X86_64, "mov dword ptr [rax], r8d", 0, &everything).unwrap(), [0x44, 0x89, 0x00]);
        assert_eq!(assemble(Arch::X86_64, "movaps xmm0, xmm1", 0, &everything).unwrap(), [0x0f, 0x28, 0xc1]);
    }

    #[test]
    fn other_architectures() {
        assert_eq!(asm(Arch::X86, "mov eax, esp", 0).unwrap(), [0x89, 0xe0]);
        assert_eq!(asm(Arch::X86, "call 1000", 0x1000).unwrap(), [0xe8, 0xfb, 0xff, 0xff, 0xff]);
        assert_eq!(asm(Arch::AArch64, "ret", 0).unwrap(), [0xc0, 0x03, 0x5f, 0xd6]);
        assert_eq!(asm(Arch::AArch64, "bl #0x4000", 0x4000).unwrap(), [0x00, 0x00, 0x00, 0x94]);
        assert_eq!(asm(Arch::AArch64, "b 0x4008", 0x4000).unwrap(), [0x02, 0x00, 0x00, 0x14]);
    }

    /// The displayed text of an AArch64 instruction assembles back to it, and pc-relative
    /// operands are taken as the addresses the disassembly shows.
    #[test]
    fn aarch64_displayed_instructions_assemble_back() {
        use crate::disasm::Disassembler;
        let d = Disassembler::new(Arch::AArch64).unwrap();
        let at = 0x40_1004;
        for text in [
            "adr x0, #0x401010",
            "adr x3, #0x400ff8",
            "adrp x2, #0x405000",
            "adrp x1, #0x3ff000",
            "ldr x1, #0x401010",
            "ldr w5, #0x401000",
            "ldrsw x4, #0x401020",
            "mov x0, #0x10",
            "add x1, x2, #0xc, lsl #12",
            "ldr x0, [sp, #0x18]",
            "ldr x0, [x1], #8",
            "ldrsw x0, [x1], #4",
            "ldr x0, [x1, #8]!",
            "ldrsw x0, [x1, #4]",
            "movk x0, #0x1234, lsl #32",
            "ubfx x0, x1, #0x14, #0xc",
            "add x0, x1, w2, sxtw #2",
            "ccmp x0, #0xc, #4, eq",
            "svc #0x80",
            "tbz w0, #0x1f, #0x401010",
            "mov v0.b[0xc], w1",
        ] {
            let bytes = asm(Arch::AArch64, text, at).unwrap_or_else(|e| panic!("{text}: {e}"));
            assert_eq!(bytes.len(), 4, "{text}");
            let insn = d.disassemble(&bytes, at, 1).remove(0);
            let shown = format!("{} {}", insn.mnemonic, insn.operands);
            assert_eq!(shown, text, "{bytes:02x?}");
        }
        // Immediates are hex, as everywhere else.
        assert_eq!(asm(Arch::AArch64, "mov x0, #10", 0).unwrap(), asm(Arch::AArch64, "mov x0, #0x10", 0).unwrap());
        assert_eq!(asm(Arch::AArch64, "fmov d0, #1.5", 0).unwrap(), [0x00, 0x10, 0x6f, 0x1e]);
        // Several statements each know their own address.
        let two = asm(Arch::AArch64, "nop; adrp x0, #0x5000", 0x4ffc).unwrap();
        let second = d.disassemble(&two[4..], 0x5000, 1).remove(0);
        assert_eq!(format!("{} {}", second.mnemonic, second.operands), "adrp x0, #0x5000");
    }

    #[test]
    fn aarch64_literal_pools_are_refused() {
        assert!(asm(Arch::AArch64, "ldr x0, =0x1234", 0).unwrap_err().to_string().contains("literal"));
        assert!(asm(Arch::AArch64, "adrp x0, #0x100000000000", 0).is_err(), "out of reach");
        assert!(asm(Arch::AArch64, "adrp w0, #0x1000", 0).is_err());
    }

    #[test]
    fn temporary_directories_are_private_and_never_shared() {
        use std::os::unix::fs::PermissionsExt;
        let (a, b) = (private_dir().unwrap(), private_dir().unwrap());
        assert_ne!(a, b);
        assert_eq!(std::fs::metadata(&a).unwrap().permissions().mode() & 0o777, 0o700);
        // Directories someone else created under the next names are not used. (Other tests may
        // take some of those names first; only the ones made here are planted.)
        let n: u64 = b.to_string_lossy().rsplit('-').next().unwrap().parse().unwrap();
        let planted: Vec<_> = (n + 1..n + 4)
            .map(|i| b.with_file_name(format!("cutegdb-asm-{}-{i}", std::process::id())))
            .filter(|dir| std::fs::create_dir(dir).is_ok())
            .collect();
        let c = private_dir().unwrap();
        assert!(!planted.contains(&c));
        for dir in [a, b, c].iter().chain(&planted) {
            std::fs::remove_dir(dir).unwrap();
        }
    }

    #[test]
    fn errors() {
        assert!(matches!(asm(Arch::X86_64, "mov rax,", 0), Err(AsmError::Invalid(_))));
        assert!(matches!(asm(Arch::X86_64, "bogus rax", 0), Err(AsmError::Invalid(_))));
        assert!(matches!(asm(Arch::X86_64, "call unknown_function", 0), Err(AsmError::Invalid(_))));
        assert!(matches!(asm(Arch::X86_64, "  ", 0), Err(AsmError::Invalid(_))));
        // GAS only warns when it changes the code; that must not be written.
        let shortened = asm(Arch::X86_64, "mov eax, 1234567890", 0).unwrap_err();
        assert_eq!(shortened.to_string(), "0x1234567890 shortened to 0x34567890", "{shortened:?}");
        assert!(asm(Arch::X86_64, "add al, 1FF", 0).is_err());
        assert_eq!(asm(Arch::X86_64, "mov eax, FFFFFFFF", 0).unwrap(), [0xb8, 0xff, 0xff, 0xff, 0xff]);
        assert!(matches!(asm(Arch::X86_64, ".incbin \"/etc/passwd\"", 0), Err(AsmError::Invalid(_))));
        // A directive smuggled onto a second line must be rejected, not handed to the assembler.
        assert!(matches!(asm(Arch::X86_64, "push rax\n.incbin \"/etc/passwd\"", 0), Err(AsmError::Invalid(_))));
        // Neither can one be hidden behind a label, a prefix, a comment or an assignment.
        for text in [
            "x: .byte 1,2,3",
            "x : .byte 1,2,3",
            "x:.byte 1,2,3",
            "lock .byte 1",
            "/**/ .byte 1",
            "nop /*\n nop */ .byte 1",
            "x = 5",
            "x=5",
        ] {
            assert!(matches!(asm(Arch::X86_64, text, 0), Err(AsmError::Invalid(_))), "{text}");
        }
    }
}
