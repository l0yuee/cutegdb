//! Instruction decoding with capstone, classified the way x64dbg colours and draws branches.

use crate::arch::Arch;
use capstone::arch::arm64::{Arm64OperandType, Arm64Reg, Arm64Shift};
use capstone::arch::x86::{X86OperandType, X86Reg};
use capstone::arch::{self, ArchOperand, BuildsCapstone, BuildsCapstoneSyntax};
use capstone::{Capstone, Insn, InsnGroupType};
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InsnKind {
    Normal,
    Call,
    Jump,
    ConditionalJump,
    Ret,
    Interrupt,
    Nop,
    PushPop,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Instruction {
    pub address: u64,
    pub bytes: Vec<u8>,
    pub mnemonic: String,
    pub operands: String,
    pub kind: InsnKind,
    /// Direct branch or call destination.
    pub target: Option<u64>,
}

impl Instruction {
    pub fn text(&self) -> String {
        if self.operands.is_empty() { self.mnemonic.clone() } else { format!("{} {}", self.mnemonic, self.operands) }
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    pub fn is_branch(&self) -> bool {
        matches!(self.kind, InsnKind::Jump | InsnKind::ConditionalJump)
    }

    /// Whether execution never continues with the next instruction: a return, an unconditional
    /// jump, or an instruction that stops the program (`hlt`, `ud2`, `int3`, AArch64 `brk`).
    pub fn ends_flow(&self) -> bool {
        matches!(self.kind, InsnKind::Ret | InsnKind::Jump)
            || matches!(base_mnemonic(&self.mnemonic), "hlt" | "ud0" | "ud1" | "ud2" | "int3" | "brk" | "udf")
    }
}

/// The mnemonic without prefixes: `bnd jmp` → `jmp`, `rep stosb` → `stosb`.
pub fn base_mnemonic(mnemonic: &str) -> &str {
    mnemonic.rsplit(' ').next().unwrap_or(mnemonic)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReferenceKind {
    Call,
    Jump,
    /// Memory operand or immediate that points into the scanned module.
    Data,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reference {
    pub from: u64,
    pub to: u64,
    pub kind: ReferenceKind,
}

pub struct Disassembler {
    cs: Capstone,
    arch: Arch,
}

/// Instructions `references` decodes at a time. Capstone keeps about 1.7 KB of detail per
/// instruction, which for all of a large library at once is gigabytes.
const REFERENCE_BATCH: usize = 4096;

/// A write to Wn zeroes the upper half of Xn. Capstone numbers FP and LR separately.
fn aarch64_written_register(reg: u16) -> u16 {
    use Arm64Reg::*;
    match u32::from(reg) {
        ARM64_REG_W0..=ARM64_REG_W28 => (ARM64_REG_X0 + u32::from(reg) - ARM64_REG_W0) as u16,
        ARM64_REG_W29 => ARM64_REG_X29 as u16,
        ARM64_REG_W30 => ARM64_REG_X30 as u16,
        ARM64_REG_WSP => ARM64_REG_SP as u16,
        _ => reg,
    }
}

impl Disassembler {
    pub fn new(arch: Arch) -> Result<Self, capstone::Error> {
        let cs = match arch {
            Arch::X86_64 | Arch::X86 => Capstone::new()
                .x86()
                .mode(if arch == Arch::X86 { arch::x86::ArchMode::Mode32 } else { arch::x86::ArchMode::Mode64 })
                .syntax(arch::x86::ArchSyntax::Intel)
                .detail(true)
                .build()?,
            Arch::AArch64 => Capstone::new().arm64().mode(arch::arm64::ArchMode::Arm).detail(true).build()?,
        };
        Ok(Self { cs, arch })
    }

    /// Decodes up to `count` instructions, stopping at the first undecodable byte.
    pub fn disassemble(&self, code: &[u8], address: u64, count: usize) -> Vec<Instruction> {
        match self.cs.disasm_count(code, address, count) {
            Ok(insns) => insns.iter().map(|insn| self.convert(insn)).collect(),
            Err(_) => Vec::new(),
        }
    }

    /// Linear sweep over `code` (starting at `base`) collecting calls, jumps and data references
    /// whose destination lies in `within`, typically the module's address range. `got` is where
    /// i386 position-independent code keeps `ebx` (the module's `.got.plt`), through which it
    /// reaches its data.
    pub fn references(&self, code: &[u8], base: u64, within: std::ops::Range<u64>, got: Option<u64>) -> Vec<Reference> {
        // AArch64 instructions are 4 bytes and aligned.
        let step = if self.arch == Arch::AArch64 { 4 } else { 1 };
        let mask = if self.arch == Arch::X86 { u64::from(u32::MAX) } else { u64::MAX };
        let mut references = Vec::new();
        // Known AArch64 base addresses, valid until the next write or branch.
        let mut bases: HashMap<u16, u64> = HashMap::new();
        let mut offset = 0usize;
        while offset < code.len() {
            let start = base + offset as u64;
            let decoded = match self.cs.disasm_count(&code[offset..], start, REFERENCE_BATCH) {
                Ok(insns) if !insns.is_empty() => insns,
                // Undecodable bytes (data in the code section): resynchronise after them.
                _ => {
                    offset += step;
                    bases.clear();
                    continue;
                }
            };
            for insn in decoded.iter() {
                let address = insn.address();
                let next = address + insn.bytes().len() as u64;
                let converted = self.convert(insn);
                let mut push = |to: u64, kind| {
                    let to = to & mask;
                    if within.contains(&to) {
                        references.push(Reference { from: address, to, kind });
                    }
                };
                match (converted.kind, converted.target) {
                    (InsnKind::Call, Some(target)) => push(target, ReferenceKind::Call),
                    (InsnKind::Jump | InsnKind::ConditionalJump, Some(target)) => push(target, ReferenceKind::Jump),
                    _ => {
                        let Ok(detail) = self.cs.insn_detail(insn) else {
                            bases.clear();
                            continue;
                        };
                        let operands = detail.arch_detail().operands();
                        let mnemonic = converted.mnemonic.as_str();
                        let register = |index: usize| match operands.get(index) {
                            Some(ArchOperand::Arm64Operand(op)) => match op.op_type {
                                Arm64OperandType::Reg(reg) => Some(reg.0),
                                _ => None,
                            },
                            _ => None,
                        };
                        // Compute from the old base before invalidating writes: ADD and LDR can
                        // use the same register for the destination and the address.
                        let mut updated = None;
                        if matches!(mnemonic, "adrp" | "adr")
                            && let (Some(dst), Some(ArchOperand::Arm64Operand(op))) = (register(0), operands.get(1))
                            && let Arm64OperandType::Imm(value) = op.op_type
                        {
                            updated = Some((dst, value as u64));
                        } else if mnemonic == "add"
                            && let (Some(dst), Some(src), Some(ArchOperand::Arm64Operand(op))) =
                                (register(0), register(1), operands.get(2))
                            && let (Some(base), Arm64OperandType::Imm(offset)) = (bases.get(&src), &op.op_type)
                        {
                            let shift = if let Arm64Shift::Lsl(bits) = op.shift { bits } else { 0 };
                            let address = base.wrapping_add((*offset as u64).wrapping_shl(shift));
                            push(address, ReferenceKind::Data);
                            updated = Some((dst, address));
                        }
                        for operand in &operands {
                            let target = match operand {
                                ArchOperand::X86Operand(op) => match op.op_type {
                                    X86OperandType::Mem(mem) if u32::from(mem.base().0) == X86Reg::X86_REG_RIP => {
                                        Some(next.wrapping_add(mem.disp() as u64))
                                    }
                                    X86OperandType::Mem(mem) if mem.base().0 == 0 && mem.index().0 == 0 => {
                                        Some(mem.disp() as u64)
                                    }
                                    X86OperandType::Mem(mem)
                                        if self.arch == Arch::X86 && u32::from(mem.base().0) == X86Reg::X86_REG_EBX =>
                                    {
                                        got.map(|got| got.wrapping_add(mem.disp() as u64))
                                    }
                                    X86OperandType::Imm(value) => Some(value as u64),
                                    _ => None,
                                },
                                ArchOperand::Arm64Operand(op) => match op.op_type {
                                    // `adr x0, label` and literal loads (`ldr x0, label`).
                                    Arm64OperandType::Imm(value)
                                        if operands.len() == 2 && matches!(mnemonic, "adr" | "ldr" | "ldrsw") =>
                                    {
                                        Some(value as u64)
                                    }
                                    Arm64OperandType::Mem(mem) if mem.index().0 == 0 => {
                                        bases.get(&mem.base().0).map(|base| base.wrapping_add(mem.disp() as i64 as u64))
                                    }
                                    _ => None,
                                },
                                _ => None,
                            };
                            if let Some(target) = target {
                                push(target, ReferenceKind::Data);
                            }
                        }
                        if !bases.is_empty() {
                            // regs_write includes writeback of pre/post-indexed memory operands.
                            for reg in detail.regs_write() {
                                bases.remove(&aarch64_written_register(reg.0));
                            }
                        }
                        if let Some((reg, value)) = updated
                            && u32::from(reg) != Arm64Reg::ARM64_REG_XZR
                        {
                            bases.insert(reg, value);
                        }
                    }
                }
                if !matches!(converted.kind, InsnKind::Normal | InsnKind::Nop | InsnKind::PushPop) {
                    bases.clear();
                }
            }
            let last = decoded.iter().last().map_or(start, |insn| insn.address() + insn.bytes().len() as u64);
            offset = (last - base) as usize;
        }
        references
    }

    /// Start of the instruction that ends exactly at `address`, where `code` holds the bytes
    /// immediately before `address`. x86 decoding does not resynchronise, so every start offset
    /// is tried and the longest chain of instructions landing on `address` wins.
    pub fn previous_instruction(&self, code: &[u8], address: u64) -> Option<u64> {
        let base = address.checked_sub(code.len() as u64)?;
        let mut best: Option<(usize, u64)> = None;
        for offset in 0..code.len() {
            let start = base + offset as u64;
            let Ok(insns) = self.cs.disasm_all(&code[offset..], start) else { continue };
            let (mut end, mut count, mut last) = (start, 0usize, None);
            for insn in insns.iter() {
                if insn.address() != end {
                    break;
                }
                last = Some(end);
                end += insn.bytes().len() as u64;
                count += 1;
            }
            if end == address
                && let Some(last) = last
                && best.is_none_or(|(best_count, _)| count > best_count)
            {
                best = Some((count, last));
            }
        }
        best.map(|(_, last)| last)
    }

    fn convert(&self, insn: &Insn) -> Instruction {
        let mnemonic = insn.mnemonic().unwrap_or_default().to_owned();
        let base = base_mnemonic(&mnemonic);
        let mut kind = InsnKind::Normal;
        let mut target = None;
        if let Ok(detail) = self.cs.insn_detail(insn) {
            let has = |group: u32| detail.groups().iter().any(|g| u32::from(g.0) == group);
            // Capstone does not count `loop` among the jumps.
            let counted_loop = matches!(base, "loop" | "loope" | "loopne" | "loopz" | "loopnz");
            kind = if has(InsnGroupType::CS_GRP_CALL) {
                InsnKind::Call
            } else if has(InsnGroupType::CS_GRP_RET) {
                InsnKind::Ret
            } else if has(InsnGroupType::CS_GRP_JUMP) || counted_loop {
                if is_unconditional_jump(base) { InsnKind::Jump } else { InsnKind::ConditionalJump }
            } else if has(InsnGroupType::CS_GRP_INT) {
                InsnKind::Interrupt
            } else {
                InsnKind::Normal
            };
            if matches!(kind, InsnKind::Call | InsnKind::Jump | InsnKind::ConditionalJump) {
                // The destination is the last operand: `tbz w0, #3, #0x4008` has the bit number first.
                target = detail.arch_detail().operands().iter().rev().find_map(|op| match op {
                    ArchOperand::X86Operand(o) => match o.op_type {
                        X86OperandType::Imm(v) => Some(v as u64),
                        _ => None,
                    },
                    ArchOperand::Arm64Operand(o) => match o.op_type {
                        Arm64OperandType::Imm(v) => Some(v as u64),
                        _ => None,
                    },
                    _ => None,
                });
            }
        }
        if kind == InsnKind::Normal {
            if base.starts_with("nop") || base.starts_with("endbr") {
                kind = InsnKind::Nop;
            } else if matches!(
                base,
                "push"
                    | "pop"
                    | "pushf"
                    | "popf"
                    | "pushfd"
                    | "popfd"
                    | "pushfq"
                    | "popfq"
                    | "pusha"
                    | "popa"
                    | "pushad"
                    | "popad"
            ) {
                kind = InsnKind::PushPop;
            }
        }
        Instruction {
            address: insn.address(),
            bytes: insn.bytes().to_vec(),
            mnemonic,
            operands: insn.op_str().unwrap_or_default().to_owned(),
            kind,
            target,
        }
    }
}

fn is_unconditional_jump(mnemonic: &str) -> bool {
    // AArch64 `b.al` and `b.nv` always branch.
    matches!(mnemonic, "jmp" | "ljmp" | "b" | "b.al" | "b.nv" | "br" | "braa" | "brab" | "braaz" | "brabz")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(arch: Arch, bytes: &[u8], address: u64) -> Instruction {
        let d = Disassembler::new(arch).unwrap();
        let mut insns = d.disassemble(bytes, address, 1);
        assert_eq!(insns.len(), 1, "failed to decode {bytes:02x?}");
        insns.remove(0)
    }

    #[test]
    fn x86_64_classification_and_targets() {
        let call = one(Arch::X86_64, &[0xe8, 0, 0, 0, 0], 0x1000);
        assert_eq!((call.kind, call.target, call.text().as_str()), (InsnKind::Call, Some(0x1005), "call 0x1005"));
        let je = one(Arch::X86_64, &[0x74, 0x02], 0x2000);
        assert_eq!((je.kind, je.target), (InsnKind::ConditionalJump, Some(0x2004)));
        let jmp = one(Arch::X86_64, &[0xeb, 0xfe], 0x3000);
        assert_eq!((jmp.kind, jmp.target), (InsnKind::Jump, Some(0x3000)));
        assert_eq!(one(Arch::X86_64, &[0xc3], 0).kind, InsnKind::Ret);
        assert_eq!(one(Arch::X86_64, &[0x90], 0).kind, InsnKind::Nop);
        assert_eq!(one(Arch::X86_64, &[0xf3, 0x0f, 0x1e, 0xfa], 0).kind, InsnKind::Nop);
        assert_eq!(one(Arch::X86_64, &[0x55], 0).kind, InsnKind::PushPop);
        assert_eq!(one(Arch::X86_64, &[0xcc], 0).kind, InsnKind::Interrupt);
        let mov = one(Arch::X86_64, &[0x48, 0x89, 0xe5], 0);
        assert_eq!((mov.kind, mov.text().as_str(), mov.len()), (InsnKind::Normal, "mov rbp, rsp", 3));
        let indirect = one(Arch::X86_64, &[0xff, 0xd0], 0);
        assert_eq!((indirect.kind, indirect.target), (InsnKind::Call, None));
    }

    #[test]
    fn prefixes_loops_and_stops_are_classified_by_what_they_do() {
        let bnd = one(Arch::X86_64, &[0xf2, 0xe9, 0, 0, 0, 0], 0x1000);
        assert_eq!((bnd.mnemonic.as_str(), bnd.kind, bnd.target), ("bnd jmp", InsnKind::Jump, Some(0x1006)));
        let notrack = one(Arch::X86_64, &[0x3e, 0xff, 0xe0], 0);
        assert_eq!((notrack.kind, notrack.target), (InsnKind::Jump, None));
        assert!(notrack.ends_flow());
        for (bytes, mnemonic) in
            [(&[0xe2, 0xfe][..], "loop"), (&[0xe1, 0xfe], "loope"), (&[0xe0, 0xfe], "loopne"), (&[0xe3, 0xfe], "jrcxz")]
        {
            let insn = one(Arch::X86_64, bytes, 0x2000);
            assert_eq!(
                (insn.mnemonic.as_str(), insn.kind, insn.target),
                (mnemonic, InsnKind::ConditionalJump, Some(0x2000))
            );
            assert!(!insn.ends_flow());
        }
        let popcnt = one(Arch::X86_64, &[0xf3, 0x0f, 0xb8, 0xc1], 0);
        assert_eq!((popcnt.mnemonic.as_str(), popcnt.kind), ("popcnt", InsnKind::Normal));
        assert_eq!(one(Arch::X86_64, &[0x9c], 0).kind, InsnKind::PushPop);
        for bytes in [&[0xf4][..], &[0x0f, 0x0b], &[0xcc]] {
            assert!(one(Arch::X86_64, bytes, 0).ends_flow(), "{bytes:02x?}");
        }
        assert!(!one(Arch::X86_64, &[0xcd, 0x80], 0).ends_flow(), "int 0x80 returns");
        assert!(!one(Arch::X86_64, &[0x74, 0x02], 0).ends_flow());
    }

    #[test]
    fn x86_32_mode() {
        let call = one(Arch::X86, &[0xe8, 0xfb, 0xff, 0xff, 0xff], 0x1000);
        assert_eq!((call.kind, call.target), (InsnKind::Call, Some(0x1000)));
        assert_eq!(one(Arch::X86, &[0x89, 0xe5], 0).text(), "mov ebp, esp");
    }

    #[test]
    fn aarch64_classification() {
        assert_eq!(one(Arch::AArch64, &[0xc0, 0x03, 0x5f, 0xd6], 0).kind, InsnKind::Ret);
        let bl = one(Arch::AArch64, &[0x00, 0x00, 0x00, 0x94], 0x4000);
        assert_eq!((bl.kind, bl.target), (InsnKind::Call, Some(0x4000)));
        let b = one(Arch::AArch64, &[0x02, 0x00, 0x00, 0x14], 0x4000);
        assert_eq!((b.kind, b.target), (InsnKind::Jump, Some(0x4008)));
        let beq = one(Arch::AArch64, &[0x40, 0x00, 0x00, 0x54], 0x4000);
        assert_eq!((beq.kind, beq.target), (InsnKind::ConditionalJump, Some(0x4008)));
        // The bit number in `tbz w0, #3, #0x4008` is not the destination.
        let tbz = one(Arch::AArch64, &[0x40, 0x00, 0x18, 0x36], 0x4000);
        assert_eq!((tbz.kind, tbz.target), (InsnKind::ConditionalJump, Some(0x4008)));
        let cbz = one(Arch::AArch64, &[0x40, 0x00, 0x00, 0xb4], 0x4000);
        assert_eq!((cbz.kind, cbz.target), (InsnKind::ConditionalJump, Some(0x4008)));
        let always = one(Arch::AArch64, &[0x4e, 0x00, 0x00, 0x54], 0x4000);
        assert_eq!((always.mnemonic.as_str(), always.kind, always.target), ("b.al", InsnKind::Jump, Some(0x4008)));
        assert!(one(Arch::AArch64, &[0x00, 0x00, 0x20, 0xd4], 0).ends_flow(), "brk #0");
    }

    #[test]
    fn collects_code_and_data_references() {
        let d = Disassembler::new(Arch::X86_64).unwrap();
        let code = [
            0xe8, 0xfb, 0x0f, 0x00, 0x00, // 1000: call 0x2000
            0x48, 0x8d, 0x05, 0xf2, 0x0f, 0x00, 0x00, // 1005: lea rax, [rip + 0xff2] -> 0x1ffe
            0x74, 0x02, // 100c: je 0x1010
            0x06, // 100e: invalid in 64-bit mode
            0x90, // 100f: nop
            0xb8, 0x00, 0x20, 0x00, 0x00, // 1010: mov eax, 0x2000
            0xb8, 0x05, 0x00, 0x00, 0x00, // 1015: mov eax, 5 (outside the module)
            0x8b, 0x04, 0x25, 0x00, 0x30, 0x00, 0x00, // 101a: mov eax, dword ptr [0x3000]
        ];
        let references = d.references(&code, 0x1000, 0x1000..0x4000, None);
        let summary: Vec<_> = references.iter().map(|r| (r.from, r.to, r.kind)).collect();
        assert_eq!(
            summary,
            [
                (0x1000, 0x2000, ReferenceKind::Call),
                (0x1005, 0x1ffe, ReferenceKind::Data),
                (0x100c, 0x1010, ReferenceKind::Jump),
                (0x1010, 0x2000, ReferenceKind::Data),
                (0x101a, 0x3000, ReferenceKind::Data),
            ]
        );
    }

    #[test]
    fn aarch64_references_through_pages_and_literals() {
        let d = Disassembler::new(Arch::AArch64).unwrap();
        let words: [u32; 7] = [
            0x9000_0060, // 4000: adrp x0, 0x10000
            0x9100_8001, // 4004: add x1, x0, #0x20
            0x9000_0062, // 4008: adrp x2, 0x10000
            0xf940_0c43, // 400c: ldr x3, [x2, #0x18]
            0x5800_0184, // 4010: ldr x4, 0x4040
            0xffff_ffff, // 4014: not an instruction
            0x1000_0745, // 4018: adr x5, 0x4100
        ];
        let code: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        let summary: Vec<_> =
            d.references(&code, 0x4000, 0x4000..0x20000, None).iter().map(|r| (r.from, r.to)).collect();
        assert_eq!(summary, [(0x4004, 0x10020), (0x400c, 0x10018), (0x4010, 0x4040), (0x4018, 0x4100)]);
    }

    #[test]
    fn aarch64_address_bases_follow_writes_and_end_at_branches() {
        let d = Disassembler::new(Arch::AArch64).unwrap();
        let data_refs = |words: &[u32]| {
            let code: Vec<_> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
            d.references(&code, 0x4000, 0..0x10000, None)
                .into_iter()
                .filter(|r| r.kind == ReferenceKind::Data)
                .map(|r| (r.from, r.to))
                .collect::<Vec<_>>()
        };
        let page = 0xd000_0000; // adrp x0, 0x6000
        let load = 0xf940_0401; // ldr x1, [x0, #8]
        assert_eq!(
            data_refs(&[page, 0x9104_8000, load]), // add x0, x0, #0x120
            [(0x4004, 0x6120), (0x4008, 0x6128)]
        );
        assert_eq!(
            data_refs(&[page, 0x9140_0400, load]), // add x0, x0, #1, lsl #12
            [(0x4004, 0x7000), (0x4008, 0x7008)]
        );
        // mov x0, x2; mov w0, w2; b .+4
        for clobber in [0xaa02_03e0, 0x2a02_03e0, 0x1400_0001] {
            assert!(data_refs(&[page, clobber, load]).is_empty(), "{clobber:08X}");
        }
        // A load can use its own destination as the old base. The post-index immediate
        // of a writeback load is neither a literal address nor part of its effective address.
        assert_eq!(data_refs(&[page, 0xf940_0400, load]), [(0x4004, 0x6008)]);
        assert_eq!(data_refs(&[page, 0xf840_8401, load]), [(0x4004, 0x6000)]);
    }

    #[test]
    fn i386_references_through_the_got_register_and_high_addresses() {
        let d = Disassembler::new(Arch::X86).unwrap();
        let code = [
            0x8b, 0x83, 0x20, 0x00, 0x00, 0x00, // 1000: mov eax, [ebx + 0x20]
            0x8d, 0x83, 0x08, 0xe0, 0xff, 0xff, // 1006: lea eax, [ebx - 0x1ff8]
            0xa1, 0x00, 0x10, 0x00, 0x80, // 100c: mov eax, [0x80001000]
        ];
        let summary: Vec<_> =
            d.references(&code, 0x1000, 0x1000..0x4000, Some(0x3000)).iter().map(|r| (r.from, r.to)).collect();
        assert_eq!(summary, [(0x1000, 0x3020), (0x1006, 0x1008)]);
        let high: Vec<_> =
            d.references(&code, 0x1000, 0x8000_0000..0x8000_2000, None).iter().map(|r| (r.from, r.to)).collect();
        assert_eq!(high, [(0x100c, 0x8000_1000)]);
    }

    #[test]
    fn finds_previous_instruction_boundaries() {
        let d = Disassembler::new(Arch::X86_64).unwrap();
        // push rbp; mov rbp, rsp; sub rsp, 0x10 at 0x1000
        let code = [0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x10];
        assert_eq!(d.previous_instruction(&code, 0x1008), Some(0x1004));
        assert_eq!(d.previous_instruction(&code[..4], 0x1004), Some(0x1001));
        assert_eq!(d.previous_instruction(&code[..1], 0x1001), Some(0x1000));
        assert_eq!(d.previous_instruction(&[], 0x1000), None);
        // endbr64; push rbp; mov rbp, rsp: the aligned chain from the first byte wins.
        let code = [0xf3, 0x0f, 0x1e, 0xfa, 0x55, 0x48, 0x89, 0xe5];
        assert_eq!(d.previous_instruction(&code, 0x2008), Some(0x2005));
        assert_eq!(d.previous_instruction(&code[..5], 0x2005), Some(0x2004));
    }

    #[test]
    fn stops_at_undecodable_bytes() {
        let d = Disassembler::new(Arch::X86_64).unwrap();
        assert!(d.disassemble(&[0x06], 0, 1).is_empty());
        let insns = d.disassemble(&[0x90, 0x90, 0x06, 0x90], 0x10, 10);
        assert_eq!(insns.iter().map(|i| i.address).collect::<Vec<_>>(), [0x10, 0x11]);
    }
}
