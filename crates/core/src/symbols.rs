//! Loaded modules and their ELF symbols, named x64dbg-style as `module.symbol+offset`.

use object::{Object, ObjectSegment, ObjectSymbol, SymbolKind, SymbolSection};
use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

const PAGE_MASK: u64 = !0xfff;

/// The largest unmapped gap between two segments of one module (alignment padding).
const MAX_SEGMENT_GAP: u64 = 16 << 20;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mapping {
    pub start: u64,
    pub end: u64,
    pub offset: u64,
    pub perms: String,
    pub path: String,
}

/// The process `info proc mappings` describes, from its first line (`process 1234`).
pub fn parse_mappings_process(text: &str) -> Option<u32> {
    text.lines().find_map(|line| line.trim().strip_prefix("process ")?.trim().parse().ok())
}

/// Parses the output of gdb's `info proc mappings` (with or without the Perms column).
pub fn parse_proc_mappings(text: &str) -> Vec<Mapping> {
    let hex = |t: &str| u64::from_str_radix(t.strip_prefix("0x")?, 16).ok();
    text.lines()
        .filter_map(|line| {
            let tokens: Vec<&str> = line.split_whitespace().collect();
            let (start, end) = (hex(tokens.first()?)?, hex(tokens.get(1)?)?);
            hex(tokens.get(2)?)?;
            let offset = hex(tokens.get(3)?)?;
            let mut rest = &tokens[4..];
            let perms = match rest.first() {
                Some(p) if p.len() == 4 && p.chars().all(|c| "rwxps-".contains(c)) => {
                    rest = &rest[1..];
                    (*p).to_owned()
                }
                _ => String::new(),
            };
            Some(Mapping { start, end, offset, perms, path: rest.join(" ") })
        })
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Symbol {
    pub address: u64,
    pub size: u64,
    pub name: String,
}

#[derive(Debug, Clone)]
pub struct Module {
    pub name: String,
    pub path: String,
    pub base: u64,
    pub end: u64,
    pub entry: Option<u64>,
    /// The file was replaced on disk after it was mapped (the mappings say `(deleted)`), so the
    /// file now at `path` is not what runs.
    pub deleted: bool,
    /// The GNU build id of the file the symbols came from.
    pub build_id: Option<Vec<u8>>,
    /// Identity of the complete file, even without a build id or after an in-place edit.
    pub(crate) image_hash: Option<u64>,
    /// A module may span holes or even another mapping between its segments.
    mappings: Vec<(u64, u64)>,
    /// Address ranges of the sections that hold code. Executable segments can also hold data
    /// (`.rodata` with older linkers), which swept as code gives bogus references.
    pub code_sections: Vec<(u64, u64)>,
    /// Where the module's global offset table starts (`.got.plt`, else `.got`): what `ebx`
    /// points to in i386 position-independent code.
    pub got: Option<u64>,
    /// One symbol per address, under the name to show.
    symbols: Vec<Symbol>,
    /// Every symbol, aliases sharing an address included, sorted by address.
    all: Vec<Symbol>,
    by_name: HashMap<String, u64>,
    /// Addresses of GNU indirect functions (`strlen`, `memcpy`): the symbol is a resolver that
    /// returns the implementation to use.
    ifuncs: Vec<u64>,
}

impl Module {
    pub fn new(path: &str, base: u64, end: u64, entry: Option<u64>, symbols: Vec<Symbol>) -> Module {
        let mut module = Module {
            name: module_name(path),
            path: path.to_owned(),
            base,
            end,
            entry,
            deleted: false,
            build_id: None,
            image_hash: None,
            mappings: Vec::new(),
            code_sections: Vec::new(),
            got: None,
            symbols: Vec::new(),
            all: Vec::new(),
            by_name: HashMap::new(),
            ifuncs: Vec::new(),
        };
        module.set_symbols(symbols);
        module
    }

    /// Loads symbols from the ELF file at `path`, relocated so that its first segment sits at `base`.
    pub fn load(path: &str, base: u64, end: u64) -> Module {
        Module::load_from(path, Path::new(path), base, end)
    }

    /// Like `load`, but reads the ELF file from `file` (such as `/proc/<pid>/map_files/…` for a file
    /// replaced on disk) while naming the module after `path`.
    pub fn load_from(path: &str, file: &Path, base: u64, end: u64) -> Module {
        match read_elf(file) {
            Some(data) => Module::from_image(path, &data, base, end),
            None => Module::new(path, base, end, None, Vec::new()),
        }
    }

    /// Like `load`, from the contents of an ELF file (such as the vdso, read from memory).
    pub fn from_image(path: &str, data: &[u8], base: u64, end: u64) -> Module {
        let mut module = Module::new(path, base, end, None, Vec::new());
        let Ok(file) = object::File::parse(data) else { return module };
        module.build_id = file.build_id().ok().flatten().map(<[u8]>::to_vec);
        module.image_hash = Some(image_hash(data));
        let bias = base.wrapping_sub(file.segments().map(|s| s.address()).min().unwrap_or(0) & PAGE_MASK);
        module.mappings = file
            .segments()
            .filter_map(|segment| {
                let start = segment.address().wrapping_add(bias);
                Some((start, start.checked_add(segment.size())?))
            })
            .collect();
        {
            use object::ObjectSection;
            module.code_sections = file
                .sections()
                .filter(|s| s.size() > 0 && s.address() != 0)
                .filter(|s| {
                    matches!(s.flags(), object::SectionFlags::Elf { sh_flags, .. } if sh_flags.0 & object::elf::SHF_EXECINSTR.0 != 0)
                })
                .map(|s| (s.address().wrapping_add(bias), s.address().wrapping_add(bias) + s.size()))
                .collect();
            module.got = file
                .section_by_name(".got.plt")
                .or_else(|| file.section_by_name(".got"))
                .map(|s| s.address().wrapping_add(bias));
        }
        module.entry = (file.entry() != 0).then(|| file.entry().wrapping_add(bias));
        let mut symbols = Vec::new();
        for sym in file.symbols().chain(file.dynamic_symbols()).filter(names_code_or_data) {
            let Ok(name) = sym.name() else { continue };
            let address = sym.address().wrapping_add(bias);
            if matches!(sym.flags(), object::SymbolFlags::Elf { st_info, .. } if st_info.st_type() == object::elf::STT_GNU_IFUNC)
            {
                module.ifuncs.push(address);
            }
            symbols.push(Symbol { address, size: sym.size(), name: name.to_owned() });
        }
        module.ifuncs.sort_unstable();
        module.ifuncs.dedup();
        symbols.extend(plt_symbols(&file, bias));
        module.set_symbols(symbols);
        module
    }

    fn set_symbols(&mut self, mut all: Vec<Symbol>) {
        all.sort_by(|a, b| a.address.cmp(&b.address).then_with(|| a.name.cmp(&b.name)));
        // The same symbol in .symtab and .dynsym.
        all.dedup_by(|later, kept| {
            let same = later.address == kept.address && later.name == kept.name;
            if same {
                kept.size = kept.size.max(later.size);
            }
            same
        });
        self.by_name.clear();
        for symbol in &all {
            self.by_name.entry(symbol.name.clone()).or_insert(symbol.address);
        }
        // C++ and Rust names are shown demangled, and found by their demangled names too, with or
        // without parameters (`ns::add(int, int)`, `ns::add`).
        let shown: Vec<String> = all
            .iter()
            .map(|symbol| match demangle(&symbol.name) {
                Some((full, short)) => {
                    self.by_name.entry(full).or_insert(symbol.address);
                    self.by_name.entry(short.clone()).or_insert(symbol.address);
                    short
                }
                None => symbol.name.clone(),
            })
            .collect();
        let mut start = 0;
        self.symbols = all
            .chunk_by(|a, b| a.address == b.address)
            .map(|aliases| {
                let names = &shown[start..start + aliases.len()];
                start += aliases.len();
                let name = names.iter().min_by_key(|name| display_preference(name)).unwrap_or(&names[0]);
                Symbol {
                    address: aliases[0].address,
                    size: aliases.iter().map(|s| s.size).max().unwrap_or(0),
                    name: name.clone(),
                }
            })
            .collect();
        self.all = all;
    }

    /// One symbol per address, under the name shown for it.
    pub fn symbols(&self) -> &[Symbol] {
        &self.symbols
    }

    /// Every symbol, including the other names of an address (`_IO_printf` beside `printf`).
    pub fn all_symbols(&self) -> &[Symbol] {
        &self.all
    }

    /// The address of a symbol by any of its names.
    pub fn find(&self, name: &str) -> Option<u64> {
        self.by_name.get(name).copied()
    }

    /// The symbol containing `address` and the offset into it.
    pub fn symbol_at(&self, address: u64) -> Option<(&Symbol, u64)> {
        let idx = self.symbols.partition_point(|s| s.address <= address);
        let sym = self.symbols.get(idx.checked_sub(1)?)?;
        let offset = address - sym.address;
        (offset == 0 || offset < sym.size).then_some((sym, offset))
    }

    pub fn contains(&self, address: u64) -> bool {
        (self.base..self.end).contains(&address)
            && (self.mappings.is_empty() || self.mappings.iter().any(|&(start, end)| (start..end).contains(&address)))
    }
}

/// FNV-1a is stable across Rust releases. This detects accidental changes to a file.
pub(crate) fn image_hash(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325_u64, |hash, &b| (hash ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3))
}

/// Whether an ELF symbol names a function or a variable. IFUNCs (`strlen`, `memcpy`) are not
/// "definitions" to the object crate, and symbols without a type (NASM's `_start`) are kept too;
/// mapping symbols (`$x`) and assembler-local labels are not names.
fn names_code_or_data(sym: &object::Symbol<'_, '_>) -> bool {
    matches!(sym.section(), SymbolSection::Section(_))
        && sym.address() != 0
        && matches!(sym.kind(), SymbolKind::Text | SymbolKind::Data | SymbolKind::Unknown)
        && sym.name().is_ok_and(|name| !name.is_empty() && !name.starts_with('$') && !name.starts_with(".L"))
}

/// A C++ or Rust symbol's demangled name in full and without parameters; `None` for other names.
fn demangle(name: &str) -> Option<(String, String)> {
    if let Ok(rust) = rustc_demangle::try_demangle(name) {
        // `{:#}` leaves out the hash.
        let full = format!("{rust:#}");
        return Some((full.clone(), full));
    }
    if !name.starts_with("_Z") {
        return None;
    }
    let symbol = cpp_demangle::Symbol::new(name.as_bytes()).ok()?;
    let options = cpp_demangle::DemangleOptions::new().no_return_type();
    let full = symbol.demangle_with_options(&options).ok()?;
    let short = symbol.demangle_with_options(&options.no_params()).ok()?;
    Some((full, short))
}

/// Which of several names of one address to show: public names before ones starting with an
/// underscore (`printf` over `_IO_printf`, `free` over `__libc_free`), then the shortest.
fn display_preference(name: &str) -> (usize, usize, &str) {
    let underscores = name.len() - name.trim_start_matches('_').len();
    (underscores, name.len(), name)
}

/// The contents of `path` if it is a regular ELF file. Nothing else is read: a mapped GPU device
/// (`/dev/dri/renderD128`) blocks forever, and a mapped `/dev/zero` never ends.
fn read_elf(path: &Path) -> Option<Vec<u8>> {
    // `[vdso]` and the like are not files; one of that name in the current directory is unrelated.
    if path.to_string_lossy().starts_with('[') || !std::fs::metadata(path).ok()?.is_file() {
        return None;
    }
    let mut file = std::fs::File::open(path).ok()?;
    let mut data = vec![0; 4];
    file.read_exact(&mut data).ok()?;
    if data != b"\x7fELF" {
        return None;
    }
    file.read_to_end(&mut data).ok()?;
    Some(data)
}

/// Names for PLT stubs (`printf@plt`), which ELF symbol tables do not contain.
fn plt_symbols(file: &object::File<'_>, bias: u64) -> Vec<Symbol> {
    use object::{Architecture, ObjectSection, ObjectSymbolTable, RelocationFlags, RelocationTarget};

    if file.architecture() == Architecture::X86_64 {
        return x86_64_plt_symbols(file, bias);
    }
    // Elsewhere, stubs are laid out in the order of the jump-slot relocations.
    let (jump_slot, header): (u32, u64) = match file.architecture() {
        Architecture::X86_64 | Architecture::I386 => (7, 16),
        Architecture::Aarch64 => (1026, 32),
        _ => return Vec::new(),
    };
    const ENTRY_SIZE: u64 = 16;
    // With IBT, x86 stubs live in .plt.sec and have no header in front of them.
    let (stubs, first) = match (file.section_by_name(".plt.sec"), file.section_by_name(".plt")) {
        (Some(sec), _) if file.architecture() != Architecture::Aarch64 => (sec, 0),
        (_, Some(plt)) => (plt, header),
        _ => return Vec::new(),
    };
    let (Some(relocations), Some(dynamic_symbols)) = (file.dynamic_relocations(), file.dynamic_symbol_table()) else {
        return Vec::new();
    };
    let end = stubs.address() + stubs.size();
    relocations
        .filter(|(_, r)| matches!(r.flags(), RelocationFlags::Elf { r_type } if r_type == object::elf::RelocationType(jump_slot)))
        .enumerate()
        .filter_map(|(index, (_, relocation))| {
            let RelocationTarget::Symbol(symbol) = relocation.target() else { return None };
            let name = dynamic_symbols.symbol_by_index(symbol).ok()?.name().ok()?.to_owned();
            let address = stubs.address() + first + index as u64 * ENTRY_SIZE;
            (address + ENTRY_SIZE <= end).then(|| Symbol {
                address: address.wrapping_add(bias),
                size: ENTRY_SIZE,
                name: format!("{name}@plt"),
            })
        })
        .collect()
}

/// x86-64 stubs in .plt, .plt.sec and .plt.got all jump through `jmp [rip+disp32]` (`ff 25`) to a GOT
/// slot; the relocation filling that slot (JUMP_SLOT or GLOB_DAT) names the function.
fn x86_64_plt_symbols(file: &object::File<'_>, bias: u64) -> Vec<Symbol> {
    use object::{ObjectSection, ObjectSymbolTable, RelocationTarget};

    let (Some(relocations), Some(dynamic_symbols)) = (file.dynamic_relocations(), file.dynamic_symbol_table()) else {
        return Vec::new();
    };
    let slots: std::collections::HashMap<u64, String> = relocations
        .filter_map(|(offset, relocation)| {
            let RelocationTarget::Symbol(symbol) = relocation.target() else { return None };
            let name = dynamic_symbols.symbol_by_index(symbol).ok()?.name().ok()?;
            (!name.is_empty()).then(|| (offset, name.to_owned()))
        })
        .collect();

    let mut symbols = Vec::new();
    for (section_name, default_size) in [(".plt", 16u64), (".plt.sec", 16), (".plt.got", 8)] {
        let Some(section) = file.section_by_name(section_name) else { continue };
        // IBT builds use 16-byte .plt.got entries.
        let entry_size = elf_entry_size(file, section_name).unwrap_or(default_size);
        let Ok(data) = section.data() else { continue };
        for (index, entry) in data.chunks_exact(entry_size as usize).enumerate() {
            let entry_address = section.address() + index as u64 * entry_size;
            let Some(position) = entry.windows(2).position(|w| w == [0xff, 0x25]) else { continue };
            let Some(&[a, b, c, d]) = entry.get(position + 2..position + 6) else { continue };
            let displacement = i32::from_le_bytes([a, b, c, d]) as i64 as u64;
            let slot = (entry_address + position as u64 + 6).wrapping_add(displacement);
            if let Some(name) = slots.get(&slot) {
                symbols.push(Symbol {
                    address: entry_address.wrapping_add(bias),
                    size: entry_size,
                    name: format!("{name}@plt"),
                });
            }
        }
    }
    symbols
}

/// The GNU build id of an ELF image from its first page as mapped in memory, which holds the
/// headers and, in the usual layout, the build-id note.
pub fn build_id_in_header(page: &[u8]) -> Option<Vec<u8>> {
    // Little-endian only, like the architectures cutegdb disassembles.
    if page.get(..4)? != b"\x7fELF" || *page.get(5)? != 1 {
        return None;
    }
    let is64 = *page.get(4)? == 2;
    let u16_at = |at: usize| Some(u16::from_le_bytes(page.get(at..at.checked_add(2)?)?.try_into().ok()?) as usize);
    let u32_at = |at: usize| Some(u32::from_le_bytes(page.get(at..at.checked_add(4)?)?.try_into().ok()?) as usize);
    let word_at = |at: usize| {
        if is64 {
            Some(u64::from_le_bytes(page.get(at..at.checked_add(8)?)?.try_into().ok()?) as usize)
        } else {
            u32_at(at)
        }
    };
    let (phoff, phentsize, phnum) = if is64 {
        (word_at(0x20)?, u16_at(0x36)?, u16_at(0x38)?)
    } else {
        (word_at(0x1c)?, u16_at(0x2a)?, u16_at(0x2c)?)
    };
    for index in 0..phnum {
        let header = phoff.checked_add(index.checked_mul(phentsize)?)?;
        const PT_NOTE: usize = 4;
        if u32_at(header)? != PT_NOTE {
            continue;
        }
        let (offset, size, align) = if is64 {
            (word_at(header + 8)?, word_at(header + 0x20)?, word_at(header + 0x30)?)
        } else {
            (word_at(header + 4)?, word_at(header + 0x10)?, word_at(header + 0x1c)?)
        };
        let Some(notes) = page.get(offset..offset.saturating_add(size)) else { continue };
        let pad = |n: usize| if align == 8 { n.next_multiple_of(8) } else { n.next_multiple_of(4) };
        let mut at = 0;
        while at + 12 <= notes.len() {
            let field = |i: usize| u32::from_le_bytes(notes[at + 4 * i..at + 4 * i + 4].try_into().unwrap()) as usize;
            let (name_size, desc_size, kind) = (field(0), field(1), field(2));
            let name = at + 12;
            let desc = name.checked_add(pad(name_size))?;
            const NT_GNU_BUILD_ID: usize = 3;
            if kind == NT_GNU_BUILD_ID && notes.get(name..name + name_size) == Some(b"GNU\0") {
                return notes.get(desc..desc.checked_add(desc_size)?).map(<[u8]>::to_vec);
            }
            at = desc.checked_add(pad(desc_size))?;
        }
    }
    None
}

/// The `sh_entsize` of an ELF section, if it has one.
fn elf_entry_size(file: &object::File<'_>, name: &str) -> Option<u64> {
    use object::read::elf::SectionHeader;
    let size = match file {
        object::File::Elf64(elf) => elf.section_by_name(name)?.elf_section_header().sh_entsize(elf.endian()),
        object::File::Elf32(elf) => elf.section_by_name(name)?.elf_section_header().sh_entsize(elf.endian()).into(),
        _ => return None,
    };
    (size != 0).then_some(size)
}

/// `libc.so.6` → `libc`, `/usr/bin/ls` → `ls`, `[vdso]` → `vdso`, `my.solver` → `my.solver`.
fn module_name(path: &str) -> String {
    let file = path.rsplit('/').next().unwrap_or(path).trim_matches(['[', ']']);
    // Only a `.so` suffix, or `.so.` before a version, ends a library's name.
    let end = file.match_indices(".so").map(|(i, _)| i).find(|&i| {
        let rest = &file[i + 3..];
        i > 0 && (rest.is_empty() || rest.starts_with('.') && rest[1..].starts_with(|c: char| c.is_ascii_digit()))
    });
    file[..end.unwrap_or(file.len())].to_owned()
}

#[derive(Debug, Clone, Default)]
pub struct SymbolTable {
    modules: Vec<Arc<Module>>,
}

impl SymbolTable {
    /// Builds modules from process mappings, reusing already parsed modules from `previous`.
    /// `pid` is the local process the mappings belong to, used to read files replaced on disk.
    pub fn from_mappings(mappings: &[Mapping], previous: &SymbolTable, pid: Option<u32>) -> SymbolTable {
        struct Run {
            path: String,
            start: u64,
            end: u64,
            /// The first mapping, which holds the file from its start.
            first: (u64, u64),
            last_offset: u64,
            executable: bool,
            mappings: Vec<(u64, u64)>,
        }
        let mut runs: Vec<Run> = Vec::new();
        for m in mappings {
            if m.path.is_empty() || (m.path.starts_with('[') && m.path != "[vdso]") {
                continue;
            }
            // A module's segments are mapped in file order, back to back or across small alignment
            // gaps. Another mapping of the same file elsewhere, such as a program mapping its own
            // executable, is not part of the module.
            // The read-only-after-relocation page holding the import table starts at the same file
            // offset as the page before it, directly after it.
            let continues = runs.iter_mut().rev().find(|r| r.path == m.path).filter(|r| {
                m.start >= r.end
                    && m.start - r.end <= MAX_SEGMENT_GAP
                    && (m.offset > r.last_offset || (m.offset == r.last_offset && m.start == r.end))
            });
            match continues {
                Some(run) => {
                    run.end = m.end;
                    run.last_offset = m.offset;
                    run.executable |= m.perms.contains('x');
                    run.mappings.push((m.start, m.end));
                }
                None => runs.push(Run {
                    path: m.path.clone(),
                    start: m.start,
                    end: m.end,
                    first: (m.start, m.end),
                    last_offset: m.offset,
                    executable: m.perms.contains('x'),
                    mappings: vec![(m.start, m.end)],
                }),
            }
        }
        // Ignore data-only copies of a mapped executable. Two independent executable mappings
        // of the same library must both remain visible so a saved location is ambiguous.
        let mut chosen: Vec<&Run> = Vec::new();
        for run in &runs {
            match chosen.iter_mut().find(|c| c.path == run.path) {
                Some(c) if run.executable && !c.executable => *c = run,
                Some(_) if !run.executable => {}
                _ => chosen.push(run),
            }
        }
        let mut modules: Vec<Arc<Module>> = chosen
            .into_iter()
            .map(|run| {
                let (path, deleted) = match run.path.strip_suffix(" (deleted)") {
                    Some(path) => (path, true),
                    None => (run.path.as_str(), false),
                };
                if let Some(module) = previous.modules.iter().find(|m| {
                    m.path == path
                        && m.base == run.start
                        && m.end == run.end
                        && m.deleted == deleted
                        && m.mappings == run.mappings
                }) {
                    return module.clone();
                }
                // The file at `path` may no longer be the one mapped. The process still has the old
                // one, but reading it there takes CAP_SYS_ADMIN; otherwise the file at `path` is
                // read, and the debugger uses it only if its build id matches the process's.
                let mapped = pid.filter(|_| deleted).and_then(|pid| {
                    let file = PathBuf::from(format!("/proc/{pid}/map_files/{:x}-{:x}", run.first.0, run.first.1));
                    read_elf(&file).map(|data| Module::from_image(path, &data, run.start, run.end))
                });
                let mut module = mapped.unwrap_or_else(|| Module::load(path, run.start, run.end));
                module.deleted = deleted;
                module.mappings.clone_from(&run.mappings);
                Arc::new(module)
            })
            .collect();
        modules.sort_by_key(|m| m.base);
        SymbolTable { modules }
    }

    /// Symbols for an executable at its link-time addresses (before it runs, or without /proc).
    pub fn from_executable(path: &Path) -> SymbolTable {
        let Ok(data) = std::fs::read(path) else { return SymbolTable::default() };
        SymbolTable::from_executable_image(path, &data)
    }

    /// `from_executable` for a file already read.
    pub fn from_executable_image(path: &Path, data: &[u8]) -> SymbolTable {
        let Ok(file) = object::File::parse(data) else { return SymbolTable::default() };
        let base = file.segments().map(|s| s.address()).min().unwrap_or(0) & PAGE_MASK;
        let end = file.segments().map(|s| s.address() + s.size()).max().unwrap_or(0);
        let module = Module::from_image(&path.to_string_lossy(), data, base, end);
        SymbolTable { modules: vec![Arc::new(module)] }
    }

    /// Puts `module` in place of the module at the same base.
    pub fn replace(&mut self, mut module: Module) {
        if let Some(slot) = self.modules.iter_mut().find(|m| m.base == module.base) {
            module.mappings.clone_from(&slot.mappings);
            *slot = Arc::new(module);
        }
    }

    pub fn from_modules(modules: Vec<Module>) -> SymbolTable {
        let mut modules: Vec<Arc<Module>> = modules.into_iter().map(Arc::new).collect();
        modules.sort_by_key(|m| m.base);
        SymbolTable { modules }
    }

    pub fn is_empty(&self) -> bool {
        self.modules.is_empty()
    }

    pub fn modules(&self) -> &[Arc<Module>] {
        &self.modules
    }

    pub fn module(&self, name: &str) -> Option<&Module> {
        self.modules.iter().find(|m| m.name == name).map(|m| &**m)
    }

    pub fn module_at(&self, address: u64) -> Option<&Module> {
        self.modules.iter().find(|m| m.contains(address)).map(|m| &**m)
    }

    /// Whether `address` is a GNU indirect function, whose code is somewhere else.
    pub fn is_ifunc(&self, address: u64) -> bool {
        self.module_at(address).is_some_and(|m| m.ifuncs.binary_search(&address).is_ok())
    }

    /// `module.symbol` or `module.symbol+OFFSET` (upper-case hex), as x64dbg labels addresses.
    pub fn label(&self, address: u64) -> Option<String> {
        let module = self.module_at(address)?;
        let (sym, offset) = module.symbol_at(address)?;
        Some(if offset == 0 {
            format!("{}.{}", module.name, sym.name)
        } else {
            format!("{}.{}+{offset:X}", module.name, sym.name)
        })
    }

    /// Resolves `module.symbol`, `module.EntryPoint` or a bare symbol name.
    pub fn find(&self, name: &str) -> Option<u64> {
        for (dot, _) in name.match_indices('.') {
            let (module_name, symbol) = (&name[..dot], &name[dot + 1..]);
            if let Some(module) = self.module(module_name) {
                if symbol == "EntryPoint" {
                    return module.entry;
                }
                if let Some(address) = module.find(symbol) {
                    return Some(address);
                }
            }
        }
        self.modules.iter().find_map(|m| m.find(name))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_mappings_with_and_without_perms() {
        let text = "\
process 1234
Mapped address spaces:

          Start Addr           End Addr       Size     Offset  Perms  objfile
  0x0000555555554000 0x0000555555555000     0x1000        0x0  r--p   /tmp/my prog
  0x00007ffff7fc4000 0x00007ffff7fc6000     0x2000        0x0  r-xp   [vdso]
  0x00007ffffffde000 0x00007ffffffff000    0x21000        0x0  rw-p   [stack]
  0x00007ffff7d00000 0x00007ffff7d02000     0x2000        0x0  rw-p
        0x400000           0x401000     0x1000        0x0 /bin/old
";
        let maps = parse_proc_mappings(text);
        assert_eq!(maps.len(), 5);
        assert_eq!(
            maps[0],
            Mapping {
                start: 0x555555554000,
                end: 0x555555555000,
                offset: 0,
                perms: "r--p".into(),
                path: "/tmp/my prog".into()
            }
        );
        assert_eq!(maps[3].path, "");
        assert_eq!((maps[4].perms.as_str(), maps[4].path.as_str()), ("", "/bin/old"));
    }

    #[test]
    fn module_names() {
        assert_eq!(module_name("/usr/lib/x86_64-linux-gnu/libc.so.6"), "libc");
        assert_eq!(module_name("/lib64/ld-linux-x86-64.so.2"), "ld-linux-x86-64");
        assert_eq!(module_name("/home/me/hello"), "hello");
        assert_eq!(module_name("[vdso]"), "vdso");
        assert_eq!(module_name("/opt/libz.so.1.3"), "libz");
        assert_eq!(module_name("/opt/libfoo.so"), "libfoo");
        assert_eq!(module_name("/srv/my.solver"), "my.solver");
        assert_eq!(module_name("/srv/app.socket-server"), "app.socket-server");
    }

    #[test]
    fn aliases_are_all_found_and_the_public_name_is_shown() {
        let symbol = |address, size, name: &str| Symbol { address, size, name: name.into() };
        let module = Module::new(
            "/lib/libc.so.6",
            0x1000,
            0x9000,
            None,
            vec![
                symbol(0x1100, 0x40, "_IO_printf"),
                symbol(0x1100, 0x40, "printf"),
                symbol(0x1200, 0, "__libc_free"),
                symbol(0x1200, 0x30, "free"),
                symbol(0x1200, 0x30, "cfree"),
                symbol(0x1100, 0x40, "printf"),
            ],
        );
        let table = SymbolTable::from_modules(vec![module]);
        assert_eq!(table.label(0x1100).as_deref(), Some("libc.printf"));
        assert_eq!(table.label(0x1210).as_deref(), Some("libc.free+10"), "the largest size of the aliases");
        for name in ["printf", "_IO_printf", "libc.printf", "libc._IO_printf"] {
            assert_eq!(table.find(name), Some(0x1100), "{name}");
        }
        assert_eq!(table.find("libc.__libc_free"), Some(0x1200));
        assert_eq!(table.modules()[0].symbols().len(), 2);
        assert_eq!(table.modules()[0].all_symbols().len(), 5);
    }

    #[test]
    fn cpp_and_rust_names_are_demangled_for_display_and_lookup() {
        let symbol = |address, name: &str| Symbol { address, size: 0x10, name: name.into() };
        let module = Module::new(
            "/srv/app",
            0x1000,
            0x9000,
            None,
            vec![
                symbol(0x1100, "_ZN2ns3addEii"),
                symbol(0x1200, "_ZN5hello4main17h0123456789abcdefE"),
                symbol(0x1300, "_RNvCs1234_5hello4main"),
                symbol(0x1400, "main"),
                symbol(0x1500, "_Zgarbage"),
            ],
        );
        let table = SymbolTable::from_modules(vec![module]);
        assert_eq!(table.label(0x1100).as_deref(), Some("app.ns::add"));
        assert_eq!(table.label(0x1200).as_deref(), Some("app.hello::main"));
        assert_eq!(table.label(0x1300).as_deref(), Some("app.hello::main"));
        assert_eq!(table.label(0x1400).as_deref(), Some("app.main"));
        assert_eq!(table.label(0x1500).as_deref(), Some("app._Zgarbage"));
        for (name, address) in
            [("_ZN2ns3addEii", 0x1100), ("ns::add(int, int)", 0x1100), ("ns::add", 0x1100), ("app.ns::add", 0x1100)]
        {
            assert_eq!(table.find(name), Some(address), "{name}");
        }
        assert_eq!(table.find("_ZN5hello4main17h0123456789abcdefE"), Some(0x1200));
        assert_eq!(table.find("hello::main"), Some(0x1200), "the first of the names");
    }

    #[test]
    fn a_second_mapping_of_a_module_file_is_not_part_of_it() {
        let map = |start, end, offset, perms: &str, path: &str| Mapping {
            start,
            end,
            offset,
            perms: perms.into(),
            path: path.into(),
        };
        let exe = "/no/such/prog";
        let mappings = [
            map(0x5555_0000_0000, 0x5555_0000_1000, 0, "r--p", exe),
            map(0x5555_0000_1000, 0x5555_0000_2000, 0x1000, "r-xp", exe),
            map(0x5555_0000_2000, 0x5555_0000_3000, 0x2000, "r--p", exe),
            // RELRO, then the data, as a PIE built by GCC is mapped.
            map(0x5555_0000_3000, 0x5555_0000_4000, 0x2000, "r--p", exe),
            map(0x5555_0000_4000, 0x5555_0000_5000, 0x3000, "rw-p", exe),
            map(0x7fff_f7d0_0000, 0x7fff_f7d0_3000, 0, "r--s", exe),
            map(0x7fff_f7e0_0000, 0x7fff_f7e2_0000, 0, "r--p", "/no/such/libc.so.6"),
            map(0x7fff_f7e2_0000, 0x7fff_f7f0_0000, 0x20000, "r-xp", "/no/such/libc.so.6"),
            map(0x7fff_f7ff_0000, 0x7fff_f7ff_2000, 0, "r-xp", "[vdso]"),
        ];
        let table = SymbolTable::from_mappings(&mappings, &SymbolTable::default(), None);
        let ranges: Vec<_> = table.modules().iter().map(|m| (m.name.as_str(), m.base, m.end)).collect();
        assert_eq!(
            ranges,
            [
                ("prog", 0x5555_0000_0000, 0x5555_0000_5000),
                ("libc", 0x7fff_f7e0_0000, 0x7fff_f7f0_0000),
                ("vdso", 0x7fff_f7ff_0000, 0x7fff_f7ff_2000)
            ]
        );
        assert_eq!(table.module_at(0x7fff_f7e2_1000).map(|m| m.name.as_str()), Some("libc"));
    }

    #[test]
    fn a_rebuilt_executable_is_read_from_the_process() {
        // This test binary is running, so its own mapping can be read back through /proc.
        let exe = std::env::current_exe().unwrap();
        let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
        let mappings: Vec<Mapping> = maps
            .lines()
            .filter_map(|line| {
                let mut fields = line.split_whitespace();
                let (range, perms, offset) = (fields.next()?, fields.next()?, fields.next()?);
                let path = fields.nth(2)?;
                let (start, end) = range.split_once('-')?;
                if Path::new(path) != exe {
                    return None;
                }
                Some(Mapping {
                    start: u64::from_str_radix(start, 16).ok()?,
                    end: u64::from_str_radix(end, 16).ok()?,
                    offset: u64::from_str_radix(offset, 16).ok()?,
                    perms: perms.into(),
                    // As if it had been rebuilt.
                    path: format!("{} (deleted)", exe.display()),
                })
            })
            .collect();
        assert!(!mappings.is_empty());
        for pid in [Some(std::process::id()), None] {
            let table = SymbolTable::from_mappings(&mappings, &SymbolTable::default(), pid);
            let module = &table.modules()[0];
            assert!(module.deleted);
            assert_eq!(module.path, exe.to_string_lossy());
            assert_eq!(module.name, module_name(&exe.to_string_lossy()));
            // From the mapped file with CAP_SYS_ADMIN, else from the file on disk, which the
            // debugger then checks against the build id in memory.
            assert!(!module.symbols().is_empty());
            assert!(module.build_id.is_some());
        }
    }

    #[test]
    fn only_regular_elf_files_are_read() {
        assert!(read_elf(Path::new("/dev/zero")).is_none());
        assert!(read_elf(Path::new("/dev/null")).is_none());
        assert!(read_elf(Path::new("/etc/hostname")).is_none());
        assert!(read_elf(Path::new("[vdso]")).is_none());
        assert!(read_elf(&std::env::current_exe().unwrap()).is_some());
    }

    #[test]
    fn the_build_id_is_read_from_the_mapped_headers() {
        let data = std::fs::read(std::env::current_exe().unwrap()).unwrap();
        let expected = object::File::parse(&*data).unwrap().build_id().unwrap().map(<[u8]>::to_vec);
        assert!(expected.is_some(), "test binaries are linked with a build id");
        assert_eq!(build_id_in_header(&data[..4096]), expected);
        assert_eq!(build_id_in_header(&data[..64]), None);
        assert_eq!(build_id_in_header(b"not an ELF file"), None);
    }

    #[test]
    fn the_process_of_mappings() {
        assert_eq!(parse_mappings_process("process 4242\nMapped address spaces:\n"), Some(4242));
        assert_eq!(parse_mappings_process("Mapped address spaces:\n"), None);
    }

    #[test]
    fn symbol_lookup_respects_sizes() {
        let module = Module::new(
            "m",
            0x1000,
            0x2000,
            Some(0x1010),
            vec![
                Symbol { address: 0x1100, size: 0x20, name: "f".into() },
                Symbol { address: 0x1200, size: 0, name: "g".into() },
            ],
        );
        let table = SymbolTable { modules: vec![Arc::new(module)] };
        assert_eq!(table.label(0x1100).as_deref(), Some("m.f"));
        assert_eq!(table.label(0x111f).as_deref(), Some("m.f+1F"));
        assert_eq!(table.label(0x1120), None);
        assert_eq!(table.label(0x1200).as_deref(), Some("m.g"));
        assert_eq!(table.label(0x1201), None);
        assert_eq!(table.label(0x3000), None);
        assert_eq!(table.find("m.f"), Some(0x1100));
        assert_eq!(table.find("g"), Some(0x1200));
        assert_eq!(table.find("m.EntryPoint"), Some(0x1010));
        assert_eq!(table.find("nope"), None);
    }
}
