//! Per-executable annotations, like x64dbg's database: comments, labels, bookmarks and patches.
//!
//! Locations are stored relative to their module so they stay valid across ASLR and restarts.

use crate::symbols::{SymbolTable, image_hash};
use object::{Object, ObjectSegment};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::hash::{Hash, Hasher};
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// What `Database::open` found wrong with an existing database file.
#[derive(Debug)]
pub enum OpenProblem {
    /// The file is not a database. It was renamed to `backup`, so saving starts a new file.
    MovedAside { error: io::Error, backup: PathBuf },
    /// The file could not be read, or not renamed. Nothing must be saved over it.
    Kept(io::Error),
}

const PAGE_MASK: u64 = !0xfff;

#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ModuleAddress {
    pub module: String,
    /// Offset from the module's load base.
    pub rva: u64,
    /// The displayed name alone does not distinguish e.g. libexample.so.1 and libexample.so.2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_hash: Option<u64>,
    /// A pre-upgrade annotation whose module hasn't been seen yet. This survives an
    /// unrelated save before dlopen, and is never set on a new annotation.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub legacy_annotation: bool,
}

impl ModuleAddress {
    /// A location a later process can safely write to, even when the file has moved in memory.
    pub fn from_address(symbols: &SymbolTable, address: u64) -> Option<ModuleAddress> {
        let mut owners = symbols.modules().iter().filter(|m| m.contains(address));
        let module = owners.next()?;
        if owners.next().is_some() {
            return None;
        }
        Some(ModuleAddress {
            module: module.name.clone(),
            rva: address - module.base,
            path: Some(module.path.clone()),
            image_hash: module.image_hash,
            legacy_annotation: false,
        })
    }

    /// Keep the original annotation keys: comments, labels and bookmarks survive a rebuild.
    pub fn for_annotation(symbols: &SymbolTable, address: u64) -> Option<ModuleAddress> {
        let module = symbols.module_at(address)?;
        Some(ModuleAddress { module: module.name.clone(), rva: address - module.base, ..Self::default() })
    }

    /// Annotation callers may also pass a fully qualified location, e.g. a selected patch.
    fn same_annotation(&self, other: &Self) -> bool {
        self.module == other.module && self.rva == other.rva
    }

    fn annotation_key(self) -> Self {
        Self { module: self.module, rva: self.rva, ..Self::default() }
    }

    pub fn resolve(&self, symbols: &SymbolTable) -> Option<u64> {
        // Older databases have only the short name. Never choose a match by load order or
        // disambiguate by the offset fitting one of the files.
        let mut candidates = symbols.modules().iter().filter(|m| {
            m.name == self.module
                && match &self.path {
                    Some(path) => path == &m.path && self.image_hash == m.image_hash,
                    None => self.image_hash.is_none(),
                }
        });
        let module = candidates.next()?;
        if candidates.next().is_some() {
            return None;
        }
        let address = module.base.checked_add(self.rva)?;
        if !module.contains(address) || symbols.modules().iter().filter(|m| m.contains(address)).nth(1).is_some() {
            return None;
        }
        Some(address)
    }

    /// A stripped module whose local file did not match the target can still carry annotations.
    /// It must not receive a saved breakpoint or patch, even from a legacy short-name record.
    pub(crate) fn resolve_for_write(&self, symbols: &SymbolTable) -> Option<u64> {
        let address = self.resolve(symbols)?;
        let module = symbols.module_at(address)?;
        (!module.deleted && module.image_hash.is_some()).then_some(address)
    }

    /// Return the qualified equivalent of an old key only when its ownership is known.
    pub(crate) fn qualify_legacy(&self, symbols: &SymbolTable) -> Option<Self> {
        if self.path.is_some() {
            return None;
        }
        Self::from_address(symbols, self.resolve_for_write(symbols)?)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Annotation {
    pub location: ModuleAddress,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Patch {
    pub location: ModuleAddress,
    pub original: u8,
    pub patched: u8,
    /// All bytes changed by one write share this id, including changes separated by
    /// unchanged bytes. Old databases only allow us to identify adjacent runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edit: Option<u64>,
}

impl Patch {
    pub(crate) fn by_edit(mut patches: Vec<Patch>) -> Vec<Vec<Patch>> {
        // Keep each image's runs contiguous even if a second file with the same short
        // name also has patches at these offsets.
        patches.sort_by(|a, b| {
            let (a, b) = (&a.location, &b.location);
            (&a.module, &a.path, a.image_hash, a.rva).cmp(&(&b.module, &b.path, b.image_hash, b.rva))
        });
        let mut edits = BTreeMap::<u64, Vec<Patch>>::new();
        let mut legacy = Vec::<Vec<Patch>>::new();
        for patch in patches {
            if let Some(id) = patch.edit {
                edits.entry(id).or_default().push(patch);
            } else if let Some(run) = legacy.last_mut()
                && let Some(previous) = run.last()
                && previous.location.module == patch.location.module
                && previous.location.path == patch.location.path
                && previous.location.image_hash == patch.location.image_hash
                && previous.location.rva.checked_add(1) == Some(patch.location.rva)
            {
                run.push(patch);
            } else {
                legacy.push(vec![patch]);
            }
        }
        legacy.extend(edits.into_values());
        legacy
    }
}

/// A code breakpoint kept with the program's annotations, as x64dbg keeps them in its database.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedBreakpoint {
    pub location: ModuleAddress,
    #[serde(default)]
    pub hardware: bool,
    #[serde(default = "enabled")]
    pub enabled: bool,
    /// The condition as gdb evaluates it, and as the user wrote it.
    #[serde(default)]
    pub condition: String,
    #[serde(default)]
    pub condition_text: String,
}

fn enabled() -> bool {
    true
}

/// Version 2 binds patches and breakpoints to a file. Version 3 keeps edits together so older
/// readers cannot partially reapply them. Versions 0 through 2 remain readable.
pub const DATABASE_VERSION: u32 = 3;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Database {
    pub version: u32,
    pub comments: Vec<Annotation>,
    pub labels: Vec<Annotation>,
    pub bookmarks: Vec<ModuleAddress>,
    /// Bytes the user changed and has not restored, whether or not the current process has them.
    pub patches: Vec<Patch>,
    pub breakpoints: Vec<SavedBreakpoint>,
}

impl Database {
    fn mark_legacy_annotations(&mut self) {
        for location in
            self.comments.iter_mut().chain(&mut self.labels).map(|a| &mut a.location).chain(&mut self.bookmarks)
        {
            location.legacy_annotation = location.path.is_none() && location.image_hash.is_none();
        }
    }

    pub(crate) fn has_legacy_annotations(&self) -> bool {
        self.comments
            .iter()
            .chain(&self.labels)
            .map(|a| &a.location)
            .chain(&self.bookmarks)
            .any(|l| l.legacy_annotation)
    }

    /// Before the module name fix, the first ".so" truncated even "my.solver" to "my".
    /// A legacy annotation may be renamed only if there is one possible owner and it
    /// doesn't collide with a newer annotation. Never apply this rule to live writes.
    pub(crate) fn migrate_annotations(&mut self, symbols: &SymbolTable) -> BTreeSet<String> {
        let mut aliases = BTreeMap::<&str, Vec<&str>>::new();
        for module in symbols.modules() {
            if let Some((old, _)) = module.name.split_once(".so")
                && !old.is_empty()
            {
                aliases.entry(old).or_default().push(&module.name);
            }
        }
        let mut conflicts = BTreeSet::new();
        let mut migrate = |locations: Vec<&mut ModuleAddress>| {
            let keys: BTreeSet<_> = locations.iter().map(|l| (l.module.clone(), l.rva)).collect();
            for location in locations {
                if !location.legacy_annotation || location.path.is_some() || location.image_hash.is_some() {
                    continue;
                }
                let Some(owners) = aliases.get(location.module.as_str()) else {
                    if symbols.module(&location.module).is_some() {
                        location.legacy_annotation = false;
                    }
                    continue;
                };
                if owners.len() != 1
                    || symbols.module(&location.module).is_some()
                    || keys.contains(&(owners[0].to_owned(), location.rva))
                {
                    conflicts.insert(location.module.clone());
                    continue;
                }
                let target =
                    ModuleAddress { module: owners[0].to_owned(), legacy_annotation: false, ..location.clone() };
                if target.resolve(symbols).is_some() {
                    *location = target;
                }
            }
        };
        migrate(self.comments.iter_mut().map(|a| &mut a.location).collect());
        migrate(self.labels.iter_mut().map(|a| &mut a.location).collect());
        migrate(self.bookmarks.iter_mut().collect());
        conflicts
    }

    /// Loads a database; a missing file is an empty database.
    pub fn load(path: &Path) -> io::Result<Database> {
        let data = match std::fs::read(path) {
            Ok(data) => data,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Database::default()),
            Err(e) => return Err(e),
        };
        // A future format can change the shape of any field. Check the version
        // before interpreting those fields, so open() leaves that file in place.
        #[derive(Deserialize)]
        struct Header {
            #[serde(default)]
            version: u64,
        }
        let invalid = |error| io::Error::new(io::ErrorKind::InvalidData, error);
        let Header { version } = serde_json::from_slice(&data).map_err(invalid)?;
        if version > u64::from(DATABASE_VERSION) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("it was written by a newer cutegdb (format {version})"),
            ));
        }
        serde_json::from_slice(&data).map_err(invalid)
    }

    /// Loads the database for a debugging session. Unlike `load`, a file that cannot be parsed
    /// is renamed instead of being left to be overwritten, and lost, by the next save.
    pub fn open(path: &Path) -> (Database, Option<OpenProblem>) {
        match Database::load(path) {
            Ok(mut database) => {
                if database.version < 2 {
                    database.mark_legacy_annotations();
                }
                (database, None)
            }
            Err(error) if error.kind() == io::ErrorKind::InvalidData => match move_aside(path) {
                Ok(backup) => (Database::default(), Some(OpenProblem::MovedAside { error, backup })),
                Err(_) => (Database::default(), Some(OpenProblem::Kept(error))),
            },
            Err(error) => (Database::default(), Some(OpenProblem::Kept(error))),
        }
    }

    /// Writes atomically: a crash never leaves a truncated database behind.
    pub fn save(&self, path: &Path) -> io::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let mut current = self.clone();
        current.version = DATABASE_VERSION;
        let data = serde_json::to_vec_pretty(&current).map_err(io::Error::other)?;
        // Two cutegdb windows on one program must not write the same temporary file.
        let temporary = path.with_extension(format!("json.tmp.{}", std::process::id()));
        std::fs::write(&temporary, data)?;
        std::fs::rename(&temporary, path).inspect_err(|_| {
            let _ = std::fs::remove_file(&temporary);
        })
    }

    pub fn comment(&self, location: &ModuleAddress) -> Option<&str> {
        find(&self.comments, location)
    }

    /// An empty comment removes it.
    pub fn set_comment(&mut self, location: ModuleAddress, text: &str) {
        set(&mut self.comments, location, text);
    }

    pub fn label(&self, location: &ModuleAddress) -> Option<&str> {
        find(&self.labels, location)
    }

    /// Direct branch and call destinations in the CPU view, trace and export.
    pub fn target_label(&self, symbols: &SymbolTable, target: u64) -> Option<String> {
        ModuleAddress::for_annotation(symbols, target)
            .and_then(|location| self.label(&location))
            .filter(|label| !label.is_empty())
            .map(str::to_owned)
            .or_else(|| symbols.label(target))
    }

    /// An empty label removes it.
    pub fn set_label(&mut self, location: ModuleAddress, text: &str) {
        set(&mut self.labels, location, text);
    }

    pub fn find_label(&self, name: &str) -> Option<&ModuleAddress> {
        self.labels.iter().find(|a| a.text == name).map(|a| &a.location)
    }

    pub fn is_bookmarked(&self, location: &ModuleAddress) -> bool {
        self.bookmarks.iter().any(|b| b.same_annotation(location))
    }

    /// Returns whether the location is bookmarked afterwards.
    pub fn toggle_bookmark(&mut self, location: ModuleAddress) -> bool {
        match self.bookmarks.iter().position(|b| b.same_annotation(&location)) {
            Some(index) => {
                self.bookmarks.remove(index);
                false
            }
            None => {
                self.bookmarks.push(location.annotation_key());
                self.bookmarks.sort();
                true
            }
        }
    }

    /// Records a byte change. The first original value is kept; writing it back removes the patch.
    pub fn record_patch(&mut self, location: ModuleAddress, original: u8, patched: u8) {
        self.record_edit(Patch { location, original, patched, edit: None });
    }

    pub(crate) fn record_edit(&mut self, patch: Patch) {
        let Patch { ref location, original, patched, edit } = patch;
        match self.patches.iter().position(|p| &p.location == location) {
            Some(index) if self.patches[index].original == patched => {
                self.patches.remove(index);
            }
            Some(index) => {
                self.patches[index].patched = patched;
                self.patches[index].edit = edit;
            }
            None if original != patched => {
                self.patches.push(patch);
                self.patches.sort_by(|a, b| a.location.cmp(&b.location));
            }
            None => {}
        }
    }

    /// A fresh edit supersedes the saved byte, including a version 1 record at the same
    /// verified location. A file written with both keys must also replay the qualified one.
    pub(crate) fn discard_superseded_patches(&self, pending: &mut Vec<Patch>, symbols: Option<&SymbolTable>) {
        if pending.is_empty() {
            return;
        }
        let applied: BTreeSet<_> = self.patches.iter().map(|p| &p.location).collect();
        let qualified: BTreeSet<_> =
            pending.iter().filter(|p| p.location.path.is_some()).map(|p| p.location.clone()).collect();
        pending.retain(|patch| {
            if applied.contains(&patch.location) {
                return false;
            }
            let Some(key) = symbols.and_then(|s| patch.location.qualify_legacy(s)) else { return true };
            !applied.contains(&key) && !qualified.contains(&key)
        });
    }
}

fn find<'a>(list: &'a [Annotation], location: &ModuleAddress) -> Option<&'a str> {
    list.iter().find(|a| a.location.same_annotation(location)).map(|a| a.text.as_str())
}

fn set(list: &mut Vec<Annotation>, location: ModuleAddress, text: &str) {
    list.retain(|a| !a.location.same_annotation(&location));
    let text = text.trim();
    if !text.is_empty() {
        list.push(Annotation { location: location.annotation_key(), text: text.to_owned() });
        list.sort_by(|a, b| a.location.cmp(&b.location));
    }
}

enum SaveRequest {
    Save(PathBuf, Database),
    Flush(std::sync::mpsc::Sender<()>),
}

/// Writes databases on a thread of its own, so that neither the window nor the debugger's async
/// workers wait for the disk; changes queued meanwhile are written once.
pub(crate) struct Saver {
    requests: Option<std::sync::mpsc::Sender<SaveRequest>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Saver {
    /// `report` is told about files that could not be written.
    pub(crate) fn new(report: impl Fn(String) + Send + 'static) -> Saver {
        let (requests, queue) = std::sync::mpsc::channel::<SaveRequest>();
        let thread = std::thread::Builder::new()
            .name("cutegdb-db".into())
            .spawn(move || {
                while let Ok(first) = queue.recv() {
                    let mut latest: Vec<(PathBuf, Database)> = Vec::new();
                    let mut flushes = Vec::new();
                    let mut next = Some(first);
                    while let Some(request) = next.take().or_else(|| queue.try_recv().ok()) {
                        match request {
                            SaveRequest::Save(path, database) => match latest.iter_mut().find(|(p, _)| *p == path) {
                                Some(slot) => slot.1 = database,
                                None => latest.push((path, database)),
                            },
                            SaveRequest::Flush(done) => flushes.push(done),
                        }
                    }
                    for (path, database) in latest {
                        if let Err(e) = database.save(&path) {
                            report(format!("Failed to save database {}: {e}", path.display()));
                        }
                    }
                    for done in flushes {
                        let _ = done.send(());
                    }
                }
            })
            .ok();
        Saver { requests: Some(requests), thread }
    }

    pub(crate) fn save(&self, path: PathBuf, database: Database) {
        match (&self.requests, &self.thread) {
            (Some(requests), Some(_)) => {
                let _ = requests.send(SaveRequest::Save(path, database));
            }
            // No thread could be started: write here.
            _ => {
                let _ = database.save(&path);
            }
        }
    }

    /// Waits until everything asked for so far is written, or `timeout` has passed.
    pub(crate) fn flush(&self, timeout: std::time::Duration) {
        let (done, finished) = std::sync::mpsc::channel();
        if let Some(requests) = &self.requests
            && requests.send(SaveRequest::Flush(done)).is_ok()
        {
            let _ = finished.recv_timeout(timeout);
        }
    }
}

impl Drop for Saver {
    fn drop(&mut self) {
        // Closing the queue ends the thread once it has written what was asked for.
        self.requests.take();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Renames `path` to `<path>.corrupt-<unix time>`, never replacing an earlier backup.
fn move_aside(path: &Path) -> io::Result<PathBuf> {
    let time = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    for attempt in 0..100 {
        let mut name = path.as_os_str().to_owned();
        name.push(format!(".corrupt-{time}"));
        if attempt > 0 {
            name.push(format!("-{attempt}"));
        }
        let backup = PathBuf::from(name);
        // Unlike a rename, a hard link fails rather than replace an existing file.
        match std::fs::hard_link(path, &backup) {
            Ok(()) => {
                std::fs::remove_file(path)?;
                return Ok(backup);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(io::ErrorKind::AlreadyExists, "no free name for a backup"))
}

/// Where the database of `executable` lives: `$XDG_DATA_HOME/cutegdb/db/<name>-<build id>.json`
/// (falling back to a hash of the path for binaries without a build id).
pub fn database_path(executable: &Path) -> PathBuf {
    let data = std::fs::read(executable).ok();
    database_path_of(executable, data.as_deref())
}

/// `database_path` for an executable whose contents were already read.
pub fn database_path_of(executable: &Path, data: Option<&[u8]>) -> PathBuf {
    database_path_in(&default_database_dir(), executable, data)
}

/// `$XDG_DATA_HOME/cutegdb/db`, or `~/.local/share/cutegdb/db`.
pub fn default_database_dir() -> PathBuf {
    let data_home = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/share")))
        .unwrap_or_else(std::env::temp_dir);
    data_home.join("cutegdb/db")
}

/// The database file of an executable in `dir`.
pub fn database_path_in(dir: &Path, executable: &Path, data: Option<&[u8]>) -> PathBuf {
    let name = file_name(executable);
    // FNV-1a of the path: unlike the standard library's hasher it is the same in every build.
    let id = build_id(data).unwrap_or_else(|| {
        let hash = image_hash(executable.as_os_str().as_encoded_bytes());
        format!("path{hash:016x}")
    });
    dir.join(format!("{name}-{id}.json"))
}

/// Where earlier versions kept the database of an executable without a build id: named with the
/// standard library's hasher, whose results may change from one Rust version to the next.
pub fn legacy_database_path(dir: &Path, executable: &Path, data: Option<&[u8]>) -> Option<PathBuf> {
    if build_id(data).is_some() {
        return None;
    }
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    executable.hash(&mut hasher);
    let current = database_path_in(dir, executable, data);
    Some(current.with_file_name(format!("{}-path{:016x}.json", file_name(executable), hasher.finish())))
}

fn file_name(executable: &Path) -> String {
    executable.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "unknown".into())
}

fn build_id(data: Option<&[u8]>) -> Option<String> {
    data.and_then(|data| object::File::parse(data).ok()?.build_id().ok().flatten().map(hex))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// File offset of the module-relative address `rva` in an ELF file, if it is backed by file data.
pub fn file_offset(file_data: &[u8], rva: u64) -> Option<u64> {
    let file = object::File::parse(file_data).ok()?;
    let base = file.segments().map(|s| s.address()).min()? & PAGE_MASK;
    let address = base.checked_add(rva)?;
    file.segments().find_map(|segment| {
        let delta = address.checked_sub(segment.address())?;
        let (offset, size) = segment.file_range();
        if delta >= size {
            return None;
        }
        offset.checked_add(delta)
    })
}

/// What `export_patched_file` wrote, and the patched bytes it could not write, with why.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ExportReport {
    pub written: usize,
    pub skipped: Vec<String>,
}

/// Writes a copy of `executable` with the patches of `module` applied. A byte the file can't hold
/// (`.bss`, another module) is reported instead of failing the whole export.
pub fn export_patched_file(
    executable: &Path,
    module: &str,
    patches: &[Patch],
    output: &Path,
) -> io::Result<ExportReport> {
    export_patched_image(executable, module, None, patches, output)
}

/// Check and patch the very same buffer. A build may replace the file while the process is
/// paused, before the debugger has received any notification about the old mapping.
pub(crate) fn export_patched_image(
    executable: &Path,
    module: &str,
    expected_hash: Option<u64>,
    patches: &[Patch],
    output: &Path,
) -> io::Result<ExportReport> {
    use std::io::Read as _;
    let mut file = std::fs::File::open(executable)?;
    let mode = file.metadata()?.permissions().mode() & 0o777;
    let mut data = Vec::new();
    file.read_to_end(&mut data)?;
    let hash = image_hash(&data);
    if expected_hash.is_some_and(|expected| hash != expected) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "{} was replaced on disk after the program started. Reopen it before saving patches.",
                executable.display()
            ),
        ));
    }
    let mut report = ExportReport::default();
    let mut writes = Vec::new();
    for patch in patches {
        let place = format!("{}+{:X}", patch.location.module, patch.location.rva);
        if patch.location.module != module || patch.location.path.as_deref().is_some_and(|p| Path::new(p) != executable)
        {
            report.skipped.push(format!("{place}: in another module"));
            continue;
        }
        if patch.location.image_hash.is_some_and(|expected| hash != expected) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, format!("{place}: the file has changed")));
        }
        let Some(offset) = file_offset(&data, patch.location.rva) else {
            report.skipped.push(format!("{place}: not stored in the file (.bss or a gap)"));
            continue;
        };
        // A truncated file can declare segments past its end.
        let Some(offset) = usize::try_from(offset).ok().filter(|&i| i < data.len()) else {
            report.skipped.push(format!("{place}: past the end of the file"));
            continue;
        };
        if data[offset] != patch.original {
            return Err(io::Error::new(io::ErrorKind::InvalidData, format!("{place}: the original byte differs")));
        }
        writes.push((offset, patch.patched));
    }
    if writes.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "no patched byte is stored in the executable file"));
    }
    report.written = writes.len();
    for (offset, byte) in writes {
        data[offset] = byte;
    }
    std::fs::write(output, data)?;
    // The copy must be as runnable as the original (but never setuid).
    std::fs::set_permissions(output, std::fs::Permissions::from_mode(mode))?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::symbols::{Mapping, Module};

    fn at(rva: u64) -> ModuleAddress {
        ModuleAddress { module: "hello".into(), rva, ..ModuleAddress::default() }
    }

    #[test]
    fn persisted_locations_require_the_right_image_and_mapped_offset() {
        let module = |path: &str, base, hash| {
            let mut module = Module::new(path, base, base + 0x1000, None, Vec::new());
            module.image_hash = Some(hash);
            module
        };
        let first = module("/a/libexample.so.1", 0x1000, 1);
        let second = module("/b/libexample.so.2", 0x3000, 2);
        let both = SymbolTable::from_modules(vec![first.clone(), second.clone()]);
        let saved = ModuleAddress::from_address(&both, 0x3123).unwrap();
        assert_eq!(saved.resolve(&both), Some(0x3123));
        let legacy: ModuleAddress = serde_json::from_str(r#"{"module":"libexample","rva":291}"#).unwrap();
        assert_eq!(legacy.resolve(&both), None);
        let swapped = SymbolTable::from_modules(vec![module(&first.path, 0xb000, 1), module(&second.path, 0x7000, 2)]);
        assert_eq!(saved.resolve(&swapped), Some(0x7123));
        assert_eq!(legacy.resolve(&swapped), None);
        let only_first = SymbolTable::from_modules(vec![first]);
        assert_eq!(legacy.resolve(&only_first), Some(0x1123));
        assert_eq!(saved.resolve(&only_first), None);
        let moved = SymbolTable::from_modules(vec![module(&second.path, 0x9000, 2)]);
        assert_eq!(saved.resolve(&moved), Some(0x9123));
        let rebuilt = SymbolTable::from_modules(vec![module(&second.path, 0x9000, 3)]);
        assert_eq!(saved.resolve(&rebuilt), None);
        let unverified = SymbolTable::from_modules(vec![Module::new(&second.path, 0x3000, 0x4000, None, vec![])]);
        assert_eq!(legacy.resolve(&unverified), Some(0x3123));
        assert_eq!(legacy.resolve_for_write(&unverified), None);
        assert_eq!(saved.resolve_for_write(&moved), Some(0x9123));
        let duplicate = SymbolTable::from_modules(vec![module(&second.path, 0x9000, 2), second]);
        assert_eq!(saved.resolve(&duplicate), None);
        let adjacent =
            SymbolTable::from_modules(vec![module("/b/libexample.so.2", 0x3000, 2), module("/b/other.so", 0x4000, 3)]);
        for rva in [0x1000, 0x1123, u64::MAX] {
            assert_eq!(ModuleAddress { rva, ..saved.clone() }.resolve(&adjacent), None);
            assert_eq!(ModuleAddress { rva, ..legacy.clone() }.resolve(&adjacent), None);
        }
    }

    #[test]
    fn a_mapping_in_a_segment_gap_is_not_part_of_the_module() {
        let mapping = |path: &str, start, offset| Mapping {
            start,
            end: start + 0x1000,
            path: path.to_owned(),
            perms: "r-xp".to_owned(),
            offset,
        };
        let mappings = [
            mapping("/nonexistent/hello", 0x1000, 0),
            mapping("/nonexistent/other", 0x2000, 0),
            mapping("/nonexistent/hello", 0x3000, 0x1000),
        ];
        let table = SymbolTable::from_mappings(&mappings, &SymbolTable::default(), None);
        assert_eq!(at(0x1123).resolve(&table), None);
        assert_eq!(at(0x2123).resolve(&table), Some(0x3123));
        assert_eq!(ModuleAddress::from_address(&table, 0x2123).unwrap().module, "other");
        let repeated = [mapping("/nonexistent/hello", 0x1000, 0), mapping("/nonexistent/hello", 0x7000, 0)];
        let table = SymbolTable::from_mappings(&repeated, &SymbolTable::default(), None);
        assert_eq!(at(0x123).resolve(&table), None);
        assert_eq!(ModuleAddress::from_address(&table, 0x7123).unwrap().resolve(&table), None);
    }

    #[test]
    fn a_qualified_patch_supersedes_only_an_unambiguous_legacy_byte() {
        let mut module = Module::new("/a/hello.so.1", 0x1000, 0x2000, None, vec![]);
        module.image_hash = Some(1);
        let current = SymbolTable::from_modules(vec![module.clone()]);
        let ambiguous =
            SymbolTable::from_modules(vec![module, Module::new("/b/hello.so.2", 0x3000, 0x4000, None, vec![])]);
        let old = Patch { location: at(0x123), original: 0x55, patched: 0xff, edit: None };
        let new = Patch {
            location: ModuleAddress::from_address(&current, 0x1123).unwrap(),
            original: 0x55,
            patched: 1,
            edit: None,
        };
        let edited = Database { patches: vec![new.clone()], ..Database::default() };
        let missing = SymbolTable::default();
        for symbols in [None, Some(&missing), Some(&ambiguous)] {
            let mut pending = vec![old.clone()];
            edited.discard_superseded_patches(&mut pending, symbols);
            assert_eq!(pending, std::slice::from_ref(&old));
        }
        let mut pending = vec![old.clone()];
        edited.discard_superseded_patches(&mut pending, Some(&current));
        assert!(pending.is_empty());
        // An earlier save might already contain both keys. Byte values or row order must
        // not determine which patch survives.
        for mut pending in [vec![old.clone(), new.clone()], vec![new.clone(), old]] {
            Database::default().discard_superseded_patches(&mut pending, Some(&current));
            assert_eq!(pending, std::slice::from_ref(&new));
        }
    }

    #[test]
    fn legacy_annotation_migration_leaves_ambiguous_or_occupied_keys_alone() {
        let module = |name: &str, base| Module::new(name, base, base + 0x1000, None, vec![]);
        let table = |names: &[&str]| {
            SymbolTable::from_modules(
                names.iter().enumerate().map(|(i, name)| module(name, (i as u64 + 1) * 0x1000)).collect(),
            )
        };
        let old = ModuleAddress { module: "my".into(), ..at(0x10) };
        let new = ModuleAddress { module: "my.solver".into(), ..at(0x10) };
        let mut db = Database::default();
        db.set_comment(old.clone(), "first");
        db.set_label(old.clone(), "start");
        db.toggle_bookmark(old.clone());
        // A new session also starts at version zero, but freshly entered annotations
        // must never be mistaken for keys imported from an old file.
        assert!(db.migrate_annotations(&table(&["my.solver"])).is_empty());
        assert_eq!(db.comment(&old), Some("first"));
        db.mark_legacy_annotations();
        let original = db.clone();
        for names in [["my.solver", "my.socket"], ["my.solver", "my.so.1"]] {
            assert!(db.migrate_annotations(&table(&names)).contains("my"));
            assert_eq!(db, original);
        }
        db.set_comment(new.clone(), "second");
        assert!(db.migrate_annotations(&table(&["my.solver"])).contains("my"));
        assert_eq!(db.comment(&old), Some("first"));
        assert_eq!(db.comment(&new), Some("second"));
        assert_eq!(db.label(&new), Some("start"));
        assert!(db.is_bookmarked(&new));
    }

    #[test]
    fn an_unrelated_save_before_library_load_keeps_only_imported_names_pending() {
        let path = std::env::temp_dir().join(format!("cutegdb-old-names-{}.json", std::process::id()));
        std::fs::write(&path, br#"{"labels":[{"location":{"module":"my","rva":16},"text":"imported"}]}"#).unwrap();
        let (mut db, problem) = Database::open(&path);
        assert!(problem.is_none());
        let key = ModuleAddress { module: "my".into(), ..at(16) };
        db.set_comment(key.clone(), "entered today");
        db.save(&path).unwrap();
        let (mut db, problem) = Database::open(&path);
        std::fs::remove_file(path).unwrap();
        assert!(problem.is_none());
        let table = SymbolTable::from_modules(vec![Module::new("/lib/my.solver.so", 0x1000, 0x2000, None, vec![])]);
        assert!(db.migrate_annotations(&table).is_empty());
        assert_eq!(db.find_label("imported").unwrap().resolve(&table), Some(0x1010));
        assert_eq!(db.comment(&key), Some("entered today"));
        assert!(!db.has_legacy_annotations());
    }

    #[test]
    fn old_annotations_still_match_after_qualified_locations_are_saved() {
        let mut db: Database = serde_json::from_str(
            r#"{"version":1,"labels":[{"location":{"module":"hello","rva":1},"text":"old"}],
                "comments":[{"location":{"module":"hello","rva":1},"text":"readable"}],
                "bookmarks":[{"module":"hello","rva":1}]}"#,
        )
        .unwrap();
        let table = SymbolTable::from_modules(vec![Module::new("/bin/hello", 0x1000, 0x2000, None, Vec::new())]);
        let full = ModuleAddress::from_address(&table, 0x1001).unwrap();
        assert_eq!(ModuleAddress::for_annotation(&table, 0x1001), Some(at(1)));
        assert_eq!(db.label(&full), Some("old"));
        assert_eq!(db.comment(&full), Some("readable"));
        assert!(db.is_bookmarked(&full));
        assert!(!db.toggle_bookmark(full.clone()));
        db.set_label(full.clone(), "new");
        assert_eq!(db.labels.len(), 1);
        assert_eq!(db.find_label("new"), Some(&at(1)));
        assert_eq!(db.label(&at(1)), Some("new"));
        db.record_patch(full.clone(), 1, 2);
        let path = std::env::temp_dir().join(format!("cutegdb-db-upgrade-{}.json", std::process::id()));
        db.save(&path).unwrap();
        let loaded = Database::load(&path).unwrap();
        std::fs::remove_file(path).unwrap();
        assert_eq!(loaded.version, DATABASE_VERSION);
        assert_eq!(loaded.patches[0].location, full);
        assert_eq!(loaded.comment(&at(1)), Some("readable"));
        assert_eq!(loaded.find_label("new").unwrap().resolve(&table), Some(0x1001));
    }

    #[test]
    fn annotations_and_bookmarks() {
        let mut db = Database::default();
        db.set_comment(at(0x20), "second");
        db.set_comment(at(0x10), " first ");
        assert_eq!(db.comment(&at(0x10)), Some("first"));
        assert_eq!(db.comments.iter().map(|c| c.location.rva).collect::<Vec<_>>(), [0x10, 0x20]);
        db.set_comment(at(0x10), "");
        assert_eq!(db.comment(&at(0x10)), None);

        db.set_label(at(0x30), "decrypt");
        assert_eq!(db.find_label("decrypt"), Some(&at(0x30)));
        db.set_label(at(0x30), "decrypt_v2");
        assert_eq!((db.labels.len(), db.label(&at(0x30))), (1, Some("decrypt_v2")));

        assert!(db.toggle_bookmark(at(0x40)));
        assert!(db.is_bookmarked(&at(0x40)));
        assert!(!db.toggle_bookmark(at(0x40)));
        assert!(db.bookmarks.is_empty());
    }

    #[test]
    fn grouping_old_patch_rows_conservatively_keeps_adjacent_bytes_together() {
        let legacy = |rva| Patch { location: at(rva), original: 0x11, patched: 0x44, edit: None };
        let groups = Patch::by_edit(vec![legacy(2), legacy(7), legacy(1)]);
        assert_eq!(groups, [vec![legacy(1), legacy(2)], vec![legacy(7)]]);
    }

    #[test]
    fn format_two_patches_keep_their_file_identity_without_an_edit_id() {
        let path = std::env::temp_dir().join(format!("cutegdb-db-v2-{}.json", std::process::id()));
        let data = br#"{"version":2,"patches":[
            {"location":{"module":"lib","path":"/a/lib.so","image_hash":3,"rva":1},"original":17,"patched":34},
            {"location":{"module":"lib","path":"/b/lib.so","image_hash":4,"rva":1},"original":17,"patched":34},
            {"location":{"module":"lib","path":"/a/lib.so","image_hash":3,"rva":2},"original":17,"patched":68}
        ]}"#;
        std::fs::write(&path, data).unwrap();
        let (db, problem) = Database::open(&path);
        std::fs::remove_file(path).unwrap();
        assert!(problem.is_none());
        assert_eq!(db.version, 2);
        assert_eq!(db.patches[0].location.path.as_deref(), Some("/a/lib.so"));
        assert_eq!(db.patches[0].location.image_hash, Some(3));
        assert_eq!(db.patches[0].edit, None);
        let groups = Patch::by_edit(db.patches);
        assert_eq!(groups.iter().map(Vec::len).collect::<Vec<_>>(), [2, 1]);
    }

    #[test]
    fn patches_keep_the_first_original_byte() {
        let mut db = Database::default();
        db.record_patch(at(1), 0x55, 0x90);
        db.record_patch(at(1), 0x90, 0xcc);
        assert_eq!(db.patches, [Patch { location: at(1), original: 0x55, patched: 0xcc, edit: None }]);
        db.record_patch(at(1), 0xcc, 0x55);
        assert!(db.patches.is_empty(), "restoring the original removes the patch");
        db.record_patch(at(2), 0x10, 0x10);
        assert!(db.patches.is_empty(), "writing the same byte is not a patch");
    }

    #[test]
    fn save_and_load_round_trip() {
        let dir = std::env::temp_dir().join(format!("cutegdb-db-test-{}", std::process::id()));
        let path = dir.join("nested/hello.json");
        assert_eq!(Database::load(&path).unwrap(), Database::default());

        let mut db = Database::default();
        db.set_comment(at(0x1149), "adds two numbers");
        db.set_label(at(0x1149), "my_add");
        db.toggle_bookmark(at(0x115d));
        db.record_patch(at(0x1150), 0x01, 0x29);
        db.breakpoints.push(SavedBreakpoint {
            location: at(0x1153),
            hardware: true,
            enabled: false,
            condition: "$rax == 1".into(),
            condition_text: "rax==1".into(),
        });
        db.save(&path).unwrap();
        let loaded = Database::load(&path).unwrap();
        assert_eq!(loaded.version, DATABASE_VERSION);
        assert_eq!(Database { version: 0, ..loaded }, db);
        assert!(std::fs::read_dir(dir.join("nested")).unwrap().count() == 1, "no temporary file is left");

        // A file from a newer cutegdb is not read, so it is never saved over.
        std::fs::write(&path, br#"{ "version": 99, "comments": [] }"#).unwrap();
        assert_eq!(Database::load(&path).unwrap_err().kind(), io::ErrorKind::Unsupported);
        assert!(matches!(Database::open(&path).1, Some(OpenProblem::Kept(_))));
        // Files from before versions were written are version 0.
        std::fs::write(&path, br#"{ "comments": [] }"#).unwrap();
        assert_eq!(Database::load(&path).unwrap().version, 0);

        std::fs::write(&path, b"{ not json").unwrap();
        assert_eq!(Database::load(&path).unwrap_err().kind(), io::ErrorKind::InvalidData);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_newer_database_with_incompatible_fields_stays_in_place() {
        let dir = std::env::temp_dir().join(format!("cutegdb-db-future-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("hello.json");
        for version in [99, u64::from(u32::MAX) + 1] {
            let data = format!(r#"{{"comments":{{"key":"value"}},"version":{version},"patches":false}}"#);
            std::fs::write(&path, &data).unwrap();
            assert_eq!(Database::load(&path).unwrap_err().kind(), io::ErrorKind::Unsupported);
            let (_, problem) = Database::open(&path);
            let Some(OpenProblem::Kept(error)) = problem else { panic!("{problem:?}") };
            assert_eq!(error.kind(), io::ErrorKind::Unsupported);
            assert_eq!(std::fs::read_to_string(&path).unwrap(), data);
            assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        }
        std::fs::write(&path, br#"{"comments":{},"version":3}"#).unwrap();
        assert_eq!(Database::load(&path).unwrap_err().kind(), io::ErrorKind::InvalidData);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_damaged_database_is_moved_aside_not_overwritten() {
        let dir = std::env::temp_dir().join(format!("cutegdb-db-corrupt-{}", std::process::id()));
        let path = dir.join("hello.json");
        std::fs::create_dir_all(&dir).unwrap();
        let damaged = br#"{ "comments": [ { "location": { "module": "hello", "rva": 1 }, "text": "precious" }, ] }"#;
        std::fs::write(&path, damaged).unwrap();

        let (database, problem) = Database::open(&path);
        assert_eq!(database, Database::default());
        let Some(OpenProblem::MovedAside { error, backup }) = problem else { panic!("{problem:?}") };
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(!path.exists());
        assert_eq!(std::fs::read(&backup).unwrap(), damaged);

        // A second damaged file in the same second keeps the first backup.
        std::fs::write(&path, b"{").unwrap();
        let (_, problem) = Database::open(&path);
        let Some(OpenProblem::MovedAside { backup: second, .. }) = problem else { panic!("{problem:?}") };
        assert_ne!(second, backup);
        assert_eq!(std::fs::read(&backup).unwrap(), damaged);
        assert_eq!(std::fs::read(&second).unwrap(), b"{");

        // A file that can't be read at all stays where it is.
        std::fs::create_dir_all(&path).unwrap();
        let (_, problem) = Database::open(&path);
        assert!(matches!(problem, Some(OpenProblem::Kept(_))), "{problem:?}");
        assert!(path.is_dir());
        // A missing file is simply a new database.
        assert!(Database::open(&dir.join("new.json")).1.is_none());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn database_paths_use_the_build_id() {
        let exe = std::env::current_exe().unwrap();
        let path = database_path(&exe);
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        assert!(name.starts_with(&*exe.file_name().unwrap().to_string_lossy()), "{name}");
        assert!(name.ends_with(".json") && path.parent().unwrap().ends_with("cutegdb/db"));
        let missing = database_path(Path::new("/nonexistent/prog"));
        assert!(missing.file_name().unwrap().to_string_lossy().starts_with("prog-path"));
        // The same name in every build: an FNV-1a hash of the path.
        assert_eq!(missing.file_name().unwrap(), "prog-path6457e9e5a416d9ae.json");
        let dir = default_database_dir();
        let legacy = legacy_database_path(&dir, Path::new("/nonexistent/prog"), None).unwrap();
        assert!(legacy.file_name().unwrap().to_string_lossy().starts_with("prog-path"));
        assert_eq!(legacy.parent(), missing.parent());
        assert!(legacy_database_path(&dir, &exe, std::fs::read(&exe).ok().as_deref()).is_none(), "named by build id");
        assert_eq!(
            database_path_in(Path::new("/elsewhere"), Path::new("/nonexistent/prog"), None),
            Path::new("/elsewhere/prog-path6457e9e5a416d9ae.json")
        );
    }
}
