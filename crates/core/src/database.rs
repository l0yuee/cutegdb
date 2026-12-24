//! Per-executable annotations, like x64dbg's database: comments, labels, bookmarks and patches.
//!
//! Locations are stored relative to their module so they stay valid across ASLR and restarts.

use crate::symbols::SymbolTable;
use object::{Object, ObjectSegment};
use serde::{Deserialize, Serialize};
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

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ModuleAddress {
    pub module: String,
    /// Offset from the module's load base.
    pub rva: u64,
}

impl ModuleAddress {
    pub fn from_address(symbols: &SymbolTable, address: u64) -> Option<ModuleAddress> {
        let module = symbols.module_at(address)?;
        Some(ModuleAddress { module: module.name.clone(), rva: address - module.base })
    }

    pub fn resolve(&self, symbols: &SymbolTable) -> Option<u64> {
        Some(symbols.module(&self.module)?.base + self.rva)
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

/// The format written by this version. Files without a version are version 0, which differs only
/// in lacking fields that default to empty.
pub const DATABASE_VERSION: u32 = 1;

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
    /// Loads a database; a missing file is an empty database.
    pub fn load(path: &Path) -> io::Result<Database> {
        let database: Database = match std::fs::read(path) {
            Ok(data) => serde_json::from_slice(&data).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Database::default()),
            Err(e) => return Err(e),
        };
        // Saving it would drop what this version does not know about.
        if database.version > DATABASE_VERSION {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("it was written by a newer cutegdb (format {})", database.version),
            ));
        }
        Ok(database)
    }

    /// Loads the database for a debugging session. Unlike `load`, a file that cannot be parsed
    /// is renamed instead of being left to be overwritten, and lost, by the next save.
    pub fn open(path: &Path) -> (Database, Option<OpenProblem>) {
        match Database::load(path) {
            Ok(database) => (database, None),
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

    /// An empty label removes it.
    pub fn set_label(&mut self, location: ModuleAddress, text: &str) {
        set(&mut self.labels, location, text);
    }

    pub fn find_label(&self, name: &str) -> Option<&ModuleAddress> {
        self.labels.iter().find(|a| a.text == name).map(|a| &a.location)
    }

    pub fn is_bookmarked(&self, location: &ModuleAddress) -> bool {
        self.bookmarks.contains(location)
    }

    /// Returns whether the location is bookmarked afterwards.
    pub fn toggle_bookmark(&mut self, location: ModuleAddress) -> bool {
        match self.bookmarks.iter().position(|b| *b == location) {
            Some(index) => {
                self.bookmarks.remove(index);
                false
            }
            None => {
                self.bookmarks.push(location);
                self.bookmarks.sort();
                true
            }
        }
    }

    /// Records a byte change. The first original value is kept; writing it back removes the patch.
    pub fn record_patch(&mut self, location: ModuleAddress, original: u8, patched: u8) {
        match self.patches.iter().position(|p| p.location == location) {
            Some(index) if self.patches[index].original == patched => {
                self.patches.remove(index);
            }
            Some(index) => self.patches[index].patched = patched,
            None if original != patched => {
                self.patches.push(Patch { location, original, patched });
                self.patches.sort_by(|a, b| a.location.cmp(&b.location));
            }
            None => {}
        }
    }
}

fn find<'a>(list: &'a [Annotation], location: &ModuleAddress) -> Option<&'a str> {
    list.iter().find(|a| a.location == *location).map(|a| a.text.as_str())
}

fn set(list: &mut Vec<Annotation>, location: ModuleAddress, text: &str) {
    list.retain(|a| a.location != location);
    let text = text.trim();
    if !text.is_empty() {
        list.push(Annotation { location, text: text.to_owned() });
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
        let hash = executable
            .as_os_str()
            .as_encoded_bytes()
            .iter()
            .fold(0xcbf2_9ce4_8422_2325_u64, |hash, &b| (hash ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3));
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
        (delta < size).then_some(offset + delta)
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
    let mut data = std::fs::read(executable)?;
    let mut report = ExportReport::default();
    for patch in patches {
        let place = format!("{}+{:X}", patch.location.module, patch.location.rva);
        if patch.location.module != module {
            report.skipped.push(format!("{place}: in another module"));
            continue;
        }
        let Some(offset) = file_offset(&data, patch.location.rva) else {
            report.skipped.push(format!("{place}: not stored in the file (.bss or a gap)"));
            continue;
        };
        // A truncated file can declare segments past its end.
        let Some(byte) = data.get_mut(offset as usize) else {
            report.skipped.push(format!("{place}: past the end of the file"));
            continue;
        };
        *byte = patch.patched;
        report.written += 1;
    }
    if report.written == 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "no patched byte is stored in the executable file"));
    }
    std::fs::write(output, data)?;
    // The copy must be as runnable as the original (but never setuid).
    let mode = std::fs::metadata(executable)?.permissions().mode() & 0o777;
    std::fs::set_permissions(output, std::fs::Permissions::from_mode(mode))?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(rva: u64) -> ModuleAddress {
        ModuleAddress { module: "hello".into(), rva }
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
    fn patches_keep_the_first_original_byte() {
        let mut db = Database::default();
        db.record_patch(at(1), 0x55, 0x90);
        db.record_patch(at(1), 0x90, 0xcc);
        assert_eq!(db.patches, [Patch { location: at(1), original: 0x55, patched: 0xcc }]);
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
