mod session;

fn main() {
    install_panic_report();
    let args: Vec<String> = std::env::args().collect();
    std::process::exit(session::qobject::run_app(args));
}

/// Started from a desktop launcher, cutegdb has nowhere visible to print a panic, and one on the
/// GUI thread ends the program. The message and a backtrace also go to
/// `$XDG_STATE_HOME/cutegdb/crash.log` (`~/.local/state/cutegdb/crash.log`), for a bug report.
fn install_panic_report() {
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        default(info);
        let Some(dir) = std::env::var_os("XDG_STATE_HOME")
            .filter(|d| !d.is_empty())
            .map(std::path::PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".local/state")))
        else {
            return;
        };
        let dir = dir.join("cutegdb");
        let _ = std::fs::create_dir_all(&dir);
        let thread = std::thread::current().name().unwrap_or("unnamed").to_owned();
        let since_epoch = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let report = format!(
            "--- cutegdb {} panicked (unix time {since_epoch}, thread {thread})\n{info}\n{}\n",
            env!("CARGO_PKG_VERSION"),
            std::backtrace::Backtrace::force_capture()
        );
        use std::io::Write as _;
        if let Ok(mut file) = std::fs::OpenOptions::new().create(true).append(true).open(dir.join("crash.log")) {
            let _ = file.write_all(report.as_bytes());
        }
        eprintln!("cutegdb: this report was added to {}", dir.join("crash.log").display());
    }));
}
