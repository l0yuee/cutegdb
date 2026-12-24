# cutegdb usage guide

[中文版本](usage.zh-CN.md) · [← README](../README.md)

This guide covers day-to-day use: the window, keyboard shortcuts, the command
bar, scripting, and the anti-anti-debug / anti-anti-VM plugins.

## 1. Opening a target

- **File → Open** (or a path argument on the command line) loads and starts a
  program. Execution stops at the *system breakpoint* (the loader's first
  instruction), exactly like x64dbg. **File → Recent Files** lists the last ten
  programs, and a program dropped on the window is opened too.
- **File → Attach** (Alt+A) attaches to a running process.
- **File → Connect to remote target** debugs over `gdbserver` or a QEMU gdb stub.

In `cutegdb -style Fusion -- ./prog one "two words"`, Qt receives the style
option and the program receives `one` and `two words`. Use `--` before a program
name that starts with a dash. cutegdb remembers arguments by resolved path, so
a symlink and its target share them. When only an older link's settings exist,
cutegdb asks before applying them to its current target.
**File → Change Command Line** changes the arguments for the next start (Ctrl+F2 restarts).

The **Log** tab shows program output in blue and cutegdb's messages in black.
For programs launched locally by cutegdb, press Alt+L and type in **Program input**
at the bottom. Enter sends a line. Ctrl+D or **Send EOF** ends input as in a terminal.
If the 128 KiB input queue fills up, the line stays in the box so you can retry it
when the program reads input. Attached and remote targets use their own terminals.
In the log, Ctrl+F finds text and the right-click menu saves or clears it.

cutegdb uses `gdb-multiarch` if it is installed, otherwise `gdb`. Set
`CUTEGDB_GDB` to use another GDB. If none is found, cutegdb says how to install
one.

Closing cutegdb ends a program it started. A process it attached or connected to
is detached and keeps running. **Detach** (Ctrl+Shift+F2) also works while the
program runs, as in x64dbg. x64dbg's Ctrl+Alt+F2, F7 and F8 switch to a text
console on Linux, so cutegdb uses Ctrl+Shift with those keys. As in x64dbg, the process id for `attach` in the command bar is hex;
write `attach .1234` for a decimal id.

A refused remote connection fails at once, an unreachable host after 5 seconds.
If GDB itself ends unexpectedly, cutegdb starts a new GDB and loads the same
program again; press F9 to run it. Breakpoints from before are gone then.

From the system breakpoint, **F9** runs to the *entry breakpoint* (the program's
entry point) and then to your breakpoints.

## 2. The CPU view

The default tab mirrors x64dbg: disassembly (top-left), registers (top-right),
an info box and arguments panel, memory dumps and the stack (bottom). Jump arrows
are drawn in the disassembly, changed registers and flags are highlighted, and
the info box explains the selected instruction.

As in x64dbg, the comment column names what an operand refers to when you
haven't commented the line: a string (`"x=%d\n"`), a symbol (`hello.counter`) or
an imported function (`&libc.puts`). These comments are brown; yours are black.
The stack and the arguments panel show strings the same way. Patched bytes are
red in the disassembly and the dumps, and a bookmarked address is yellow. Drag a
column's edge in the header to resize it; the widths are remembered. cutegdb
keeps its light colours on a dark desktop.

Double-click a register to change it (the value is an x64dbg expression), or a
flag to flip it; its right-click menu also increments, zeroes, copies and follows
the value. In the stack, double-click a value to change it. In the disassembly,
Shift+click or Shift+arrows select several rows. In a dump, drag or Shift+click
to select whole values in either direction, or individual bytes in the text
column. Ctrl+E edits the selection. Jumping to an address clears the selection.
The dump's right-click **Display** menu shows the
bytes as hex bytes, words, dwords or qwords, or as floats or doubles. Ctrl+C copies the selection in any of these
panes, and the right-click menus follow a value into the disassembly, a dump or
the stack. When the process ends, the panes are cleared.

The **Source** tab shows the current line when the program has line information
(built with `-g`); F11 and F10 step one source line and stay on that tab. The
**Notes** tab keeps free text for each program.

Comments, labels, bookmarks, code breakpoints and patches are saved per executable
in `~/.local/share/cutegdb/db/` (`$XDG_DATA_HOME/cutegdb/db/`), in a file named
after the program and its build id. cutegdb reads formats 0 through 3 and writes
format 3 on the next save. Back up the database before upgrading if you may
roll back. Earlier versions cannot update format 3 files. Imported comments,
labels and bookmarks with a truncated module name are migrated when there is
one matching module. If that name or location is ambiguous, the old entry is
kept and the log explains why.

Saved breakpoints are restored with their conditions and enabled state when
their modules load. Front-end conditions are translated again using the current
addresses of symbols and labels. Raw GDB conditions are kept as written.
If a symbol is missing or GDB rejects a breakpoint, its settings stay pending
and the log gives the reason.
Restoring a breakpoint or reapplying a patch requires a unique module match
and a mapped offset. New entries must match the saved path and file contents.
Older entries with only a short module name require that name to be unique.

A new process starts unpatched. The log shows how many patched bytes are
waiting. **Reapply** in the patch manager (Ctrl+P) checks all changed bytes
in an edit before writing. If any byte is unreadable or matches neither its
original nor patched value, the whole edit stays pending. Overlapping edits
are checked together. For older databases, each run of adjacent patched
bytes in the same module is checked together.
Export checks the executable and original bytes before writing the copy. A
mismatch leaves the output untouched. If cutegdb can set a damaged database
aside as `….json.corrupt-<time>`, it logs the backup path and starts a new one.
If cutegdb detects a newer database format, it leaves the file untouched.

## 3. Keyboard shortcuts

cutegdb uses x64dbg's default keybindings. The most common:

| Key | Action |
|---|---|
| F9 | Run / continue |
| Shift+F9 | Run, delivering the signal the program stopped with (x64dbg: pass the exception) |
| Ctrl+Alt+Shift+F9 | Run, dropping that signal (x64dbg: swallow the exception) |
| F7 | Step into |
| F8 | Step over (on a `rep` instruction, all its repetitions) |
| F11 / F10 | Step into / over one source line |
| Ctrl+F9 | Execute till return |
| Ctrl+* | Set new origin: continue from the selected instruction |
| F2 | Toggle breakpoint |
| Shift+F2 | Edit the condition and log text together. A new breakpoint is created only after both fields pass validation. |
| F4 | Run to selection |
| Ctrl+G | Go to expression (shows the address while you type; a mistake keeps the dialog open) |
| G | Function graph of the selection |
| X | Find references to the selected address |
| Ctrl+B | Find pattern (bytes, with `?` wildcards); F12 stops a long search |
| Space | Assemble at the selected instruction (numbers are hex; on AArch64 the targets of `adr`, `adrp`, `ldr` and branches are the addresses shown, and `=` literals are refused) |
| ; | Set a comment |
| : | Set a label |
| Ctrl+P | Patch manager: one row per patch; restore the selected ones or all, after a confirmation; reapply patches from an earlier run; export a patched copy of the executable |
| Ctrl+Shift+F7 / Ctrl+Shift+F8 | Trace into / over (x64dbg: Ctrl+Alt+F7 / F8) |
| Ctrl+C | Copy the selection |
| Home / End | Start / end of the memory region (disassembly and dump) |
| Alt+B / Alt+K / Alt+M | Breakpoints / Call stack / Memory map |
| Alt+Q / Alt+N / Alt+L | Source / Notes / Log |
| Ctrl+F5 | Keep the window on top |
| F1 | Open this guide |

The full table is in `crates/app/ui/shortcuts.cpp`; every key in it does
something. Run and step actions are greyed out when they can't be used.

Breakpoints in a shared library survive a restart or reopening the program.
GDB load catchpoints let cutegdb restore them before constructors run, including
in a library opened later with `dlopen`. If GDB cannot catch library loads,
cutegdb logs a warning and retries at the next pause. A breakpoint at an
address that isn't mapped is refused. If one can't
be written when the program resumes, it is held back the same way, and the log
says so. One-shot breakpoints (`tb`, F3 in IDA) are listed in the
Breakpoints tab until they are hit. `break function` typed in the command bar for
a library that isn't loaded yet sets a pending breakpoint, as in GDB.

## 4. The command bar

The bar at the bottom accepts three kinds of input; the dropdown on the right
chooses **Default** or **Python**.

- **x64dbg commands**, translated to GDB — e.g. `bp add`, `bph counter,w,4`,
  `rax=1234`, `g` (go), `sti`/`sto` (step into/over), `ticnd`/`tocnd`
  (conditional trace), `d` (go to cip in the disassembly), `skip` (step past the
  current instruction without executing it).
  The arithmetic commands work on registers and memory: `inc rax`,
  `add rax, 10`, `xor [rsp], ff`, `shl rcx, 2`, as do `rax+=10` and `rax++`.
  An x64dbg command that is mistyped reports what is wrong and how it is used
  (`bp nosuch` → `"nosuch": unknown identifier`), rather than going to GDB.
  The common commands:

  | Command | Does |
  |---|---|
  | `g`, `run` / `pause` / `stop` | run / break in / end the process |
  | `sti`, `sto`, `rtr`, `rtu`, `skip` | step into, step over, run to return, run to user code, skip the instruction |
  | `bp`, `bc`, `bpe`, `bpd` `address` | set, delete, enable, disable a breakpoint |
  | `bph address[, r\|w\|x[, size]]` | hardware breakpoint or watchpoint |
  | `bphe [address]`, `bphd [address]` | enable or disable hardware execution breakpoints and watchpoints at an address, or all of them |
  | `bpm address[, restore][, a\|r\|w\|x]` | memory breakpoint |
  | `bpcnd address, condition` / `bplog address, "text"` | condition / log text of a breakpoint |
  | `cmt`, `lbl`, `bookmark` `address[, text]` | comment, label, bookmark (`cmtc`, `lblc`, `bookmarkc` remove them) |
  | `d address` / `dump address` | show the address in the disassembly / the dump |
  | `asm address, "instruction"` | assemble at an address |
  | `find`, `findall`, `findallmem` `start, pattern` | search for bytes |
  | `strref`, `ref address` | string references / references to an address |
  | `ticnd`, `tocnd` `condition[, count]` | trace into / over until the condition holds |
  | `attach pid`, `init path` | attach to a process (the pid is hex) / open a program |
  | `rax=1`, `inc rax`, `add rax, 10`, `log "..."` | change registers and memory, write to the log |
  | `cls` | clear the log |

  Numbers are hex unless written with a dot (`.123`), so `attach 1234` attaches
  to pid 0x1234 (4660).
- **Raw GDB** — anything GDB understands passes straight through (`info
  registers`, `-data-evaluate-expression …`, etc.). Where an x64dbg command has
  the same name as a GDB abbreviation, the x64dbg meaning wins, so GDB's
  `delete`, `disable` and `return` have to be typed in full (`d`, `dis` and `ret`
  never reach GDB). `q`, `quit` and `exit` are refused, since GDB would exit and
  leave cutegdb without a debugger; close the window instead.
- **Python** — with the dropdown set to Python, the line runs in GDB's embedded
  interpreter (`print(gdb.selected_frame().pc())`).

Expressions accept registers, flags (`_zf`, `_cf`, …), symbols, labels,
`module.symbol`, `module:$rva`, a bare module name (its base), hex numbers
(`.123` for decimal), `[addr]` and sized dereferences (`byte:[rsp]`,
`dword:[rax+8]`), and `fs:[28]`/`gs:[0]` on x86-64. A lone GDB command word such
as `si`, `step` or `bt` runs as that command, never as a value. A label must
be a name that can't be read as anything else: not a hex number (`dead`) and
not a register. Where a label and a symbol share a name, the label wins, in the
command bar and in the assembler alike.

`log` writes to the log with placeholders filled in, as in x64dbg:
`log "rax={rax} count={d:rcx} at {a:rip}"`. Formats are `x` (hex, the default),
`d` (signed), `u` (unsigned), `p` (pointer), `s` (the string at an address),
`a` (an address with its symbol) and `i` (the instruction there); `{{` and `}}`
are literal braces. `bplog address, "text"` uses the same text for a log
breakpoint (all but `i`), and setting it again replaces the old text.

Memory breakpoints (`bpm address[, restore][, a|r|w|x]`) watch the
pointer-sized value at the address through a debug register, since GDB has no
page-wide guard. `r` watches reads only, `a` any access, and `x` stops on
execution. All types, including `x`, are removed on the first hit when
`restore` is omitted or set to `0`. Use `1` to keep them. `bc`, `bpe` and
`bpd` apply to log breakpoints too.

The bar remembers what you typed: **Up** and **Down** walk the history, which is
kept between runs, and the completer offers it with the command names. A command
that fails comes back to the bar so it can be corrected. Each command is echoed
to the log with `>`.

## 5. Scripting

The **Script** tab runs x64dbg-style scripts: one command per line, `label:`
definitions, `cmp` and `test` with conditional jumps, `call`/`ret`, `pause`,
`msg` (to the log), `error "text"`, and `erun`/`esto`/`esti`. Comparisons are
unsigned, as in x64dbg, where `jg`/`jl` are other names of `ja`/`jb`;
`ifeq`/`ifneq`/`ifbeq`/`ifaeq` and the other `if…` forms are accepted. `var`,
`msgyn` and the other unsupported statements are reported when the script is
loaded. Controls follow x64dbg: **Ctrl+O** open, **Ctrl+S** save, **Ctrl+L**
load the edited text, **Ctrl+R** reload, **Ctrl+U** unload to edit, **Space** run,
**Tab** step, **Esc** abort. If you have unsaved changes, opening another script,
reloading or closing the window lets you save, discard or cancel. The
running line is highlighted. When a line fails, the status line shows why and
the line stays current, so **Space** retries it; running a finished script
starts it again.

For heavier automation, use Python from the command bar or GDB's `source`.

## 6. Trace & graph

- **Tracing → Trace into / over** (Ctrl+Shift+F7 / Ctrl+Shift+F8, or
  `ticnd`/`tocnd`) records executed instructions until a break condition holds or
  the step limit is reached. The status bar counts the steps while it runs, and F12
  stops it. The **Trace** tab then lists each instruction, written as in the CPU
  view, with the registers it changed, and can export the trace in the same form.
- **G** in the disassembly builds the **Graph** of the current function: basic
  blocks with taken (green), not-taken (red) and unconditional (blue) edges.
  Ctrl+wheel zooms; double-click follows a block in the disassembly.

## 7. Anti-anti-debug & anti-anti-VM plugins

### Using them

Open the **Plugins** menu. Countermeasures are grouped into **Anti-anti-debug**
and **Anti-anti-VM**, each a checkable item (hover for a description; *Enable
all* / *Disable all* are at the bottom of each submenu). Your selection is saved
and re-applied automatically whenever a new process reaches its entry point or
you attach — so enable what you want once and forget it. Toggling while the
target is paused applies immediately; while it runs, at the next pause.

**Plugins → Plugin status…** shows the active countermeasures and how many checks
each has neutralized so far.

### How they work

Each plugin injects a small GDB Python module that installs silent breakpoints —
they patch the debuggee's view of the world and resume without ever surfacing a
stop, so they never interfere with your own breakpoints or stepping. Activity is
written to the Log (`[cutegdb-plugin] …`):

![The Log tab: the anti-VM CPUID example reports clean with CPUID spoof active](images/plugins-log.png)

### The plugins

| Plugin | Neutralizes | Notes |
|---|---|---|
| **ptrace guard** | `ptrace(PTRACE_TRACEME/ATTACH)` returning failure under a debugger; `PTRACE_PEEKUSER` reads of the debug registers | hooks the libc `ptrace` wrapper |
| **procfs & environment cloak** | `/proc/*/status` TracerPid, tracing state, a debugger parent's name; `getenv` of `LD_PRELOAD` etc. | rewrites `read()` results |
| **timing normalizer** | `rdtsc`/`rdtscp` and `clock_gettime`/`gettimeofday` deltas used to detect single-stepping | **best-effort**: virtualizes time, so the target no longer sees real time; very large single-step delays elsewhere still cost wall-clock time |
| **software-breakpoint cloak** | self-checksums that read the program's own code through `/proc/self/mem` and look for `0xCC` | **best-effort**: restores original bytes on such reads; checksums built from direct CPU reads cannot be intercepted — prefer hardware breakpoints there |
| **CPUID spoof** | the hypervisor-present bit (leaf 1), hypervisor vendor leaf (`0x40000000`) and brand string | x86/x86-64 only |
| **VM file & device cloak** | DMI vendor/product strings, the `/proc/cpuinfo` hypervisor flag, VM NIC MAC OUIs, and VM device nodes (`/dev/vboxguest`, `/dev/vmci`, …) | makes VM files read as bare metal and VM devices look absent |
| **VM syscall cloak** | `uname`, the hostname (e.g. an analysis box named `kali`) and the reported memory size | normalizes to an ordinary workstation |

### Limitations

- Hooks target the libc wrappers, so a statically linked target issuing raw
  `syscall`/`cpuid` before its entry point can bypass them.
- Fork children are not followed by default, so checks run from a child process
  are not covered.
- The two best-effort plugins are marked "(best-effort)" in the menu and log what they could
  not fully hide.

## 8. IDA Pro sync (ret-sync)

The **IDA Pro sync** plugin keeps a live IDA Pro session in step with the
debugger. It is a [ret-sync](https://github.com/bootleg/ret-sync) *debugger
client*, so it talks to the **stock ret-sync IDA plugin** — nothing extra is
installed on the IDA side, and the same dispatcher works for a local or remote
IDA.

### Set-up

1. In IDA, install ret-sync as usual and open your IDB for the target. Start it
   (Alt-Shift-S) and enable syncing (Ctrl-Shift-S) so its dispatcher is
   listening. IDA matches the debugger to the right IDB by the module's file
   name; if the IDB name differs, use ret-sync's *Overwrite idb name* / `.sync`
   `[ALIASES]`.
2. In cutegdb, tick **Plugins → Debugger integration → IDA Pro sync**. The
   choice is saved and re-enabled on the next launch. The log says when it has
   connected. If IDA isn't listening yet, it says so once and keeps trying every
   2 seconds.
3. Load and run the target. As soon as it pauses, IDA's cursor jumps to the
   current instruction.

### What syncs

- **Debugger → IDA** — every pause (single-step, step over/into, run-to-return,
  a breakpoint hit, the end of a trace, …) moves IDA's cursor to the same
  instruction and highlights the line. Because cutegdb reports one pause per
  action — at the final instruction — IDA does not flicker through the
  intermediate steps of a synthesized step-over or run-to-return. Breakpoints set
  in cutegdb are marked at their address in IDA (best-effort colour; ret-sync has
  no dedicated debugger→IDA breakpoint marker).
- **IDA → debugger** — ret-sync's debugger hotkeys drive cutegdb back:

  | IDA hotkey | Action in cutegdb |
  |---|---|
  | F10 | step over |
  | F11 | step into |
  | Alt-F5 | continue |
  | Ctrl-Alt-F5 | start the program (only when it is not running) |
  | F2 / F3 | breakpoint / one-shot breakpoint at the cursor |
  | Ctrl-F2 / Ctrl-F3 | hardware / one-shot hardware breakpoint at the cursor |

  cutegdb carries these out like the same actions in its own window, so the
  views refresh and the new location syncs straight back. It accepts nothing
  else from IDA: lines other than these commands (`si`, `ni`, `continue`, `run`,
  `b`/`hb`/`tb`/`thb *ADDRESS`, `syncoff`) are ignored and noted in the log, and
  are never passed to GDB. ret-sync's *translate* (Alt-F2) is not supported.

### Rebasing and remote IDA

cutegdb sends the module's runtime base and the absolute program counter; IDA
rebases with its own image base, so ASLR/PIE and shared libraries are handled
without any manual offset. The dispatcher endpoint defaults to `127.0.0.1:9100`.
For an IDA on another machine, or a non-default port, point cutegdb at it with
either:

- the `CUTEGDB_RETSYNC` environment variable — `host` or `host:port`, e.g.
  `CUTEGDB_RETSYNC=192.168.1.20:9100 cargo run`; or
- a `~/.sync` file (the same one ret-sync reads):

  ```ini
  [INTERFACE]
  host=192.168.1.20
  port=9100
  ```

The endpoint is read when gdb starts, so set it before launching cutegdb. The
current sync target and count are shown in **Plugins → Plugin status…**.

> Whatever listens on the dispatcher's port receives the module paths and
> addresses of every pause, and can step, continue and set breakpoints; it
> cannot run other GDB or shell commands. Any local program can listen on
> `127.0.0.1:9100` before IDA does, the debuggee included, so turn the plugin
> off when you are not using IDA.

## 9. Examples

[`examples/`](../examples/) contains one small program per technique. Build and
run them:

```sh
cd examples && make
./build/anti-vm/cpuid            # prints DETECTED lines on a VM
```

Then open the same binary in cutegdb, enable the matching plugin, and press F9 —
the Log shows the checks turning `clean`. See [`examples/README.md`](../examples/README.md)
for the full table.

## 10. Testing

```sh
cargo test --workspace                       # unit + integration (needs gdb, gcc)
cargo clippy --workspace --all-targets
cargo fmt --all -- --check
```

Tests that need a tool that isn't installed (a cross compiler, `qemu-aarch64`,
`gdbserver`) skip themselves with a message. With `CUTEGDB_REQUIRE_TOOLS=1` they
fail instead; the CI job (`.github/workflows/ci.yml`) sets it and installs every
tool on Debian testing.

- **Headless smoke test**: `QT_QPA_PLATFORM=offscreen cargo run -- --smoke-test out.png <prog>`
  opens the program, runs to the entry breakpoint and screenshots the CPU tab.
- **Live GUI test**: `scripts/x11-test.sh` drives a real window through the whole
  workflow (including enabling a plugin) on an X11 display, saving screenshots
  under `target/x11-test/`. It sends keys via `scripts/xkey.py` (XTEST) and skips
  itself if the screen is locked.

The anti-VM integration tests only assert detection→clean when the host is a
hypervisor guest; on bare metal they skip with a message.

- **Screenshots**: `scripts/screenshots.sh` regenerates the images in this guide
  by driving cutegdb on the `anti-vm/cpuid` example with the plugin enabled.

### Diagnostics

- `CUTEGDB_MI_TRACE=DIRECTORY` writes every GDB/MI line sent and received, with
  timestamps, to `DIRECTORY/mi-<pid>-<n>.log`, one file per GDB session.
- `CUTEGDB_UI_LOG=1` prints the log and the UI actions to standard output.
- `CUTEGDB_GDB` chooses the GDB to run (see section 1).
- If cutegdb crashes, the message and a backtrace are appended to
  `~/.local/state/cutegdb/crash.log` (`$XDG_STATE_HOME/cutegdb/crash.log`);
  please attach it to a bug report.
