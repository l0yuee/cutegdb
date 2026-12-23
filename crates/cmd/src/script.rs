//! x64dbg script interpreter: one command per line, `label:` definitions, `cmp` with conditional
//! jumps, `call`/`ret` and `pause`. Commands and comparisons are handed to the host to execute.

use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("line {}: {message}", line + 1)]
pub struct ScriptError {
    /// 0-based.
    pub line: usize,
    pub message: String,
}

/// What the host has to do before calling `step` again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScriptStep {
    /// Run a command-bar command (and wait for the debuggee if it resumes it).
    Command {
        line: usize,
        text: String,
    },
    /// Evaluate both expressions and report them with `set_comparison`.
    Compare {
        line: usize,
        left: String,
        right: String,
    },
    Paused {
        line: usize,
    },
    /// The script keeps jumping without giving the host anything to do (`wait: jmp wait`). Call
    /// `step` again to go on; this is the host's chance to abort.
    Busy,
    Finished,
}

/// Jumps, calls and returns executed in one `step` before it reports `Busy`.
const MAX_LINES_PER_STEP: usize = 1000;
/// Nested script calls; more is a script calling itself without end.
const MAX_CALL_DEPTH: usize = 10_000;

/// Comparisons are unsigned, as in x64dbg, where `jg` and `jl` are other names of `ja` and `jb`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Condition {
    Always,
    Equal,
    NotEqual,
    Above,
    AboveOrEqual,
    Below,
    BelowOrEqual,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Line {
    Nothing,
    Command(String),
    Compare(String, String),
    Jump(Condition, String),
    Call(String),
    Return,
    Pause,
    /// `error "message"`: stops the script with this error.
    Error(String),
}

#[derive(Debug, Clone)]
pub struct Script {
    lines: Vec<Line>,
    labels: HashMap<String, usize>,
    next: usize,
    comparison: Option<(u64, u64)>,
    calls: Vec<usize>,
}

impl Script {
    pub fn parse(text: &str) -> Result<Script, ScriptError> {
        let mut lines = Vec::new();
        let mut labels = HashMap::new();
        for (index, raw) in text.lines().enumerate() {
            let code = strip_comment(raw).trim();
            let error = |message: String| ScriptError { line: index, message };
            if code.is_empty() {
                lines.push(Line::Nothing);
                continue;
            }
            if let Some(name) = code.strip_suffix(':')
                && !name.is_empty()
                && !name.contains(char::is_whitespace)
            {
                if labels.insert(name.to_owned(), index).is_some() {
                    return Err(error(format!("duplicate label \"{name}\"")));
                }
                lines.push(Line::Nothing);
                continue;
            }
            let (word, rest) = match code.split_once(char::is_whitespace) {
                Some((word, rest)) => (word.to_ascii_lowercase(), rest.trim()),
                None => (code.to_ascii_lowercase(), ""),
            };
            let line = if let Some(condition) = jump_condition(&word) {
                if rest.is_empty() {
                    return Err(error(format!("{word} needs a label")));
                }
                Line::Jump(condition, rest.to_owned())
            } else {
                match word.as_str() {
                    "cmp" => match rest.split_once(',') {
                        Some((left, right)) if !left.trim().is_empty() && !right.trim().is_empty() => {
                            Line::Compare(left.trim().to_owned(), right.trim().to_owned())
                        }
                        _ => return Err(error("cmp needs two operands".into())),
                    },
                    // `test a, b` compares a & b with zero, for je/jne.
                    "test" => match rest.split_once(',') {
                        Some((left, right)) if !left.trim().is_empty() && !right.trim().is_empty() => {
                            Line::Compare(format!("({})&({})", left.trim(), right.trim()), "0".to_owned())
                        }
                        _ => return Err(error("test needs two operands".into())),
                    },
                    // There is no message box here; the text goes to the log.
                    "msg" => Line::Command(format!("log {rest}")),
                    "error" => Line::Error(rest.trim_matches('"').to_owned()),
                    // Signals are passed or not as the Signals view says, so these are the plain forms.
                    "erun" | "ego" if rest.is_empty() => Line::Command("run".into()),
                    "esto" | "estepover" if rest.is_empty() => Line::Command("sto".into()),
                    "esti" | "estepinto" if rest.is_empty() => Line::Command("sti".into()),
                    "msgyn" | "var" | "vardel" | "varlist" => {
                        return Err(error(format!("{word} is not supported in cutegdb scripts")));
                    }
                    "call" if !rest.is_empty() => Line::Call(rest.to_owned()),
                    "ret" if rest.is_empty() => Line::Return,
                    "ret" => return Err(error("ret takes no operand".into())),
                    "pause" if rest.is_empty() => Line::Pause,
                    _ => Line::Command(code.to_owned()),
                }
            };
            lines.push(line);
        }
        for (index, line) in lines.iter().enumerate() {
            if let Line::Jump(_, label) | Line::Call(label) = line
                && !labels.contains_key(label)
            {
                return Err(ScriptError { line: index, message: format!("unknown label \"{label}\"") });
            }
        }
        Ok(Script { lines, labels, next: 0, comparison: None, calls: Vec::new() })
    }

    pub fn line_count(&self) -> usize {
        self.lines.len()
    }

    /// 0-based line that runs next.
    pub fn next_line(&self) -> usize {
        self.next
    }

    pub fn reset(&mut self) {
        self.next = 0;
        self.comparison = None;
        self.calls.clear();
    }

    /// Result of the last `Compare` step, as evaluated by the host.
    pub fn set_comparison(&mut self, left: u64, right: u64) {
        self.comparison = Some((left, right));
    }

    /// Whether every line has run, so that running again starts from the top.
    pub fn is_finished(&self) -> bool {
        self.next >= self.lines.len()
    }

    /// Makes `line` run next: after the host failed to carry it out, so that running again
    /// retries it rather than skipping it.
    pub fn retry(&mut self, line: usize) {
        self.next = line.min(self.lines.len());
    }

    /// Runs control flow until the host has something to do. After an error the failing line is
    /// the one that runs next.
    pub fn step(&mut self) -> Result<ScriptStep, ScriptError> {
        let result = self.advance();
        if let Err(e) = &result {
            self.next = e.line;
        }
        result
    }

    fn advance(&mut self) -> Result<ScriptStep, ScriptError> {
        for _ in 0..MAX_LINES_PER_STEP {
            let index = self.next;
            let Some(line) = self.lines.get(index).cloned() else { return Ok(ScriptStep::Finished) };
            self.next += 1;
            match line {
                Line::Error(message) => return Err(ScriptError { line: index, message }),
                Line::Nothing => {}
                Line::Command(text) => return Ok(ScriptStep::Command { line: index, text }),
                Line::Compare(left, right) => return Ok(ScriptStep::Compare { line: index, left, right }),
                Line::Jump(condition, label) => {
                    if self.taken(condition, index)? {
                        self.next = self.labels[&label];
                    }
                }
                Line::Call(label) => {
                    if self.calls.len() >= MAX_CALL_DEPTH {
                        return Err(ScriptError { line: index, message: "too many nested calls".into() });
                    }
                    self.calls.push(self.next);
                    self.next = self.labels[&label];
                }
                Line::Return => match self.calls.pop() {
                    Some(back) => self.next = back,
                    None => {
                        self.next = self.lines.len();
                        return Ok(ScriptStep::Finished);
                    }
                },
                Line::Pause => return Ok(ScriptStep::Paused { line: index }),
            }
        }
        Ok(ScriptStep::Busy)
    }

    fn taken(&self, condition: Condition, line: usize) -> Result<bool, ScriptError> {
        if condition == Condition::Always {
            return Ok(true);
        }
        let (a, b) = self
            .comparison
            .ok_or_else(|| ScriptError { line, message: "conditional jump without a preceding cmp".into() })?;
        Ok(match condition {
            Condition::Always => true,
            Condition::Equal => a == b,
            Condition::NotEqual => a != b,
            Condition::Above => a > b,
            Condition::AboveOrEqual => a >= b,
            Condition::Below => a < b,
            Condition::BelowOrEqual => a <= b,
        })
    }
}

/// `line` without its `//` comment; inside double quotes `//` is text (`"http://..."`).
fn strip_comment(line: &str) -> &str {
    let mut quoted = false;
    for (i, c) in line.char_indices() {
        match c {
            '"' => quoted = !quoted,
            '/' if !quoted && line[i..].starts_with("//") => return &line[..i],
            _ => {}
        }
    }
    line
}

/// x64dbg's jump spellings (`je`, `jz`, `ifeq`, `ife`, ...).
fn jump_condition(word: &str) -> Option<Condition> {
    Some(match word {
        "jmp" | "goto" => Condition::Always,
        "je" | "jz" | "ifeq" | "ife" | "ifz" => Condition::Equal,
        "jne" | "jnz" | "ifneq" | "ifne" | "ifnz" => Condition::NotEqual,
        "ja" | "ifa" | "jg" | "ifg" | "ifgt" => Condition::Above,
        "jae" | "ifae" | "ifaeq" | "jge" | "ifge" | "ifgeq" => Condition::AboveOrEqual,
        "jb" | "ifb" | "jl" | "ifl" | "iflt" => Condition::Below,
        "jbe" | "ifbe" | "ifbeq" | "jle" | "ifle" | "ifleq" => Condition::BelowOrEqual,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs a script against a single variable `rax`, returning the commands seen and the final value.
    fn run(text: &str, mut rax: u64) -> (Vec<String>, u64, ScriptStep) {
        let mut script = Script::parse(text).unwrap();
        let mut seen = Vec::new();
        for _ in 0..1000 {
            match script.step().unwrap() {
                ScriptStep::Command { text, .. } => {
                    if text == "rax=rax+1" {
                        rax += 1;
                    }
                    seen.push(text);
                }
                ScriptStep::Compare { left, right, .. } => {
                    let value = |s: &str| match s {
                        "rax" => rax,
                        "(rax)&(1)" => rax & 1,
                        _ => u64::from_str_radix(s, 16).unwrap(),
                    };
                    script.set_comparison(value(&left), value(&right));
                }
                other => return (seen, rax, other),
            }
        }
        panic!("script did not finish");
    }

    #[test]
    fn loops_with_labels_and_conditions() {
        let text = "// count up to 3\nstart:\n  cmp rax, 3\n  je done\n  rax=rax+1\n  jmp start\ndone:\n  log \"finished\"\n  ret\n  log \"never\"";
        let (seen, rax, end) = run(text, 0);
        assert_eq!(rax, 3);
        assert_eq!(seen.iter().filter(|c| *c == "rax=rax+1").count(), 3);
        assert_eq!(seen.last().map(String::as_str), Some("log \"finished\""));
        assert_eq!(end, ScriptStep::Finished);
    }

    #[test]
    fn comparisons_are_unsigned_as_in_x64dbg() {
        // rax = -1 is above 3; x64dbg's jg and jl are other names of ja and jb.
        let (seen, _, _) = run(
            "cmp rax, 3\nja big\nlog small\nret\nbig:\nlog big\ncmp rax, 3\njl negative\njg greater\nret\nnegative:\nlog negative\nret\ngreater:\nlog greater",
            u64::MAX,
        );
        assert_eq!(seen, ["log big", "log greater"]);
        let (seen, _, _) = run("cmp rax, 3\nifbeq low\nlog high\nret\nlow:\nifaeq same\nret\nsame:\nlog same", 3);
        assert_eq!(seen, ["log same"]);
    }

    #[test]
    fn test_msg_error_and_unsupported_statements() {
        let (seen, _, end) = run("test rax, 1\njz even\nmsg \"odd\"\nret\neven:\nlog even", 4);
        assert_eq!((seen, end), (vec!["log even".to_owned()], ScriptStep::Finished));
        let mut script = Script::parse("test rax, 1\njnz odd\nret\nodd:\nmsg \"odd\"").unwrap();
        assert_eq!(
            script.step().unwrap(),
            ScriptStep::Compare { line: 0, left: "(rax)&(1)".into(), right: "0".into() }
        );
        script.set_comparison(1, 0);
        assert_eq!(script.step().unwrap(), ScriptStep::Command { line: 4, text: "log \"odd\"".into() });

        let mut script = Script::parse("log a\nerror \"bad state\"\nlog b").unwrap();
        script.step().unwrap();
        let error = script.step().unwrap_err();
        assert_eq!((error.line, error.message.as_str()), (1, "bad state"));
        assert_eq!(script.next_line(), 1, "the failing line runs again");

        assert!(Script::parse("var x").is_err());
        assert!(Script::parse("msgyn \"sure?\"").is_err());
    }

    #[test]
    fn a_failed_line_is_retried() {
        let mut script = Script::parse("log a\nbp nosuch\nlog c").unwrap();
        script.step().unwrap();
        assert_eq!(script.step().unwrap(), ScriptStep::Command { line: 1, text: "bp nosuch".into() });
        // The host could not carry it out.
        script.retry(1);
        assert!(!script.is_finished());
        assert_eq!(script.step().unwrap(), ScriptStep::Command { line: 1, text: "bp nosuch".into() });
        script.step().unwrap();
        assert_eq!(script.step().unwrap(), ScriptStep::Finished);
        assert!(script.is_finished());
    }

    #[test]
    fn call_return_and_pause() {
        let mut script =
            Script::parse("call helper\nlog after\npause\nlog resumed\nret\nhelper:\nlog in helper\nret").unwrap();
        assert_eq!(script.step().unwrap(), ScriptStep::Command { line: 6, text: "log in helper".into() });
        assert_eq!(script.step().unwrap(), ScriptStep::Command { line: 1, text: "log after".into() });
        assert_eq!(script.step().unwrap(), ScriptStep::Paused { line: 2 });
        assert_eq!(script.next_line(), 3);
        assert_eq!(script.step().unwrap(), ScriptStep::Command { line: 3, text: "log resumed".into() });
        assert_eq!(script.step().unwrap(), ScriptStep::Finished);
        assert_eq!(script.step().unwrap(), ScriptStep::Finished);
        script.reset();
        assert_eq!(script.next_line(), 0);
    }

    #[test]
    fn endless_loops_return_to_the_host() {
        let mut script = Script::parse("wait:\njmp wait").unwrap();
        assert_eq!(script.step().unwrap(), ScriptStep::Busy);
        assert_eq!(script.step().unwrap(), ScriptStep::Busy);

        let mut script = Script::parse("f:\ncall f").unwrap();
        let error = (0..1000).find_map(|_| script.step().err()).expect("endless recursion is an error");
        assert_eq!((error.line, error.message.as_str()), (1, "too many nested calls"));
    }

    #[test]
    fn comments_end_lines_but_not_strings() {
        let mut script = Script::parse("cmt rip, \"see http://example.com\" // note\nlog a//b").unwrap();
        assert_eq!(
            script.step().unwrap(),
            ScriptStep::Command { line: 0, text: "cmt rip, \"see http://example.com\"".into() }
        );
        assert_eq!(script.step().unwrap(), ScriptStep::Command { line: 1, text: "log a".into() });
    }

    #[test]
    fn parse_and_runtime_errors() {
        assert_eq!(
            Script::parse("jmp nowhere").unwrap_err(),
            ScriptError { line: 0, message: "unknown label \"nowhere\"".into() }
        );
        assert_eq!(Script::parse("a:\n\na:").unwrap_err().line, 2);
        assert!(Script::parse("cmp rax").is_err());
        assert!(Script::parse("je").is_err());
        assert_eq!(Script::parse("ret 4").unwrap_err().message, "ret takes no operand");
        let mut script = Script::parse("x:\nje x").unwrap();
        let error = script.step().unwrap_err();
        assert_eq!((error.line, error.to_string()), (1, "line 2: conditional jump without a preceding cmp".to_owned()));
        assert_eq!(Script::parse("").unwrap().line_count(), 0);
    }
}
