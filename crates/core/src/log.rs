//! x64dbg log text (`value={rax}`, `{d:rcx}`, `{{literal}}`): split into text and placeholders,
//! and translated to a printf format plus gdb arguments for log breakpoints.

use crate::expr::{ExprError, Resolver, translate_value};

/// Placeholder formats: `x` hex (the default), `d` signed and `u` unsigned decimal, `p` pointer,
/// `s` the string at an address, `a` an address with its symbol, `i` the instruction there.
const FORMATS: [char; 7] = ['x', 'd', 'u', 'p', 's', 'a', 'i'];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogPart {
    Text(String),
    Value { format: char, expression: String },
}

/// Splits log text into literal text and `{format:expression}` placeholders. `{{` and `}}` are
/// literal braces. A one-letter prefix before `:` is a format; longer ones belong to the
/// expression (`{byte:[rsp]}`, `{fs:[28]}`).
pub fn parse_log_text(text: &str) -> Result<Vec<LogPart>, ExprError> {
    let mut parts = Vec::new();
    let mut literal = String::new();
    let mut chars = text.char_indices().peekable();
    while let Some((at, c)) = chars.next() {
        match c {
            '{' if chars.peek().map(|(_, n)| *n) == Some('{') => {
                chars.next();
                literal.push('{');
            }
            '}' if chars.peek().map(|(_, n)| *n) == Some('}') => {
                chars.next();
                literal.push('}');
            }
            '}' => return Err(ExprError::Unbalanced),
            '{' => {
                let close = text[at..].find('}').ok_or(ExprError::Unbalanced)? + at;
                let inner = &text[at + 1..close];
                if inner.contains('{') {
                    return Err(ExprError::Unbalanced);
                }
                let (format, expression) = match inner.split_once(':') {
                    Some((spec, expression))
                        if spec.chars().count() == 1 && spec.chars().all(|c| c.is_ascii_alphabetic()) =>
                    {
                        let format = spec.chars().next().unwrap().to_ascii_lowercase();
                        if !FORMATS.contains(&format) {
                            return Err(ExprError::BadFormat(spec.to_owned()));
                        }
                        (format, expression)
                    }
                    _ => ('x', inner),
                };
                if !literal.is_empty() {
                    parts.push(LogPart::Text(std::mem::take(&mut literal)));
                }
                parts.push(LogPart::Value { format, expression: expression.trim().to_owned() });
                while chars.peek().is_some_and(|(i, _)| *i <= close) {
                    chars.next();
                }
            }
            c => literal.push(c),
        }
    }
    if !literal.is_empty() {
        parts.push(LogPart::Text(literal));
    }
    Ok(parts)
}

/// Converts log text to a printf format and its arguments, for gdb's dprintf. Values are computed
/// like the command bar computes them (unsigned, pointer-sized), so `eax` is not sign-extended.
pub fn translate_log_text(text: &str, resolver: &impl Resolver) -> Result<(String, Vec<String>), ExprError> {
    let narrow = resolver.arch().pointer_size() == 4;
    let pointer = if narrow { "%08llX" } else { "%016llX" };
    let mut format = String::new();
    let mut args = Vec::new();
    for part in parse_log_text(text)? {
        match part {
            LogPart::Text(text) => format.push_str(&text.replace('%', "%%")),
            LogPart::Value { format: spec, expression } => {
                let value = translate_value(&expression, resolver)?;
                let (conversion, cast) = match spec {
                    // Match the command bar: interpret the target's sign bit before widening.
                    'd' if narrow => ("%lld", "(long long)(int)"),
                    'd' => ("%lld", "(long long)"),
                    'u' => ("%llu", "(unsigned long long)"),
                    // gdb's printf cannot look up symbols; an address shows as a pointer.
                    'p' | 'a' => (pointer, "(unsigned long long)"),
                    's' => ("%s", "(char *)"),
                    'i' => {
                        return Err(ExprError::BadFormat(
                            "i (an instruction can only be shown by the log command)".into(),
                        ));
                    }
                    _ => ("%llX", "(unsigned long long)"),
                };
                format.push_str(conversion);
                args.push(format!("{cast}({value})"));
            }
        }
    }
    Ok((format, args))
}
