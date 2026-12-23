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
    let pointer = if resolver.arch().pointer_size() == 4 { "%08llX" } else { "%016llX" };
    let mut format = String::new();
    let mut args = Vec::new();
    for part in parse_log_text(text)? {
        match part {
            LogPart::Text(text) => format.push_str(&text.replace('%', "%%")),
            LogPart::Value { format: spec, expression } => {
                let value = translate_value(&expression, resolver)?;
                let (conversion, cast) = match spec {
                    'd' => ("%lld", "long long"),
                    'u' => ("%llu", "unsigned long long"),
                    // gdb's printf cannot look up symbols; an address shows as a pointer.
                    'p' | 'a' => (pointer, "unsigned long long"),
                    's' => ("%s", "char *"),
                    'i' => {
                        return Err(ExprError::BadFormat(
                            "i (an instruction can only be shown by the log command)".into(),
                        ));
                    }
                    _ => ("%llX", "unsigned long long"),
                };
                format.push_str(conversion);
                args.push(format!("({cast})({value})"));
            }
        }
    }
    Ok((format, args))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::expr::tests::Fake;
    use cutegdb_core::Arch;

    fn tr(text: &str) -> Result<(String, Vec<String>), ExprError> {
        translate_log_text(text, &Fake(Arch::X86_64))
    }

    #[test]
    fn placeholders_become_printf_arguments() {
        assert_eq!(tr("hello").unwrap(), ("hello".to_owned(), vec![]));
        assert_eq!(
            tr("rax={rax} 100%").unwrap(),
            ("rax=%llX 100%%".to_owned(), vec!["(unsigned long long)((unsigned long)$rax)".to_owned()])
        );
        let (format, args) = tr("a={d:rdi} s={s:rsi} m={byte:[rsp]} p={p:main} e={eax}").unwrap();
        assert_eq!(format, "a=%lld s=%s m=%llX p=%016llX e=%llX");
        assert_eq!(
            args,
            [
                "(long long)((unsigned long)$rdi)",
                "(char *)((unsigned long)$rsi)",
                "(unsigned long long)((unsigned long)*(unsigned char*)((unsigned long)$rsp))",
                "(unsigned long long)(0x401000ul)",
                // Not sign-extended.
                "(unsigned long long)((unsigned long)(unsigned int)$eax)",
            ]
        );
        assert_eq!(tr("{a:rip}").unwrap().0, "%016llX");
        assert_eq!(tr("{{literal}} {rax}").unwrap().0, "{literal} %llX");
        assert_eq!(translate_log_text("{p:esp}", &Fake(Arch::X86)).unwrap().0, "%08llX");
    }

    #[test]
    fn malformed_text() {
        assert_eq!(tr("{rax"), Err(ExprError::Unbalanced));
        assert_eq!(tr("rax}"), Err(ExprError::Unbalanced));
        assert_eq!(tr("} {rax}"), Err(ExprError::Unbalanced));
        assert_eq!(tr("{nope}"), Err(ExprError::Unknown("nope".into())));
        assert_eq!(tr("{q:rax}"), Err(ExprError::BadFormat("q".into())));
        assert!(matches!(tr("{i:rip}"), Err(ExprError::BadFormat(_))));
    }

    #[test]
    fn parts() {
        assert_eq!(
            parse_log_text("rax={rax}, n={d:rcx}{{}}").unwrap(),
            [
                LogPart::Text("rax=".into()),
                LogPart::Value { format: 'x', expression: "rax".into() },
                LogPart::Text(", n=".into()),
                LogPart::Value { format: 'd', expression: "rcx".into() },
                LogPart::Text("{}".into()),
            ]
        );
    }
}
