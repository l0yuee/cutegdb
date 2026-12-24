pub use cutegdb_core::log::{LogPart, parse_log_text, translate_log_text};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::expr::ExprError;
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
    fn signed_decimal_uses_the_targets_sign_bit() {
        let text = "{d:eax} {u:eax}";
        let (format, args) = translate_log_text(text, &Fake(Arch::X86)).unwrap();
        assert_eq!(format, "%lld %llu");
        assert_eq!(args[0], "(long long)(int)((unsigned long)(unsigned int)$eax)");
        assert_eq!(args[1], "(unsigned long long)((unsigned long)(unsigned int)$eax)");
        assert_eq!(tr(text).unwrap().1[0], "(long long)((unsigned long)(unsigned int)$eax)");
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
