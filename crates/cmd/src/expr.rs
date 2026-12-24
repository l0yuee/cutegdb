//! The command bar and persistent breakpoint restoration must use the same translator.
pub use cutegdb_core::expr::*;

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use cutegdb_core::Arch;

    pub struct Fake(pub Arch);

    impl Resolver for Fake {
        fn arch(&self) -> Arch {
            self.0
        }

        fn symbol(&self, name: &str) -> Option<u64> {
            match name {
                "main" | "hello.main" => Some(0x401000),
                "add" => Some(0x401100),
                "hello.EntryPoint" => Some(0x400f00),
                "ns::add" | "app.ns::add" => Some(0x402000),
                _ => None,
            }
        }

        fn module_base(&self, name: &str) -> Option<u64> {
            (name == "hello").then_some(0x400000)
        }
    }

    fn tr(arch: Arch, text: &str) -> Result<String, ExprError> {
        translate_expression(text, &Fake(arch))
    }

    fn ok(text: &str) -> String {
        tr(Arch::X86_64, text).unwrap_or_else(|e| panic!("{text}: {e}"))
    }

    #[test]
    fn numbers_registers_and_operators() {
        assert_eq!(ok("rax"), "$rax");
        assert_eq!(ok("RAX"), "$rax");
        assert_eq!(ok("cip"), "$pc");
        assert_eq!(ok("csp"), "$rsp");
        assert_eq!(ok("sp"), "(unsigned short)$sp", "x86's 16-bit sp, not gdb's whole stack pointer");
        assert_eq!(tr(Arch::AArch64, "csp").unwrap(), "$sp");
        assert_eq!(ok("eax+1"), "$eax + 0x1");
        assert_eq!(ok("401000"), "0x401000");
        assert_eq!(ok("0X1F"), "0x1f");
        assert_eq!(ok(".100"), "100");
        assert_eq!(ok("0x10*2"), "0x10 * 0x2");
        assert_eq!(ok("-1"), "-0x1");
        assert_eq!(ok("~rax & ff"), "~$rax & 0xff");
        assert_eq!(ok("(rax+1)<<2"), "($rax + 0x1) << 0x2");
        assert_eq!(ok("r8b + r15d"), "$r8l + $r15d");
        assert_eq!(ok("$_exitcode"), "$_exitcode");
    }

    #[test]
    fn x64dbg_forms_of_flags_modules_sizes_and_segments() {
        assert_eq!(ok("_zf"), "((($eflags + 0) >> 6) & 1)");
        assert_eq!(ok("_CF"), "((($eflags + 0) >> 0) & 1)");
        assert!(tr(Arch::AArch64, "_zf").is_err());
        assert_eq!(ok("hello"), "0x400000");
        assert_eq!(ok("hello+1149"), "0x400000 + 0x1149");
        assert_eq!(ok("hello:main"), "0x401000");
        assert_eq!(ok("hello:$1149"), "0x401149");
        assert_eq!(ok("hello::main"), "0x401000");
        assert!(tr(Arch::X86_64, "nope:main").is_err());
        assert_eq!(ok("1:[rax]"), "*(unsigned char*)($rax)");
        assert_eq!(ok("8:[rsp+8]"), "*(unsigned long long*)($rsp + 0x8)");
        assert_eq!(ok("fs:[28]"), "*(unsigned long long*)((unsigned long)$fs_base + (0x28))");
        assert_eq!(ok("gs:[rax+8]+1"), "*(unsigned long long*)((unsigned long)$gs_base + ($rax + 0x8)) + 0x1");
        assert!(tr(Arch::X86, "fs:[0]").is_err());
        assert_eq!(
            translate_assignment("_zf", "1", &Fake(Arch::X86_64)).unwrap(),
            "$eflags = (unsigned int)((($eflags + 0) & ~0x40) | (((0x1ul) & 1) << 6))"
        );
    }

    #[test]
    fn repeated_unary_operators_stay_operators() {
        assert_eq!(ok("--5"), "- -0x5");
        assert_eq!(ok("- -1"), "- -0x1");
        assert_eq!(ok("++1"), "+ +0x1");
        assert_eq!(ok("-~1"), "-~0x1");
        assert_eq!(ok("1--1"), "0x1 - -0x1");
    }

    #[test]
    fn lone_gdb_commands_are_not_values() {
        let fake = Fake(Arch::X86_64);
        for word in ["si", "step", "kill", "next", "SI"] {
            assert!(!looks_like_expression(word, &fake), "{word}");
        }
        for word in ["rax", "di", "_zf", "hello", "main", "401000", "$_exitcode"] {
            assert!(looks_like_expression(word, &fake), "{word}");
        }
        assert!(looks_like_expression("si+1", &fake), "an expression using si");
    }

    #[test]
    fn cpp_paths_are_one_name() {
        assert_eq!(ok("ns::add"), "0x402000");
        assert_eq!(ok("app.ns::add+4"), "0x402000 + 0x4");
        assert!(tr(Arch::X86_64, "ns:").is_err());
        assert!(tr(Arch::X86_64, "ns::").is_err());
    }

    #[test]
    fn dereferences_and_symbols() {
        assert_eq!(ok("[rsp]"), "*(unsigned long long*)($rsp)");
        assert_eq!(tr(Arch::X86, "[esp+4]").unwrap(), "*(unsigned int*)($esp + 0x4)");
        assert_eq!(ok("byte:[rip+2]"), "*(unsigned char*)($rip + 0x2)");
        assert_eq!(ok("dword:[[rsp]]"), "*(unsigned int*)(*(unsigned long long*)($rsp))");
        assert_eq!(ok("main+10"), "0x401000 + 0x10");
        assert_eq!(ok("hello.main"), "0x401000");
        assert_eq!(ok("hello.EntryPoint"), "0x400f00");
        // A symbol wins over the identical hex number.
        assert_eq!(ok("add"), "0x401100");
        assert_eq!(ok("dead"), "0xdead");
    }

    #[test]
    fn values_are_unsigned_and_pointer_sized() {
        let value = |arch, text| translate_value(text, &Fake(arch)).unwrap();
        assert_eq!(value(Arch::X86_64, "ffffffff+1"), "0xfffffffful + 0x1ul");
        assert_eq!(value(Arch::X86_64, ".16 << 20"), "16ul << 0x20ul");
        assert_eq!(value(Arch::X86_64, "main"), "0x401000ul");
        assert_eq!(value(Arch::X86_64, "rax > rbx"), "(unsigned long)$rax > (unsigned long)$rbx");
        assert_eq!(value(Arch::X86_64, "eax"), "(unsigned long)(unsigned int)$eax");
        assert_eq!(
            value(Arch::X86_64, "ax + al"),
            "(unsigned long)(unsigned short)$ax + (unsigned long)(unsigned char)$al"
        );
        assert_eq!(value(Arch::X86_64, "r9"), "(unsigned long)$r9");
        assert_eq!(value(Arch::X86_64, "r10d"), "(unsigned long)(unsigned int)$r10d");
        assert_eq!(value(Arch::X86_64, "r10w"), "(unsigned long)(unsigned short)$r10w");
        assert_eq!(value(Arch::X86_64, "r10b"), "(unsigned long)(unsigned char)$r10l");
        assert_eq!(value(Arch::X86_64, "eflags & 40"), "(unsigned long)($eflags + 0) & 0x40ul");
        assert_eq!(value(Arch::X86_64, "[rsp]"), "*(unsigned long long*)((unsigned long)$rsp)");
        assert_eq!(value(Arch::X86_64, "byte:[cip]"), "(unsigned long)*(unsigned char*)((unsigned long)$pc)");
        assert_eq!(value(Arch::AArch64, "w1 + x1"), "(unsigned long)(unsigned int)$w1 + (unsigned long)$x1");
    }

    #[test]
    fn stack_pointer_width_follows_the_target() {
        let arm = Fake(Arch::AArch64);
        for name in ["sp", "csp"] {
            assert_eq!(translate_value(name, &arm).unwrap(), "(unsigned long)$sp");
            assert_eq!(
                translate_value(&format!("[{name}+8]"), &arm).unwrap(),
                "*(unsigned long long*)((unsigned long)$sp + 0x8ul)"
            );
            assert_eq!(
                translate_assignment(name, &format!("{name}+10"), &arm).unwrap(),
                "$sp = (unsigned long)$sp + 0x10ul"
            );
        }
        for arch in [Arch::X86, Arch::X86_64] {
            assert_eq!(translate_value("sp", &Fake(arch)).unwrap(), "(unsigned long)(unsigned short)$sp");
        }
        assert_eq!(translate_value("csp", &Fake(Arch::X86)).unwrap(), "(unsigned long)(unsigned int)$esp");
        assert_eq!(translate_value("csp", &Fake(Arch::X86_64)).unwrap(), "(unsigned long)$rsp");
    }

    #[test]
    fn architecture_specific_registers() {
        assert_eq!(tr(Arch::X86, "cax").unwrap(), "$eax");
        assert_eq!(tr(Arch::X86, "r8"), Err(ExprError::Unknown("r8".into())));
        assert_eq!(tr(Arch::X86, "rax"), Err(ExprError::Unknown("rax".into())));
        assert_eq!(tr(Arch::AArch64, "x0+w1").unwrap(), "$x0 + $w1");
        assert_eq!(tr(Arch::AArch64, "lr").unwrap(), "$x30");
        assert_eq!(tr(Arch::AArch64, "[sp]").unwrap(), "*(unsigned long long*)($sp)");
        assert_eq!(tr(Arch::AArch64, "x31"), Err(ExprError::Unknown("x31".into())));
    }

    #[test]
    fn errors() {
        assert_eq!(tr(Arch::X86_64, ""), Err(ExprError::Empty));
        assert_eq!(tr(Arch::X86_64, "rax rbx"), Err(ExprError::Malformed));
        assert_eq!(tr(Arch::X86_64, "rax +"), Err(ExprError::Malformed));
        assert_eq!(tr(Arch::X86_64, "* rax"), Err(ExprError::Malformed));
        assert_eq!(tr(Arch::X86_64, "[rax"), Err(ExprError::Unbalanced));
        assert_eq!(tr(Arch::X86_64, "rax)"), Err(ExprError::Unbalanced));
        assert_eq!(tr(Arch::X86_64, "(rax]"), Err(ExprError::Unbalanced));
        assert_eq!(tr(Arch::X86_64, "[]"), Err(ExprError::Malformed));
        assert_eq!(tr(Arch::X86_64, "foo"), Err(ExprError::Unknown("foo".into())));
        assert_eq!(tr(Arch::X86_64, "4x"), Err(ExprError::BadNumber("4x".into())));
        assert_eq!(tr(Arch::X86_64, ".1a"), Err(ExprError::BadNumber(".1a".into())));
        assert_eq!(tr(Arch::X86_64, "zmm:[rax]"), Err(ExprError::BadSize("zmm".into())));
        assert_eq!(tr(Arch::X86_64, "1#2"), Err(ExprError::BadChar('#')));
    }

    #[test]
    fn assignments() {
        let f = Fake(Arch::X86_64);
        assert_eq!(translate_assignment("rax", "5", &f).unwrap(), "$rax = 0x5ul");
        assert_eq!(
            translate_assignment("[rsp+8]", "main", &f).unwrap(),
            "*(unsigned long long*)($rsp + 0x8) = 0x401000ul"
        );
        assert_eq!(translate_assignment("eflags", "246", &f).unwrap(), "$eflags = (unsigned int)(0x246ul)");
        assert_eq!(translate_assignment("main", "1", &f), Err(ExprError::Malformed));
    }

    #[test]
    fn expression_detection_for_the_command_bar() {
        let f = Fake(Arch::X86_64);
        for expr in ["rax", "add", "1234", "0x10", "rax+1", "[rsp]", "dead+1", "$pc"] {
            assert!(looks_like_expression(expr, &f), "{expr} should be an expression");
        }
        for cmd in ["c", "b", "dead", "bt", "info registers", "x/4x $sp", "p counter", "next"] {
            assert!(!looks_like_expression(cmd, &f), "{cmd} should go to gdb");
        }
    }
}
