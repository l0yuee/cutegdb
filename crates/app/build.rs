use cxx_qt_build::CxxQtBuilder;

fn main() {
    let builder = CxxQtBuilder::new();
    // SAFETY: only compiler warning flags are added. They apply to the generated bridge code as
    // well as ui/; GCC's maybe-uninitialized and sfinae-incomplete warnings are false alarms
    // about that generated code and Qt's own headers, repeated on every build.
    let builder = unsafe {
        builder.cc_builder(|cc| {
            for flag in ["-Wall", "-Wextra", "-Wno-maybe-uninitialized", "-Wno-sfinae-incomplete"] {
                cc.flag_if_supported(flag);
            }
        })
    };
    builder
        .qt_module("Gui")
        .qt_module("Widgets")
        .file("src/session.rs")
        .include_dir("ui")
        .cpp_files([
            "ui/app.cpp",
            "ui/mainwindow.h",
            "ui/mainwindow.cpp",
            "ui/shortcuts.cpp",
            "ui/baseview.h",
            "ui/baseview.cpp",
            "ui/disassemblyview.h",
            "ui/disassemblyview.cpp",
            "ui/registersview.h",
            "ui/registersview.cpp",
            "ui/stackview.h",
            "ui/stackview.cpp",
            "ui/dumpview.h",
            "ui/dumpview.cpp",
            "ui/cpuwidget.h",
            "ui/cpuwidget.cpp",
            "ui/views.h",
            "ui/views.cpp",
        ])
        .build();
    println!("cargo::rerun-if-changed=ui");
}
