#include "app.h"
#include "launch.h"
#include "mainwindow.h"

#include <QApplication>
#include <QPalette>
#include <QStyle>
#include <QStyleHints>
#include <string>
#include <vector>

// The CPU views draw x64dbg's light colours. On a dark desktop the log, tables and dialogs around
// them came out dark, so the whole window uses one light palette.
static void useLightPalette()
{
#if QT_VERSION >= QT_VERSION_CHECK(6, 8, 0)
    QGuiApplication::styleHints()->setColorScheme(Qt::ColorScheme::Light);
#endif
    if (QApplication::palette().color(QPalette::Window).lightness() >= 128)
        return;
    QApplication::setStyle(QStringLiteral("Fusion"));
    const QColor window(0xef, 0xef, 0xef);
    QPalette light(window, window);
    light.setColor(QPalette::Base, Qt::white);
    light.setColor(QPalette::AlternateBase, QColor(0xf7, 0xf7, 0xf7));
    light.setColor(QPalette::Text, Qt::black);
    light.setColor(QPalette::WindowText, Qt::black);
    light.setColor(QPalette::ButtonText, Qt::black);
    light.setColor(QPalette::ToolTipBase, QColor(0xff, 0xff, 0xdc));
    light.setColor(QPalette::ToolTipText, Qt::black);
    light.setColor(QPalette::PlaceholderText, QColor(0x80, 0x80, 0x80));
    light.setColor(QPalette::Highlight, QColor(0x30, 0x8c, 0xc6));
    light.setColor(QPalette::HighlightedText, Qt::white);
    light.setColor(QPalette::Link, QColor(0x00, 0x00, 0xff));
    for (const auto role : {QPalette::Text, QPalette::WindowText, QPalette::ButtonText})
        light.setColor(QPalette::Disabled, role, QColor(0x90, 0x90, 0x90));
    QApplication::setPalette(light);
}

int run_app(rust::Vec<rust::String> args)
{
    // cutegdb [Qt options] [--smoke-test FILE] [--] [PROGRAM [ARGUMENTS...]]
    std::vector<std::string> all;
    for (const auto& a : args)
        all.emplace_back(std::string(a));
    auto options = launch::parse(all);

    // QApplication keeps references to argc/argv for its whole lifetime.
    std::vector<char*> argv;
    for (auto& s : options.qt)
        argv.push_back(s.data());
    argv.push_back(nullptr);
    int argc = int(options.qt.size());

    QApplication app(argc, argv.data());
    QApplication::setApplicationName(QStringLiteral("cutegdb"));
    QApplication::setOrganizationName(QStringLiteral("cutegdb"));
    useLightPalette();

    MainWindow window;
    window.show();
    if (!options.program.isEmpty())
        window.openExecutable(options.program, options.arguments, !options.arguments.isEmpty());
    if (!options.screenshot.isEmpty())
        window.runSmokeTest(options.screenshot);
    return app.exec();
}
