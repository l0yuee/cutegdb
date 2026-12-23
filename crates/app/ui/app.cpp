#include "app.h"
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
    QGuiApplication::styleHints()->setColorScheme(Qt::ColorScheme::Light);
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
    // Everything after the program belongs to it, so it is kept away from QApplication, which
    // would take options such as -style for itself.
    std::vector<std::string> own;
    QString screenshot;
    QString program;
    QStringList programArgs;
    bool programArgsGiven = false;
    std::vector<std::string> all;
    for (const auto& a : args)
        all.emplace_back(std::string(a));
    if (!all.empty())
        own.push_back(all.front());
    for (std::size_t i = 1; i < all.size(); ++i) {
        const std::string& a = all[i];
        if (a == "--smoke-test" && i + 1 < all.size()) {
            screenshot = QString::fromStdString(all[++i]);
        } else if (a == "--" || a.empty() || a.front() != '-') {
            std::size_t first = a == "--" ? i + 1 : i;
            if (first < all.size()) {
                program = QString::fromStdString(all[first]);
                for (std::size_t j = first + 1; j < all.size(); ++j)
                    programArgs << QString::fromStdString(all[j]);
                programArgsGiven = first + 1 < all.size();
            }
            break;
        } else {
            own.push_back(a);
        }
    }

    // QApplication keeps references to argc/argv for its whole lifetime.
    static std::vector<std::string> storage;
    static std::vector<char*> argv;
    static int argc = 0;
    storage = own;
    for (auto& s : storage)
        argv.push_back(s.data());
    argv.push_back(nullptr);
    argc = int(storage.size());

    QApplication app(argc, argv.data());
    QApplication::setApplicationName(QStringLiteral("cutegdb"));
    QApplication::setOrganizationName(QStringLiteral("cutegdb"));
    useLightPalette();

    MainWindow window;
    window.show();
    if (!program.isEmpty())
        window.openExecutable(program, programArgs, programArgsGiven);
    if (!screenshot.isEmpty())
        window.runSmokeTest(screenshot);
    return app.exec();
}
