#include "app.h"
#include "mainwindow.h"

#include <QApplication>
#include <string>
#include <vector>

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

    MainWindow window;
    window.show();
    if (!program.isEmpty())
        window.openExecutable(program, programArgs, programArgsGiven);
    if (!screenshot.isEmpty())
        window.runSmokeTest(screenshot);
    return app.exec();
}
