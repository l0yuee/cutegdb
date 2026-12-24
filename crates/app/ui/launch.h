#pragma once

#include <QFileInfo>
#include <QSettings>
#include <QStringList>
#include <functional>
#include <string>
#include <vector>

namespace launch {

// The debugger resolves symlinks when loading a file. A recent-file entry can still
// use the spelling the user opened, but it shares arguments with the resolved file.
inline QString resolvedProgram(const QString& program)
{
    const QFileInfo file(program);
    const QString canonical = file.canonicalFilePath();
    return canonical.isEmpty() ? file.absoluteFilePath() : canonical;
}

inline QString argumentsKey(const QString& path)
{
    return QStringLiteral("arguments/") + QString::fromLatin1(path.toUtf8().toPercentEncoding());
}

inline QString savedArguments(QSettings& settings, const QString& absolute, const QString& resolved,
    const std::function<bool(const QString&)>& confirm)
{
    const QString key = argumentsKey(resolved);
    if (settings.contains(key))
        return settings.value(key).toString(); // An explicitly empty command line wins too.
    const QString legacy = argumentsKey(absolute);
    const QString previous = settings.value(legacy).toString();
    if (previous.isEmpty())
        return {};
    // Old settings did not record the destination. A symlink may have been retargeted.
    if (!confirm(previous)) {
        settings.setValue(key, QString());
        return {};
    }
    settings.setValue(key, previous);
    settings.remove(legacy);
    return previous;
}

struct Options {
    std::vector<std::string> qt;
    QString screenshot;
    QString program;
    QStringList arguments;
};

// QApplication can remove options anywhere in argv. Give it just the prefix so
// that a target's own -style, -platform or --smoke-test is never consumed.
inline Options parse(const std::vector<std::string>& args)
{
    static const QStringList withValue = {
        "platform", "platformpluginpath", "platformtheme", "plugin", "qwindowgeometry",
        "qwindowicon", "qwindowtitle", "session", "style", "stylesheet",
        // The X11 platform plugin also accepts these options.
        "display", "geometry", "name", "title", "icon", "visual",
    };
    Options result;
    result.qt.push_back(args.empty() ? "cutegdb" : args.front());
    for (std::size_t i = 1; i < args.size(); ++i) {
        const auto& arg = args[i];
        if (arg == "--smoke-test" && i + 1 < args.size()) {
            result.screenshot = QString::fromStdString(args[++i]);
        } else if (arg == "--" || arg.empty() || arg.front() != '-') {
            if (arg == "--")
                ++i;
            if (i == args.size())
                break;
            result.program = QString::fromStdString(args[i]);
            for (std::size_t j = i + 1; j < args.size(); ++j)
                result.arguments << QString::fromStdString(args[j]);
            break;
        } else {
            result.qt.push_back(arg);
            const QString option = QString::fromStdString(arg).mid(arg.rfind("--", 0) == 0 ? 2 : 1);
            if (i + 1 < args.size() && args[i + 1] != "--" && withValue.contains(option, Qt::CaseInsensitive))
                result.qt.push_back(args[++i]);
        }
    }
    return result;
}

} // namespace launch
