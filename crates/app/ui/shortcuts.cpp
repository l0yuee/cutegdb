#include "shortcuts.h"

#include <QHash>

namespace {

struct ShortcutDef {
    const char* id;
    const char* key;
};

// Only keys bound to an action: docs/usage.md lists the same table. Linux switches to a text
// console on Ctrl+Alt+F1..F12, so x64dbg's keys of that form never arrive; each comes after a
// Ctrl+Shift key that does.
const ShortcutDef kDefaults[] = {
    // File
    {"FileOpen", "F3"},
    {"FileAttach", "Alt+A"},
    {"FileDetach", "Ctrl+Shift+F2; Ctrl+Alt+F2"},
    {"FileExit", "Alt+X"},
    // View
    {"ViewCpu", "Alt+C"},
    {"ViewLog", "Alt+L"},
    {"ViewNotes", "Alt+N"},
    {"ViewBreakpoints", "Alt+B"},
    {"ViewMemoryMap", "Alt+M"},
    {"ViewCallStack", "Alt+K"},
    {"ViewSEHChain", "Alt+S"},
    {"ViewScript", "Alt+I"},
    {"ViewSymbolInfo", "Alt+E"},
    {"ViewSource", "Alt+Q"},
    {"ViewReferences", "Alt+R"},
    {"ViewThreads", "Alt+T"},
    {"ViewPatches", "Ctrl+P"},
    {"ViewComments", "Ctrl+Alt+C"},
    {"ViewLabels", "Ctrl+Alt+L"},
    {"ViewBookmarks", "Ctrl+Alt+B"},
    {"ViewGraph", "Alt+G"},
    {"ViewPreviousTab", "Alt+Left"},
    {"ViewNextTab", "Alt+Right"},
    // Debug
    {"DebugRun", "F9"},
    {"DebugeRun", "Shift+F9"},
    {"DebugseRun", "Ctrl+Alt+Shift+F9"},
    {"DebugRunSelection", "F4"},
    {"DebugPause", "F12"},
    {"DebugRestart", "Ctrl+F2"},
    {"DebugClose", "Alt+F2"},
    {"DebugStepInto", "F7"},
    {"DebugStepIntoSource", "F11"},
    {"DebugStepOver", "F8"},
    {"DebugStepOverSource", "F10"},
    {"DebugRtr", "Ctrl+F9"},
    {"DebugRtu", "Alt+F9"},
    {"DebugCommand", "Ctrl+Return"},
    {"DebugTraceIntoConditional", "Ctrl+Shift+F7; Ctrl+Alt+F7"},
    {"DebugTraceOverConditional", "Ctrl+Shift+F8; Ctrl+Alt+F8"},
    // Options / Help
    {"OptionsTopmost", "Ctrl+F5"},
    {"HelpManual", "F1"},
};

} // namespace

QList<QKeySequence> shortcutsFor(const char* id)
{
    static const QHash<QString, QList<QKeySequence>> table = [] {
        QHash<QString, QList<QKeySequence>> t;
        for (const auto& d : kDefaults)
            t.insert(QString::fromLatin1(d.id), QKeySequence::listFromString(QString::fromLatin1(d.key)));
        return t;
    }();
    return table.value(QString::fromLatin1(id));
}
