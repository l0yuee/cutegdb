#pragma once

#include <QKeySequence>
#include <QList>
#include <QString>

// Default key bindings, named and valued after x64dbg's Configuration.cpp defaults; the first
// is the one menus show.
QList<QKeySequence> shortcutsFor(const char* id);
