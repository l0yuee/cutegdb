#pragma once

#include "rust/cxx.h"
#include <QObject>
#include <QStringList>
#include <cstdint>

struct RegisterRow {
    rust::String name, value, comment;
    bool changed = false;
    int group = 0;
};

// Record what the actual RegistersView sends to its session, without starting a debugger.
class DebugSession : public QObject {
    Q_OBJECT
public:
    int state = 1;
    rust::Vec<RegisterRow> rows;
    QStringList writes;

    int debugState() const { return state; }
    rust::Vec<RegisterRow> registers() const { return rows; }
    void setRegister(const QString& name, const QString& text) { writes << name + "=" + text; }
    void toggleFlag(const QString& name) { writes << name; }

signals:
    void stateChanged(int);
    void paused(std::uint64_t);
    void gdbReady(QString);
};
