#pragma once

#include "rust/cxx.h"
#include <QObject>
#include <QStringList>
#include <cstdint>

// Stand-in for the generated bridge. The helpers below also satisfy the other
// tables that share views.cpp with ScriptView, without starting a debugger.
struct MapRow {
    std::uint64_t start, size;
    rust::String perms, info;
};
struct DisasmRow {
    std::uint64_t address;
    std::uint32_t size;
    rust::String bytes, mnemonic, operands;
    std::uint8_t kind;
    std::uint64_t target;
    bool has_target;
    rust::String label, comment;
    bool auto_comment;
};
struct BreakpointRow {
    std::uint32_t number, hits;
    std::uint64_t address;
    bool has_address, enabled;
    rust::String label, kind, location, condition, log_text;
};
struct FrameRow { int level; std::uint64_t address; rust::String label, source; };
struct ThreadRow { int id, lwp; std::uint64_t address; bool current, running; rust::String name, label; };
struct HandleRow { int fd; rust::String target; };
struct SignalRow { bool stop, print, pass; rust::String name, description; };
struct ReferenceRow { std::uint64_t address; rust::String disassembly, info; };
struct TraceRow { std::uint64_t address; rust::String bytes, text, changes; };
struct ModuleRow { std::uint64_t base, entry, size; rust::String name, path; };
struct SymbolRow { std::uint64_t address, size; rust::String name; };
struct GraphBlock {
    std::uint64_t start;
    rust::String text;
    rust::Vec<std::uint64_t> edge_targets;
    rust::Vec<int> edge_kinds;
    rust::Vec<rust::String> edge_labels;
    bool truncated, loading;
};

class DebugSession : public QObject {
    Q_OBJECT
public:
    QString loadError;
    int unloads = 0;
    int runs = 0;
    bool unloadScript() { ++unloads; return true; }
    QString loadScript(const QString&) { return loadError; }
    void runScript(bool) { ++runs; }
    void abortScript() {}

    int debugState() const { return 1; }
    int pointerSize() const { return 8; }
    QString formatAddress(std::uint64_t address) const { return QString::number(address, 16); }
    QString executablePath() const { return {}; }
    bool branchAt2002 = false;
    QString instructionText(std::uint64_t address) const
    {
        return branchAt2002 && address == 0x2002 ? "jmp 0x3000" : "nop";
    }
    std::uint64_t toggled = 0;
    void toggleBreakpoint(std::uint64_t address) { toggled = address; }
    void setHardwareBreakpoint(std::uint64_t) {}
    int breakpointState(std::uint64_t) const { return 0; }
    void setRegister(const QString&, const QString&) {}
    void toggleBookmark(std::uint64_t) {}
    bool isBookmarked(std::uint64_t) const { return false; }

    // Two-byte instructions with an optional five-byte jump. As in the real
    // bridge, an unchanged address waits for the page before the current one.
    bool previousReady = true;
    std::uint64_t previousInstruction(std::uint64_t address) const
    {
        if (!previousReady || address < 2)
            return address;
        return branchAt2002 && address == 0x2007 ? 0x2002 : address - 2;
    }
    rust::Vec<DisasmRow> disassemble(std::uint64_t address, int count) const
    {
        rust::Vec<DisasmRow> rows;
        for (int i = 0; i < count; ++i) {
            if (branchAt2002 && address == 0x2002)
                rows.push_back({address, 5, "E9 F9 0F 00 00", "jmp", "0x3000", 2, 0x3000, true, "", "", false});
            else
                rows.push_back({address, 2, "66 90", "nop", "", 6, 0, false, "", "", false});
            address += rows.back().size;
        }
        return rows;
    }
    rust::Vec<MapRow> memoryMapRows() const { return {{0x1000, 0x10000, "r", "test"}}; }
    rust::Vec<bool> patchedBytes(std::uint64_t, int) const { return {}; }
    rust::Vec<std::int16_t> readMemory(std::uint64_t address, int size) const
    {
        rust::Vec<std::int16_t> bytes;
        for (int i = 0; i < size; ++i)
            bytes.push_back(std::int16_t((address + i) & 0xff));
        return bytes;
    }

    void deleteBreakpoint(std::uint32_t) {}
    void setBreakpointEnabled(std::uint32_t, bool) {}
    void setBreakpointCondition(std::uint32_t, const QString&) {}
    void selectThread(std::uint32_t) {}
    void setSignalHandling(const QString&, bool, bool, bool) {}
    void exportTrace(const QString&) {}
    std::uint64_t currentAddress() const { return 0; }
    rust::Vec<BreakpointRow> breakpointRows() const { return {}; }
    rust::Vec<FrameRow> frameRows() const { return {}; }
    rust::Vec<ThreadRow> threadRows() const { return {}; }
    rust::Vec<HandleRow> handleRows() const { return {}; }
    rust::Vec<SignalRow> signalRows() const { return {}; }
    rust::Vec<ReferenceRow> results;
    rust::Vec<ReferenceRow> referenceRows() const { return results; }
    rust::Vec<TraceRow> traceRows() const { return {}; }
    rust::Vec<ModuleRow> moduleRows() const { return {}; }
    rust::Vec<SymbolRow> symbolRows(const QString&) const { return {}; }
    rust::Vec<GraphBlock> functionGraph(std::uint64_t) const { return {}; }

signals:
    void breakpointsChanged();
    void symbolsChanged();
    void viewsChanged();
    void referencesChanged(QString);
    void stateChanged(int);
    void traceChanged();
    void memoryChanged();
    void scriptStateChanged(int, bool);
    void scriptFailed(int, QString);
};
