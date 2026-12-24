#pragma once

#include "baseview.h"
#include "cutegdb/src/session.cxxqt.h"

#include <QVector>
#include <cstdint>

class DisassemblyView : public BaseView {
    Q_OBJECT

public:
    explicit DisassemblyView(DebugSession* session, QWidget* parent = nullptr);

    std::uint64_t selectedAddress() const { return m_selection; }
    // Shows `address` at the top and selects it; `recordHistory` makes it reachable with '-'.
    void gotoAddress(std::uint64_t address, bool recordHistory);
    // Selects the instruction pointer, scrolling only when it is not already visible.
    void followCip(std::uint64_t cip);
    void reload();
    /// Shows nothing until the next pause or goto: the process is gone.
    void reset();

signals:
    void selectionChanged(std::uint64_t address);
    // Shift+F2 on a line.
    void editBreakpointRequested(std::uint64_t address);
    // Space: `text` is the current instruction.
    /// `size` is the length of the instruction the new code replaces.
    void assembleRequested(std::uint64_t address, const QString& text, int size);
    void commentRequested(std::uint64_t address);
    void labelRequested(std::uint64_t address);
    // Ctrl+E: `size` is the length of the selected instruction.
    void binaryEditRequested(std::uint64_t address, int size);
    // Ctrl+B.
    void searchPatternRequested(std::uint64_t address);
    void stringReferencesRequested(std::uint64_t address);
    // X: references to the selected address.
    void referencesRequested(std::uint64_t address);
    // G: graph of the function containing the address.
    void graphRequested(std::uint64_t address);
    void followInDumpRequested(std::uint64_t address);

protected:
    void paintEvent(QPaintEvent* event) override;
    void keyPressEvent(QKeyEvent* event) override;
    void mousePressEvent(QMouseEvent* event) override;
    void contextMenuEvent(QContextMenuEvent* event) override;
    void resizeEvent(QResizeEvent* event) override;
    void scrollLines(int lines) override;

private:
    int sidebarWidth() const;
    QString selectedInstructionText() const;
    int selectedInstructionSize() const;
    int rowIndex(std::uint64_t address) const;
    // `extend` keeps the other end of a multi-row selection (Shift+click, Shift+arrows).
    void select(std::uint64_t address, bool extend = false);
    void cancelPendingScroll();
    void scrollUp(int lines);
    bool isSelected(std::uint64_t address) const;
    void copySelection(int what);
    void followBranch();
    void paintSidebar(QPainter& painter, int rows, std::uint64_t cip, bool paused);

    std::uint64_t m_top = 0;
    // Rows still to scroll up once the memory above m_top has been read.
    int m_pendingUp = 0;
    // Remember Shift even if it is released before the memory arrives.
    enum class TopSelection { None, Replace, Extend };
    TopSelection m_selectTop = TopSelection::None;
    // Rows to scroll up once the top row is selected (End: the last instruction at the bottom).
    int m_scrollUpAfterSelect = 0;
    std::uint64_t m_selection = 0;
    std::uint64_t m_anchor = 0;
    bool m_loaded = false;
    rust::Vec<DisasmRow> m_rows;
    QVector<std::uint64_t> m_back;
    QVector<std::uint64_t> m_forward;
};
