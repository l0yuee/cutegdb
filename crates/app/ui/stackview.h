#pragma once

#include "baseview.h"
#include "cutegdb/src/session.cxxqt.h"

#include <cstdint>

class StackView : public BaseView {
    Q_OBJECT

public:
    explicit StackView(DebugSession* session, QWidget* parent = nullptr);

    void gotoAddress(std::uint64_t address);
    // Keeps the stack pointer visible, scrolling only when it is outside the view.
    void followStackPointer(std::uint64_t sp);
    void reload();
    /// Shows nothing until the next pause or goto: the process is gone.
    void reset();

signals:
    // CpuWidget::View and an address.
    void followRequested(int view, std::uint64_t address);

protected:
    void paintEvent(QPaintEvent* event) override;
    void keyPressEvent(QKeyEvent* event) override;
    void mousePressEvent(QMouseEvent* event) override;
    void mouseDoubleClickEvent(QMouseEvent* event) override;
    void contextMenuEvent(QContextMenuEvent* event) override;
    void resizeEvent(QResizeEvent* event) override;
    void scrollLines(int lines) override;

private:
    // 0: the line, 1: the address, 2: the value.
    void copySelection(int what);
    const StackRow* selectedRow() const;
    void modifySelected();

    std::uint64_t m_top = 0;
    std::uint64_t m_selection = 0;
    bool m_selected = false;
    bool m_loaded = false;
    rust::Vec<StackRow> m_rows;
};
