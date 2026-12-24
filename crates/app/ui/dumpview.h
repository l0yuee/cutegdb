#pragma once

#include "baseview.h"
#include "cutegdb/src/session.cxxqt.h"

#include <cstdint>
#include <optional>

class DumpView : public BaseView {
    Q_OBJECT

public:
    explicit DumpView(DebugSession* session, QWidget* parent = nullptr);

    bool isLoaded() const { return m_loaded; }
    void gotoAddress(std::uint64_t address);
    // Forgets the address, so the next debuggee's first pause picks a fresh one.
    void reset();
    void reload();

signals:
    // `size` bytes selected at `address`: Ctrl+E edits them.
    void binaryEditRequested(std::uint64_t address, int size);
    // CpuWidget::View and an address.
    void followRequested(int view, std::uint64_t address);

protected:
    void paintEvent(QPaintEvent* event) override;
    void keyPressEvent(QKeyEvent* event) override;
    void mousePressEvent(QMouseEvent* event) override;
    void mouseMoveEvent(QMouseEvent* event) override;
    void contextMenuEvent(QContextMenuEvent* event) override;
    void resizeEvent(QResizeEvent* event) override;
    void scrollLines(int lines) override;

private:
    static constexpr int BytesPerRow = 16;

    // The byte under a point, in the hex or the text column; `inValues` says which.
    std::optional<std::uint64_t> byteAt(const QPoint& point, bool* inValues = nullptr) const;
    std::uint64_t selectionStart() const { return qMin(m_anchor, m_cursor); }
    int selectionSize() const { return int(qMax(m_anchor, m_cursor) - selectionStart() + 1); }
    void copySelection(int what);
    std::optional<std::uint64_t> pointerAtSelection() const;

    // How the middle column shows the bytes, as in x64dbg's dump: hex bytes, words, dwords or
    // qwords, or floats or doubles, little-endian.
    struct Mode {
        const char* name;
        const char* title;
        int unit;
        // Characters per value, with the space after it.
        int chars;
        bool isFloat;
    };
    static const Mode Modes[6];
    int m_mode = 0;
    const Mode& mode() const { return Modes[m_mode]; }
    void setMode(int mode);
    // The first byte of the value that contains `address`.
    std::uint64_t valueStart(std::uint64_t address) const;
    QString formatValue(std::size_t index) const;

    std::uint64_t m_anchor = 0;
    std::uint64_t m_cursor = 0;
    // Where the selection started, which a selection made backwards keeps whole.
    std::uint64_t m_anchorValue = 0;
    bool m_selected = false;

    std::uint64_t m_top = 0;
    bool m_loaded = false;
    rust::Vec<std::int16_t> m_bytes;
};
