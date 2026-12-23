#include "dumpview.h"
#include "theme.h"

#include <QApplication>
#include <QClipboard>
#include <QContextMenuEvent>
#include <QKeyEvent>
#include <QMenu>
#include <QMouseEvent>
#include <QPainter>

DumpView::DumpView(DebugSession* session, QWidget* parent)
    : BaseView(session, parent)
{
    setColumns(QStringLiteral("dump"), {tr("Address"), tr("Hex"), tr("ASCII")}, {18, BytesPerRow * 3 + 1});
    addViewAction(QKeySequence::Copy, [this] { copySelection(0); });
    addViewAction(QKeySequence(QStringLiteral("Ctrl+E")), [this] {
        if (m_loaded && m_selected)
            emit binaryEditRequested(selectionStart(), selectionSize());
    });
}

std::optional<std::uint64_t> DumpView::byteAt(const QPoint& point) const
{
    if (!m_loaded)
        return std::nullopt;
    const int cw = charWidth();
    const int hexX = columnX(1);
    const int asciiX = columnX(2);
    const int row = point.y() / rowHeight();
    int column = -1;
    if (point.x() >= hexX && point.x() < qMin(hexX + BytesPerRow * 3 * cw, asciiX))
        column = (point.x() - hexX) / (3 * cw);
    else if (point.x() >= asciiX && point.x() < asciiX + BytesPerRow * cw)
        column = (point.x() - asciiX) / cw;
    if (column < 0 || row < 0 || row >= visibleRows())
        return std::nullopt;
    return m_top + std::uint64_t(row * BytesPerRow + column);
}

void DumpView::mousePressEvent(QMouseEvent* event)
{
    const auto address = byteAt(event->position().toPoint());
    if (!address)
        return;
    // A right-click inside the selection keeps it, for the menu.
    if (event->button() == Qt::RightButton && m_selected && *address >= selectionStart()
        && *address < selectionStart() + std::uint64_t(selectionSize()))
        return;
    m_cursor = *address;
    if (!(event->modifiers() & Qt::ShiftModifier) || !m_selected)
        m_anchor = *address;
    m_selected = true;
    viewport()->update();
}

void DumpView::mouseMoveEvent(QMouseEvent* event)
{
    if (!(event->buttons() & Qt::LeftButton) || !m_selected)
        return;
    if (const auto address = byteAt(event->position().toPoint())) {
        m_cursor = *address;
        viewport()->update();
    }
}

// 0: hex bytes, 1: text, 2: the address.
void DumpView::copySelection(int what)
{
    if (!m_loaded || !m_selected)
        return;
    if (what == 2) {
        QApplication::clipboard()->setText(session()->formatAddress(selectionStart()));
        return;
    }
    QStringList hex;
    QString text;
    for (const std::int16_t byte : session()->readMemory(selectionStart(), qMin(selectionSize(), 1 << 20))) {
        hex << (byte < 0 ? QStringLiteral("??") : QStringLiteral("%1").arg(byte, 2, 16, QLatin1Char('0')).toUpper());
        text += byte >= 0x20 && byte < 0x7f ? QChar(byte) : QLatin1Char('.');
    }
    QApplication::clipboard()->setText(what == 1 ? text : hex.join(QLatin1Char(' ')));
}

std::optional<std::uint64_t> DumpView::pointerAtSelection() const
{
    const int size = session()->pointerSize();
    std::uint64_t value = 0;
    const auto bytes = session()->readMemory(selectionStart(), size);
    for (int i = size - 1; i >= 0; --i) {
        if (bytes[std::size_t(i)] < 0)
            return std::nullopt;
        value = (value << 8) | std::uint64_t(bytes[std::size_t(i)]);
    }
    return value;
}

void DumpView::contextMenuEvent(QContextMenuEvent* event)
{
    if (!m_loaded)
        return;
    if (!m_selected) {
        if (const auto address = byteAt(event->pos())) {
            m_anchor = m_cursor = *address;
            m_selected = true;
            viewport()->update();
        }
    }
    QMenu menu(this);
    if (m_selected) {
        QMenu* copy = menu.addMenu(tr("&Copy"));
        copy->addAction(tr("Hex"), QKeySequence::Copy, this, [this] { copySelection(0); });
        copy->addAction(tr("Text"), this, [this] { copySelection(1); });
        copy->addAction(tr("Address"), this, [this] { copySelection(2); });
        menu.addAction(tr("&Binary Edit"), QKeySequence(QStringLiteral("Ctrl+E")), this,
            [this] { emit binaryEditRequested(selectionStart(), selectionSize()); })
            ->setEnabled(session()->debugState() == 1);
        menu.addSeparator();
        const std::uint64_t start = selectionStart();
        menu.addAction(tr("Follow in Disassembler"), this, [this, start] { emit followRequested(0, start); });
        if (const auto pointer = pointerAtSelection()) {
            const QString what = session()->pointerSize() == 8 ? tr("QWORD") : tr("DWORD");
            const std::uint64_t value = *pointer;
            menu.addAction(tr("Follow %1 %2 in Disassembler").arg(what, session()->formatAddress(value)), this,
                [this, value] { emit followRequested(0, value); });
            menu.addAction(tr("Follow %1 %2 in Dump").arg(what, session()->formatAddress(value)), this,
                [this, value] { gotoAddress(value); });
        }
        menu.addSeparator();
    }
    menu.addAction(tr("&Go to Expression"), QKeySequence(QStringLiteral("Ctrl+G")), this,
        [this] { emit gotoExpressionRequested(); });
    menu.exec(event->globalPos());
}

void DumpView::gotoAddress(std::uint64_t address)
{
    m_top = address;
    m_loaded = true;
    reload();
}

void DumpView::reset()
{
    m_loaded = false;
    m_selected = false;
    m_bytes.clear();
    viewport()->update();
}

void DumpView::reload()
{
    if (!m_loaded)
        return;
    m_bytes = session()->readMemory(m_top, visibleRows() * BytesPerRow);
    viewport()->update();
}

void DumpView::scrollLines(int lines)
{
    if (!m_loaded)
        return;
    m_top += std::uint64_t(std::int64_t(lines) * BytesPerRow);
    reload();
}

void DumpView::keyPressEvent(QKeyEvent* event)
{
    switch (event->key()) {
    case Qt::Key_Up:
        scrollLines(-1);
        break;
    case Qt::Key_Down:
        scrollLines(1);
        break;
    case Qt::Key_PageUp:
        scrollLines(-visibleRows());
        break;
    case Qt::Key_PageDown:
        scrollLines(visibleRows());
        break;
    default:
        BaseView::keyPressEvent(event);
    }
}

void DumpView::resizeEvent(QResizeEvent* event)
{
    BaseView::resizeEvent(event);
    reload();
}

void DumpView::paintEvent(QPaintEvent*)
{
    QPainter p(viewport());
    p.setFont(font());
    p.fillRect(viewport()->rect(), theme::Background);
    if (!m_loaded)
        return;

    const int rh = rowHeight();
    const int cw = charWidth();
    const int addressWidth = columnWidth(0);
    const int hexX = columnX(1);
    const int asciiX = columnX(2);
    const int rows = int(m_bytes.size()) / BytesPerRow;
    const rust::Vec<bool> patched = session()->patchedBytes(m_top, rows * BytesPerRow);
    const QRect hexArea(hexX, 0, columnWidth(1), viewport()->height());

    for (int r = 0; r < rows; ++r) {
        const int y = r * rh;
        p.setPen(theme::AddressText);
        p.drawText(QRect(cw / 2, y, addressWidth - cw / 2, rh), Qt::AlignVCenter | Qt::AlignLeft,
            session()->formatAddress(m_top + std::uint64_t(r * BytesPerRow)));
        QString ascii;
        p.setClipRect(hexArea);
        for (int c = 0; c < BytesPerRow; ++c) {
            const std::int16_t byte = m_bytes[std::size_t(r * BytesPerRow + c)];
            const QRect cell(hexX + c * 3 * cw, y, 3 * cw, rh);
            const std::uint64_t address = m_top + std::uint64_t(r * BytesPerRow + c);
            if (m_selected && address >= selectionStart() && address < selectionStart() + std::uint64_t(selectionSize())) {
                p.fillRect(QRect(cell.x(), y, 2 * cw + (c + 1 < BytesPerRow ? cw : 0), rh), theme::Selection);
                p.setClipping(false);
                p.fillRect(QRect(asciiX + c * cw, y, cw, rh), theme::Selection);
                p.setClipRect(hexArea);
            }
            if (byte < 0) {
                p.setPen(theme::Unreadable);
                p.drawText(cell, Qt::AlignVCenter | Qt::AlignLeft, QStringLiteral("??"));
                ascii += QLatin1Char('?');
            } else {
                const std::size_t index = std::size_t(r * BytesPerRow + c);
                p.setPen(index < patched.size() && patched[index] ? theme::PatchedText : theme::Text);
                p.drawText(cell, Qt::AlignVCenter | Qt::AlignLeft, QStringLiteral("%1").arg(byte, 2, 16, QLatin1Char('0')).toUpper());
                ascii += (byte >= 0x20 && byte < 0x7f) ? QChar(byte) : QLatin1Char('.');
            }
        }
        p.setClipping(false);
        p.setPen(theme::Text);
        p.drawText(QRect(asciiX, y, viewport()->width() - asciiX, rh), Qt::AlignVCenter | Qt::AlignLeft, ascii);
    }
}
