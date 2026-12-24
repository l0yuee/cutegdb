#include "dumpview.h"
#include "theme.h"

#include <QApplication>
#include <QClipboard>
#include <QContextMenuEvent>
#include <QKeyEvent>
#include <QMenu>
#include <QMouseEvent>
#include <QActionGroup>
#include <QPainter>
#include <climits>
#include <cstring>

const DumpView::Mode DumpView::Modes[6] = {
    {QT_TR_NOOP("Hex &byte"), QT_TR_NOOP("Hex"), 1, 3, false},
    {QT_TR_NOOP("Hex &word"), QT_TR_NOOP("Hex (word)"), 2, 5, false},
    {QT_TR_NOOP("Hex &dword"), QT_TR_NOOP("Hex (dword)"), 4, 9, false},
    {QT_TR_NOOP("Hex &qword"), QT_TR_NOOP("Hex (qword)"), 8, 17, false},
    {QT_TR_NOOP("&Float (32-bit)"), QT_TR_NOOP("Float"), 4, 16, true},
    {QT_TR_NOOP("D&ouble (64-bit)"), QT_TR_NOOP("Double"), 8, 25, true},
};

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

std::optional<std::uint64_t> DumpView::byteAt(const QPoint& point, bool* inValues) const
{
    if (!m_loaded || point.y() < 0)
        return std::nullopt;
    const int cw = charWidth();
    const int hexX = columnX(1);
    const int asciiX = columnX(2);
    const int row = point.y() / rowHeight();
    const int valuesWidth = BytesPerRow / mode().unit * mode().chars * cw;
    int column = -1;
    if (inValues)
        *inValues = false;
    if (point.x() >= hexX && point.x() < qMin(hexX + valuesWidth, asciiX)) {
        column = (point.x() - hexX) / (mode().chars * cw) * mode().unit;
        if (inValues)
            *inValues = true;
    } else if (point.x() >= asciiX && point.x() < asciiX + BytesPerRow * cw) {
        column = (point.x() - asciiX) / cw;
    }
    if (column < 0 || row < 0 || row >= visibleRows())
        return std::nullopt;
    const auto offset = std::size_t(row * BytesPerRow + column);
    const auto size = std::size_t(point.x() < asciiX ? mode().unit : 1);
    if (offset + size > m_bytes.size())
        return std::nullopt; // A partial row at the end of the address space.
    return m_top + offset;
}

void DumpView::mousePressEvent(QMouseEvent* event)
{
    bool inValues = false;
    const auto address = byteAt(event->position().toPoint(), &inValues);
    if (!address)
        return;
    // A right-click inside the selection keeps it, for the menu.
    if (event->button() == Qt::RightButton && m_selected && *address >= m_first && *address <= m_last)
        return;
    selectCell(*address, inValues, event->modifiers().testFlag(Qt::ShiftModifier));
}

void DumpView::mouseMoveEvent(QMouseEvent* event)
{
    if (!(event->buttons() & Qt::LeftButton) || !m_selected)
        return;
    bool inValues = false;
    if (const auto address = byteAt(event->position().toPoint(), &inValues))
        selectCell(*address, inValues, true);
}

void DumpView::selectCell(std::uint64_t address, bool inValues, bool extend)
{
    const auto last = address + std::uint64_t(inValues ? mode().unit - 1 : 0);
    if (!extend || !m_selected) {
        m_anchorFirst = address;
        m_anchorLast = last;
    }
    m_first = qMin(m_anchorFirst, address);
    m_last = qMax(m_anchorLast, last);
    // The edit signal takes a signed byte count. Do not truncate a large range.
    m_selected = m_last - m_first < std::uint64_t(INT_MAX);
    viewport()->update();
}

void DumpView::setMode(int mode)
{
    m_mode = qBound(0, mode, 5);
    setColumnTitle(1, tr(Modes[m_mode].title));
    setColumnChars(1, BytesPerRow / Modes[m_mode].unit * Modes[m_mode].chars + 1);
    viewport()->update();
}

// The value whose first byte is m_bytes[index], or question marks if a byte is unreadable.
QString DumpView::formatValue(std::size_t index) const
{
    const int unit = mode().unit;
    std::uint64_t bits = 0;
    for (int i = unit - 1; i >= 0; --i) {
        const std::int16_t byte = m_bytes[index + std::size_t(i)];
        if (byte < 0)
            return QString(mode().isFloat ? 3 : unit * 2, QLatin1Char('?'));
        bits = (bits << 8) | std::uint64_t(byte);
    }
    if (!mode().isFloat)
        return QStringLiteral("%1").arg(bits, unit * 2, 16, QLatin1Char('0')).toUpper();
    if (unit == 4) {
        float value;
        const auto word = std::uint32_t(bits);
        std::memcpy(&value, &word, sizeof value);
        return QString::number(double(value), 'g', 9);
    }
    double value;
    std::memcpy(&value, &bits, sizeof value);
    return QString::number(value, 'g', 17);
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
    if (std::uint64_t(size - 1) > UINT64_MAX - selectionStart())
        return std::nullopt;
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
        bool inValues = false;
        if (const auto address = byteAt(event->pos(), &inValues))
            selectCell(*address, inValues, false);
    }
    QMenu menu(this);
    if (m_selected) {
        QMenu* copy = menu.addMenu(tr("&Copy"));
        copy->addAction(tr("Hex"), QKeySequence::Copy, this, [this] { copySelection(0); });
        copy->addAction(tr("Text"), this, [this] { copySelection(1); });
        copy->addAction(tr("Address"), this, [this] { copySelection(2); });
        menu.addAction(tr("&Binary Edit"), QKeySequence(QStringLiteral("Ctrl+E")), this,
            [this] {
                if (m_loaded && m_selected)
                    emit binaryEditRequested(selectionStart(), selectionSize());
            })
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
    QMenu* display = menu.addMenu(tr("&Display"));
    auto* modes = new QActionGroup(display);
    for (int i = 0; i < 6; ++i) {
        QAction* action = display->addAction(tr(Modes[i].name), this, [this, i] { setMode(i); });
        action->setCheckable(true);
        action->setChecked(i == m_mode);
        modes->addAction(action);
    }
    menu.addAction(tr("&Go to Expression"), QKeySequence(QStringLiteral("Ctrl+G")), this,
        [this] { emit gotoExpressionRequested(); });
    menu.exec(event->globalPos());
}

void DumpView::gotoAddress(std::uint64_t address)
{
    m_top = address;
    m_loaded = true;
    m_selected = false;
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
    const auto count = std::uint64_t(visibleRows() * BytesPerRow);
    const auto lastOffset = qMin(count - 1, UINT64_MAX - m_top);
    m_bytes = session()->readMemory(m_top, int(lastOffset + 1));
    viewport()->update();
}

void DumpView::scrollLines(int lines)
{
    if (!m_loaded)
        return;
    const std::int64_t offset = std::int64_t(lines) * BytesPerRow;
    if (offset < 0)
        m_top -= qMin(m_top, std::uint64_t(-offset));
    else
        m_top += qMin(UINT64_MAX - m_top, std::uint64_t(offset));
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
    case Qt::Key_Home:
    case Qt::Key_End: {
        const auto [start, end] = regionAround(m_top);
        if (start == end)
            break;
        const std::uint64_t page = std::uint64_t(visibleRows() * BytesPerRow);
        gotoAddress(event->key() == Qt::Key_Home || end - start <= page ? start : end - page);
        break;
    }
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
    const int rows = (int(m_bytes.size()) + BytesPerRow - 1) / BytesPerRow;
    const rust::Vec<bool> patched = session()->patchedBytes(m_top, int(m_bytes.size()));
    const QRect hexArea(hexX, 0, columnWidth(1), viewport()->height());

    const int unit = mode().unit;
    const int valueChars = mode().chars;
    const auto selected = [this](std::uint64_t address) {
        return m_selected && address >= m_first && address <= m_last;
    };
    for (int r = 0; r < rows; ++r) {
        const int y = r * rh;
        p.setPen(theme::AddressText);
        p.drawText(QRect(cw / 2, y, addressWidth - cw / 2, rh), Qt::AlignVCenter | Qt::AlignLeft,
            session()->formatAddress(m_top + std::uint64_t(r * BytesPerRow)));
        QString ascii;
        const int remaining = qMin(BytesPerRow, int(m_bytes.size()) - r * BytesPerRow);
        for (int c = 0; c < remaining; ++c) {
            const std::int16_t byte = m_bytes[std::size_t(r * BytesPerRow + c)];
            if (selected(m_top + std::uint64_t(r * BytesPerRow + c)))
                p.fillRect(QRect(asciiX + c * cw, y, cw, rh), theme::Selection);
            ascii += byte < 0 ? QLatin1Char('?') : (byte >= 0x20 && byte < 0x7f) ? QChar(byte) : QLatin1Char('.');
        }
        p.setClipRect(hexArea);
        for (int c = 0; c + unit <= remaining; c += unit) {
            const std::size_t index = std::size_t(r * BytesPerRow + c);
            const std::uint64_t address = m_top + index;
            const QRect cell(hexX + c / unit * valueChars * cw, y, valueChars * cw, rh);
            bool anySelected = false;
            bool anyPatched = false;
            bool unreadable = false;
            for (int i = 0; i < unit; ++i) {
                anySelected = anySelected || selected(address + std::uint64_t(i));
                anyPatched = anyPatched || (index + std::size_t(i) < patched.size() && patched[index + std::size_t(i)]);
                unreadable = unreadable || m_bytes[index + std::size_t(i)] < 0;
            }
            if (anySelected) {
                const bool last = c + unit >= BytesPerRow;
                p.fillRect(QRect(cell.x(), y, (valueChars - (last ? 1 : 0)) * cw, rh), theme::Selection);
            }
            p.setPen(unreadable ? theme::Unreadable : anyPatched ? theme::PatchedText : theme::Text);
            const QRect text(cell.x(), y, (valueChars - 1) * cw, rh);
            p.drawText(text, Qt::AlignVCenter | (mode().isFloat ? Qt::AlignRight : Qt::AlignLeft), formatValue(index));
        }
        p.setClipping(false);
        p.setPen(theme::Text);
        p.drawText(QRect(asciiX, y, viewport()->width() - asciiX, rh), Qt::AlignVCenter | Qt::AlignLeft, ascii);
    }
}
