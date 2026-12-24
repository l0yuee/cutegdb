#include "disassemblyview.h"
#include "theme.h"

#include <QApplication>
#include <QClipboard>
#include <QContextMenuEvent>
#include <QFileInfo>
#include <QKeyEvent>
#include <QMenu>
#include <QMouseEvent>
#include <QPainter>

namespace {

// Mirrors kind_code() in session.rs.
enum Kind : std::uint8_t {
    Normal = 0,
    Call = 1,
    Jump = 2,
    ConditionalJump = 3,
    Ret = 4,
    Interrupt = 5,
    Nop = 6,
    PushPop = 7,
    Unknown = 255,
};

bool isBranch(const DisasmRow& row)
{
    return row.has_target && (row.kind == Jump || row.kind == ConditionalJump);
}

} // namespace

DisassemblyView::DisassemblyView(DebugSession* session, QWidget* parent)
    : BaseView(session, parent)
{
    setColumns(QStringLiteral("disassembly"), {QString(), tr("Address"), tr("Bytes"), tr("Disassembly"), tr("Comments")},
        {6, 18, 21, 44});
    addViewAction(QKeySequence(Qt::Key_F2), [this] {
        if (m_loaded)
            this->session()->toggleBreakpoint(m_selection);
    });
    addViewAction(QKeySequence(QStringLiteral("Shift+F2")), [this] {
        if (m_loaded)
            emit editBreakpointRequested(m_selection);
    });
    addViewAction(QKeySequence(Qt::Key_Space), [this] {
        if (rowIndex(m_selection) >= 0)
            emit assembleRequested(m_selection, selectedInstructionText(), selectedInstructionSize());
    });
    addViewAction(QKeySequence(QStringLiteral("Ctrl+B")), [this] {
        if (m_loaded)
            emit searchPatternRequested(m_selection);
    });
    addViewAction(QKeySequence(QStringLiteral("Ctrl+D")), [this] {
        if (m_loaded)
            this->session()->toggleBookmark(m_selection);
    });
    addViewAction(QKeySequence(QStringLiteral("Ctrl+E")), [this] {
        const int index = rowIndex(m_selection);
        if (index >= 0)
            emit binaryEditRequested(m_selection, int(m_rows[std::size_t(index)].size));
    });
    addViewAction(QKeySequence(Qt::Key_Return), [this] { followBranch(); });
    addViewAction(QKeySequence::Copy, [this] {
        if (m_loaded)
            copySelection(0);
    });
    // x64dbg: Set New Origin Here.
    addViewAction(QKeySequence(QStringLiteral("Ctrl+*")), [this] {
        if (m_loaded && this->session()->debugState() == 1)
            this->session()->setRegister(QStringLiteral("cip"), this->session()->formatAddress(m_selection));
    });
    addViewAction(QKeySequence(Qt::Key_Enter), [this] { followBranch(); });
}

void DisassemblyView::gotoAddress(std::uint64_t address, bool recordHistory)
{
    if (recordHistory && m_loaded && m_selection != address) {
        m_back.push_back(m_selection);
        m_forward.clear();
    }
    m_top = address;
    cancelPendingScroll();
    m_loaded = true;
    reload();
    select(address);
}

void DisassemblyView::followCip(std::uint64_t cip)
{
    // A new pause wins over a selection still waiting for memory.
    cancelPendingScroll();
    const int index = rowIndex(cip);
    if (!m_loaded || index < 0 || index >= visibleRows() - 1)
        m_top = cip;
    m_loaded = true;
    reload();
    select(cip);
}

void DisassemblyView::reload()
{
    if (!m_loaded)
        return;
    if (m_pendingUp > 0) {
        const int lines = m_pendingUp;
        m_pendingUp = 0;
        scrollUp(lines);
    }
    if (m_selectTop != TopSelection::None && m_pendingUp == 0) {
        const int lines = m_scrollUpAfterSelect;
        select(m_top, m_selectTop == TopSelection::Extend);
        if (lines > 0)
            scrollUp(lines);
    }
    m_rows = session()->disassemble(m_top, visibleRows() + 1);
    viewport()->update();
}

void DisassemblyView::reset()
{
    m_loaded = false;
    cancelPendingScroll();
    m_rows = rust::Vec<DisasmRow>();
    viewport()->update();
}

void DisassemblyView::cancelPendingScroll()
{
    m_pendingUp = 0;
    m_selectTop = TopSelection::None;
    m_scrollUpAfterSelect = 0;
}

void DisassemblyView::select(std::uint64_t address, bool extend)
{
    cancelPendingScroll();
    m_selection = address;
    if (!extend)
        m_anchor = address;
    viewport()->update();
    emit selectionChanged(address);
}

bool DisassemblyView::isSelected(std::uint64_t address) const
{
    return address >= qMin(m_anchor, m_selection) && address <= qMax(m_anchor, m_selection);
}

// 0: the selected lines as shown, 1: their addresses, 2: their bytes.
void DisassemblyView::copySelection(int what)
{
    const std::uint64_t first = qMin(m_anchor, m_selection);
    const std::uint64_t last = qMax(m_anchor, m_selection);
    QStringList lines;
    std::uint64_t address = first;
    bool complete = false;
    // At most 10000 lines: a selection is made by hand.
    while (!complete && lines.size() < 10000) {
        const auto rows = session()->disassemble(address, 256);
        if (rows.empty())
            break;
        for (const DisasmRow& row : rows) {
            if (row.address > last || lines.size() >= 10000) {
                complete = true;
                break;
            }
            const QString addressText = session()->formatAddress(row.address);
            if (what == 1) {
                lines << addressText;
            } else if (what == 2) {
                lines << qs(row.bytes);
            } else {
                QString line = QStringLiteral("%1 | %2 | %3").arg(addressText, qs(row.bytes).leftJustified(20),
                    QStringLiteral("%1 %2").arg(qs(row.mnemonic), qs(row.operands)).trimmed().leftJustified(40));
                if (!row.comment.empty())
                    line += QStringLiteral(" | ") + qs(row.comment);
                lines << line.trimmed();
            }
            const auto size = std::max<std::uint32_t>(row.size, 1);
            // The final instruction can end at the address-space boundary.
            // Do not continue copying from zero if the next address wraps.
            if (size > last - row.address) {
                complete = true;
                break;
            }
            address = row.address + size;
        }
    }
    QApplication::clipboard()->setText(lines.join(QLatin1Char('\n')));
}

int DisassemblyView::rowIndex(std::uint64_t address) const
{
    for (std::size_t i = 0; i < m_rows.size(); ++i) {
        if (m_rows[i].address == address)
            return int(i);
    }
    return -1;
}

int DisassemblyView::sidebarWidth() const
{
    return columnWidth(0);
}

QString DisassemblyView::selectedInstructionText() const
{
    return rowIndex(m_selection) < 0 ? QString() : session()->instructionText(m_selection);
}

int DisassemblyView::selectedInstructionSize() const
{
    const int index = rowIndex(m_selection);
    return index < 0 ? 1 : int(m_rows[std::size_t(index)].size);
}

void DisassemblyView::contextMenuEvent(QContextMenuEvent* event)
{
    if (!m_loaded)
        return;
    // Copy uses the whole range. A single-instruction action uses the clicked
    // row even if the selection ends elsewhere. Keyboard menus use the cursor.
    std::uint64_t address = m_selection;
    if (event->reason() == QContextMenuEvent::Mouse && event->pos().y() >= 0) {
        const auto row = std::size_t(event->pos().y() / rowHeight());
        if (row < m_rows.size()) {
            address = m_rows[row].address;
            if (!isSelected(address))
                select(address);
        }
    }
    const int selectedRow = rowIndex(address);
    const int size = selectedRow < 0 ? 1 : int(m_rows[std::size_t(selectedRow)].size);

    QMenu menu(this);
    const auto add = [](QMenu* target, const QString& text, const char* key, std::function<void()> handler) {
        QAction* action = target->addAction(text);
        if (key)
            action->setShortcut(QKeySequence(QString::fromLatin1(key)));
        QObject::connect(action, &QAction::triggered, handler);
    };
    QMenu* breakpoint = menu.addMenu(tr("&Breakpoint"));
    add(breakpoint, tr("Toggle"), "F2", [this, address] { session()->toggleBreakpoint(address); });
    add(breakpoint, tr("Set Hardware on Execution"), nullptr, [this, address] { session()->setHardwareBreakpoint(address); });
    add(breakpoint, tr("Edit"), "Shift+F2", [this, address] { emit editBreakpointRequested(address); });
    menu.addSeparator();
    add(&menu, tr("&Assemble"), "Space", [this, address, size] {
        emit assembleRequested(address, session()->instructionText(address), size);
    });
    add(&menu, tr("&Edit binary"), "Ctrl+E", [this, address, size] { emit binaryEditRequested(address, size); });
    add(&menu, tr("&Label"), ":", [this, address] { emit labelRequested(address); });
    add(&menu, tr("&Comment"), ";", [this, address] { emit commentRequested(address); });
    add(&menu, tr("Book&mark"), "Ctrl+D", [this, address] { session()->toggleBookmark(address); });
    menu.addSeparator();
    QMenu* search = menu.addMenu(tr("&Search for"));
    add(search, tr("Pattern"), "Ctrl+B", [this, address] { emit searchPatternRequested(address); });
    add(search, tr("String references"), nullptr, [this, address] { emit stringReferencesRequested(address); });
    add(&menu, tr("Find &references to selected address"), "X", [this, address] { emit referencesRequested(address); });
    add(&menu, tr("&Graph"), "G", [this, address] { emit graphRequested(address); });
    menu.addSeparator();
    QMenu* copy = menu.addMenu(tr("&Copy"));
    add(copy, tr("Selection"), "Ctrl+C", [this] { copySelection(0); });
    add(copy, tr("Address"), nullptr, [this] { copySelection(1); });
    add(copy, tr("Bytes"), nullptr, [this] { copySelection(2); });
    QMenu* follow = menu.addMenu(tr("&Follow in Dump"));
    add(follow, tr("Selected address"), nullptr, [this, address] { emit followInDumpRequested(address); });
    if (selectedRow >= 0 && m_rows[std::size_t(selectedRow)].has_target) {
        const std::uint64_t target = m_rows[std::size_t(selectedRow)].target;
        add(follow, tr("Destination %1").arg(session()->formatAddress(target)), nullptr,
            [this, target] { emit followInDumpRequested(target); });
    }
    if (session()->debugState() == 1) {
        add(&menu, tr("Set &New Origin Here"), "Ctrl+*", [this, address] {
            session()->setRegister(QStringLiteral("cip"), session()->formatAddress(address));
        });
    }
    menu.addSeparator();
    QMenu* go = menu.addMenu(tr("&Go to"));
    add(go, tr("Origin"), "*", [this] { gotoAddress(session()->currentAddress(), true); });
    add(go, tr("Expression"), "Ctrl+G", [this] { emit gotoExpressionRequested(); });
    menu.exec(event->globalPos());
}

void DisassemblyView::scrollLines(int lines)
{
    if (!m_loaded || lines == 0)
        return;
    if (m_selectTop != TopSelection::None)
        cancelPendingScroll();
    if (lines > 0) {
        m_pendingUp = 0;
        const auto rows = session()->disassemble(m_top, lines + 1);
        if (rows.size() > std::size_t(lines))
            m_top = rows[std::size_t(lines)].address;
    } else {
        // Wheel turns while the bytes above are read add up.
        m_pendingUp -= lines;
    }
    reload();
}

void DisassemblyView::scrollUp(int lines)
{
    for (int i = 0; i < lines; ++i) {
        const std::uint64_t previous = session()->previousInstruction(m_top);
        if (previous == m_top) {
            // The bytes above are being read (or this is address 0): finish when they arrive.
            m_pendingUp = m_top == 0 ? 0 : lines - i;
            return;
        }
        m_top = previous;
    }
}

void DisassemblyView::followBranch()
{
    const int index = rowIndex(m_selection);
    if (index >= 0 && m_rows[std::size_t(index)].has_target)
        gotoAddress(m_rows[std::size_t(index)].target, true);
}

void DisassemblyView::keyPressEvent(QKeyEvent* event)
{
    if (!m_loaded)
        return BaseView::keyPressEvent(event);
    const int index = rowIndex(m_selection);
    const bool extend = event->modifiers().testFlag(Qt::ShiftModifier);
    switch (event->key()) {
    case Qt::Key_Up:
        if (index > 0) {
            select(m_rows[std::size_t(index - 1)].address, extend);
        } else {
            m_selectTop = extend ? TopSelection::Extend : TopSelection::Replace;
            m_scrollUpAfterSelect = 0;
            ++m_pendingUp;
            reload();
        }
        return;
    case Qt::Key_Down:
        if (index >= 0 && index + 1 < visibleRows() && std::size_t(index + 1) < m_rows.size()) {
            select(m_rows[std::size_t(index + 1)].address, extend);
        } else {
            scrollLines(1);
            if (!m_rows.empty())
                select(m_rows[std::size_t(qMin<int>(visibleRows(), int(m_rows.size())) - 1)].address, extend);
        }
        return;
    case Qt::Key_PageUp:
        scrollLines(-visibleRows());
        return;
    case Qt::Key_PageDown:
        scrollLines(visibleRows());
        return;
    case Qt::Key_Home:
    case Qt::Key_End: {
        // The start or the end of the memory region, as in x64dbg.
        const auto [start, end] = regionAround(m_selection);
        if (start == end)
            return;
        if (event->key() == Qt::Key_Home) {
            gotoAddress(start, true);
            return;
        }
        gotoAddress(end, true);
        // The last instruction, read backwards from the end, selected at the bottom of the view.
        m_selectTop = TopSelection::Replace;
        m_scrollUpAfterSelect = visibleRows() - 1;
        m_pendingUp = 1;
        reload();
        return;
    }
    default:
        break;
    }

    const QString text = event->text();
    if (text.compare(QLatin1String("x"), Qt::CaseInsensitive) == 0 && event->modifiers() == Qt::NoModifier) {
        emit referencesRequested(m_selection);
    } else if (text.compare(QLatin1String("g"), Qt::CaseInsensitive) == 0 && event->modifiers() == Qt::NoModifier) {
        emit graphRequested(m_selection);
    } else if (text == QLatin1String(";")) {
        emit commentRequested(m_selection);
    } else if (text == QLatin1String(":")) {
        emit labelRequested(m_selection);
    } else if (text == QLatin1String("*")) {
        gotoAddress(session()->currentAddress(), true);
    } else if (text == QLatin1String("-")) {
        if (!m_back.isEmpty()) {
            m_forward.push_back(m_selection);
            gotoAddress(m_back.takeLast(), false);
        }
    } else if (text == QLatin1String("+") || text == QLatin1String("=")) {
        if (!m_forward.isEmpty()) {
            m_back.push_back(m_selection);
            gotoAddress(m_forward.takeLast(), false);
        }
    } else {
        BaseView::keyPressEvent(event);
    }
}

void DisassemblyView::mousePressEvent(QMouseEvent* event)
{
    const int row = int(event->position().y()) / rowHeight();
    if (row < 0 || std::size_t(row) >= m_rows.size())
        return;
    const std::uint64_t address = m_rows[std::size_t(row)].address;
    if (event->button() == Qt::RightButton && isSelected(address)) {
        cancelPendingScroll();
        return;
    }
    // Clicking the bullet column toggles a breakpoint, as in x64dbg.
    if (event->position().x() < sidebarWidth() && event->button() == Qt::LeftButton)
        session()->toggleBreakpoint(address);
    select(address, event->button() == Qt::LeftButton && (event->modifiers() & Qt::ShiftModifier));
}

void DisassemblyView::resizeEvent(QResizeEvent* event)
{
    BaseView::resizeEvent(event);
    reload();
}

void DisassemblyView::paintEvent(QPaintEvent*)
{
    QPainter p(viewport());
    p.setFont(font());
    p.fillRect(viewport()->rect(), theme::Background);
    if (!m_loaded) {
        // What to do next, instead of a blank pane.
        const QString program = session()->executablePath();
        QString hint;
        if (program.isEmpty())
            hint = tr("No program is open.\n\nOpen one with F3 (File → Open) or File → Recent Files,\n"
                      "drop it on this window, or attach to a process with Alt+A.");
        else if (session()->debugState() == 0)
            hint = tr("%1 is loaded.\n\nF9 starts it.").arg(QFileInfo(program).fileName());
        if (!hint.isEmpty()) {
            p.setPen(theme::AddressText);
            p.drawText(viewport()->rect().adjusted(charWidth(), rowHeight(), -charWidth(), 0),
                Qt::AlignHCenter | Qt::AlignTop | Qt::TextWordWrap, hint);
        }
        return;
    }

    const int rh = rowHeight();
    const int cw = charWidth();
    const int side = columnX(1);
    const int addressWidth = columnWidth(1);
    const int bytesX = columnX(2);
    const int bytesWidth = columnWidth(2);
    const int disassemblyX = columnX(3);
    const int disassemblyWidth = columnWidth(3);
    const int commentX = columnX(4);
    const std::uint64_t cip = session()->currentAddress();
    const bool paused = session()->debugState() == 1;
    const int rows = qMin<int>(visibleRows(), int(m_rows.size()));
    const QFontMetrics metrics(font());
    // Patched bytes are red, as in x64dbg.
    std::uint64_t firstAddress = 0;
    rust::Vec<bool> patched;
    if (rows > 0) {
        firstAddress = m_rows[0].address;
        const DisasmRow& last = m_rows[std::size_t(rows - 1)];
        patched = session()->patchedBytes(firstAddress, int(last.address - firstAddress + last.size));
    }

    for (int i = 0; i < rows; ++i) {
        const DisasmRow& row = m_rows[std::size_t(i)];
        const int y = i * rh;
        if (isSelected(row.address))
            p.fillRect(QRect(side, y, viewport()->width() - side, rh), theme::Selection);

        QRect addressRect(side, y, addressWidth, rh);
        QColor addressColor = theme::AddressText;
        if (paused && row.address == cip) {
            p.fillRect(addressRect, theme::CipBackground);
            addressColor = theme::CipText;
        } else if (const int state = session()->breakpointState(row.address); state == 1 || state == 3) {
            p.fillRect(addressRect, theme::BreakpointBackground);
            addressColor = theme::BreakpointText;
        } else if (session()->isBookmarked(row.address)) {
            p.fillRect(addressRect, theme::BookmarkBackground);
            addressColor = theme::Text;
        }
        const QString label = qs(row.label);
        const QRect addressText = addressRect.adjusted(cw / 2, 0, -cw / 2, 0);
        p.setPen(addressColor);
        p.drawText(addressText, Qt::AlignVCenter | Qt::AlignLeft,
            label.isEmpty() ? session()->formatAddress(row.address)
                            : metrics.elidedText(label, Qt::ElideRight, addressText.width()));

        const QRect bytesRect(bytesX, y, bytesWidth - cw, rh);
        const QStringList bytes = qs(row.bytes).split(QLatin1Char(' '), Qt::SkipEmptyParts);
        bool anyPatched = false;
        for (int b = 0; b < bytes.size(); ++b) {
            const std::size_t at = std::size_t(row.address - firstAddress) + std::size_t(b);
            anyPatched |= at < patched.size() && patched[at];
        }
        if (!anyPatched) {
            p.setPen(theme::BytesText);
            p.drawText(bytesRect, Qt::AlignVCenter | Qt::AlignLeft,
                metrics.elidedText(qs(row.bytes), Qt::ElideRight, bytesRect.width()));
        } else {
            p.save();
            p.setClipRect(bytesRect);
            for (int b = 0; b < bytes.size(); ++b) {
                const std::size_t at = std::size_t(row.address - firstAddress) + std::size_t(b);
                p.setPen(at < patched.size() && patched[at] ? theme::PatchedText : theme::BytesText);
                p.drawText(QRect(bytesX + b * 3 * cw, y, 3 * cw, rh), Qt::AlignVCenter | Qt::AlignLeft, bytes[b]);
            }
            p.restore();
        }

        int x = disassemblyX;
        const QString mnemonic = qs(row.mnemonic);
        const int mnemonicWidth = qMin(metrics.horizontalAdvance(mnemonic), disassemblyWidth);
        QColor background;
        QColor foreground = theme::Text;
        switch (row.kind) {
        case Call:
            background = theme::CallBackground;
            break;
        case Jump:
        case ConditionalJump:
            background = theme::JumpBackground;
            break;
        case Ret:
            background = theme::RetBackground;
            break;
        case PushPop:
            foreground = theme::PushPopText;
            break;
        case Nop:
            foreground = theme::NopText;
            break;
        case Unknown:
            foreground = theme::Unreadable;
            break;
        default:
            break;
        }
        if (background.isValid())
            p.fillRect(QRect(x, y + 1, mnemonicWidth, rh - 2), background);
        p.setPen(foreground);
        p.drawText(QRect(x, y, mnemonicWidth, rh), Qt::AlignVCenter | Qt::AlignLeft, mnemonic);
        p.setPen(theme::Text);
        p.drawText(QRect(x + mnemonicWidth + cw, y, qMax(0, disassemblyWidth - mnemonicWidth - cw), rh),
            Qt::AlignVCenter | Qt::AlignLeft, qs(row.operands));

        x = commentX;
        if (row.auto_comment)
            p.setPen(theme::AutoCommentText);
        p.drawText(QRect(x, y, viewport()->width() - x, rh), Qt::AlignVCenter | Qt::AlignLeft, qs(row.comment));
    }
    paintSidebar(p, rows, cip, paused);
}

void DisassemblyView::paintSidebar(QPainter& p, int rows, std::uint64_t cip, bool paused)
{
    if (rows == 0)
        return;
    const int rh = rowHeight();
    const int side = sidebarWidth();
    p.save();
    p.setRenderHint(QPainter::Antialiasing);
    int lane = 0;
    for (int i = 0; i < rows; ++i) {
        const DisasmRow& row = m_rows[std::size_t(i)];
        const int cy = i * rh + rh / 2;
        if (const int state = session()->breakpointState(row.address); state != 0) {
            p.setPen(Qt::NoPen);
            p.setBrush(state == 2 ? theme::DisabledBreakpoint
                                  : state == 3 ? theme::HardwareBreakpoint : theme::BreakpointBackground);
            p.drawEllipse(QPoint(rh / 2, cy), rh / 4, rh / 4);
        }
        if (session()->isBookmarked(row.address)) {
            p.setPen(Qt::NoPen);
            p.setBrush(theme::Bookmark);
            p.drawRect(QRect(0, cy - rh / 2 + 1, qMax(3, rh / 4), rh - 2));
        }
        if (paused && row.address == cip) {
            const int left = rh;
            const QPolygon arrow({QPoint(left, cy - rh / 4), QPoint(left + rh / 2, cy), QPoint(left, cy + rh / 4)});
            p.setPen(Qt::NoPen);
            p.setBrush(theme::CipBackground);
            p.drawPolygon(arrow);
        }
        if (!isBranch(row))
            continue;

        int targetRow = -1;
        for (int j = 0; j < rows; ++j) {
            if (m_rows[std::size_t(j)].address == row.target)
                targetRow = j;
        }
        int targetY;
        if (targetRow >= 0)
            targetY = targetRow * rh + rh / 2;
        else if (row.target < m_rows[0].address)
            targetY = 0;
        else if (row.target > m_rows[std::size_t(rows - 1)].address)
            targetY = rows * rh;
        else
            continue; // lands inside a visible instruction
        const int x = side - 4 - (lane++ % 4) * 4;
        const QColor color = row.address == m_selection ? theme::SelectedJumpLine : theme::JumpLine;
        p.setPen(QPen(color, 1));
        p.setBrush(Qt::NoBrush);
        p.drawLine(side - 1, cy, x, cy);
        p.drawLine(x, cy, x, targetY);
        if (targetRow >= 0) {
            p.drawLine(x, targetY, side - 1, targetY);
            p.setPen(Qt::NoPen);
            p.setBrush(color);
            p.drawPolygon(QPolygon({QPoint(side - 1, targetY), QPoint(side - 5, targetY - 3), QPoint(side - 5, targetY + 3)}));
        }
    }
    p.restore();
}
