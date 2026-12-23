#include "stackview.h"
#include "theme.h"

#include <QApplication>
#include <QClipboard>
#include <QContextMenuEvent>
#include <QInputDialog>
#include <QKeyEvent>
#include <QMenu>
#include <QMouseEvent>
#include <QPainter>

StackView::StackView(DebugSession* session, QWidget* parent)
    : BaseView(session, parent)
{
    setColumns(QStringLiteral("stack"), {tr("Address"), tr("Value"), tr("Comments")}, {18, 18});
    addViewAction(QKeySequence::Copy, [this] { copySelection(0); });
}

const StackRow* StackView::selectedRow() const
{
    if (!m_selected)
        return nullptr;
    for (const StackRow& row : m_rows) {
        if (row.address == m_selection)
            return &row;
    }
    return nullptr;
}

void StackView::copySelection(int what)
{
    const StackRow* row = selectedRow();
    if (!row)
        return;
    const QString address = session()->formatAddress(row->address);
    const QString value = row->readable ? session()->formatAddress(row->value) : QStringLiteral("???");
    QString text = what == 1 ? address : what == 2 ? value : QStringLiteral("%1 %2").arg(address, value);
    if (what == 0 && !row->comment.empty())
        text += QStringLiteral(" ") + qs(row->comment);
    QApplication::clipboard()->setText(text);
}

void StackView::modifySelected()
{
    const StackRow* row = selectedRow();
    if (!row || !row->readable || session()->debugState() != 1)
        return;
    const std::uint64_t address = row->address;
    const int size = session()->pointerSize();
    bool ok = false;
    const QString text = QInputDialog::getText(this, tr("Modify %1").arg(session()->formatAddress(address)),
        tr("New value (an expression; numbers are hex, as in x64dbg):"), QLineEdit::Normal,
        session()->formatAddress(row->value), &ok);
    if (!ok || text.trimmed().isEmpty())
        return;
    session()->setRegister(QStringLiteral("%1:[%2]")
            .arg(size == 8 ? QStringLiteral("qword") : QStringLiteral("dword"), session()->formatAddress(address)),
        text.trimmed());
}

void StackView::mousePressEvent(QMouseEvent* event)
{
    const int index = int(event->position().y()) / rowHeight();
    if (index >= 0 && std::size_t(index) < m_rows.size()) {
        m_selection = m_rows[std::size_t(index)].address;
        m_selected = true;
        viewport()->update();
    }
}

void StackView::mouseDoubleClickEvent(QMouseEvent* event)
{
    mousePressEvent(event);
    modifySelected();
}

void StackView::contextMenuEvent(QContextMenuEvent* event)
{
    if (!m_loaded)
        return;
    const int index = event->pos().y() / rowHeight();
    if (index >= 0 && std::size_t(index) < m_rows.size()) {
        m_selection = m_rows[std::size_t(index)].address;
        m_selected = true;
        viewport()->update();
    }
    QMenu menu(this);
    if (const StackRow* row = selectedRow()) {
        const std::uint64_t address = row->address;
        menu.addAction(tr("&Modify value..."), this, [this] { modifySelected(); })
            ->setEnabled(row->readable && session()->debugState() == 1);
        menu.addSeparator();
        if (row->readable) {
            const std::uint64_t value = row->value;
            menu.addAction(tr("Follow %1 in Disassembler").arg(session()->formatAddress(value)), this,
                [this, value] { emit followRequested(0, value); });
            menu.addAction(tr("Follow %1 in Dump").arg(session()->formatAddress(value)), this,
                [this, value] { emit followRequested(1, value); });
            menu.addAction(tr("Follow %1 in Stack").arg(session()->formatAddress(value)), this,
                [this, value] { gotoAddress(value); });
        }
        menu.addAction(tr("Follow address in Dump"), this, [this, address] { emit followRequested(1, address); });
        menu.addSeparator();
        QMenu* copy = menu.addMenu(tr("&Copy"));
        copy->addAction(tr("Line"), QKeySequence::Copy, this, [this] { copySelection(0); });
        copy->addAction(tr("Address"), this, [this] { copySelection(1); });
        copy->addAction(tr("Value"), this, [this] { copySelection(2); });
    }
    menu.addAction(tr("Go to &Stack Pointer"), this, [this] { gotoAddress(session()->stackPointer()); })
        ->setEnabled(session()->debugState() == 1);
    menu.addAction(tr("&Go to Expression"), QKeySequence(QStringLiteral("Ctrl+G")), this,
        [this] { emit gotoExpressionRequested(); });
    menu.exec(event->globalPos());
}

void StackView::gotoAddress(std::uint64_t address)
{
    m_top = address;
    m_loaded = true;
    reload();
}

void StackView::followStackPointer(std::uint64_t sp)
{
    const std::uint64_t size = std::uint64_t(session()->pointerSize());
    const std::uint64_t end = m_top + std::uint64_t(visibleRows()) * size;
    if (!m_loaded || sp < m_top || sp >= end)
        m_top = sp;
    m_loaded = true;
    reload();
}

void StackView::reload()
{
    if (!m_loaded)
        return;
    m_rows = session()->stackRows(m_top, visibleRows());
    viewport()->update();
}

void StackView::reset()
{
    m_loaded = false;
    m_rows = rust::Vec<StackRow>();
    viewport()->update();
}

void StackView::scrollLines(int lines)
{
    if (!m_loaded)
        return;
    m_top += std::uint64_t(std::int64_t(lines) * session()->pointerSize());
    reload();
}

void StackView::keyPressEvent(QKeyEvent* event)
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

void StackView::resizeEvent(QResizeEvent* event)
{
    BaseView::resizeEvent(event);
    reload();
}

void StackView::paintEvent(QPaintEvent*)
{
    QPainter p(viewport());
    p.setFont(font());
    p.fillRect(viewport()->rect(), theme::Background);
    if (!m_loaded)
        return;

    const int rh = rowHeight();
    const int cw = charWidth();
    const int addressWidth = columnWidth(0);
    const int valueX = columnX(1);
    const int valueWidth = columnWidth(1);
    const int commentX = columnX(2);
    const std::uint64_t sp = session()->stackPointer();
    const bool paused = session()->debugState() == 1;

    for (std::size_t i = 0; i < m_rows.size(); ++i) {
        const StackRow& row = m_rows[i];
        const int y = int(i) * rh;
        if (m_selected && row.address == m_selection)
            p.fillRect(QRect(0, y, viewport()->width(), rh), theme::Selection);
        QRect addressRect(0, y, addressWidth, rh);
        if (paused && row.address == sp) {
            p.fillRect(addressRect, theme::CipBackground);
            p.setPen(theme::CipText);
        } else {
            p.setPen(theme::AddressText);
        }
        p.drawText(addressRect.adjusted(cw / 2, 0, 0, 0), Qt::AlignVCenter | Qt::AlignLeft,
            session()->formatAddress(row.address));

        p.setPen(row.readable ? theme::Text : theme::Unreadable);
        const QString value = row.readable ? session()->formatAddress(row.value)
                                           : QString(session()->pointerSize() * 2, QLatin1Char('?'));
        p.drawText(QRect(valueX, y, valueWidth, rh), Qt::AlignVCenter | Qt::AlignLeft, value);

        p.setPen(theme::Text);
        p.drawText(QRect(commentX, y, viewport()->width() - commentX, rh), Qt::AlignVCenter | Qt::AlignLeft, qs(row.comment));
    }
}
