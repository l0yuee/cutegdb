#include "registersview.h"
#include "theme.h"

#include <QApplication>
#include <QClipboard>
#include <QContextMenuEvent>
#include <QInputDialog>
#include <QKeyEvent>
#include <QMouseEvent>
#include <QMenu>
#include <QPainter>

namespace {

// How each register group is laid out: entries per line and the width of one entry (0: one per
// line). Names get the width of the group's longest name and one space.
struct GroupLayout {
    int perLine;
    int cellChars;
};

GroupLayout layoutFor(int group)
{
    switch (group) {
    case 2: // flag bits
        return {3, 6};
    case 3: // segments
        return {2, 10};
    default:
        return {1, 0};
    }
}

} // namespace

RegistersView::RegistersView(DebugSession* session, QWidget* parent)
    : QWidget(parent)
    , m_session(session)
{
    setFont(theme::monospaceFont());
    setAutoFillBackground(false);
    setFocusPolicy(Qt::StrongFocus);
}

namespace {

// Rows that hold one number that can be set: general purpose, the flags register, flags, segments.
bool isEditable(const RegisterRow& row)
{
    return row.group <= 3;
}

bool isFlag(const RegisterRow& row)
{
    return row.group == 2;
}

// The register as x64dbg's expressions know it: rax, and _zf for a flag.
QString expressionName(const RegisterRow& row)
{
    const QString name = qs(row.name).toLower();
    return isFlag(row) ? QStringLiteral("_") + name : name;
}

std::optional<std::uint64_t> numericValue(const RegisterRow& row)
{
    bool ok = false;
    const std::uint64_t value = qs(row.value).toULongLong(&ok, 16);
    return ok ? std::optional(value) : std::nullopt;
}

} // namespace

int RegistersView::rowAt(const QPoint& point) const
{
    for (int i = 0; i < m_rects.size(); ++i) {
        if (m_rects[i].contains(point))
            return i;
    }
    return -1;
}

void RegistersView::mousePressEvent(QMouseEvent* event)
{
    const int row = rowAt(event->pos());
    if (row >= 0) {
        m_selectedName = qs(m_rows[std::size_t(row)].name);
        update();
    }
    QWidget::mousePressEvent(event);
}

void RegistersView::mouseDoubleClickEvent(QMouseEvent* event)
{
    const int row = rowAt(event->pos());
    if (row >= 0)
        modify(row);
}

void RegistersView::modify(int row)
{
    const RegisterRow& r = m_rows[std::size_t(row)];
    if (m_session->debugState() != 1 || !isEditable(r))
        return;
    const QString name = qs(r.name);
    // A flag has two values: double-click flips it, as in x64dbg.
    if (isFlag(r)) {
        m_session->toggleFlag(name);
        return;
    }
    bool ok = false;
    const QString text = QInputDialog::getText(this, tr("Modify %1").arg(name),
        tr("New value (an expression; numbers are hex, as in x64dbg):"), QLineEdit::Normal, qs(r.value), &ok);
    if (ok && !text.trimmed().isEmpty())
        m_session->setRegister(expressionName(r), text.trimmed());
}

void RegistersView::copy(int row, bool wholeLine)
{
    if (row < 0) {
        QStringList lines;
        for (const RegisterRow& r : m_rows)
            lines << QStringLiteral("%1 %2").arg(qs(r.name), qs(r.value));
        QApplication::clipboard()->setText(lines.join(QLatin1Char('\n')));
        return;
    }
    const RegisterRow& r = m_rows[std::size_t(row)];
    QString text = wholeLine ? QStringLiteral("%1 %2").arg(qs(r.name), qs(r.value)) : qs(r.value);
    if (wholeLine && !r.comment.empty())
        text += QStringLiteral(" <%1>").arg(qs(r.comment));
    QApplication::clipboard()->setText(text);
}

void RegistersView::keyPressEvent(QKeyEvent* event)
{
    int row = -1;
    for (int i = 0; i < int(m_rows.size()); ++i) {
        if (qs(m_rows[std::size_t(i)].name) == m_selectedName)
            row = i;
    }
    if (event->matches(QKeySequence::Copy)) {
        copy(row, false);
        return;
    }
    if (row >= 0 && (event->key() == Qt::Key_Return || event->key() == Qt::Key_Enter)) {
        modify(row);
        return;
    }
    if (event->key() == Qt::Key_Up || event->key() == Qt::Key_Down) {
        const int next = qBound(0, row + (event->key() == Qt::Key_Up ? -1 : 1), int(m_rows.size()) - 1);
        if (next >= 0) {
            m_selectedName = qs(m_rows[std::size_t(next)].name);
            update();
        }
        return;
    }
    QWidget::keyPressEvent(event);
}

void RegistersView::contextMenuEvent(QContextMenuEvent* event)
{
    const int row = rowAt(event->pos());
    QMenu menu(this);
    const bool paused = m_session->debugState() == 1;
    if (row >= 0) {
        const RegisterRow& r = m_rows[std::size_t(row)];
        m_selectedName = qs(r.name);
        update();
        const QString name = expressionName(r);
        if (isFlag(r)) {
            menu.addAction(tr("&Toggle"), this, [this, row] { modify(row); })->setEnabled(paused);
        } else if (isEditable(r)) {
            menu.addAction(tr("&Modify value..."), this, [this, row] { modify(row); })->setEnabled(paused);
            menu.addAction(tr("&Increment"), this, [this, name] { m_session->setRegister(name, name + QStringLiteral("+1")); })
                ->setEnabled(paused);
            menu.addAction(tr("&Decrement"), this, [this, name] { m_session->setRegister(name, name + QStringLiteral("-1")); })
                ->setEnabled(paused);
            menu.addAction(tr("&Zero"), this, [this, name] { m_session->setRegister(name, QStringLiteral("0")); })
                ->setEnabled(paused);
        }
        const auto value = numericValue(r);
        if (value && r.group == 0) {
            menu.addSeparator();
            const std::uint64_t address = *value;
            menu.addAction(tr("Follow in Disassembler"), this, [this, address] { emit followRequested(0, address); });
            menu.addAction(tr("Follow in Dump"), this, [this, address] { emit followRequested(1, address); });
            menu.addAction(tr("Follow in Stack"), this, [this, address] { emit followRequested(2, address); });
        }
        menu.addSeparator();
        menu.addAction(tr("&Copy value"), this, [this, row] { copy(row, false); });
        menu.addAction(tr("Copy &line"), this, [this, row] { copy(row, true); });
    }
    menu.addAction(tr("Copy &all registers"), this, [this] { copy(-1, true); });
    menu.exec(event->globalPos());
}

void RegistersView::refresh()
{
    m_rows = m_session->registers();
    m_rects.clear();
    m_nameChars.clear();
    int widest = 0;
    for (const RegisterRow& row : m_rows) {
        int& chars = m_nameChars[row.group];
        chars = qMax(chars, int(qs(row.name).size()) + 1);
    }
    for (const RegisterRow& row : m_rows) {
        const GroupLayout layout = layoutFor(row.group);
        if (layout.cellChars > 0) {
            widest = qMax(widest, layout.perLine * layout.cellChars);
            continue;
        }
        int chars = m_nameChars.value(row.group) + int(qs(row.value).size());
        if (!row.comment.empty())
            chars += 4 + int(qs(row.comment).size());
        widest = qMax(widest, chars);
    }
    // Wider than the pane: the pane scrolls sideways instead of cutting the comments off.
    const int width = 12 + widest * QFontMetrics(font()).horizontalAdvance(QLatin1Char('0'));
    if (minimumWidth() != width)
        setMinimumWidth(width);
    update();
}

void RegistersView::paintEvent(QPaintEvent*)
{
    QPainter p(this);
    p.fillRect(rect(), theme::Background);
    p.setFont(font());
    const QFontMetrics metrics(font());
    const int rh = metrics.height() + 2;
    const int cw = metrics.horizontalAdvance(QLatin1Char('0'));

    int y = 4;
    int column = 0;
    int lastGroup = -1;
    m_rects.clear();
    for (const RegisterRow& row : m_rows) {
        const int group = row.group;
        if (group != lastGroup) {
            if (lastGroup != -1) {
                if (column != 0)
                    y += rh;
                y += rh / 2;
            }
            column = 0;
            lastGroup = group;
        }
        const GroupLayout layout = layoutFor(group);
        const int nameChars = m_nameChars.value(group, 4);
        const int x = 6 + column * layout.cellChars * cw;
        const QString value = qs(row.value);

        const int cellWidth = layout.cellChars > 0 ? layout.cellChars * cw : width() - x;
        m_rects << QRect(x, y, cellWidth, rh);
        if (!m_selectedName.isEmpty() && qs(row.name) == m_selectedName)
            p.fillRect(QRect(x - 2, y, cellWidth, rh), theme::Selection);
        p.setPen(theme::Text);
        p.drawText(x, y, nameChars * cw, rh, Qt::AlignVCenter | Qt::AlignLeft, qs(row.name));
        const int valueX = x + nameChars * cw;
        p.setPen(row.changed ? theme::ChangedText : theme::Text);
        p.drawText(valueX, y, width() - valueX, rh, Qt::AlignVCenter | Qt::AlignLeft, value);
        if (!row.comment.empty()) {
            const int commentX = valueX + (value.size() + 2) * cw;
            p.setPen(theme::Text);
            p.drawText(commentX, y, width() - commentX, rh, Qt::AlignVCenter | Qt::AlignLeft,
                QStringLiteral("<%1>").arg(qs(row.comment)));
        }
        if (++column == layout.perLine) {
            column = 0;
            y += rh;
        }
    }
    if (column != 0)
        y += rh;

    const int height = y + 4;
    if (minimumHeight() != height)
        setMinimumHeight(height);
}
