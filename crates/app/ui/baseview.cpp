#include "baseview.h"
#include "theme.h"
#include "cutegdb/src/session.cxxqt.h"

#include <QAction>
#include <QHeaderView>
#include <QResizeEvent>
#include <QScrollBar>
#include <QSettings>
#include <QSignalBlocker>
#include <QStandardItemModel>
#include <QWheelEvent>

BaseView::BaseView(DebugSession* session, QWidget* parent)
    : QAbstractScrollArea(parent)
    , m_session(session)
{
    setFont(theme::monospaceFont());
    setFocusPolicy(Qt::StrongFocus);
    setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);

    QScrollBar* bar = verticalScrollBar();
    bar->setRange(0, 100);
    bar->setPageStep(10);
    bar->setValue(50);
    // The views are windows on a 64-bit address space, so the thumb stays in the middle: dragging
    // it scrolls by how far it moved (a tenth of the track is a page) and it springs back.
    connect(bar, &QAbstractSlider::sliderMoved, this, [this](int position) {
        const int moved = position - m_sliderAt;
        m_sliderAt = position;
        if (moved != 0)
            scrollLines(moved * visibleRows() / 10);
    });
    connect(bar, &QAbstractSlider::sliderPressed, this, [this, bar] { m_sliderAt = bar->sliderPosition(); });
    connect(bar, &QAbstractSlider::sliderReleased, this, [this, bar] {
        m_sliderAt = 50;
        bar->setSliderPosition(50);
    });
    connect(bar, &QAbstractSlider::actionTriggered, this, [this, bar](int action) {
        switch (action) {
        case QAbstractSlider::SliderSingleStepAdd:
            scrollLines(1);
            break;
        case QAbstractSlider::SliderSingleStepSub:
            scrollLines(-1);
            break;
        case QAbstractSlider::SliderPageStepAdd:
            scrollLines(visibleRows());
            break;
        case QAbstractSlider::SliderPageStepSub:
            scrollLines(-visibleRows());
            break;
        case QAbstractSlider::SliderMove:
            // Handled by sliderMoved; the thumb follows the mouse until it is released.
            return;
        default:
            break;
        }
        bar->setSliderPosition(50);
    });

    addViewAction(QKeySequence(QStringLiteral("Ctrl+G")), [this] { emit gotoExpressionRequested(); });
}

int BaseView::rowHeight() const
{
    return fontMetrics().height() + 2;
}

int BaseView::charWidth() const
{
    return fontMetrics().horizontalAdvance(QLatin1Char('0'));
}

int BaseView::visibleRows() const
{
    return qMax(1, viewport()->height() / rowHeight());
}

void BaseView::wheelEvent(QWheelEvent* event)
{
    // Touchpads and high-resolution wheels send many small deltas; three rows per 120 units.
    constexpr int unitsPerRow = 120 / 3;
    const int delta = event->angleDelta().y();
    if ((delta > 0) != (m_wheelDelta > 0))
        m_wheelDelta = 0;
    m_wheelDelta += delta;
    const int rows = m_wheelDelta / unitsPerRow;
    m_wheelDelta %= unitsPerRow;
    if (rows != 0)
        scrollLines(-rows);
    event->accept();
}

void BaseView::resizeEvent(QResizeEvent* event)
{
    QAbstractScrollArea::resizeEvent(event);
    placeHeader();
}

void BaseView::setColumns(const QString& key, const QStringList& titles, const QList<int>& widths)
{
    auto* model = new QStandardItemModel(0, int(titles.size()), this);
    model->setHorizontalHeaderLabels(titles);
    m_header = new QHeaderView(Qt::Horizontal, this);
    m_header->setModel(model);
    m_header->setFocusPolicy(Qt::NoFocus);
    m_header->setSectionsClickable(false);
    m_header->setHighlightSections(false);
    m_header->setSectionResizeMode(QHeaderView::Interactive);
    m_header->setStretchLastSection(true);
    m_header->setDefaultAlignment(Qt::AlignLeft | Qt::AlignVCenter);
    m_header->setMinimumSectionSize(charWidth());
    // Kept in characters, so that they still fit after the font or the screen scale changes.
    m_columnsKey = QStringLiteral("columns/") + key;
    const QVariantList saved = QSettings().value(m_columnsKey).toList();
    for (int i = 0; i < widths.size(); ++i) {
        const int chars = saved.size() == widths.size() ? qMax(1, saved[i].toInt()) : widths[i];
        m_header->resizeSection(i, chars * charWidth());
    }
    connect(m_header, &QHeaderView::sectionResized, this, [this](int column) {
        viewport()->update();
        if (column + 1 >= m_header->count())
            return;
        QVariantList chars;
        for (int i = 0; i + 1 < m_header->count(); ++i)
            chars << qMax(1, qRound(double(m_header->sectionSize(i)) / charWidth()));
        QSettings().setValue(m_columnsKey, chars);
    });
    setViewportMargins(0, m_header->sizeHint().height(), 0, 0);
    placeHeader();
}

void BaseView::placeHeader()
{
    if (!m_header)
        return;
    const QRect area = viewport()->geometry();
    const int height = m_header->sizeHint().height();
    m_header->setGeometry(area.x(), area.y() - height, area.width(), height);
}

int BaseView::columnX(int column) const
{
    return m_header ? m_header->sectionPosition(column) : 0;
}

int BaseView::columnWidth(int column) const
{
    return m_header ? m_header->sectionSize(column) : 0;
}

void BaseView::addViewAction(const QKeySequence& key, std::function<void()> handler)
{
    auto* action = new QAction(this);
    action->setShortcut(key);
    action->setShortcutContext(Qt::WidgetWithChildrenShortcut);
    connect(action, &QAction::triggered, this, std::move(handler));
    addAction(action);
}

std::pair<std::uint64_t, std::uint64_t> BaseView::regionAround(std::uint64_t address) const
{
    for (const MapRow& row : m_session->memoryMapRows()) {
        if (address >= row.start && address - row.start < row.size)
            return {row.start, row.start + row.size};
    }
    return {0, 0};
}

void BaseView::setColumnTitle(int column, const QString& title)
{
    if (m_header)
        m_header->model()->setHeaderData(column, Qt::Horizontal, title);
}

void BaseView::setColumnChars(int column, int chars)
{
    if (!m_header)
        return;
    // A width the view needs for what it shows, not one the user chose: not saved.
    const QSignalBlocker quiet(m_header);
    m_header->resizeSection(column, chars * charWidth());
    viewport()->update();
}
