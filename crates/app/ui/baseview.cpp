#include "baseview.h"
#include "theme.h"

#include <QAction>
#include <QScrollBar>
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

void BaseView::addViewAction(const QKeySequence& key, std::function<void()> handler)
{
    auto* action = new QAction(this);
    action->setShortcut(key);
    action->setShortcutContext(Qt::WidgetWithChildrenShortcut);
    connect(action, &QAction::triggered, this, std::move(handler));
    addAction(action);
}
