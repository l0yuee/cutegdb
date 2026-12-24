#pragma once

#include <QAbstractScrollArea>
#include <cstdint>
#include <functional>
#include <utility>

class DebugSession;
class QHeaderView;

// Scrolling list view over target memory. The scroll bar only reports direction: content is
// addressed by the view itself, as in x64dbg.
class BaseView : public QAbstractScrollArea {
    Q_OBJECT

public:
    explicit BaseView(DebugSession* session, QWidget* parent = nullptr);

signals:
    void gotoExpressionRequested();

protected:
    DebugSession* session() const { return m_session; }
    int rowHeight() const;
    int charWidth() const;
    int visibleRows() const;
    virtual void scrollLines(int lines) = 0;
    void wheelEvent(QWheelEvent* event) override;
    void resizeEvent(QResizeEvent* event) override;
    // Adds a header with resizable columns, as in x64dbg. `widths` are the default widths in
    // characters of all but the last column, which takes the rest; changed widths are kept under
    // `key`.
    void setColumns(const QString& key, const QStringList& titles, const QList<int>& widths);
    // A column's left edge and width in the viewport.
    int columnX(int column) const;
    void setColumnTitle(int column, const QString& title);
    void setColumnChars(int column, int chars);
    int columnWidth(int column) const;
    void addViewAction(const QKeySequence& key, std::function<void()> handler);
    // The memory mapping that contains `address`, as [start, end); {0, 0} outside every mapping.
    std::pair<std::uint64_t, std::uint64_t> regionAround(std::uint64_t address) const;

private:
    DebugSession* m_session;
    // Wheel movement not yet scrolled because it is less than a row.
    int m_wheelDelta = 0;
    int m_sliderAt = 50;
    QHeaderView* m_header = nullptr;
    QString m_columnsKey;

    void placeHeader();
};
