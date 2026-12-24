#pragma once

#include "cutegdb/src/session.cxxqt.h"

#include <QHash>
#include <QList>
#include <QRect>
#include <cstdint>
#include <optional>
#include <QWidget>

class RegistersView : public QWidget {
    Q_OBJECT

public:
    explicit RegistersView(DebugSession* session, QWidget* parent = nullptr);
    void refresh();

signals:
    // CpuWidget::View and an address: Follow in Disassembler, Dump or Stack.
    void followRequested(int view, std::uint64_t address);

protected:
    void paintEvent(QPaintEvent* event) override;
    void mousePressEvent(QMouseEvent* event) override;
    void mouseDoubleClickEvent(QMouseEvent* event) override;
    void contextMenuEvent(QContextMenuEvent* event) override;
    void keyPressEvent(QKeyEvent* event) override;

private:
    int rowAt(const QPoint& point) const;
    int rowForName(const QString& name) const;
    void modify(int row);
    void copy(int row, bool wholeLine);
    // A repaint can replace the rows without changing which pause is being edited.
    std::uint64_t m_pause = 0;
    // The selected register's name (they move when a group changes), and where each row was drawn.
    QString m_selectedName;
    QList<QRect> m_rects;

    DebugSession* m_session;
    rust::Vec<RegisterRow> m_rows;
    // Per group: the longest name, so a value never runs into its name (FS_BASE, YMM15).
    QHash<int, int> m_nameChars;
};
