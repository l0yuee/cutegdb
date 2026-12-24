#include "registersview.h"

#include <QContextMenuEvent>
#include <QInputDialog>
#include <QMenu>
#include <QTimer>
#include <QtTest>

class RegisterTests : public QObject {
    Q_OBJECT

private slots:
    void arrowsOnEmptyPane()
    {
        DebugSession session;
        RegistersView view(&session);
        view.refresh();
        QTest::keyClick(&view, Qt::Key_Down);
        QTest::keyClick(&view, Qt::Key_Up);
        QTest::keyClick(&view, Qt::Key_Return);
        QVERIFY(session.writes.isEmpty());
    }

    void editorDuringRefresh_data()
    {
        QTest::addColumn<bool>("newPause");
        QTest::newRow("same pause, reordered rows") << false;
        QTest::newRow("same register in a different pause") << true;
    }

    void editorDuringRefresh()
    {
        QFETCH(bool, newPause);
        DebugSession session;
        session.rows = {{"RAX", "12"}};
        RegistersView view(&session);
        view.refresh();
        QTest::keyClick(&view, Qt::Key_Down);
        bool opened = false;
        QTimer::singleShot(0, &view, [&] {
            auto* dialog = qobject_cast<QInputDialog*>(QApplication::activeModalWidget());
            QVERIFY(dialog);
            opened = true;
            session.rows = {{"RBX", "34"}, {"RAX", "12"}};
            if (newPause)
                emit session.paused(0x4000);
            view.refresh();
            dialog->setTextValue("56");
            dialog->accept();
        });
        QTest::keyClick(&view, Qt::Key_Return);
        QVERIFY(opened);
        QCOMPARE(session.writes, newPause ? QStringList() : QStringList{"rax=56"});
    }

    void menuDuringRefresh_data()
    {
        QTest::addColumn<bool>("terminated");
        QTest::newRow("reordered flags") << false;
        QTest::newRow("ended while menu was open") << true;
    }

    void menuDuringRefresh()
    {
        QFETCH(bool, terminated);
        DebugSession session;
        session.rows = {{"ZF", "0", {}, false, 2}};
        RegistersView view(&session);
        view.refresh();
        view.resize(300, 100);
        view.show();
        view.grab(); // Populate the widget's actual hit rectangles.
        bool triggered = false;
        QTimer::singleShot(0, &view, [&] {
            auto* menu = view.findChild<QMenu*>();
            QVERIFY(menu);
            menu->close();
            if (terminated) {
                session.rows.clear();
                session.state = 0;
                emit session.stateChanged(0);
            } else {
                session.rows.insert(session.rows.begin(), RegisterRow{"CF", "1", {}, false, 2});
            }
            view.refresh();
            for (auto* action : menu->actions()) {
                if (action->text() == "&Toggle") {
                    triggered = true;
                    action->trigger();
                    break;
                }
            }
        });
        const QPoint point(10, 8);
        QContextMenuEvent event(QContextMenuEvent::Mouse, point, view.mapToGlobal(point));
        QApplication::sendEvent(&view, &event);
        QVERIFY(triggered);
        QCOMPARE(session.writes, terminated ? QStringList() : QStringList{"ZF"});
    }
};

QTEST_MAIN(RegisterTests)
#include "registers.moc"
