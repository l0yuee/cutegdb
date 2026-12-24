#include "disassemblyview.h"
#include "dumpview.h"
#include "launch.h"
#include "shortcuts.h"
#include "views.h"

#include <QActionGroup>
#include <QClipboard>
#include <QContextMenuEvent>
#include <QFileDialog>
#include <QLabel>
#include <QMenu>
#include <QMessageBox>
#include <QPushButton>
#include <QTemporaryDir>
#include <QtTest>

class TestDisassembly : public DisassemblyView {
public:
    using DisassemblyView::DisassemblyView;
    using BaseView::visibleRows;

    QPoint row(int i) const { return {columnX(1) + charWidth(), i * rowHeight() + rowHeight() / 2}; }

    void checkCopy(std::uint64_t first, std::uint64_t last)
    {
        QStringList lines;
        QVERIFY(first <= last);
        for (auto at = first;; at += 2) {
            lines << QString::number(at, 16) + " | " + QString("66 90").leftJustified(20) + " | nop";
            if (last - at < 2)
                break;
        }
        QApplication::clipboard()->clear();
        QTest::keyClick(this, Qt::Key_C, Qt::ControlModifier);
        QCOMPARE(QApplication::clipboard()->text(), lines.join('\n'));
    }
};

class TestDump : public DumpView {
public:
    using DumpView::DumpView;

    QPoint value(int column, int width) const
    {
        return {columnX(1) + (column * width + 1) * charWidth(), rowHeight() / 2};
    }
    QPoint ascii(int byte) const { return {columnX(2) + byte * charWidth() + 1, rowHeight() / 2}; }
    using DumpView::scrollLines;

    void chooseMode(int mode)
    {
        // Use the display submenu in the real widget, including the column resize.
        bool selected = false;
        QTimer::singleShot(0, this, [&] {
            auto* menu = findChild<QMenu*>();
            QVERIFY(menu);
            menu->close();
            auto* modes = menu->findChild<QActionGroup*>();
            QVERIFY(modes);
            QCOMPARE(modes->actions().size(), 6);
            modes->actions().at(mode)->trigger();
            selected = true;
        });
        const QPoint point(1, 1);
        QContextMenuEvent event(QContextMenuEvent::Mouse, point, viewport()->mapToGlobal(point));
        QApplication::sendEvent(viewport(), &event);
        QVERIFY(selected);
    }
};

class WidgetTests : public QObject {
    Q_OBJECT

    QTemporaryDir files;

    // After a modal window or popup closes, the offscreen plugin delivers the
    // focus change later. Wait for it before dispatching the next real shortcut.
    static void focus(QWidget& view)
    {
        QApplication::processEvents();
        view.activateWindow();
        view.setFocus();
        QTRY_VERIFY(view.isActiveWindow() && view.hasFocus());
    }

    static void answer(ScriptView& view, QMessageBox::StandardButton button, const std::function<void()>& action)
    {
        bool asked = false;
        QTimer timer;
        connect(&timer, &QTimer::timeout, &view, [&] {
            auto* box = qobject_cast<QMessageBox*>(QApplication::activeModalWidget());
            if (!box)
                return; // A file dialog can precede the confirmation.
            timer.stop();
            asked = true;
            QVERIFY(box->button(button));
            box->button(button)->click();
        });
        timer.start(1);
        action();
        QVERIFY(asked);
        focus(view);
    }

    static void openScript(ScriptView& view, const QString& path)
    {
        bool opened = false;
        QTimer timer;
        timer.setSingleShot(true);
        connect(&timer, &QTimer::timeout, &view, [&] {
            auto* dialog = qobject_cast<QFileDialog*>(QApplication::activeModalWidget());
            QVERIFY(dialog);
            opened = true;
            dialog->selectFile(path);
            static_cast<QDialog*>(dialog)->accept();
        });
        timer.start(0);
        QTest::keyClick(&view, Qt::Key_O, Qt::ControlModifier);
        QVERIFY(opened);
        focus(view);
    }

private slots:
    void initTestCase()
    {
        QVERIFY(files.isValid());
        QCoreApplication::setOrganizationName("cutegdb-test");
        QSettings::setDefaultFormat(QSettings::IniFormat);
        QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, files.path());
    }

    void commandLine()
    {
        auto options = launch::parse({"cutegdb", "-platform", "offscreen", "--smoke-test", "x.png",
            "-style", "Fusion", "/bin/true", "-platform", "test", "--smoke-test", "keep", "--", ""});
        const std::vector<std::string> qt{"cutegdb", "-platform", "offscreen", "-style", "Fusion"};
        QVERIFY(options.qt == qt);
        QCOMPARE(options.screenshot, "x.png");
        QCOMPARE(options.program, "/bin/true");
        QCOMPARE(options.arguments, (QStringList{"-platform", "test", "--smoke-test", "keep", "--", ""}));
        options = launch::parse({"cutegdb", "-style=Fusion", "--", "-program", "-style", "raw"});
        QCOMPARE(options.program, "-program");
        QCOMPARE(options.arguments, (QStringList{"-style", "raw"}));
        options = launch::parse({"cutegdb", "-platform", "offscreen", "--"});
        QVERIFY(options.program.isEmpty());
        QVERIFY(options.arguments.isEmpty());
        options = launch::parse({"cutegdb", "-reverse", "--platform", "xcb", "-qwindowtitle", "Test",
            "-stylesheet", "dark.qss", "-widgetcount", "prog"});
        QCOMPARE(options.program, "prog");
        QCOMPARE(options.qt.size(), std::size_t(9));
        QVERIFY(options.arguments.isEmpty());
    }

    void symlinkArguments()
    {
        const QString real = files.filePath("program");
        const QString other = files.filePath("other");
        const QString link = files.filePath("alias");
        QVERIFY(QFile(real).open(QIODevice::WriteOnly));
        QVERIFY(QFile(other).open(QIODevice::WriteOnly));
        QVERIFY(QFile::link(real, link));
        QSettings settings(files.filePath("args.ini"), QSettings::IniFormat);
        int prompts = 0;
        bool accept = true;
        const auto read = [&](const QString& path) {
            return launch::savedArguments(settings, path, launch::resolvedProgram(path), [&](const QString&) {
                ++prompts;
                return accept;
            });
        };
        const QString key = launch::argumentsKey(launch::resolvedProgram(real));
        const QString legacy = launch::argumentsKey(link);
        settings.setValue(legacy, "old");
        QCOMPARE(read(link), "old");
        QCOMPARE(read(real), "old");
        QCOMPARE(prompts, 1);
        QVERIFY(!settings.contains(legacy));
        settings.setValue(legacy, "obsolete");
        settings.setValue(key, "new");
        QCOMPARE(read(link), "new");
        settings.setValue(key, QString());
        QVERIFY(read(link).isEmpty());
        QCOMPARE(prompts, 1);
        QVERIFY(QFile::remove(link));
        QVERIFY(QFile::link(other, link));
        accept = false;
        QVERIFY(read(link).isEmpty());
        QVERIFY(read(other).isEmpty());
        QCOMPARE(prompts, 2);
    }

    void scriptDraft()
    {
        QFile first(files.filePath("first.txt"));
        QFile second(files.filePath("second.txt"));
        QVERIFY(first.open(QIODevice::WriteOnly));
        QVERIFY(second.open(QIODevice::WriteOnly));
        first.write("log old");
        second.write("log other");
        first.close();
        second.close();
        DebugSession session;
        ScriptView view(&session);
        view.show();
        focus(view);
        auto* editor = view.findChild<NumberedEditor*>();
        QVERIFY(editor);
        openScript(view, first.fileName());
        QCOMPARE(editor->toPlainText(), "log old");
        QTest::keyClick(&view, Qt::Key_U, Qt::ControlModifier);
        QVERIFY(!editor->isReadOnly());
        editor->selectAll();
        editor->insertPlainText("log draft");
        QVERIFY(editor->document()->isModified());
        const int before = session.unloads;
        const auto openSecond = [&] { openScript(view, second.fileName()); };
        const auto reload = [&] { QTest::keyClick(&view, Qt::Key_R, Qt::ControlModifier); };
        answer(view, QMessageBox::Cancel, openSecond);
        QCOMPARE(editor->toPlainText(), "log draft");
        answer(view, QMessageBox::Cancel, reload);
        answer(view, QMessageBox::Cancel, [&] { QVERIFY(!view.confirmSave()); });
        QCOMPARE(editor->toPlainText(), "log draft");
        QVERIFY(editor->document()->isModified());
        QCOMPARE(session.unloads, before);
        answer(view, QMessageBox::Save, openSecond);
        QCOMPARE(editor->toPlainText(), "log other");
        QVERIFY(first.open(QIODevice::ReadOnly));
        QCOMPARE(first.readAll(), QByteArray("log draft")); // Still saved to the first path.
        QTest::keyClick(&view, Qt::Key_U, Qt::ControlModifier);
        QVERIFY(!editor->isReadOnly());
        editor->insertPlainText("temporary");
        answer(view, QMessageBox::Discard, reload);
        QCOMPARE(editor->toPlainText(), "log other");
        QVERIFY(view.confirmSave());
    }

    void failedDraftSaveKeepsEditor()
    {
        DebugSession session;
        ScriptView view(&session);
        view.show();
        focus(view);
        auto* editor = view.findChild<NumberedEditor*>();
        QVERIFY(editor);
        editor->insertPlainText("log unsaved");
        bool cancelled = false;
        QTimer timer;
        connect(&timer, &QTimer::timeout, &view, [&] {
            if (auto* dialog = qobject_cast<QFileDialog*>(QApplication::activeModalWidget())) {
                timer.stop();
                cancelled = true;
                dialog->reject();
            }
        });
        timer.start(1);
        answer(view, QMessageBox::Save, [&] { QVERIFY(!view.confirmSave()); });
        QVERIFY(cancelled);
        QVERIFY(editor->document()->isModified());
        QCOMPARE(editor->toPlainText(), "log unsaved");

        QTemporaryDir folder;
        QVERIFY(folder.isValid());
        const QString path = folder.filePath("draft.txt");
        QVERIFY(QFile(path).open(QIODevice::WriteOnly));
        answer(view, QMessageBox::Discard, [&] { openScript(view, path); });
        QTest::keyClick(&view, Qt::Key_U, Qt::ControlModifier);
        editor->insertPlainText("log keep");
        QVERIFY(folder.remove()); // A missing parent makes saving fail even as root.
        const int before = session.unloads;
        answer(view, QMessageBox::Save, [&] { QTest::keyClick(&view, Qt::Key_R, Qt::ControlModifier); });
        QCOMPARE(session.unloads, before);
        QVERIFY(editor->document()->isModified());
        QCOMPARE(editor->toPlainText(), "log keep");
    }

    void failedReloadAfterDraft()
    {
        QFile file(files.filePath("reload.txt"));
        QVERIFY(file.open(QIODevice::WriteOnly));
        file.write("log old");
        file.close();
        DebugSession session;
        ScriptView view(&session);
        view.show();
        focus(view);
        auto* editor = view.findChild<NumberedEditor*>();
        QVERIFY(editor);
        openScript(view, file.fileName());
        QTest::keyClick(&view, Qt::Key_U, Qt::ControlModifier);
        editor->selectAll();
        editor->insertPlainText("log draft");
        QTest::keyClick(&view, Qt::Key_L, Qt::ControlModifier);
        QVERIFY(editor->isReadOnly());
        QVERIFY(editor->document()->isModified());
        const auto reload = [&] { QTest::keyClick(&view, Qt::Key_R, Qt::ControlModifier); };
        answer(view, QMessageBox::Cancel, reload);
        QCOMPARE(editor->toPlainText(), "log draft");
        QTest::keyClick(&view, Qt::Key_Space);
        QCOMPARE(session.runs, 1);
        QVERIFY(file.open(QIODevice::WriteOnly | QIODevice::Truncate));
        file.write("jmp missing");
        file.close();
        session.loadError = "line 1: missing label";
        answer(view, QMessageBox::Discard, reload);
        QVERIFY(!editor->isReadOnly());
        QCOMPARE(editor->toPlainText(), "jmp missing");
        QTest::keyClick(&view, Qt::Key_Space);
        QTest::keyClick(&view, Qt::Key_Tab);
        QCOMPARE(session.runs, 1);
    }

    void completedReferencesSurviveStepsOnly()
    {
        DebugSession session;
        ReferencesView view(&session);
        auto* table = view.findChild<TableView*>();
        auto* title = view.findChild<QLabel*>();
        QVERIFY(table && title);
        session.results = {{0x4010, "nop", "old result"}};
        emit session.referencesChanged("Search");
        QCOMPARE(table->rowCount(), 1);
        emit session.stateChanged(2);
        emit session.stateChanged(1);
        QCOMPARE(table->rowCount(), 1);
        QCOMPARE(title->text(), "Search");
        emit session.stateChanged(0);
        QCOMPARE(table->rowCount(), 0);
        QCOMPARE(title->text(), "No search results");
    }

    void traceExportLeavesSymbolsShortcutAvailable()
    {
        DebugSession session;
        TraceView view(&session);
        auto* button = view.findChild<QPushButton*>();
        auto* table = view.findChild<TableView*>();
        QVERIFY(button && table);
        // Keep shortcut dispatch intact, but never open a modal dialog on failure.
        disconnect(button, &QPushButton::clicked, &view, nullptr);
        QSignalSpy exported(button, &QPushButton::clicked);
        QAction symbols(&view);
        symbols.setShortcutContext(Qt::ApplicationShortcut);
        symbols.setShortcuts(shortcutsFor("ViewSymbolInfo"));
        view.addAction(&symbols);
        QSignalSpy opened(&symbols, &QAction::triggered);
        view.show();
        view.activateWindow();
        table->setFocus();
        QTRY_VERIFY(view.isActiveWindow() && button->isVisible());
        QTest::keyClick(table, Qt::Key_E, Qt::AltModifier);
        QCOMPARE(opened.count(), 1);
        QCOMPARE(exported.count(), 0);
        QVERIFY(button->shortcut().isEmpty());
    }

    void disassemblyKeyboardRange()
    {
        DebugSession session;
        TestDisassembly view(&session);
        view.resize(840, 180);
        view.show();
        focus(view);
        const int steps = view.visibleRows() + 1;
        view.gotoAddress(0x2000, false);
        for (int i = 0; i < steps; ++i)
            QTest::keyClick(&view, Qt::Key_Down, Qt::ShiftModifier);
        view.checkCopy(0x2000, 0x2000 + 2 * steps);
        for (int i = 0; i < steps + 2; ++i)
            QTest::keyClick(&view, Qt::Key_Up, Qt::ShiftModifier);
        view.checkCopy(0x1ffc, 0x2000);
        QTest::keyClick(&view, Qt::Key_Up);
        view.checkCopy(0x1ffa, 0x1ffa);
        view.gotoAddress(UINT64_MAX - 3, false);
        QTest::keyClick(&view, Qt::Key_Down, Qt::ShiftModifier);
        view.checkCopy(UINT64_MAX - 3, UINT64_MAX - 1);
        view.gotoAddress(UINT64_MAX, false);
        view.checkCopy(UINT64_MAX, UINT64_MAX);
    }

    void disassemblyDeferredRange()
    {
        DebugSession session;
        TestDisassembly view(&session);
        view.resize(840, 220);
        view.show();
        focus(view);
        QVERIFY(view.visibleRows() >= 3);
        view.gotoAddress(0x2000, false);
        QTest::mouseClick(view.viewport(), Qt::LeftButton, {}, view.row(2));
        QTest::mouseClick(view.viewport(), Qt::LeftButton, Qt::ShiftModifier, view.row(0));
        session.previousReady = false;
        QTest::keyClick(&view, Qt::Key_Up, Qt::ShiftModifier);
        QTest::keyClick(&view, Qt::Key_Up, Qt::ShiftModifier);
        view.checkCopy(0x2000, 0x2004);
        session.previousReady = true;
        view.reload();
        view.checkCopy(0x1ffc, 0x2004);

        // A new selection wins over a late response to the previous Shift+Up.
        session.previousReady = false;
        QTest::keyClick(&view, Qt::Key_Up, Qt::ShiftModifier);
        QTest::keyClick(&view, Qt::Key_Down);
        session.previousReady = true;
        view.reload();
        view.checkCopy(0x1ffe, 0x1ffe);

        // End also waits for memory but must replace the selection.
        session.previousReady = false;
        QTest::keyClick(&view, Qt::Key_End);
        session.previousReady = true;
        view.reload();
        view.checkCopy(0x10ffe, 0x10ffe);
    }

    void disassemblyContextCopy()
    {
        DebugSession session;
        session.branchAt2002 = true;
        TestDisassembly view(&session);
        view.resize(840, 220);
        view.show();
        focus(view);
        QVERIFY(view.visibleRows() >= 4);
        view.gotoAddress(0x2000, false);
        QTest::mouseClick(view.viewport(), Qt::LeftButton, Qt::ShiftModifier, view.row(2));
        const auto choose = [&](int row, const QString& text, QContextMenuEvent::Reason reason = QContextMenuEvent::Mouse) {
            const auto pos = view.row(row);
            // Arm the handler before the button press. Some platforms can
            // deliver a context event during the click and enter QMenu::exec.
            QTimer timer;
            connect(&timer, &QTimer::timeout, &view, [&] {
                auto* menu = view.findChild<QMenu*>();
                if (!menu)
                    return;
                timer.stop();
                menu->close();
                for (auto* action : menu->findChildren<QAction*>()) {
                    if (action->text() == text) {
                        action->trigger();
                        return;
                    }
                }
                QFAIL(qPrintable("Missing context action " + text));
            });
            timer.start(1);
            if (reason == QContextMenuEvent::Mouse)
                QTest::mouseClick(view.viewport(), Qt::RightButton, {}, pos);
            if (timer.isActive()) {
                QContextMenuEvent event(reason, pos, view.viewport()->mapToGlobal(pos));
                QApplication::sendEvent(view.viewport(), &event);
            }
            QVERIFY(!timer.isActive());
            focus(view);
        };
        std::uint64_t edited = 0;
        int size = 0;
        QString instruction;
        connect(&view, &DisassemblyView::binaryEditRequested, &view, [&](std::uint64_t at, int count) {
            edited = at;
            size = count;
        });
        connect(&view, &DisassemblyView::assembleRequested, &view, [&](std::uint64_t at, const QString& text, int count) {
            edited = at;
            instruction = text;
            size = count;
        });
        connect(&view, &DisassemblyView::followInDumpRequested, &view, [&](std::uint64_t at) { edited = at; });

        // Both endpoints are two-byte nops. The clicked row is a five-byte jump.
        choose(1, "Toggle");
        QCOMPARE(session.toggled, std::uint64_t(0x2002));
        choose(1, "&Edit binary");
        QCOMPARE(edited, std::uint64_t(0x2002));
        QCOMPARE(size, 5);
        choose(1, "Destination 3000");
        QCOMPARE(edited, std::uint64_t(0x3000));
        size = 0;
        choose(1, "&Assemble");
        QCOMPARE(edited, std::uint64_t(0x2002));
        QCOMPARE(instruction, "jmp 0x3000");
        QCOMPARE(size, 5);
        choose(0, "&Edit binary", QContextMenuEvent::Keyboard);
        QCOMPARE(edited, std::uint64_t(0x2007));
        QCOMPARE(size, 2);
        QApplication::clipboard()->clear();
        choose(1, "Address");
        QCOMPARE(QApplication::clipboard()->text(), "2000\n2002\n2007");
        QCOMPARE(view.selectedAddress(), std::uint64_t(0x2007));
        choose(3, "Address");
        QCOMPARE(QApplication::clipboard()->text(), "2009");
    }

    void dumpSelections_data()
    {
        QTest::addColumn<int>("mode");
        QTest::addColumn<int>("unit");
        QTest::addColumn<int>("chars");
        QTest::newRow("byte") << 0 << 1 << 3;
        QTest::newRow("word") << 1 << 2 << 5;
        QTest::newRow("dword") << 2 << 4 << 9;
        QTest::newRow("qword") << 3 << 8 << 17;
        QTest::newRow("float") << 4 << 4 << 16;
        QTest::newRow("double") << 5 << 8 << 25;
    }

    void dumpSelections()
    {
        QFETCH(int, mode);
        QFETCH(int, unit);
        QFETCH(int, chars);
        DebugSession session;
        TestDump view(&session);
        view.resize(1200, 240);
        view.show();
        view.activateWindow();
        QTRY_VERIFY(view.isActiveWindow());
        view.gotoAddress(0x1000);
        view.chooseMode(mode);
        focus(view);
        std::uint64_t edited = 0;
        int size = 0;
        connect(&view, &DumpView::binaryEditRequested, this, [&](std::uint64_t at, int count) {
            edited = at;
            size = count;
        });
        const auto check = [&](std::uint64_t at, int count) {
            edited = 0;
            size = 0;
            QTest::keyClick(&view, Qt::Key_E, Qt::ControlModifier);
            QCOMPARE(edited, at);
            QCOMPARE(size, count);
            QStringList expected;
            for (int i = 0; i < count; ++i)
                expected << QString("%1").arg((at + i) & 255, 2, 16, QLatin1Char('0')).toUpper();
            QApplication::clipboard()->clear();
            QTest::keyClick(&view, Qt::Key_C, Qt::ControlModifier);
            QCOMPARE(QApplication::clipboard()->text(), expected.join(' '));
        };
        QWidget* vp = view.viewport();
        for (bool reverse : {false, true}) {
            const QPoint from = view.value(reverse ? 1 : 0, chars);
            const QPoint to = view.value(reverse ? 0 : 1, chars);
            QTest::mouseClick(vp, Qt::LeftButton, {}, from);
            QTest::mouseClick(vp, Qt::LeftButton, Qt::ShiftModifier, to);
            check(0x1000, 2 * unit);
            QTest::mousePress(vp, Qt::LeftButton, {}, from);
            QMouseEvent move(QEvent::MouseMove, to, vp->mapToGlobal(to), Qt::NoButton, Qt::LeftButton, {});
            QApplication::sendEvent(vp, &move);
            QTest::mouseRelease(vp, Qt::LeftButton, {}, to);
            check(0x1000, 2 * unit);
        }
        QTest::mouseClick(vp, Qt::LeftButton, {}, view.ascii(9));
        QTest::mouseClick(vp, Qt::LeftButton, Qt::ShiftModifier, view.ascii(7));
        check(0x1007, 3);
        view.gotoAddress(UINT64_MAX - 15);
        QTest::mouseClick(vp, Qt::LeftButton, {}, view.value(16 / unit - 1, chars));
        check(UINT64_MAX - unit + 1, unit);
        view.gotoAddress(UINT64_MAX - (unit - 1));
        QTest::mouseClick(vp, Qt::LeftButton, {}, view.value(1, chars));
        size = 0;
        QTest::keyClick(&view, Qt::Key_E, Qt::ControlModifier);
        QCOMPARE(size, 0);
    }

    void dumpJumpClearsEditTarget()
    {
        DebugSession session;
        TestDump view(&session);
        view.resize(1200, 240);
        view.show();
        view.activateWindow();
        QTRY_VERIFY(view.isActiveWindow());
        view.gotoAddress(0x1000);
        connect(&view, &BaseView::gotoExpressionRequested, &view, [&] { view.gotoAddress(0x9000); });
        int edits = 0;
        connect(&view, &DumpView::binaryEditRequested, this, [&] { ++edits; });
        for (auto key : {Qt::Key_G, Qt::Key_Home, Qt::Key_End, Qt::Key_unknown}) {
            QTest::mouseClick(view.viewport(), Qt::LeftButton, {}, view.value(0, 3));
            QTest::keyClick(&view, Qt::Key_E, Qt::ControlModifier);
            QCOMPARE(edits, 1);
            edits = 0;
            if (key == Qt::Key_unknown)
                view.gotoAddress(0x8000); // Follow in Dump.
            else
                QTest::keyClick(&view, key, key == Qt::Key_G ? Qt::ControlModifier : Qt::NoModifier);
            QTest::keyClick(&view, Qt::Key_E, Qt::ControlModifier);
            QCOMPARE(edits, 0);
        }
        // A Shift-click across >INT_MAX bytes must not issue a truncated edit.
        QTest::mouseClick(view.viewport(), Qt::LeftButton, {}, view.value(0, 3));
        view.scrollLines(1 << 27);
        QTest::mouseClick(view.viewport(), Qt::LeftButton, Qt::ShiftModifier, view.value(0, 3));
        QTest::keyClick(&view, Qt::Key_E, Qt::ControlModifier);
        QCOMPARE(edits, 0);
    }
};

QTEST_MAIN(WidgetTests)
#include "widgets.moc"
