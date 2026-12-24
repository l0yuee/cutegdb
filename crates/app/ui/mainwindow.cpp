#include "mainwindow.h"
#include "cpuwidget.h"
#include "disassemblyview.h"
#include "launch.h"
#include "shortcuts.h"
#include "theme.h"
#include "views.h"

#include "cutegdb/src/session.cxxqt.h"

#include <QApplication>
#include <QCheckBox>
#include <QComboBox>
#include <QDialog>
#include <QCloseEvent>
#include <QDragEnterEvent>
#include <QDropEvent>
#include <QMimeData>
#include <QDialogButtonBox>
#include <QHBoxLayout>
#include <QPushButton>
#include <QSettings>
#include <QSpinBox>
#include <QVBoxLayout>
#include <QFileDialog>
#include <QFileInfo>
#include <QFontDatabase>
#include <QFontMetrics>
#include <QFormLayout>
#include <QKeyEvent>
#include <QCompleter>
#include <QStringListModel>
#include <QAbstractItemView>
#include <algorithm>
#include <QInputDialog>
#include <QLabel>
#include <QLineEdit>
#include <QMap>
#include <QMenu>
#include <QMessageBox>
#include <QMenuBar>
#include <QDesktopServices>
#include <QFile>
#include <QUrl>
#include <QPlainTextEdit>
#include <QScrollBar>
#include <QTextBlock>
#include <QTextCursor>
#include <QTextDocument>
#include <QRegularExpression>
#include <QStandardPaths>
#include <QStatusBar>
#include <QTabWidget>
#include <QTimer>
#include <QToolBar>
#include <cstdio>
#include <functional>
#include <memory>

namespace {

enum DebugState { Terminated = 0, Paused = 1, Running = 2 };

// Lets UI tests confirm that an action or dialog was confirmed.
void traceAction(const char* name)
{
    static const bool trace = qEnvironmentVariableIsSet("CUTEGDB_UI_LOG");
    if (trace) {
        std::printf("[action] %s\n", name);
        std::fflush(stdout);
    }
}

// Quotes an argument the way the session splits them again: 'it'\''s'.
QString quoteArgument(const QString& argument)
{
    static const QRegularExpression plain(QStringLiteral("^[A-Za-z0-9_./=:,+@%-]+$"));
    if (plain.match(argument).hasMatch())
        return argument;
    QString quoted = argument;
    quoted.replace(QLatin1Char('\''), QStringLiteral("'\\''"));
    return QLatin1Char('\'') + quoted + QLatin1Char('\'');
}

} // namespace

MainWindow::MainWindow(QWidget* parent)
    : QMainWindow(parent)
    , m_session(new DebugSession(this))
{
    setWindowTitle(QStringLiteral("cutegdb"));
    resize(1280, 800);
    setAcceptDrops(true);

    createTabs();
    createMenus();
    createCommandBar();
    createStatusBar();

    connect(m_session, &DebugSession::logMessage, this, &MainWindow::appendLog);
    connect(m_session, &DebugSession::programOutput, this, &MainWindow::appendOutput);
    connect(m_session, &DebugSession::stateChanged, this, &MainWindow::setDebugState);
    // From what was actually loaded and started, not from what was asked for.
    connect(m_session, &DebugSession::stateChanged, this, &MainWindow::updateTitle);
    connect(m_session, &DebugSession::symbolsChanged, this, &MainWindow::updateTitle);
    connect(m_session, &DebugSession::symbolsChanged, this, &MainWindow::updateActionStates);
    connect(m_session, &DebugSession::restartAvailabilityChanged, this, &MainWindow::updateActionStates);
    connect(m_session, &DebugSession::pauseAvailabilityChanged, this, &MainWindow::updateActionStates);
    connect(m_session, &DebugSession::paused, this, &MainWindow::updateTitle);
    connect(m_session, &DebugSession::gdbReady, this, [this](QString version) {
        m_gdbVersion = version;
        m_gdbReady = true;
    });
    connect(m_session, &DebugSession::gdbFailed, this, [this](const QString& message) {
        QString text = message;
        if (!m_pendingExecutable.isEmpty())
            text += QStringLiteral("\n\n") + tr("%1 was not opened.").arg(m_pendingExecutable);
        QMessageBox::critical(this, tr("GDB is missing"), text);
    });
    connect(m_session, &DebugSession::paused, this, [this](std::uint64_t) {
        // As in x64dbg a pause shows the CPU, except to someone stepping in the Source tab, and
        // except the pause that ends a trace, whose results are in the Trace tab.
        const bool traceEnded = m_traceEnded.isValid() && m_traceEnded.elapsed() < 2000;
        m_traceEnded.invalidate();
        if (traceEnded && m_tabs->currentWidget() == m_trace)
            return;
        if (m_tabs->currentWidget()->objectName() != QLatin1String("Source"))
            showTab(m_cpu);
    });
    connect(m_session, &DebugSession::gotoRequested, this, &MainWindow::onGotoRequested);
    connect(m_session, &DebugSession::clearLogRequested, this, [this] {
        m_pendingLog.clear();
        m_log->clear();
    });
    connect(m_cpu, &CpuWidget::gotoExpressionRequested, this, &MainWindow::askGotoExpression);

    QSettings settings;
    restoreGeometry(settings.value(QStringLiteral("window/geometry")).toByteArray());
    restoreState(settings.value(QStringLiteral("window/state")).toByteArray());
    m_cpu->restoreLayout(settings.value(QStringLiteral("cpu/layout")).toByteArray());

    setDebugState(Terminated);
    m_session->start();
}

MainWindow::~MainWindow()
{
    // The views keep a pointer to the session, a child created before them, which QObject would
    // delete first. The widgets go first, then the session.
    m_session->disconnect(this);
    const QList<QWidget*> widgets = findChildren<QWidget*>(Qt::FindDirectChildrenOnly);
    for (QWidget* widget : widgets) {
        m_session->disconnect(widget);
        delete widget;
    }
}

void MainWindow::createTabs()
{
    m_tabs = new QTabWidget;
    m_tabs->setMovable(true);
    m_tabs->setDocumentMode(true);

    m_cpu = new CpuWidget(m_session);
    m_cpu->setObjectName(QStringLiteral("CPU"));

    // Same order as x64dbg's main tab bar.
    m_tabs->addTab(m_cpu, tr("CPU"));
    m_tabs->addTab(createLogTab(), tr("Log"));
    m_tabs->addTab(createNotesTab(), tr("Notes"));
    const auto named = [](QWidget* widget, const char* name) {
        widget->setObjectName(QString::fromLatin1(name));
        return widget;
    };
    auto* breakpoints = new BreakpointsView(m_session);
    auto* memoryMap = new InfoListView(InfoListView::MemoryMap, m_session);
    auto* callStack = new InfoListView(InfoListView::CallStack, m_session);
    auto* signalsView = new SignalsView(m_session);
    auto* symbols = new SymbolsView(m_session);
    auto* threads = new InfoListView(InfoListView::Threads, m_session);
    auto* handles = new InfoListView(InfoListView::Handles, m_session);

    m_tabs->addTab(named(breakpoints, "Breakpoints"), tr("Breakpoints"));
    m_tabs->addTab(named(memoryMap, "MemoryMap"), tr("Memory Map"));
    m_tabs->addTab(named(callStack, "CallStack"), tr("Call Stack"));
    m_tabs->addTab(named(signalsView, "Signals"), tr("Signals"));
    m_script = new ScriptView(m_session);
    m_tabs->addTab(named(m_script, "Script"), tr("Script"));
    m_tabs->addTab(named(symbols, "Symbols"), tr("Symbols"));
    m_tabs->addTab(createSourceTab(), tr("Source"));
    auto* references = new ReferencesView(m_session);
    m_references = named(references, "References");
    m_tabs->addTab(m_references, tr("References"));
    m_tabs->addTab(named(threads, "Threads"), tr("Threads"));
    m_tabs->addTab(named(handles, "Handles"), tr("Handles"));

    const auto toDisassembly = [this](std::uint64_t address) { onGotoRequested(CpuWidget::Disassembly, address); };
    const auto toDump = [this](std::uint64_t address) { onGotoRequested(CpuWidget::Dump, address); };
    connect(breakpoints, &BreakpointsView::followInDisassembler, this, toDisassembly);
    connect(callStack, &InfoListView::followInDisassembler, this, toDisassembly);
    connect(memoryMap, &InfoListView::followInDump, this, toDump);
    connect(symbols, &SymbolsView::followInDisassembler, this, toDisassembly);
    connect(m_cpu->disassembly(), &DisassemblyView::editBreakpointRequested, this, &MainWindow::editBreakpoint);
    connect(m_cpu->disassembly(), &DisassemblyView::assembleRequested, this, &MainWindow::assembleAt);
    connect(m_cpu->disassembly(), &DisassemblyView::commentRequested, this, &MainWindow::editComment);
    connect(m_cpu->disassembly(), &DisassemblyView::labelRequested, this, &MainWindow::editLabel);
    connect(m_cpu->disassembly(), &DisassemblyView::binaryEditRequested, this,
        [this](std::uint64_t address, int size) { editBytes(address, size, true); });
    connect(m_cpu, &CpuWidget::dumpEditRequested, this,
        [this](std::uint64_t address, int size) { editBytes(address, size, false); });
    connect(m_cpu->disassembly(), &DisassemblyView::searchPatternRequested, this, &MainWindow::findPattern);
    connect(m_cpu->disassembly(), &DisassemblyView::stringReferencesRequested, this, [this](std::uint64_t address) {
        traceAction("String references");
        m_session->findStringReferences(address);
    });
    connect(m_cpu->disassembly(), &DisassemblyView::referencesRequested, this, [this](std::uint64_t address) {
        traceAction("References");
        m_session->findReferencesTo(address);
    });
    connect(references, &ReferencesView::followInDisassembler, this, toDisassembly);
    connect(m_cpu->disassembly(), &DisassemblyView::graphRequested, this, [this](std::uint64_t address) {
        traceAction("Graph");
        showTab(m_graph);
        m_graph->showFunction(address);
    });
    connect(m_session, &DebugSession::referencesChanged, this, [this](QString) { showTab(m_references); });
    auto* trace = new TraceView(m_session);
    m_trace = trace;
    trace->setObjectName(QStringLiteral("Trace"));
    m_tabs->addTab(trace, tr("Trace"));
    m_graph = new GraphView(m_session);
    m_graph->setObjectName(QStringLiteral("Graph"));
    m_tabs->addTab(m_graph, tr("Graph"));
    connect(trace, &TraceView::followInDisassembler, this, [this](std::uint64_t address) {
        onGotoRequested(CpuWidget::Disassembly, address);
    });
    connect(m_graph, &GraphView::followInDisassembler, this, [this](std::uint64_t address) {
        onGotoRequested(CpuWidget::Disassembly, address);
    });
    connect(m_session, &DebugSession::traceChanged, this, [this] {
        m_traceEnded.start();
        showTab(m_trace);
    });
    connect(m_session, &DebugSession::traceProgress, this, [this](std::uint64_t steps) {
        if (m_session->debugState() == Running) {
            m_stateLabel->setText(tr("Tracing: %L1 steps").arg(steps));
            traceAction(qPrintable(m_stateLabel->text()));
        }
    });
    setCentralWidget(m_tabs);
}

QWidget* MainWindow::createLogTab()
{
    auto* tab = new QWidget;
    tab->setObjectName(QStringLiteral("Log"));
    m_log = new QPlainTextEdit;
    m_log->setObjectName(QStringLiteral("LogText"));
    m_log->setReadOnly(true);
    m_log->setFont(theme::monospaceFont());
    m_log->setMaximumBlockCount(100000);
    m_log->setUndoRedoEnabled(false);
    // The same colours as the CPU views, also on a dark desktop.
    QPalette colors = m_log->palette();
    colors.setColor(QPalette::Base, theme::Background);
    colors.setColor(QPalette::Text, theme::Text);
    colors.setColor(QPalette::Highlight, theme::Selection);
    colors.setColor(QPalette::HighlightedText, theme::Text);
    m_log->setPalette(colors);
    m_logTimer = new QTimer(this);
    m_logTimer->setSingleShot(true);
    m_logTimer->setInterval(30);
    connect(m_logTimer, &QTimer::timeout, this, &MainWindow::flushLog);

    m_log->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(m_log, &QWidget::customContextMenuRequested, this, [this](const QPoint& at) {
        QMenu* menu = m_log->createStandardContextMenu();
        menu->addSeparator();
        connect(menu->addAction(tr("&Find...")), &QAction::triggered, this, [this] {
            m_logFindRow->show();
            m_logFind->setFocus();
            m_logFind->selectAll();
        });
        connect(menu->addAction(tr("&Save...")), &QAction::triggered, this, &MainWindow::saveLog);
        connect(menu->addAction(tr("C&lear")), &QAction::triggered, m_log, &QPlainTextEdit::clear);
        menu->exec(m_log->mapToGlobal(at));
        delete menu;
    });

    // Find bar: Ctrl+F opens it, Enter finds the next match, Shift+Enter the previous, Esc closes.
    m_logFindRow = new QWidget;
    m_logFind = new QLineEdit;
    m_logFind->setPlaceholderText(tr("Find in the log"));
    auto* findNext = new QPushButton(tr("Next"));
    auto* findPrevious = new QPushButton(tr("Previous"));
    auto* findClose = new QPushButton(tr("Close"));
    for (QPushButton* button : {findNext, findPrevious, findClose})
        button->setAutoDefault(false);
    auto* findLayout = new QHBoxLayout(m_logFindRow);
    findLayout->setContentsMargins(4, 2, 4, 2);
    findLayout->addWidget(new QLabel(tr("Find:")));
    findLayout->addWidget(m_logFind, 1);
    findLayout->addWidget(findNext);
    findLayout->addWidget(findPrevious);
    findLayout->addWidget(findClose);
    m_logFindRow->hide();
    connect(m_logFind, &QLineEdit::returnPressed, this, [this] {
        findInLog(QApplication::keyboardModifiers() & Qt::ShiftModifier);
    });
    connect(findNext, &QPushButton::clicked, this, [this] { findInLog(false); });
    connect(findPrevious, &QPushButton::clicked, this, [this] { findInLog(true); });
    connect(findClose, &QPushButton::clicked, m_logFindRow, &QWidget::hide);
    auto* closeFind = new QAction(m_logFindRow);
    closeFind->setShortcut(Qt::Key_Escape);
    closeFind->setShortcutContext(Qt::WidgetWithChildrenShortcut);
    connect(closeFind, &QAction::triggered, this, [this] {
        m_logFindRow->hide();
        m_log->setFocus();
    });
    m_logFindRow->addAction(closeFind);
    auto* openFind = new QAction(tab);
    openFind->setShortcut(QKeySequence::Find);
    openFind->setShortcutContext(Qt::WidgetWithChildrenShortcut);
    connect(openFind, &QAction::triggered, this, [this] {
        m_logFindRow->show();
        m_logFind->setFocus();
        m_logFind->selectAll();
    });
    tab->addAction(openFind);

    // The program's terminal: what is typed here is its input, as in a console window.
    m_input = new QLineEdit;
    m_input->setObjectName(QStringLiteral("ProgramInput"));
    m_input->setFont(theme::monospaceFont());
    m_input->setPlaceholderText(tr("Input for a locally launched program. Enter sends the line."));
    // No mnemonic: every free Alt+letter is one of x64dbg's view shortcuts.
    auto* eof = new QPushButton(tr("Send EOF"));
    eof->setToolTip(tr("Ends the program's input (Ctrl+D in the input line, as in a terminal)"));
    auto* eofKey = new QAction(m_input);
    eofKey->setShortcut(QKeySequence(QStringLiteral("Ctrl+D")));
    eofKey->setShortcutContext(Qt::WidgetShortcut);
    m_input->addAction(eofKey);
    connect(eofKey, &QAction::triggered, eof, &QPushButton::click);
    connect(m_input, &QLineEdit::returnPressed, this, [this] {
        traceAction("Program input");
        if (m_session->sendInput(m_input->text(), false))
            m_input->clear();
    });
    connect(eof, &QPushButton::clicked, this, [this] {
        traceAction("Send EOF");
        m_session->sendInput(QString(), true);
    });
    auto* inputRow = new QHBoxLayout;
    inputRow->setContentsMargins(4, 2, 4, 2);
    inputRow->addWidget(new QLabel(tr("Program input:")));
    inputRow->addWidget(m_input, 1);
    inputRow->addWidget(eof);

    auto* layout = new QVBoxLayout(tab);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(0);
    // The log is read-only: Alt+L puts the cursor in the input line, ready to type.
    tab->setFocusProxy(m_input);
    layout->addWidget(m_logFindRow);
    layout->addWidget(m_log, 1);
    layout->addLayout(inputRow);
    return tab;
}

QAction* MainWindow::addAction(QMenu* menu, const QString& text, const char* shortcutId)
{
    QAction* action = menu->addAction(text);
    if (shortcutId) {
        action->setShortcuts(shortcutsFor(shortcutId));
        action->setShortcutContext(Qt::ApplicationShortcut);
    }
    return action;
}

void MainWindow::showTab(QWidget* tab)
{
    m_tabs->setCurrentWidget(tab);
}

void MainWindow::createMenus()
{
    QMenu* file = menuBar()->addMenu(tr("&File"));
    connect(addAction(file, tr("&Open"), "FileOpen"), &QAction::triggered, this, &MainWindow::openFileDialog);
    m_recentMenu = file->addMenu(tr("&Recent Files"));
    connect(m_recentMenu, &QMenu::aboutToShow, this, &MainWindow::fillRecentMenu);
    connect(addAction(file, tr("&Attach"), "FileAttach"), &QAction::triggered, this, &MainWindow::showAttachDialog);
    connect(addAction(file, tr("&Detach"), "FileDetach"), &QAction::triggered, this, [this] {
        traceAction("Detach");
        m_session->detach();
    });
    connect(addAction(file, tr("Connect to &remote target..."), nullptr), &QAction::triggered, this,
        &MainWindow::showRemoteDialog);
    connect(addAction(file, tr("Change Command &Line..."), nullptr), &QAction::triggered, this,
        &MainWindow::changeCommandLine);
    file->addSeparator();
    connect(addAction(file, tr("E&xit"), "FileExit"), &QAction::triggered, this, &QWidget::close);

    QMenu* view = menuBar()->addMenu(tr("&View"));
    const struct {
        const char* name;
        QString text;
        const char* shortcut;
    } views[] = {
        {"CPU", tr("&CPU"), "ViewCpu"},
        {"Log", tr("&Log"), "ViewLog"},
        {"Notes", tr("&Notes"), "ViewNotes"},
        {"Breakpoints", tr("&Breakpoints"), "ViewBreakpoints"},
        {"MemoryMap", tr("&Memory Map"), "ViewMemoryMap"},
        {"CallStack", tr("Call Stac&k"), "ViewCallStack"},
        {"Signals", tr("&Signals"), "ViewSEHChain"},
        {"Script", tr("Scr&ipt"), "ViewScript"},
        {"Symbols", tr("Symbol &Info"), "ViewSymbolInfo"},
        {"Source", tr("Source"), "ViewSource"},
        {"References", tr("&References"), "ViewReferences"},
        {"Threads", tr("&Threads"), "ViewThreads"},
        {"Handles", tr("&Handles"), "ViewHandles"},
        {"Trace", tr("Trace"), nullptr},
        {"Graph", tr("&Graph"), "ViewGraph"},
    };
    for (const auto& v : views) {
        QWidget* tab = m_tabs->findChild<QWidget*>(QString::fromLatin1(v.name));
        connect(addAction(view, v.text, v.shortcut), &QAction::triggered, this, [this, tab] {
            showTab(tab);
            tab->setFocus();
        });
    }
    view->addSeparator();
    connect(addAction(view, tr("&Patches"), "ViewPatches"), &QAction::triggered, this, &MainWindow::showPatches);
    connect(addAction(view, tr("Comments"), "ViewComments"), &QAction::triggered, this, [this] { showAnnotations(0); });
    connect(addAction(view, tr("Labels"), "ViewLabels"), &QAction::triggered, this, [this] { showAnnotations(1); });
    connect(addAction(view, tr("Bookmarks"), "ViewBookmarks"), &QAction::triggered, this, [this] { showAnnotations(2); });
    view->addSeparator();
    connect(addAction(view, tr("Previous Tab"), "ViewPreviousTab"), &QAction::triggered, this, [this] {
        m_tabs->setCurrentIndex((m_tabs->currentIndex() + m_tabs->count() - 1) % m_tabs->count());
    });
    connect(addAction(view, tr("Next Tab"), "ViewNextTab"), &QAction::triggered, this, [this] {
        m_tabs->setCurrentIndex((m_tabs->currentIndex() + 1) % m_tabs->count());
    });

    QMenu* debug = menuBar()->addMenu(tr("&Debug"));
    const struct {
        QString text;
        const char* shortcut;
        ActionNeeds needs;
        std::function<void()> handler;
    } debugItems[] = {
        {tr("&Run"), "DebugRun", CanRun, [this] { m_session->run(); }},
        {tr("Run (pass signal)"), "DebugeRun", NeedsPause, [this] { m_session->runSignal(true); }},
        {tr("Run (swallow signal)"), "DebugseRun", NeedsPause, [this] { m_session->runSignal(false); }},
        {tr("&Pause"), "DebugPause", CanPause, [this] { m_session->pause(); }},
        {tr("Re&start"), "DebugRestart", CanRestart, [this] { m_session->restart(); }},
        {tr("&Close"), "DebugClose", NeedsProcess, [this] { m_session->stop(); }},
        {QString(), nullptr, Always, nullptr},
        {tr("Step &into"), "DebugStepInto", NeedsPause, [this] { m_session->stepInto(); }},
        {tr("Step &over"), "DebugStepOver", NeedsPause, [this] { m_session->stepOver(); }},
        {tr("Step into source line"), "DebugStepIntoSource", NeedsPause, [this] { m_session->stepSource(false); }},
        {tr("Step over source line"), "DebugStepOverSource", NeedsPause, [this] { m_session->stepSource(true); }},
        {tr("Run to &selection"), "DebugRunSelection", NeedsPause,
            [this] { m_session->runToAddress(m_cpu->disassembly()->selectedAddress()); }},
        {tr("Execute till return"), "DebugRtr", NeedsPause, [this] { m_session->executeTillReturn(); }},
        {tr("Run to user code"), "DebugRtu", NeedsPause, [this] { m_session->runToUserCode(); }},
        {QString(), nullptr, Always, nullptr},
        {tr("Command"), "DebugCommand", Always, [this] {
             m_command->setFocus();
             m_command->selectAll();
         }},
    };
    for (const auto& item : debugItems) {
        if (!item.handler) {
            debug->addSeparator();
            continue;
        }
        QAction* action = addAction(debug, item.text, item.shortcut);
        m_stateActions.append({action, item.needs});
        const QString name = QString(item.text).remove(QLatin1Char('&'));
        connect(action, &QAction::triggered, this, [name, handler = item.handler] {
            // Lets UI tests confirm which action a key press triggered.
            static const bool trace = qEnvironmentVariableIsSet("CUTEGDB_UI_LOG");
            if (trace) {
                std::printf("[action] %s\n", qPrintable(name));
                std::fflush(stdout);
            }
            handler();
        });
    }

    // No mnemonics where Alt+<letter> is already a view shortcut (Alt+T threads, Alt+I script, ...).
    QMenu* tracing = menuBar()->addMenu(tr("Tracing"));
    QAction* traceInto = addAction(tracing, tr("Trace &into..."), "DebugTraceIntoConditional");
    connect(traceInto, &QAction::triggered, this, [this] { showTraceDialog(false); });
    QAction* traceOver = addAction(tracing, tr("Trace &over..."), "DebugTraceOverConditional");
    connect(traceOver, &QAction::triggered, this, [this] { showTraceDialog(true); });
    m_stateActions.append({traceInto, NeedsPause});
    m_stateActions.append({traceOver, NeedsPause});
    createPluginsMenu();

    QMenu* options = menuBar()->addMenu(tr("&Options"));
    QAction* topmost = addAction(options, tr("Always on &top"), "OptionsTopmost");
    topmost->setCheckable(true);
    topmost->setChecked(QSettings().value(QStringLiteral("window/topmost"), false).toBool());
    const auto setTopmost = [this](bool on) {
        setWindowFlag(Qt::WindowStaysOnTopHint, on);
        show();
        QSettings().setValue(QStringLiteral("window/topmost"), on);
    };
    connect(topmost, &QAction::toggled, this, setTopmost);
    if (topmost->isChecked())
        setWindowFlag(Qt::WindowStaysOnTopHint, true);

    QMenu* help = menuBar()->addMenu(tr("&Help"));
    connect(addAction(help, tr("&Usage guide"), "HelpManual"), &QAction::triggered, this, [] {
        QDesktopServices::openUrl(QUrl(QStringLiteral("https://github.com/l0yuee/cutegdb/blob/main/docs/usage.md")));
    });
    connect(addAction(help, tr("&About cutegdb"), nullptr), &QAction::triggered, this, [this] {
        QMessageBox::about(this, tr("About cutegdb"),
            tr("<b>cutegdb</b> %1<br>An x64dbg-style front end for GDB.<br><br>GDB: %2")
                .arg(m_session->appVersion(), m_gdbVersion.section(QLatin1Char('\n'), 0, 0).toHtmlEscaped()));
    });
}

QWidget* MainWindow::createNotesTab()
{
    // Free text kept for each program, as x64dbg keeps it in the program's database.
    auto* notes = new QPlainTextEdit;
    notes->setObjectName(QStringLiteral("Notes"));
    notes->setFont(theme::monospaceFont());
    notes->setPlaceholderText(tr("Notes about this program. They are saved for it and shown again next time."));
    auto* save = new QTimer(notes);
    save->setSingleShot(true);
    save->setInterval(500);
    auto key = std::make_shared<QString>();
    const auto store = [notes, key] {
        if (!key->isEmpty())
            QSettings().setValue(*key, notes->toPlainText());
    };
    connect(save, &QTimer::timeout, notes, store);
    connect(notes, &QPlainTextEdit::textChanged, save, qOverload<>(&QTimer::start));
    const auto load = [this, notes, key, save, store] {
        const QString program = m_session->executablePath();
        const QString next = QStringLiteral("notes/")
            + (program.isEmpty() ? QStringLiteral("global") : QString::fromLatin1(QUrl::toPercentEncoding(program)));
        if (next == *key)
            return;
        if (save->isActive()) {
            save->stop();
            store();
        }
        *key = next;
        const QSignalBlocker block(notes);
        notes->setPlainText(QSettings().value(next).toString());
    };
    load();
    connect(m_session, &DebugSession::symbolsChanged, notes, load);
    connect(m_session, &DebugSession::stateChanged, notes, load);
    connect(qApp, &QCoreApplication::aboutToQuit, notes, [save, store] {
        if (save->isActive())
            store();
    });
    return notes;
}

QWidget* MainWindow::createSourceTab()
{
    auto* tab = new QWidget;
    tab->setObjectName(QStringLiteral("Source"));
    auto* header = new QLabel;
    header->setTextInteractionFlags(Qt::TextSelectableByMouse);
    header->setContentsMargins(6, 3, 6, 3);
    auto* text = new QPlainTextEdit;
    text->setObjectName(QStringLiteral("SourceText"));
    text->setReadOnly(true);
    text->setFont(theme::monospaceFont());
    text->setLineWrapMode(QPlainTextEdit::NoWrap);
    QPalette colors = text->palette();
    colors.setColor(QPalette::Base, theme::Background);
    colors.setColor(QPalette::Text, theme::Text);
    text->setPalette(colors);
    auto* layout = new QVBoxLayout(tab);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(0);
    layout->addWidget(header);
    layout->addWidget(text, 1);

    auto shownFile = std::make_shared<QString>();
    const auto refresh = [this, header, text, shownFile] {
        const SourceLocation where = m_session->sourceLocation();
        const QString file = qs(where.file);
        if (m_session->debugState() == 0 || file.isEmpty()) {
            header->setText(m_session->debugState() == 0
                    ? tr("The source of the current function shows here while the program is paused.")
                    : tr("No line information here: the program was not built with -g, or the code is a library's."));
            text->clear();
            text->setExtraSelections({});
            shownFile->clear();
            return;
        }
        if (*shownFile != file) {
            QFile source(file);
            if (!source.open(QIODevice::ReadOnly | QIODevice::Text)) {
                header->setText(tr("%1:%2 (the file can't be read here: %3)").arg(file).arg(where.line).arg(source.errorString()));
                text->clear();
                shownFile->clear();
                return;
            }
            const QStringList lines = QString::fromUtf8(source.readAll()).split(QLatin1Char('\n'));
            QStringList numbered;
            const int width = int(QString::number(lines.size()).size());
            for (int i = 0; i < lines.size(); ++i)
                numbered << QStringLiteral("%1  %2").arg(i + 1, width).arg(lines[i]);
            text->setPlainText(numbered.join(QLatin1Char('\n')));
            *shownFile = file;
        }
        header->setText(where.level == 0 ? QStringLiteral("%1:%2").arg(file).arg(where.line)
                                         : tr("%1:%2 (in the caller, frame %3)").arg(file).arg(where.line).arg(where.level));
        const QTextBlock block = text->document()->findBlockByNumber(where.line - 1);
        if (!block.isValid())
            return;
        QTextEdit::ExtraSelection current;
        current.cursor = QTextCursor(block);
        current.format.setBackground(theme::CipBackground);
        current.format.setForeground(theme::CipText);
        current.format.setProperty(QTextFormat::FullWidthSelection, true);
        text->setExtraSelections({current});
        text->setTextCursor(QTextCursor(block));
        text->centerCursor();
    };
    connect(m_session, &DebugSession::viewsChanged, tab, refresh);
    connect(m_session, &DebugSession::stateChanged, tab, refresh);
    refresh();
    return tab;
}

void MainWindow::updateActionStates()
{
    const int state = m_session->debugState();
    const bool program = !m_session->executablePath().isEmpty();
    for (const auto& [action, needs] : std::as_const(m_stateActions)) {
        bool enabled = true;
        switch (needs) {
        case Always:
            break;
        case CanRun:
            enabled = state == Paused || (state != Running && program);
            break;
        case NeedsPause:
            enabled = state == Paused;
            break;
        case CanPause:
            enabled = m_session->canPause();
            break;
        case CanRestart:
            enabled = m_session->canRestart();
            break;
        case NeedsProcess:
            enabled = state != 0;
            break;
        }
        action->setEnabled(enabled);
    }
}

void MainWindow::createPluginsMenu()
{
    QMenu* menu = menuBar()->addMenu(tr("&Plugins"));
    const QStringList enabled = QSettings().value(QStringLiteral("plugins/enabled")).toStringList();

    QMenu* categories[3] = {menu->addMenu(tr("Anti-anti-&debug")), menu->addMenu(tr("Anti-anti-&VM")),
                            menu->addMenu(tr("Debugger &integration"))};
    for (const PluginRow& row : m_session->pluginCatalog()) {
        QMenu* parent = categories[(row.category >= 0 && row.category <= 2) ? row.category : 0];
        // A plain & would be taken as a mnemonic ("procfs & environment cloak").
        QString label = qs(row.name).replace(QLatin1Char('&'), QStringLiteral("&&"));
        if (row.best_effort)
            label += tr(" (best-effort)");
        QAction* action = parent->addAction(label);
        action->setCheckable(true);
        action->setChecked(enabled.contains(qs(row.id)));
        action->setToolTip(qs(row.description));
        action->setData(qs(row.id));
        connect(action, &QAction::toggled, this, [this] { applyPluginSelection(); });
        m_pluginActions << action;
    }
    for (QMenu* category : categories) {
        category->setToolTipsVisible(true);
        // Not for a single plugin.
        if (category->actions().size() < 2)
            continue;
        category->addSeparator();
        connect(category->addAction(tr("Enable all")), &QAction::triggered, this, [category] {
            for (QAction* a : category->actions())
                if (a->isCheckable())
                    a->setChecked(true);
        });
        connect(category->addAction(tr("Disable all")), &QAction::triggered, this, [category] {
            for (QAction* a : category->actions())
                if (a->isCheckable())
                    a->setChecked(false);
        });
    }
    menu->addSeparator();
    connect(menu->addAction(tr("Plugin &status...")), &QAction::triggered, this, &MainWindow::showPluginStatus);

    // Hand the restored selection to the core so it is auto-applied when a target starts.
    applyPluginSelection();
}

void MainWindow::applyPluginSelection()
{
    QStringList ids;
    for (QAction* action : m_pluginActions)
        if (action->isChecked())
            ids << action->data().toString();
    QSettings().setValue(QStringLiteral("plugins/enabled"), ids);
    traceAction("Plugins");
    m_session->setEnabledPlugins(ids.join(QLatin1Char(',')));
}

void MainWindow::showPluginStatus()
{
    QDialog dialog(this);
    dialog.setWindowTitle(tr("Plugin status"));
    auto* table = new TableView({tr("Countermeasure"), tr("Checks neutralized")});
    auto* layout = new QVBoxLayout(&dialog);
    layout->addWidget(new QLabel(tr("Active countermeasures and how many checks each has neutralized:")));
    layout->addWidget(table);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Close);
    layout->addWidget(buttons);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);

    auto refresh = [this, table] {
        QList<QStringList> rows;
        for (const PluginStatRow& row : m_session->pluginStatRows())
            rows << QStringList{qs(row.name), QString::number(row.count)};
        if (rows.isEmpty())
            rows << QStringList{tr("(no countermeasures active)"), QString()};
        table->setRows(rows, QList<std::uint64_t>{});
    };
    connect(m_session, &DebugSession::pluginStatsChanged, &dialog, refresh);
    m_session->refreshPluginStats();
    refresh();
    dialog.resize(440, 320);
    dialog.exec();
}

void MainWindow::createCommandBar()
{
    auto* bar = new QToolBar(tr("Command"));
    bar->setObjectName(QStringLiteral("CommandBar"));
    bar->setMovable(false);
    bar->addWidget(new QLabel(tr("Command: ")));
    m_command = new QLineEdit;
    m_command->setObjectName(QStringLiteral("CommandLine"));
    bar->addWidget(m_command);
    m_commandType = new QComboBox;
    m_commandType->addItems({tr("Default"), tr("Python")});
    bar->addWidget(m_commandType);
    addToolBar(Qt::BottomToolBarArea, bar);

    // History: Up and Down walk it, and it is kept between runs; the completer offers it and the
    // command names.
    m_history = QSettings().value(QStringLiteral("command/history")).toStringList();
    m_historyIndex = int(m_history.size());
    m_completions = new QStringListModel(this);
    auto* completer = new QCompleter(m_completions, this);
    completer->setCaseSensitivity(Qt::CaseInsensitive);
    completer->setCompletionMode(QCompleter::PopupCompletion);
    m_command->setCompleter(completer);
    updateCompletions();
    m_command->installEventFilter(this);

    connect(m_command, &QLineEdit::returnPressed, this, [this] {
        const QString text = m_command->text();
        if (text.trimmed().isEmpty())
            return;
        m_history.removeAll(text);
        m_history.append(text);
        while (m_history.size() > 200)
            m_history.removeFirst();
        m_historyIndex = int(m_history.size());
        QSettings().setValue(QStringLiteral("command/history"), m_history);
        updateCompletions();
        if (m_commandType->currentIndex() == 1)
            m_session->executePython(text);
        else
            m_session->executeCommand(text);
        m_command->clear();
    });
    // A failed command comes back to the line to be corrected, unless something new was typed.
    connect(m_session, &DebugSession::commandFinished, this, [this](const QString& text, bool ok) {
        if (!ok && m_command->text().isEmpty())
            m_command->setText(text);
    });
}

void MainWindow::updateCompletions()
{
    static const QStringList commands = {
        QStringLiteral("run"), QStringLiteral("pause"), QStringLiteral("sti"), QStringLiteral("sto"),
        QStringLiteral("rtr"), QStringLiteral("rtu"), QStringLiteral("ticnd"), QStringLiteral("tocnd"),
        QStringLiteral("bp"), QStringLiteral("bc"), QStringLiteral("bpe"), QStringLiteral("bpd"),
        QStringLiteral("bph"), QStringLiteral("bphc"), QStringLiteral("bpm"), QStringLiteral("bpmc"),
        QStringLiteral("bpcond"), QStringLiteral("bplog"), QStringLiteral("cmt"), QStringLiteral("cmtc"),
        QStringLiteral("lbl"), QStringLiteral("lblc"), QStringLiteral("bookmark"), QStringLiteral("bookmarkc"),
        QStringLiteral("asm"), QStringLiteral("find"), QStringLiteral("findall"), QStringLiteral("findallmem"),
        QStringLiteral("strref"), QStringLiteral("reffind"), QStringLiteral("disasm"), QStringLiteral("dump"),
        QStringLiteral("sdump"), QStringLiteral("mov"), QStringLiteral("log"), QStringLiteral("cls"),
        QStringLiteral("skip"), QStringLiteral("attach"), QStringLiteral("detach"), QStringLiteral("remote"),
        QStringLiteral("init"), QStringLiteral("stop"), QStringLiteral("restart"),
    };
    QStringList entries;
    for (auto it = m_history.crbegin(); it != m_history.crend(); ++it)
        entries << *it;
    for (const QString& command : commands) {
        if (!entries.contains(command))
            entries << command;
    }
    m_completions->setStringList(entries);
}

bool MainWindow::eventFilter(QObject* watched, QEvent* event)
{
    if (watched == m_command && event->type() == QEvent::KeyPress) {
        const auto* key = static_cast<QKeyEvent*>(event);
        const bool popup = m_command->completer() && m_command->completer()->popup()->isVisible();
        if (!popup && (key->key() == Qt::Key_Up || key->key() == Qt::Key_Down) && !m_history.isEmpty()) {
            m_historyIndex = std::clamp(m_historyIndex + (key->key() == Qt::Key_Up ? -1 : 1), 0, int(m_history.size()));
            m_command->setText(m_historyIndex < m_history.size() ? m_history.at(m_historyIndex) : QString());
            return true;
        }
    }
    return QMainWindow::eventFilter(watched, event);
}

void MainWindow::createStatusBar()
{
    m_stateLabel = new QLabel;
    m_stateLabel->setObjectName(QStringLiteral("StateLabel"));
    m_stateLabel->setAlignment(Qt::AlignCenter);
    m_stateLabel->setMinimumWidth(90);
    m_messageLabel = new QLabel;
    statusBar()->addWidget(m_stateLabel);
    statusBar()->addWidget(m_messageLabel, 1);
}

void MainWindow::setDebugState(int state)
{
    QString text;
    QString color;
    switch (state) {
    case Paused:
        text = tr("Paused");
        color = QStringLiteral("#ffff00");
        break;
    case Running:
        text = tr("Running");
        color = QStringLiteral("#00ff00");
        break;
    default:
        // Nothing to show "Terminated" about before a program is opened.
        text = m_session->executablePath().isEmpty() ? tr("No program") : tr("Terminated");
        color = QStringLiteral("#c0c0c0");
        break;
    }
    updateActionStates();
    m_stateLabel->setText(text);
    m_stateLabel->setStyleSheet(QStringLiteral("QLabel { background-color: %1; color: black; padding: 0 6px; }").arg(color));
}

void MainWindow::updateTitle()
{
    QString title = QStringLiteral("cutegdb");
    const QString program = m_session->executablePath();
    if (!program.isEmpty())
        title += QStringLiteral(" - ") + QFileInfo(program).fileName();
    if (const std::uint32_t pid = m_session->processId())
        title += tr(" - PID: %1").arg(pid);
    setWindowTitle(title);
}

void MainWindow::appendLog(const QString& text)
{
    static const bool echo = qEnvironmentVariableIsSet("CUTEGDB_UI_LOG");
    if (echo) {
        std::printf("%s\n", qPrintable(text));
        std::fflush(stdout);
    }
    m_pendingLog.append({text, false});
    if (!m_logTimer->isActive())
        m_logTimer->start();
    // The status bar shows cutegdb's messages; the program's output stays in the log.
    const QString last = text.section(QLatin1Char('\n'), -1).trimmed();
    if (!last.isEmpty())
        m_messageLabel->setText(last);
}

void MainWindow::appendOutput(const QString& text)
{
    static const bool echo = qEnvironmentVariableIsSet("CUTEGDB_UI_LOG");
    if (echo) {
        std::printf("%s\n", qPrintable(text));
        std::fflush(stdout);
    }
    m_pendingLog.append({text, true});
    if (!m_logTimer->isActive())
        m_logTimer->start();
}

void MainWindow::flushLog()
{
    if (m_pendingLog.isEmpty())
        return;
    // Kept at the end only if it was there: someone reading further up is not pulled down.
    QScrollBar* bar = m_log->verticalScrollBar();
    const bool atEnd = bar->value() == bar->maximum();
    QTextCharFormat message;
    message.setForeground(theme::Text);
    QTextCharFormat output;
    output.setForeground(theme::ProgramOutput);
    QTextCursor cursor(m_log->document());
    cursor.beginEditBlock();
    for (const auto& [text, fromProgram] : std::as_const(m_pendingLog)) {
        cursor.movePosition(QTextCursor::End);
        if (!m_log->document()->isEmpty())
            cursor.insertBlock();
        cursor.insertText(text, fromProgram ? output : message);
    }
    cursor.endEditBlock();
    m_pendingLog.clear();
    if (atEnd)
        bar->setValue(bar->maximum());
}

void MainWindow::findInLog(bool backward)
{
    const QString text = m_logFind->text();
    if (text.isEmpty())
        return;
    const QTextDocument::FindFlags flags = backward ? QTextDocument::FindBackward : QTextDocument::FindFlags();
    if (!m_log->find(text, flags)) {
        // From the other end, once.
        const QTextCursor kept = m_log->textCursor();
        m_log->moveCursor(backward ? QTextCursor::End : QTextCursor::Start);
        if (!m_log->find(text, flags)) {
            m_log->setTextCursor(kept);
            m_messageLabel->setText(tr("\"%1\" is not in the log").arg(text));
        }
    }
}

void MainWindow::saveLog()
{
    const QString path = QFileDialog::getSaveFileName(this, tr("Save log"), QStringLiteral("cutegdb-log.txt"));
    if (path.isEmpty())
        return;
    QFile file(path);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Text) || file.write(m_log->toPlainText().toUtf8()) < 0)
        QMessageBox::warning(this, tr("Save log"), tr("Could not write %1: %2").arg(path, file.errorString()));
}

namespace {
const QString RecentFilesKey = QStringLiteral("recentFiles");
constexpr int MaxRecentFiles = 10;

QString localFile(const QMimeData* data)
{
    if (!data || !data->hasUrls())
        return {};
    for (const QUrl& url : data->urls()) {
        if (url.isLocalFile() && QFileInfo(url.toLocalFile()).isFile())
            return url.toLocalFile();
    }
    return {};
}
} // namespace

void MainWindow::fillRecentMenu()
{
    m_recentMenu->clear();
    const QStringList files = QSettings().value(RecentFilesKey).toStringList();
    if (files.isEmpty()) {
        m_recentMenu->addAction(tr("(none)"))->setEnabled(false);
        return;
    }
    for (int i = 0; i < files.size(); ++i) {
        const QString path = files[i];
        QString text = path;
        text.replace(QLatin1Char('&'), QStringLiteral("&&"));
        if (i < 9)
            text = QStringLiteral("&%1 %2").arg(i + 1).arg(text);
        connect(m_recentMenu->addAction(text), &QAction::triggered, this, [this, path] { openExecutable(path); });
    }
    m_recentMenu->addSeparator();
    connect(m_recentMenu->addAction(tr("Clear list")), &QAction::triggered, this, [] { QSettings().remove(RecentFilesKey); });
}

void MainWindow::dragEnterEvent(QDragEnterEvent* event)
{
    if (!localFile(event->mimeData()).isEmpty())
        event->acceptProposedAction();
}

void MainWindow::dropEvent(QDropEvent* event)
{
    const QString path = localFile(event->mimeData());
    if (path.isEmpty())
        return;
    event->acceptProposedAction();
    traceAction("Drop");
    openExecutable(path);
}

void MainWindow::openFileDialog()
{
    const QString path = QFileDialog::getOpenFileName(this, tr("Open File"));
    if (!path.isEmpty())
        openExecutable(path);
}

void MainWindow::openExecutable(const QString& path, const QStringList& arguments, bool argumentsGiven)
{
    // A bare name that isn't in the current directory is a command, as in a shell.
    QString found = path;
    if (!path.contains(QLatin1Char('/')) && !QFileInfo::exists(path)) {
        const QString inPath = QStandardPaths::findExecutable(path);
        if (!inPath.isEmpty())
            found = inPath;
    }
    const QString absolute = QFileInfo(found).absoluteFilePath();
    const QString resolved = launch::resolvedProgram(absolute);
    m_pendingExecutable = absolute;
    QSettings settings;
    QStringList recent = settings.value(RecentFilesKey).toStringList();
    recent.removeAll(absolute);
    recent.prepend(absolute);
    settings.setValue(RecentFilesKey, recent.mid(0, MaxRecentFiles));
    QString argumentText;
    if (argumentsGiven) {
        QStringList quoted;
        for (const QString& argument : arguments)
            quoted << quoteArgument(argument);
        argumentText = quoted.join(QLatin1Char(' '));
        settings.setValue(launch::argumentsKey(resolved), argumentText);
    } else {
        argumentText = launch::savedArguments(settings, absolute, resolved, [&](const QString& previous) {
            return QMessageBox::question(this, tr("Saved arguments"),
                       tr("Arguments were saved for %1 without recording its destination. "
                          "Use them for %2?\n\n%3").arg(absolute, resolved, previous),
                       QMessageBox::Yes | QMessageBox::No, QMessageBox::No)
                == QMessageBox::Yes;
        });
    }
    auto load = [this, resolved, argumentText] {
        if (!argumentText.isEmpty())
            appendLog(tr("Arguments: %1").arg(argumentText));
        m_session->openExecutable(resolved, argumentText);
    };
    if (!m_gdbReady)
        connect(m_session, &DebugSession::gdbReady, this, load, Qt::SingleShotConnection);
    else
        load();
}

void MainWindow::changeCommandLine()
{
    const QString program = m_session->executablePath();
    if (program.isEmpty()) {
        QMessageBox::information(this, tr("Change Command Line"), tr("Open a program first."));
        return;
    }
    QDialog dialog(this);
    dialog.setWindowTitle(tr("Change Command Line"));
    auto* arguments = new QLineEdit(m_session->programArguments());
    arguments->setFont(theme::monospaceFont());
    arguments->setMinimumWidth(520);
    arguments->setPlaceholderText(tr("Arguments, quoted as in a shell: one 'two words'"));
    auto* form = new QFormLayout;
    auto* programLabel = new QLabel(program);
    programLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
    form->addRow(tr("Program:"), programLabel);
    form->addRow(tr("Arguments:"), arguments);
    auto* note = new QLabel(tr("They apply the next time the program starts (Ctrl+F2 restarts it)."));
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    auto* layout = new QVBoxLayout(&dialog);
    layout->addLayout(form);
    layout->addWidget(note);
    layout->addWidget(buttons);
    if (dialog.exec() != QDialog::Accepted)
        return;
    traceAction("Change command line");
    // The session reports the resolved path used at load time.
    QSettings().setValue(launch::argumentsKey(program), arguments->text().trimmed());
    m_session->setProgramArguments(arguments->text());
}

void MainWindow::askGotoExpression(int view)
{
    static const char* titles[] = {
        QT_TR_NOOP("Enter expression to follow in Disassembler..."),
        QT_TR_NOOP("Enter expression to follow in Dump..."),
        QT_TR_NOOP("Enter expression to follow in Stack..."),
    };
    // As in x64dbg, the value shows while typing, and a mistake keeps the dialog open.
    QDialog dialog(this);
    dialog.setWindowTitle(tr(titles[qBound(0, view, 2)]));
    auto* edit = new QLineEdit;
    edit->setFont(theme::monospaceFont());
    edit->setMinimumWidth(480);
    auto* result = new QLabel;
    result->setFont(theme::monospaceFont());
    result->setTextInteractionFlags(Qt::TextSelectableByMouse);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    auto* layout = new QVBoxLayout(&dialog);
    layout->addWidget(new QLabel(tr("Expression:")));
    layout->addWidget(edit);
    layout->addWidget(result);
    layout->addWidget(buttons);
    std::uint64_t address = 0;
    const auto check = [this, edit, result, &address]() -> bool {
        const Evaluation value = m_session->evaluateExpression(edit->text());
        address = value.value;
        result->setText(value.ok ? tr("Correct expression! -> %1").arg(qs(value.text))
                                 : (value.text.empty() ? QString() : tr("Invalid: %1").arg(qs(value.text))));
        return value.ok;
    };
    auto* typing = new QTimer(&dialog);
    typing->setSingleShot(true);
    typing->setInterval(200);
    connect(typing, &QTimer::timeout, &dialog, [check] { check(); });
    connect(edit, &QLineEdit::textChanged, typing, qOverload<>(&QTimer::start));
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    connect(buttons, &QDialogButtonBox::accepted, &dialog, [&dialog, check, typing] {
        typing->stop();
        if (check())
            dialog.accept();
    });
    if (dialog.exec() != QDialog::Accepted)
        return;
    traceAction("Go to");
    onGotoRequested(view, address);
}

void MainWindow::onGotoRequested(int view, std::uint64_t address)
{
    showTab(m_cpu);
    m_cpu->gotoView(view, address);
}

void MainWindow::showTraceDialog(bool over)
{
    QDialog dialog(this);
    dialog.setWindowTitle(over ? tr("Trace over") : tr("Trace into"));
    auto* condition = new QLineEdit;
    condition->setFont(theme::monospaceFont());
    condition->setPlaceholderText(tr("Break condition, e.g. cip==hello.main or byte:[cip]==C3"));
    condition->setMinimumWidth(420);
    auto* maxSteps = new QSpinBox;
    maxSteps->setRange(1, 10000000);
    maxSteps->setValue(50000);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    auto* layout = new QVBoxLayout(&dialog);
    layout->addWidget(new QLabel(tr("Break condition:")));
    layout->addWidget(condition);
    layout->addWidget(new QLabel(tr("Maximum trace count (decimal):")));
    layout->addWidget(maxSteps);
    layout->addWidget(buttons);
    connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    if (dialog.exec() != QDialog::Accepted)
        return;
    traceAction(over ? "Trace over" : "Trace into");
    m_session->trace(over, condition->text(), maxSteps->value());
}

void MainWindow::closeEvent(QCloseEvent* event)
{
    if (!m_script->confirmSave()) {
        event->ignore();
        return;
    }
    QSettings settings;
    settings.setValue(QStringLiteral("window/geometry"), saveGeometry());
    settings.setValue(QStringLiteral("window/state"), saveState());
    settings.setValue(QStringLiteral("cpu/layout"), m_cpu->saveLayout());
    // gdb's breakpoints are still written into the code of a running debuggee. If gdb just died, a
    // process we attached to would run into one and be killed by the SIGTRAP. That can take a
    // moment; the window is gone meanwhile.
    hide();
    m_session->shutdown();
    QMainWindow::closeEvent(event);
}

void MainWindow::showAttachDialog()
{
    QDialog dialog(this);
    dialog.setWindowTitle(tr("Attach"));
    dialog.resize(760, 480);
    auto* filter = new QLineEdit;
    filter->setPlaceholderText(tr("Filter by PID, name or path"));
    auto* table = new TableView({tr("PID"), tr("Name"), tr("Path")});
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Cancel);
    auto* attachButton = buttons->addButton(tr("&Attach"), QDialogButtonBox::AcceptRole);
    auto* layout = new QVBoxLayout(&dialog);
    layout->addWidget(filter);
    layout->addWidget(table);
    layout->addWidget(buttons);

    const auto refresh = [this, table, filter, attachButton] {
        const QString text = filter->text().trimmed();
        QList<QStringList> rows;
        QList<std::uint64_t> keys;
        for (const ProcessRow& row : m_session->processRows()) {
            const QStringList cells{QString::number(row.pid), qs(row.name), qs(row.path)};
            if (!text.isEmpty() && !cells.join(QLatin1Char(' ')).contains(text, Qt::CaseInsensitive))
                continue;
            rows << cells;
            keys << row.pid;
        }
        table->setRows(rows, keys);
        // Enter attaches to the first match, as soon as the filter leaves any.
        if (table->currentRow() < 0 && table->rowCount() > 0)
            table->setCurrentCell(0, 0);
        attachButton->setEnabled(table->currentRow() >= 0);
    };
    attachButton->setDefault(true);
    refresh();
    connect(filter, &QLineEdit::textChanged, &dialog, refresh);
    connect(table, &QTableWidget::currentCellChanged, &dialog,
        [table, attachButton] { attachButton->setEnabled(table->currentRow() >= 0); });
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    connect(attachButton, &QPushButton::clicked, &dialog, &QDialog::accept);
    connect(table, &TableView::rowActivated, &dialog, &QDialog::accept);
    if (dialog.exec() != QDialog::Accepted || table->currentKey() == TableView::NoKey)
        return;
    traceAction("Attach");
    const auto pid = std::uint32_t(table->currentKey());
    m_session->attach(pid);
}

void MainWindow::showRemoteDialog()
{
    QDialog dialog(this);
    dialog.setWindowTitle(tr("Connect to remote target"));
    QSettings settings;
    auto* address = new QLineEdit(settings.value(QStringLiteral("remote/address"), QStringLiteral("localhost:1234")).toString());
    address->setMinimumWidth(420);
    auto* executable = new QLineEdit(settings.value(QStringLiteral("remote/executable")).toString());
    executable->setPlaceholderText(tr("Executable with symbols (optional)"));
    auto* browse = new QPushButton(tr("&Browse..."));
    auto* executableRow = new QHBoxLayout;
    executableRow->addWidget(executable);
    executableRow->addWidget(browse);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    auto* layout = new QVBoxLayout(&dialog);
    layout->addWidget(new QLabel(tr("gdbserver or gdb stub (host:port):")));
    layout->addWidget(address);
    layout->addLayout(executableRow);
    layout->addWidget(buttons);
    connect(browse, &QPushButton::clicked, &dialog, [&dialog, executable] {
        const QString path = QFileDialog::getOpenFileName(&dialog, tr("Executable"));
        if (!path.isEmpty())
            executable->setText(path);
    });
    connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    if (dialog.exec() != QDialog::Accepted || address->text().trimmed().isEmpty())
        return;
    traceAction("Connect remote");
    settings.setValue(QStringLiteral("remote/address"), address->text().trimmed());
    settings.setValue(QStringLiteral("remote/executable"), executable->text().trimmed());
    m_session->connectRemote(address->text(), executable->text());
}

void MainWindow::findPattern(std::uint64_t address)
{
    QDialog dialog(this);
    dialog.setWindowTitle(tr("Find Pattern..."));
    auto* pattern = new QLineEdit;
    pattern->setFont(theme::monospaceFont());
    pattern->setPlaceholderText(tr("Hex bytes, ? for wildcards: 48 8B ?? 05"));
    pattern->setMinimumWidth(420);
    auto* scope = new QComboBox;
    scope->addItems({tr("Current module"), tr("Entire memory")});
    auto* problem = new QLabel;
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    auto* layout = new QVBoxLayout(&dialog);
    layout->addWidget(pattern);
    layout->addWidget(problem);
    layout->addWidget(scope);
    layout->addWidget(buttons);
    const auto check = [this, pattern, problem]() -> bool {
        const QString error = pattern->text().trimmed().isEmpty() ? QString() : m_session->patternError(pattern->text());
        problem->setText(error);
        return !pattern->text().trimmed().isEmpty() && error.isEmpty();
    };
    connect(pattern, &QLineEdit::textChanged, &dialog, [check] { check(); });
    connect(buttons, &QDialogButtonBox::accepted, &dialog, [&dialog, check] {
        if (check())
            dialog.accept();
    });
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    if (dialog.exec() != QDialog::Accepted)
        return;
    traceAction("Find pattern");
    m_session->searchPattern(address, pattern->text(), scope->currentIndex() == 1);
}

/// "1 byte", "7 bytes".
static QString byteCount(int count)
{
    return count == 1 ? MainWindow::tr("1 byte") : MainWindow::tr("%1 bytes").arg(count);
}

void MainWindow::assembleAt(std::uint64_t address, const QString& text, int size)
{
    const QString where = m_session->formatAddress(address);
    QDialog dialog(this);
    dialog.setWindowTitle(tr("Assemble at %1").arg(where));
    auto* edit = new QLineEdit(text);
    edit->setFont(theme::monospaceFont());
    edit->setMinimumWidth(480);
    edit->selectAll();
    // Like x64dbg, show the encoding while typing, so a mistake is seen before it is written.
    auto* encoding = new QLabel;
    encoding->setFont(theme::monospaceFont());
    encoding->setWordWrap(true);
    encoding->setTextInteractionFlags(Qt::TextSelectableByMouse);
    encoding->setAlignment(Qt::AlignLeft | Qt::AlignTop);
    // Room for the bytes and a warning; the dialog doesn't grow when the text wraps.
    encoding->setMinimumHeight(3 * QFontMetrics(encoding->font()).lineSpacing());
    auto* fill = new QCheckBox(tr("Fill with NOP's"));
    fill->setChecked(true);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    auto* layout = new QVBoxLayout(&dialog);
    layout->addWidget(edit);
    layout->addWidget(encoding);
    layout->addWidget(fill);
    layout->addWidget(buttons);

    // Shows the encoding of the current text and returns its size, or -1 if it doesn't assemble.
    const auto show = [this, address, size, edit, encoding]() -> int {
        if (edit->text().trimmed().isEmpty()) {
            encoding->clear();
            return -1;
        }
        const Encoding result = m_session->encode(address, edit->text());
        if (result.size < 0) {
            encoding->setText(tr("Error: %1").arg(qs(result.error)));
            return -1;
        }
        QString message = tr("%1 (%2)").arg(qs(result.bytes), byteCount(result.size));
        if (size > 0 && result.size > size)
            message += QLatin1Char('\n')
                + tr("Longer than the %1-byte instruction here: it also overwrites the code after it.").arg(size);
        encoding->setText(message);
        return result.size;
    };
    auto* typing = new QTimer(&dialog);
    typing->setSingleShot(true);
    typing->setInterval(150);
    connect(typing, &QTimer::timeout, &dialog, [show] { show(); });
    connect(edit, &QLineEdit::textChanged, typing, qOverload<>(&QTimer::start));
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    connect(buttons, &QDialogButtonBox::accepted, &dialog, [&dialog, &show, typing, size, where] {
        typing->stop();
        const int encoded = show();
        if (encoded < 0)
            return; // the error is shown, and the text stays for correcting
        if (size > 0 && encoded > size
            && QMessageBox::question(&dialog, tr("Assemble"),
                   tr("The new code is %1, longer than the %2-byte instruction at %3. "
                      "The rest overwrites the code that follows.\n\nWrite it anyway?")
                       .arg(byteCount(encoded))
                       .arg(size)
                       .arg(where))
                != QMessageBox::Yes)
            return;
        dialog.accept();
    });
    show();
    if (dialog.exec() != QDialog::Accepted)
        return;
    traceAction("Assemble");
    m_session->assemble(address, edit->text(), fill->isChecked());
}

void MainWindow::editComment(std::uint64_t address)
{
    bool ok = false;
    const QString text = QInputDialog::getText(this, tr("Add comment at %1").arg(m_session->formatAddress(address)),
        tr("Comment:"), QLineEdit::Normal, m_session->commentAt(address), &ok);
    if (!ok)
        return;
    traceAction("Comment");
    m_session->setComment(address, text);
}

void MainWindow::editLabel(std::uint64_t address)
{
    QString name = m_session->labelAt(address);
    QString problem;
    for (;;) {
        bool ok = false;
        const QString prompt = problem.isEmpty() ? tr("Label:") : tr("%1\n\nLabel:").arg(problem);
        name = QInputDialog::getText(this, tr("Add label at %1").arg(m_session->formatAddress(address)), prompt,
            QLineEdit::Normal, name, &ok);
        if (!ok)
            return;
        problem = m_session->setLabel(address, name);
        if (problem.isEmpty())
            break;
    }
    traceAction("Label");
}

void MainWindow::editBytes(std::uint64_t address, int size, bool code)
{
    QStringList current;
    for (const std::int16_t byte : m_session->readMemory(address, qMax(size, 1)))
        current << (byte < 0 ? QStringLiteral("??") : QStringLiteral("%1").arg(byte, 2, 16, QLatin1Char('0')).toUpper());
    const QString title = tr("Edit data at %1").arg(m_session->formatAddress(address));
    QString hex = current.join(QLatin1Char(' '));
    for (;;) {
        bool ok = false;
        hex = QInputDialog::getText(this, title, tr("Hex:"), QLineEdit::Normal, hex, &ok);
        if (!ok)
            return;
        const int count = m_session->hexByteCount(hex);
        if (count < 0) {
            QMessageBox::warning(this, title, tr("\"%1\" is not a list of hex bytes.").arg(hex));
            continue;
        }
        if (size > 0 && count > size
            && QMessageBox::question(this, title,
                   (code ? tr("That is %1, more than the selected %2-byte instruction. "
                              "The rest overwrites the code that follows.\n\nWrite it anyway?")
                         : tr("That is %1, more than the %2 selected bytes. "
                              "The rest overwrites the bytes that follow.\n\nWrite it anyway?"))
                       .arg(byteCount(count))
                       .arg(size))
                != QMessageBox::Yes)
            continue;
        break;
    }
    traceAction("Edit bytes");
    m_session->writeBytes(address, hex);
}

void MainWindow::showPatches()
{
    traceAction("Patches");
    QDialog dialog(this);
    dialog.setWindowTitle(tr("Patches"));
    dialog.resize(760, 400);
    auto* table = new TableView({tr("Address"), tr("Module"), tr("Size"), tr("Old"), tr("New")});
    table->setSelectionMode(QAbstractItemView::ExtendedSelection);
    auto* restore = new QPushButton(tr("&Restore selected"));
    auto* restoreAll = new QPushButton(tr("Restore &all"));
    auto* exportButton = new QPushButton(tr("&Export..."));
    // Patches from an earlier process or session, which this one doesn't have.
    auto* reapply = new QPushButton;
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Close);
    // Enter closes; restoring is never the default.
    buttons->button(QDialogButtonBox::Close)->setDefault(true);
    for (QPushButton* button : {reapply, restore, restoreAll, exportButton}) {
        button->setAutoDefault(false);
        buttons->addButton(button, QDialogButtonBox::ActionRole);
    }
    auto* layout = new QVBoxLayout(&dialog);
    layout->addWidget(table);
    layout->addWidget(buttons);

    // One row per patch: a run of patched bytes, which has to be restored as a whole.
    auto sizes = std::make_shared<QMap<std::uint64_t, int>>();
    const auto refresh = [this, table, sizes, reapply] {
        const int saved = m_session->savedPatchCount();
        reapply->setText(tr("Rea&pply %n saved byte(s)", nullptr, saved));
        reapply->setVisible(saved > 0);
        reapply->setEnabled(m_session->debugState() == Paused);
        QList<PatchRow> bytes;
        for (const PatchRow& row : m_session->patchRows())
            bytes << row;
        std::sort(bytes.begin(), bytes.end(), [](const PatchRow& a, const PatchRow& b) { return a.address < b.address; });
        const auto hexByte = [](std::uint8_t b) { return QStringLiteral("%1").arg(b, 2, 16, QLatin1Char('0')).toUpper(); };
        QList<QStringList> rows;
        QList<std::uint64_t> keys;
        sizes->clear();
        for (qsizetype i = 0; i < bytes.size();) {
            qsizetype end = i + 1;
            while (end < bytes.size() && bytes[end].address == bytes[end - 1].address + 1
                   && qs(bytes[end].module) == qs(bytes[i].module))
                ++end;
            QStringList before;
            QStringList after;
            for (qsizetype j = i; j < end; ++j) {
                before << hexByte(bytes[j].original);
                after << hexByte(bytes[j].patched);
            }
            rows << QStringList{m_session->formatAddress(bytes[i].address), qs(bytes[i].module),
                QString::number(end - i), before.join(QLatin1Char(' ')), after.join(QLatin1Char(' '))};
            keys << bytes[i].address;
            sizes->insert(bytes[i].address, int(end - i));
            i = end;
        }
        table->setRows(rows, keys);
    };
    const auto restorePatches = [this, &dialog, table, sizes](bool all) {
        QList<std::uint64_t> starts;
        if (all) {
            starts = sizes->keys();
        } else {
            for (const QModelIndex& index : table->selectionModel()->selectedRows())
                starts << table->item(index.row(), 0)->data(Qt::UserRole).toULongLong();
        }
        if (starts.isEmpty())
            return;
        const QString what = starts.size() == 1 ? tr("the patch at %1").arg(m_session->formatAddress(starts.first()))
                                                : tr("%1 patches").arg(starts.size());
        if (QMessageBox::question(&dialog, tr("Restore"), tr("Write back the original bytes of %1?").arg(what))
            != QMessageBox::Yes)
            return;
        traceAction("Restore patches");
        for (const std::uint64_t start : starts)
            m_session->restorePatches(start, std::uint64_t(sizes->value(start, 1)));
    };
    refresh();
    connect(m_session, &DebugSession::memoryChanged, &dialog, refresh);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    connect(restore, &QPushButton::clicked, &dialog, [restorePatches] { restorePatches(false); });
    connect(restoreAll, &QPushButton::clicked, &dialog, [restorePatches] { restorePatches(true); });
    connect(reapply, &QPushButton::clicked, &dialog, [this] {
        traceAction("Reapply patches");
        m_session->reapplyPatches();
    });
    connect(m_session, &DebugSession::stateChanged, &dialog, refresh);
    connect(exportButton, &QPushButton::clicked, &dialog, [this, &dialog] {
        const QString path = QFileDialog::getSaveFileName(&dialog, tr("Save patched file"));
        if (!path.isEmpty())
            m_session->exportPatches(path);
    });
    connect(table, &TableView::rowActivated, &dialog, [this, &dialog](std::uint64_t address) {
        dialog.accept();
        onGotoRequested(CpuWidget::Disassembly, address);
    });
    dialog.exec();
}

void MainWindow::showAnnotations(int kind)
{
    static const char* titles[] = {QT_TR_NOOP("Comments"), QT_TR_NOOP("Labels"), QT_TR_NOOP("Bookmarks")};
    kind = qBound(0, kind, 2);
    QDialog dialog(this);
    dialog.setWindowTitle(tr(titles[kind]));
    dialog.resize(640, 400);
    // A bookmark has no text of its own; its row shows the label of its address.
    auto* table = new TableView({tr("Address"), tr("Module"), kind == 0 ? tr("Comment") : tr("Label")});
    auto* remove = new QPushButton(tr("&Delete"));
    remove->setAutoDefault(false);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Close);
    buttons->addButton(remove, QDialogButtonBox::ActionRole);
    auto* layout = new QVBoxLayout(&dialog);
    layout->addWidget(table);
    layout->addWidget(buttons);
    const auto refresh = [this, table, kind] {
        QList<QStringList> rows;
        QList<std::uint64_t> keys;
        for (const AnnotationRow& row : m_session->annotationRows(kind)) {
            rows << QStringList{m_session->formatAddress(row.address), qs(row.module), qs(row.text)};
            keys << row.address;
        }
        table->setRows(rows, keys);
    };
    const auto removeCurrent = [this, table, kind](std::uint64_t address) {
        if (address == TableView::NoKey)
            return;
        traceAction("Delete annotation");
        if (kind == 0)
            m_session->setComment(address, QString());
        else if (kind == 1)
            m_session->setLabel(address, QString());
        else
            m_session->toggleBookmark(address);
    };
    table->addRowAction(QKeySequence::Delete, tr("Delete"), removeCurrent);
    refresh();
    connect(m_session, &DebugSession::memoryChanged, &dialog, refresh);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    connect(remove, &QPushButton::clicked, &dialog, [table, removeCurrent] { removeCurrent(table->currentKey()); });
    connect(table, &TableView::rowActivated, &dialog, [this, &dialog](std::uint64_t address) {
        dialog.accept();
        onGotoRequested(CpuWidget::Disassembly, address);
    });
    dialog.exec();
}

void MainWindow::editBreakpoint(std::uint64_t address)
{
    // As in x64dbg, Shift+F2 on a line without a breakpoint sets one.
    const std::uint32_t number = m_session->breakpointNumberAt(address);
    QString condition;
    for (const BreakpointRow& row : m_session->breakpointRows()) {
        if (number != 0 && row.number == number)
            condition = qs(row.condition);
    }
    QDialog dialog(this);
    dialog.setWindowTitle(number == 0 ? tr("Set breakpoint at %1").arg(m_session->formatAddress(address))
                                      : tr("Edit breakpoint at %1").arg(m_session->formatAddress(address)));
    auto* conditionEdit = new QLineEdit(condition);
    conditionEdit->setPlaceholderText(tr("Always break, e.g. rax==5"));
    auto* logEdit = new QLineEdit(m_session->logTextAt(address));
    logEdit->setPlaceholderText(tr("No log, e.g. rdi={rdi} count={d:rcx}"));
    auto* form = new QFormLayout;
    form->addRow(tr("Break condition:"), conditionEdit);
    form->addRow(tr("Log text:"), logEdit);
    auto* note = new QLabel(tr("The log text is written each time the breakpoint is reached. To log without "
                               "stopping, use the condition 0."));
    note->setWordWrap(true);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    auto* layout = new QVBoxLayout(&dialog);
    layout->addLayout(form);
    layout->addWidget(note);
    layout->addWidget(buttons);
    dialog.resize(qMax(560, dialog.sizeHint().width()), dialog.sizeHint().height());
    if (dialog.exec() != QDialog::Accepted)
        return;
    traceAction("Edit breakpoint");
    m_session->editBreakpoint(address, conditionEdit->text(), logEdit->text());
}

QStringList MainWindow::shortcutConflicts() const
{
    QMap<QString, QStringList> owners;
    for (QAction* action : findChildren<QAction*>()) {
        // View-local actions (F2, Enter, Ctrl+G in each view) only apply to their own widget.
        if (action->shortcutContext() != Qt::ApplicationShortcut)
            continue;
        for (const QKeySequence& key : action->shortcuts()) {
            if (!key.isEmpty())
                owners[key.toString()] << action->text();
        }
    }
    for (QAction* menu : menuBar()->actions()) {
        const QString text = menu->text();
        const qsizetype amp = text.indexOf(QLatin1Char('&'));
        if (amp >= 0 && amp + 1 < text.size())
            owners[QKeySequence(QStringLiteral("Alt+") + text.at(amp + 1).toUpper()).toString()] << text;
    }
    QStringList conflicts;
    for (auto it = owners.cbegin(); it != owners.cend(); ++it) {
        if (it.value().size() > 1)
            conflicts << QStringLiteral("%1: %2").arg(it.key(), it.value().join(QStringLiteral(", ")));
    }
    return conflicts;
}

void MainWindow::runSmokeTest(const QString& screenshotPath)
{
    const QStringList conflicts = shortcutConflicts();
    if (!conflicts.isEmpty()) {
        for (const QString& c : conflicts)
            std::fprintf(stderr, "SHORTCUT CONFLICT %s\n", qPrintable(c));
        QTimer::singleShot(0, this, [] { QApplication::exit(4); });
        return;
    }
    QTimer::singleShot(30000, this, [] {
        std::fprintf(stderr, "SMOKE FAIL: timed out\n");
        QApplication::exit(2);
    });

    auto finish = [this, screenshotPath] {
        showTab(m_cpu);
        // Give background memory fetches time to arrive and repaint.
        QTimer::singleShot(1500, this, [this, screenshotPath] {
            const bool saved = grab().save(screenshotPath);
            const std::uint64_t pc = m_session->currentAddress();
            std::printf("SMOKE %s: %s; paused at %s %s\n", saved ? "OK" : "FAIL", qPrintable(m_gdbVersion),
                qPrintable(m_session->formatAddress(pc)), qPrintable(m_session->label(pc)));
            std::fflush(stdout);
            QApplication::exit(saved ? 0 : 3);
        });
    };
    if (m_pendingExecutable.isEmpty()) {
        connect(m_session, &DebugSession::gdbReady, this, finish, Qt::SingleShotConnection);
        return;
    }
    // First pause: system breakpoint; F9 then stops at the entry breakpoint.
    auto pauses = std::make_shared<int>(0);
    connect(m_session, &DebugSession::paused, this, [this, pauses, finish](std::uint64_t) {
        if (++*pauses == 1)
            m_session->run();
        else if (*pauses == 2)
            finish();
    });
}
