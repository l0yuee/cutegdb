#pragma once

#include <QElapsedTimer>
#include <QMainWindow>
#include <cstdint>

class CpuWidget;
class DebugSession;
class QLabel;
class QLineEdit;
class QMenu;
class QPlainTextEdit;
class QTabWidget;

class MainWindow : public QMainWindow {
    Q_OBJECT

public:
    explicit MainWindow(QWidget* parent = nullptr);
    ~MainWindow() override;

    // Opens and starts debugging `path` (x64dbg: File → Open), once gdb is ready. A bare name is
    // looked up in PATH. Without `argumentsGiven`, the arguments last used for the program apply.
    void openExecutable(const QString& path, const QStringList& arguments = {}, bool argumentsGiven = false);
    // Runs to the entry breakpoint, saves a screenshot of the CPU tab to `screenshotPath` and exits.
    void runSmokeTest(const QString& screenshotPath);
    // Key sequences bound to more than one action or menu mnemonic, as "key: owner, owner".
    QStringList shortcutConflicts() const;

private:
    void createTabs();
    void createMenus();
    void createPluginsMenu();
    void applyPluginSelection();
    void showPluginStatus();
    void createCommandBar();
    void createStatusBar();
    QAction* addAction(QMenu* menu, const QString& text, const char* shortcutId);
    void showTab(QWidget* tab);
    void setDebugState(int state);
    // Enables the run and step actions that make sense in the current state.
    void updateActionStates();
    QWidget* createNotesTab();
    QWidget* createSourceTab();
    void updateTitle();
    void appendLog(const QString& text);
    void appendOutput(const QString& text);
    void flushLog();
    void findInLog(bool backward);
    void saveLog();
    void openFileDialog();
    void fillRecentMenu();
    void changeCommandLine();
    QWidget* createLogTab();
    void askGotoExpression(int view);
    void onGotoRequested(int view, std::uint64_t address);
    void editBreakpoint(std::uint64_t address);
    void assembleAt(std::uint64_t address, const QString& text, int size);
    void editComment(std::uint64_t address);
    void editLabel(std::uint64_t address);
    void editBytes(std::uint64_t address, int size, bool code);
    void showPatches();
    // kind: 0 comments, 1 labels, 2 bookmarks.
    void showAnnotations(int kind);
    void findPattern(std::uint64_t address);
    void showAttachDialog();
    void showRemoteDialog();
    void showTraceDialog(bool over);

protected:
    void closeEvent(QCloseEvent* event) override;
    // A program dropped on the window is opened, as in x64dbg.
    void dragEnterEvent(QDragEnterEvent* event) override;
    void dropEvent(QDropEvent* event) override;
    bool eventFilter(QObject* watched, QEvent* event) override;

private:

    DebugSession* m_session;
    CpuWidget* m_cpu;
    QWidget* m_references;
    class GraphView* m_graph;
    class ScriptView* m_script;
    QWidget* m_trace;
    class QMenu* m_recentMenu = nullptr;
    // When the last trace ended.
    QElapsedTimer m_traceEnded;
    class QComboBox* m_commandType;
    QTabWidget* m_tabs;
    enum ActionNeeds { Always, CanRun, NeedsPause, CanPause, CanRestart, NeedsProcess };
    QList<QPair<QAction*, ActionNeeds>> m_stateActions;
    QPlainTextEdit* m_log;
    QLineEdit* m_input;
    QWidget* m_logFindRow = nullptr;
    QLineEdit* m_logFind = nullptr;
    // Log text waiting to be added, with whether the program wrote it; added together by a timer.
    QList<QPair<QString, bool>> m_pendingLog;
    class QTimer* m_logTimer = nullptr;
    QLineEdit* m_command;
    QStringList m_history;
    int m_historyIndex = 0;
    class QStringListModel* m_completions = nullptr;
    void updateCompletions();
    QLabel* m_stateLabel;
    QLabel* m_messageLabel;
    QList<class QAction*> m_pluginActions;
    QString m_gdbVersion;
    bool m_gdbReady = false;
    QString m_pendingExecutable;
};
