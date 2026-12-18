#pragma once

// The app backend's one job (spec/APP-v1-alpha.md sections 2 and 4): run
// xmr-pilot, forward the view's calls to it as commands, and publish what it
// says. It holds no secret and runs no Monero logic.
//
// Everything is asynchronous. The backend shares one thread and event loop
// with the Qt Remote Objects source the view talks to, so a blocking call here
// (QProcess::waitFor*, a sleep) would freeze the view's properties and calls.

#include "pilot_protocol.h"

#include <QHash>
#include <QJsonObject>
#include <QList>
#include <QObject>
#include <QProcess>
#include <QProcessEnvironment>
#include <QString>
#include <QElapsedTimer>
#include <QTimer>

#include <functional>
#include <memory>

namespace xmr_alpha {

class PilotBridge : public QObject
{
    Q_OBJECT

public:
    struct Options {
        QString dataDir;                  // the backend's instance persistence path
        PilotPaths paths;
        QProcessEnvironment environment;  // already curated
        QString homeDir;                  // written as "~" in anything shown or logged
        int helloTimeoutMs = 15000;       // from start to the hello line
        int replyTimeoutMs = 60000;       // every command is answered once accepted
        int shutdownGraceMs = 8000;       // Basecamp allows aboutToUnload 10 s; then the
                                          // pilot's group and every reported child group are killed
        int stableRunMs = 60000;          // a run this long resets the restart backoff
        int recheckMs = 5000;             // how often missing programs are looked for again
        int restartBaseMs = 1000;         // first restart delay; doubles per crash
    };

    explicit PilotBridge(Options options, QObject* parent = nullptr);
    ~PilotBridge() override;

    // Checks the programs and the data folder, then starts xmr-pilot. A missing
    // program is reported through error() and looked for again every recheckMs.
    void start();

    bool isRunning() const { return m_running; }
    QString error() const { return m_error; }
    QString stateJson() const { return m_stateJson; }

    // What the running pilot's hello said: "fake": true (spec section 4). It is
    // copied into every stateJson as "fake": true.
    bool isFake() const { return m_fake; }

    // The process groups of the pilot's long-running children, from its last
    // "children" event (spec sections 2 and 4). Never forwarded to the view.
    QList<qint64> childGroups() const { return m_childGroups; }

    // Groups an earlier pilot reported before it crashed, kept until they are
    // gone (pruned with kill(-g, 0)) and killed at unload with the rest: the
    // new pilot's stale sweep does not reach all of them (review-app H2).
    QList<qint64> orphanGroups() const { return m_orphanGroups; }

    // Called from the unload watchdog's own thread, not the event loop's,
    // once the pilot is gone or at the deadline, after the watchdog killed
    // the pilot's group and every reported group: the unload is bounded even
    // if the host does not dispatch this module's events while it waits
    // (review-app M1). Must be thread-safe, as
    // LogosModuleContext::unloadFinished() is. shutdownFinished() is still
    // emitted on the event loop when it runs; a second call is harmless.
    void setUnloadFinisher(std::function<void()> finisher) { m_finisher = std::move(finisher); }

    // Sends one command. Whatever goes wrong comes back as notice("error", ...),
    // or, for reveal_payment and funder_details, as paymentDetails(agreementId,
    // {"error": ...}), so the panel waiting for it hears about it. For
    // funder_details the backend passes agreementId "funder" (spec section 5).
    void command(const QString& cmd, const QJsonObject& fields = QJsonObject(),
                 const QString& agreementId = QString());

    // R3-D3: the certificates the pilot showed and refused (node_pin_mismatch
    // events). 0.2.1 (design 1.7): at most one per (mode, node), the newest
    // (VR2-1, per node), so several nodes can wait at once. They travel in
    // every stateJson as "node_pins" (withNodePins) until the user answers
    // that one, the pilot stops, or a start of that mode is sent (it asks
    // every node again). A running stack keeps them: its waiting observers
    // need the answer while it runs (D4).
    QList<NodePin> nodePins() const { return m_nodePins; }

    // The user's confirmed answer to one of nodePins(): sends
    // {"cmd":"accept_node_pin","node":N,"fingerprint":HEX} only when N and
    // HEX are exactly a certificate the pilot showed; anything else is
    // refused with an error notice and nothing is sent. The reply drops that
    // question (only it) from nodePins(); a successful one adds an info
    // notice: the waiting observers start now when the stack of that mode
    // runs (or starts), else the next start uses it (0.2.1, design 1.7).
    // Nothing is ever accepted without this call.
    void acceptNodePin(const QString& node, const QString& fingerprint);

    // Unload: sends shutdown and closes stdin, then, when xmr-pilot has exited
    // or shutdownGraceMs have passed, whichever is first, kills the pilot's
    // process group and every group of its last "children" event, and emits
    // shutdownFinished(). Returns false when nothing was running and no child
    // group was reported (it kills those groups at once if any were).
    bool beginShutdown();

Q_SIGNALS:
    void stateChanged(const QString& stateJson);
    void runningChanged(bool running);
    void errorChanged(const QString& error);
    void notice(const QString& level, const QString& text);
    void paymentDetails(const QString& agreementId, const QString& json);
    void shutdownFinished();

private:
    enum class Phase {
        Idle,          // start() not called yet
        Waiting,       // a program is missing; looked for again on a timer
        Starting,      // started, no hello yet
        Running,       // hello received
        Restarting,    // stopped unexpectedly; restart timer armed
        Blocked,       // cannot work with this pilot (protocol, data folder); no restart
        ShuttingDown,  // beginShutdown() called
        Stopped,       // shut down
    };

    struct Pending {
        QString cmd;
        QString agreementId;
        QString mode;          // accept_node_pin: the question's mode
        QString fingerprint;   // accept_node_pin: the certificate answered
    };

    void tryLaunch();
    void launch();
    void onStdout();
    void onStderr();
    void handleLine(const QByteArray& bytes);
    void handleReply(const PilotLine& line);
    // command() with the pending entry already made (acceptNodePin's carries
    // the question's mode and certificate).
    void send(const QJsonObject& fields, const Pending& pending);
    // Whether the pilot's last state shows the stack of `mode` running or
    // starting: an accepted node's waiting observers then start now (D4).
    bool stackRuns(const QString& mode) const;
    void onFinished(int exitCode, QProcess::ExitStatus status);
    void onProcessError(QProcess::ProcessError error);
    void onKillDeadline();
    void processGone();
    void scheduleRestart(const QString& what);
    void block(const QString& why);
    void endProcess();
    void finishShutdown();
    void killGroup();
    void killChildGroups();
    void pruneOrphanGroups();
    QList<qint64> allChildGroups() const;
    void startWatchdog();
    void stopWatchdog();
    QString withFake(const QJsonObject& state) const;
    // A state from the pilot (event or status reply): kept, then published
    // with the waiting pins.
    void takeState(const QJsonObject& state);
    // The last pilot state with the fake flag and the waiting pins, or
    // nothing when no state is held.
    void publishState();
    // The questions of (mode, node), only the one showing `got` when it is
    // given; true if any was dropped. Publishes nothing.
    bool removeNodePins(const QString& mode, const QString& node, const QString& got = QString());
    bool dropModeNodePins(const QString& mode); // true if any was dropped
    void clearNodePins();
    void failPending(const QString& why);
    void refuse(const Pending& pending, const QString& text);
    QString nextId();
    void setRunning(bool running);
    void setError(const QString& error);
    void setState(const QString& stateJson);

    Options m_options;
    Phase m_phase = Phase::Idle;
    QProcess* m_process = nullptr;
    qint64 m_pid = 0;
    bool m_stdinClosed = false;
    bool m_helloSeen = false;
    bool m_fake = false;
    QList<qint64> m_childGroups;
    QList<qint64> m_orphanGroups;
    struct Watchdog;
    std::shared_ptr<Watchdog> m_watchdog;
    std::function<void()> m_finisher;
    QElapsedTimer m_shutdownClock;
    bool m_skipLine = false;
    bool m_skipStderr = false;
    QByteArray m_stdout;
    QByteArray m_stderr;
    QString m_lastStderr;
    QString m_crashReason;
    bool m_running = false;
    QString m_error;
    QString m_stateJson;
    QJsonObject m_pilotState;      // the pilot's last state, as it sent it
    bool m_havePilotState = false;
    QList<NodePin> m_nodePins;     // R3-D3: shown, not yet answered; one per (mode, node)
    QString m_requestedMode;       // the last set_mode sent, until a state names it
    int m_crashes = 0;
    quint64 m_nextId = 0;
    QHash<QString, Pending> m_pending;
    QTimer m_helloTimer;
    QTimer m_restartTimer;
    QTimer m_recheckTimer;
    QTimer m_stableTimer;
    QTimer m_killTimer;
};

} // namespace xmr_alpha
