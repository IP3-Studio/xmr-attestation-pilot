#include "pilot_bridge.h"

#include <QDir>
#include <QFile>
#include <QJsonDocument>
#include <QtGlobal>

#include <cerrno>
#include <chrono>
#include <mutex>
#include <thread>
#include <vector>

#include <signal.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

namespace xmr_alpha {

// The unload watchdog's shared state (startWatchdog). The thread holds the
// mutex while it kills and calls the finisher; the bridge takes it to cancel,
// so the finisher never runs after the bridge is gone.
struct PilotBridge::Watchdog {
    std::recursive_mutex mutex;
    bool cancelled = false;
};

namespace {

constexpr int kMaxStderrLineChars = 300;
constexpr int kMaxStderrBytes = 64 * 1024;

QString compact(const QJsonObject& object)
{
    return QString::fromUtf8(QJsonDocument(object).toJson(QJsonDocument::Compact));
}

QString seconds(int ms)
{
    return (ms % 1000 == 0) ? QString::number(ms / 1000) : QString::number(ms / 1000.0, 'f', 1);
}

// What the hello's one log line says (0.2.1, design D24): "protocol 2,
// version 0.2.1, package 0.2.1, platform darwin-arm64, resources bundled",
// then ", fake" for the fake pilot. The version is redacted as before; the
// other three are isHelloWord or "?" (parsePilotLine).
QString helloWords(const PilotLine& line, const QString& homeDir)
{
    return QStringLiteral("protocol %1, version %2, package %3, platform %4, resources %5%6")
        .arg(QString::number(line.protocol), redactPaths(line.version, homeDir), line.packageVersion,
             line.platform, line.resources, line.fake ? QStringLiteral(", fake") : QString());
}

} // namespace

PilotBridge::PilotBridge(Options options, QObject* parent)
    : QObject(parent)
    , m_options(std::move(options))
{
    for (QTimer* timer : { &m_helloTimer, &m_restartTimer, &m_stableTimer, &m_killTimer })
        timer->setSingleShot(true);
    connect(&m_helloTimer, &QTimer::timeout, this, [this] {
        m_crashReason = QStringLiteral("xmr-pilot did not say hello within %1 s").arg(seconds(m_options.helloTimeoutMs));
        killGroup();
    });
    connect(&m_restartTimer, &QTimer::timeout, this, &PilotBridge::tryLaunch);
    connect(&m_recheckTimer, &QTimer::timeout, this, &PilotBridge::tryLaunch);
    connect(&m_stableTimer, &QTimer::timeout, this, [this] { m_crashes = 0; });
    connect(&m_killTimer, &QTimer::timeout, this, &PilotBridge::onKillDeadline);
}

PilotBridge::~PilotBridge()
{
    stopWatchdog();
    if (!m_process)
        return;
    m_process->disconnect(this);
    if (m_process->state() == QProcess::NotRunning) {
        delete m_process;
        return;
    }
    // Basecamp's host never deletes a module, so this runs only outside it
    // (tests), or if a host changes that. The pilot is told to stop the way the
    // contract's end-of-file rule expects, and the QProcess is left to it on
    // purpose: its destructor would SIGKILL the pilot, orphaning the stack the
    // pilot would otherwise stop, and log the program's absolute path.
    if (!m_stdinClosed) {
        m_process->write(encodeCommand(nextId(), QStringLiteral("shutdown")));
        m_process->closeWriteChannel();
    }
}

void PilotBridge::start()
{
    if (m_phase != Phase::Idle)
        return;
    if (m_options.dataDir.isEmpty()) {
        block(QStringLiteral("Basecamp gave this app no data folder, so xmr-pilot cannot start. "
                             "Close the app and open it again."));
        return;
    }
    // The pilot keeps both modes' observers, coordinator and chain here
    // (spec section 3): owner-only, like everything else of the alpha's.
    const QByteArray dir = QFile::encodeName(m_options.dataDir);
    if (!QDir().mkpath(m_options.dataDir) || ::chmod(dir.constData(), 0700) != 0) {
        block(QStringLiteral("The app's data folder could not be prepared, so xmr-pilot cannot start."));
        return;
    }
    tryLaunch();
}

void PilotBridge::tryLaunch()
{
    if (m_phase != Phase::Idle && m_phase != Phase::Waiting && m_phase != Phase::Restarting)
        return;
    const QStringList missing = missingPrograms(m_options.paths);
    if (!missing.isEmpty()) {
        m_phase = Phase::Waiting;
        setError(describeMissingPrograms(m_options.paths, missing, m_options.homeDir));
        if (!m_recheckTimer.isActive())
            m_recheckTimer.start(m_options.recheckMs);
        return;
    }
    m_recheckTimer.stop();
    // The missing-program message is out of date now. A restart's message
    // stays until the pilot says hello, so a pilot that keeps failing to
    // start never flickers back to "no error".
    if (m_phase == Phase::Waiting)
        setError(QString());
    launch();
}

void PilotBridge::launch()
{
    m_phase = Phase::Starting;
    m_helloSeen = false;
    m_fake = false;
    // A new pilot reports its own children. The groups a crashed pilot
    // reported are kept until they are gone: the new pilot's stale sweep does
    // not reach all of them (stagenet LEZ CLIs, a stagenet sequencer), so the
    // unload kills what is left (review-app H2).
    for (const qint64 g : std::as_const(m_childGroups)) {
        if (!m_orphanGroups.contains(g))
            m_orphanGroups << g;
    }
    m_childGroups.clear();
    pruneOrphanGroups();
    m_skipLine = false;
    m_stdinClosed = false;
    m_stdout.clear();
    m_stderr.clear();
    m_skipStderr = false;
    m_lastStderr.clear();
    m_crashReason.clear();
    m_pid = 0;

    auto* process = new QProcess();
    m_process = process;
    process->setProgram(m_options.paths.pilotBin);
    process->setArguments(pilotArguments(m_options.dataDir, m_options.paths));
    // Basecamp's working directory is wherever it was started from; the
    // pilot's is its own data folder.
    process->setWorkingDirectory(m_options.dataDir);
    process->setProcessEnvironment(m_options.environment);
    process->setProcessChannelMode(QProcess::SeparateChannels);
    // Its own session: Basecamp's signals to the host's process group do not
    // reach it, and its process group can be killed as one at the deadline.
    // No inherited descriptors (the host's view channel and token pipe) and
    // default signal dispositions, whatever the host had set.
    process->setUnixProcessParameters(QProcess::UnixProcessFlag::CreateNewSession
                                      | QProcess::UnixProcessFlag::CloseFileDescriptors
                                      | QProcess::UnixProcessFlag::ResetSignalHandlers);
    connect(process, &QProcess::readyReadStandardOutput, this, &PilotBridge::onStdout);
    connect(process, &QProcess::readyReadStandardError, this, &PilotBridge::onStderr);
    connect(process, &QProcess::finished, this, &PilotBridge::onFinished);
    connect(process, &QProcess::errorOccurred, this, &PilotBridge::onProcessError);
    connect(process, &QProcess::started, this, [this, process] {
        if (process == m_process)
            m_pid = process->processId();
    });
    process->start(QIODevice::ReadWrite);
    if (m_process == process && process->processId() > 0)
        m_pid = process->processId();
    if (m_process == process)
        m_helloTimer.start(m_options.helloTimeoutMs);
}

void PilotBridge::onStdout()
{
    if (!m_process)
        return;
    m_stdout += m_process->readAllStandardOutput();
    for (;;) {
        const qsizetype newline = m_stdout.indexOf('\n');
        if (newline < 0)
            break;
        const QByteArray bytes = m_stdout.left(newline);
        m_stdout.remove(0, newline + 1);
        if (m_skipLine) {
            m_skipLine = false;
            continue;
        }
        if (bytes.trimmed().isEmpty())
            continue;
        handleLine(bytes);
        if (!m_process)
            return;
    }
    if (m_stdout.size() > kMaxLineBytes) {
        qWarning("xmr_attestation_alpha: xmr-pilot wrote a line over %d bytes; dropped it", kMaxLineBytes);
        m_stdout.clear();
        m_skipLine = true;
    }
}

void PilotBridge::onStderr()
{
    if (!m_process)
        return;
    m_stderr += m_process->readAllStandardError();
    for (;;) {
        qsizetype newline = m_stderr.indexOf('\n');
        if (m_skipStderr) {
            // The rest of a line cut at kMaxStderrBytes: dropped up to its
            // end, so no fragment of it (the tail of a path or an address)
            // starts a "line" of its own (review-app L1).
            if (newline < 0) {
                m_stderr.clear();
                break;
            }
            m_stderr.remove(0, newline + 1);
            m_skipStderr = false;
            continue;
        }
        bool cut = false;
        if (newline < 0 && m_stderr.size() > kMaxStderrBytes) {
            newline = m_stderr.size();
            cut = true;
        }
        if (newline < 0)
            break;
        const QByteArray bytes = m_stderr.left(newline);
        m_stderr.remove(0, newline + 1);
        if (cut)
            m_skipStderr = true;
        // Spec section 5: the home folder and every absolute path redacted.
        // The pilot's diagnostics carry no secret and no address (section 4);
        // this keeps a path that slips through out of Basecamp's log and out
        // of the restart message the view shows.
        QString text = redactPaths(QString::fromUtf8(bytes).trimmed(), m_options.homeDir);
        if (text.isEmpty())
            continue;
        if (text.size() > kMaxStderrLineChars)
            text = text.left(kMaxStderrLineChars - 1) + QChar(0x2026);
        qInfo("xmr-pilot: %s", qPrintable(text));
        m_lastStderr = text;
    }
}

void PilotBridge::handleLine(const QByteArray& bytes)
{
    // A pilot this app cannot talk to is being stopped; what it says is moot.
    if (m_phase == Phase::Blocked)
        return;
    const PilotLine line = parsePilotLine(bytes);
    if (m_phase == Phase::ShuttingDown || m_phase == Phase::Stopped) {
        // Unloading. A hello now (the pilot started just before the unload)
        // must not bring the bridge back to Running: its clean exit would then
        // look like a crash, schedule a restart and never finish the unload,
        // so the host waited its whole grace (S1's negative control, 10.5 s).
        // Only the children event still matters: it names what is left.
        if (line.kind == PilotLine::Kind::Hello && !m_helloSeen) {
            m_helloSeen = true;
            qInfo("xmr_attestation_alpha: xmr-pilot said hello: %s (while unloading)",
                  qPrintable(helloWords(line, m_options.homeDir)));
        } else if (line.kind == PilotLine::Kind::Children) {
            m_childGroups = line.pgids;
        }
        return;
    }
    if (line.kind == PilotLine::Kind::Invalid) {
        // Never the line itself: a reply to reveal_payment carries an address.
        qWarning("xmr_attestation_alpha: ignored %s from xmr-pilot (%d bytes)",
                 qPrintable(line.problem), int(bytes.size()));
        if (!m_helloSeen)
            block(QStringLiteral("xmr-pilot did not start with its hello line, so this app cannot talk to it. "
                                 "Reinstall XMR Attestation (Alpha); in a developer checkout, rebuild xmr-pilot and this app together."));
        return;
    }
    if (!m_helloSeen) {
        if (line.kind != PilotLine::Kind::Hello) {
            block(QStringLiteral("xmr-pilot did not start with its hello line, so this app cannot talk to it. "
                                 "Reinstall XMR Attestation (Alpha); in a developer checkout, rebuild xmr-pilot and this app together."));
            return;
        }
        // The one log line of the hello: the standalone run checks the
        // protocol number here (spec section 8), and a catalogue install its
        // package version and "resources bundled" (0.2.1, design D24).
        qInfo("xmr_attestation_alpha: xmr-pilot said hello: %s", qPrintable(helloWords(line, m_options.homeDir)));
        if (line.protocol != kProtocol) {
            block(QStringLiteral("xmr-pilot speaks protocol %1 and this app speaks protocol %2. "
                                 "Reinstall XMR Attestation (Alpha); in a developer checkout, rebuild xmr-pilot and this app together.")
                      .arg(line.protocol).arg(kProtocol));
            return;
        }
        m_helloSeen = true;
        m_fake = line.fake;
        // A new pilot holds no shown certificate: an earlier one's answer
        // would be refused (pins.rs keeps them in its memory only).
        clearNodePins();
        m_requestedMode.clear();
        m_helloTimer.stop();
        m_phase = Phase::Running;
        const bool restarted = m_crashes > 0;
        setError(QString());
        setRunning(true);
        m_stableTimer.start(m_options.stableRunMs);
        if (restarted)
            Q_EMIT notice(QStringLiteral("warning"), QStringLiteral("xmr-pilot restarted after it stopped unexpectedly."));
        command(QStringLiteral("status"));
        return;
    }
    switch (line.kind) {
    case PilotLine::Kind::Hello:
        qWarning("xmr_attestation_alpha: ignored a second hello from xmr-pilot");
        return;
    case PilotLine::Kind::State:
        takeState(line.state);
        return;
    case PilotLine::Kind::Notice:
        Q_EMIT notice(line.level, redactPaths(line.text, m_options.homeDir));
        return;
    case PilotLine::Kind::NodePinMismatch: {
        // R3-D3: kept for the view until the user answers. 0.2.1 (design
        // 1.7): one question per (mode, node). A start checks each node on
        // its own and asks about every node that waits, and a join after an
        // answer asks again about a node that still waits; so a new question
        // replaces only the same node's older one (VR2-1's staleness, per
        // node). The other nodes' questions stay: their observers still wait.
        qInfo("xmr_attestation_alpha: xmr-pilot refused the certificate of the %s node %s (%s); asking the user",
              qPrintable(line.pin.mode), qPrintable(line.pin.node), qPrintable(line.pin.host));
        removeNodePins(line.pin.mode, line.pin.node);
        // Five nodes; a misbehaving pilot cannot grow the list without end.
        if (m_nodePins.size() >= 16)
            m_nodePins.removeFirst();
        m_nodePins.append(line.pin);
        publishState();
        return;
    }
    case PilotLine::Kind::Children:
        // Kept for the unload deadline; never forwarded to the view.
        m_childGroups = line.pgids;
        pruneOrphanGroups();
        return;
    case PilotLine::Kind::Reply:
        handleReply(line);
        return;
    case PilotLine::Kind::Invalid:
        return;
    }
}

void PilotBridge::handleReply(const PilotLine& line)
{
    const auto it = m_pending.find(line.id);
    if (it == m_pending.end()) {
        qWarning("xmr_attestation_alpha: xmr-pilot answered a command it was not sent");
        return;
    }
    const Pending pending = it.value();
    m_pending.erase(it);
    if (!line.ok) {
        if (pending.cmd == QLatin1String("status"))
            qWarning("xmr_attestation_alpha: xmr-pilot refused status: %s",
                     qPrintable(redactPaths(line.error, m_options.homeDir)));
        else
            refuse(pending, redactPaths(line.error, m_options.homeDir));
        return;
    }
    // A reply's result is never logged (spec section 5): reveal_payment's and
    // funder_details' carry a Monero address.
    if (pending.cmd == QLatin1String("status")) {
        if (!line.result.isEmpty())
            takeState(line.result);
    } else if (pending.cmd == QLatin1String("accept_node_pin")) {
        // R3-D3: recorded by the pilot. 0.2.1 (design 1.7, D4): with the
        // stack of that mode running (or starting), the pilot starts the
        // observers that waited for the node now; otherwise its next start
        // uses it. The node travels in the pending entry's agreementId, the
        // mode and the certificate in their own fields (acceptNodePin). Only
        // the question answered goes: a newer one about the same node (the
        // join found yet another certificate) and every other node's stay.
        const bool runs = stackRuns(pending.mode);
        if (removeNodePins(pending.mode, pending.agreementId, pending.fingerprint))
            publishState();
        Q_EMIT notice(QStringLiteral("info"),
                      QStringLiteral("The new certificate of the %1 node %2 is trusted. %3")
                          .arg(pending.mode, pending.agreementId,
                               runs ? QStringLiteral("The observers that waited only for it start now.")
                                    : QStringLiteral("The next start uses it.")));
    } else if (pending.cmd == QLatin1String("reveal_payment")
               || pending.cmd == QLatin1String("funder_details")) {
        // Straight to the view's open panel: never stored here, never logged.
        // funder_details comes with agreementId "funder" (spec section 5).
        Q_EMIT paymentDetails(pending.agreementId, compact(line.result));
    }
    // lez_status's result is the lez object it refreshed; the same object
    // reaches the view through the next state event, so it is dropped here.
}

void PilotBridge::command(const QString& cmd, const QJsonObject& fields, const QString& agreementId)
{
    send(fields, Pending { cmd, agreementId, QString(), QString() });
}

void PilotBridge::send(const QJsonObject& fields, const Pending& pending)
{
    const QString& cmd = pending.cmd;
    if (m_phase != Phase::Running || !m_process || m_stdinClosed) {
        refuse(pending, QStringLiteral("xmr-pilot is not running, so nothing was sent."));
        return;
    }
    // VR2-1: a start asks every node again, so the questions of the mode it
    // starts are moot; a mismatch of this start comes back as a new one. The
    // mode is the pilot's, or the one a set_mode sent before it asks for.
    // (0.2.1, design 1.7: unchanged. A running stack no longer drops them.)
    if (cmd == QLatin1String("set_mode")) {
        m_requestedMode = fields.value(QLatin1String("mode")).toString();
    } else if (cmd == QLatin1String("start")) {
        bool changed = dropModeNodePins(m_pilotState.value(QLatin1String("mode")).toString());
        if (!m_requestedMode.isEmpty())
            changed = dropModeNodePins(m_requestedMode) || changed;
        if (changed)
            publishState();
    }
    const QString id = nextId();
    m_pending.insert(id, pending);
    m_process->write(encodeCommand(id, cmd, fields));
    QTimer::singleShot(m_options.replyTimeoutMs, this, [this, id] {
        const auto it = m_pending.find(id);
        if (it == m_pending.end())
            return;
        const Pending pending = it.value();
        m_pending.erase(it);
        refuse(pending, QStringLiteral("xmr-pilot did not answer %1 within %2 s.")
                            .arg(pending.cmd, seconds(m_options.replyTimeoutMs)));
    });
}

void PilotBridge::acceptNodePin(const QString& node, const QString& fingerprint)
{
    // Only exactly a certificate the pilot showed (R3-D3); the pilot checks
    // the same again (pins.rs accept).
    QString mode;
    for (const NodePin& pin : m_nodePins) {
        if (pin.node == node && pin.got == fingerprint)
            mode = pin.mode;
    }
    if (!isNodeName(node) || !isFingerprint(fingerprint) || mode.isEmpty()) {
        Q_EMIT notice(QStringLiteral("error"),
                      QStringLiteral("That is not a node certificate the app is asking about, so nothing was sent. "
                                     "Start the stack again to see the node's certificate."));
        return;
    }
    qInfo("xmr_attestation_alpha: the user trusts the new certificate of the node %s", qPrintable(node));
    // The pilot's command names the node and the certificate; the mode and
    // the certificate stay here for the reply (handleReply, refuse).
    send({ { QStringLiteral("node"), node }, { QStringLiteral("fingerprint"), fingerprint } },
         Pending { QStringLiteral("accept_node_pin"), node, mode, fingerprint });
}

bool PilotBridge::stackRuns(const QString& mode) const
{
    // The pilot's last state: its mode, and that mode's stack.
    if (!m_havePilotState || mode.isEmpty() || m_pilotState.value(QLatin1String("mode")).toString() != mode)
        return false;
    const QString phase = m_pilotState.value(QLatin1String("stack")).toObject().value(QLatin1String("phase")).toString();
    return phase == QLatin1String("running") || phase == QLatin1String("starting");
}

void PilotBridge::refuse(const Pending& pending, const QString& text)
{
    const QString& cmd = pending.cmd;
    const QString& agreementId = pending.agreementId;
    // An unanswered or refused accept_node_pin (the pilot stopped, forgot
    // the certificate, or saw another): the question answered goes; the
    // next start (or a newer question) shows the certificate again if it
    // still differs.
    if (cmd == QLatin1String("accept_node_pin") && removeNodePins(pending.mode, agreementId, pending.fingerprint))
        publishState();
    if (cmd == QLatin1String("status") || cmd == QLatin1String("shutdown"))
        return;
    if (cmd == QLatin1String("reveal_payment") || cmd == QLatin1String("funder_details")) {
        Q_EMIT paymentDetails(agreementId, compact(QJsonObject { { QStringLiteral("error"), text } }));
        return;
    }
    Q_EMIT notice(QStringLiteral("error"), text);
}

void PilotBridge::failPending(const QString& why)
{
    const QHash<QString, Pending> pending = m_pending;
    m_pending.clear();
    for (const Pending& p : pending)
        refuse(p, why);
}

void PilotBridge::onFinished(int exitCode, QProcess::ExitStatus status)
{
    auto* process = qobject_cast<QProcess*>(sender());
    if (!process || process != m_process)
        return;
    const QString why = !m_crashReason.isEmpty() ? m_crashReason
        : status == QProcess::CrashExit ? QStringLiteral("xmr-pilot crashed")
                                        : QStringLiteral("xmr-pilot stopped unexpectedly (exit code %1)").arg(exitCode);
    processGone();
    switch (m_phase) {
    case Phase::ShuttingDown:
        finishShutdown();
        return;
    case Phase::Blocked:
    case Phase::Stopped:
        m_killTimer.stop();
        // What is left in the exited pilot's own group is an orphan.
        killGroup();
        return;
    default:
        // The pilot is gone; what is left in its own group (a wallet RPC it
        // started without a group of its own, which may hold the payer's or
        // the funder's wallet) is an orphan nothing else would stop: killed
        // at once. An open pay intent becomes uncertain (APP 4 rule 3) and
        // the restarted pilot checks the wallet (review-app H1).
        killGroup();
        scheduleRestart(why);
        return;
    }
}

void PilotBridge::onProcessError(QProcess::ProcessError error)
{
    auto* process = qobject_cast<QProcess*>(sender());
    if (!process || process != m_process || error != QProcess::FailedToStart)
        return;
    // No finished() follows a failed start.
    processGone();
    if (m_phase == Phase::ShuttingDown) {
        finishShutdown();
        return;
    }
    if (m_phase == Phase::Blocked || m_phase == Phase::Stopped)
        return;
    scheduleRestart(QStringLiteral("xmr-pilot could not be started; check that it is an executable program"));
}

void PilotBridge::processGone()
{
    m_helloTimer.stop();
    m_stableTimer.stop();
    if (m_process) {
        m_process->disconnect(this);
        m_process->deleteLater();
        m_process = nullptr;
    }
    m_stdout.clear();
    m_crashReason.clear();
    setRunning(false);
    // No supervisor, no state: a stale "running" stack must not stay on screen.
    // Its shown certificates went with it (pins.rs keeps them in memory).
    m_havePilotState = false;
    m_pilotState = QJsonObject();
    m_nodePins.clear();
    m_requestedMode.clear();
    setState(QString());
    failPending(QStringLiteral("xmr-pilot stopped before it answered."));
}

void PilotBridge::scheduleRestart(const QString& what)
{
    ++m_crashes;
    const int delay = restartDelayMs(m_crashes, m_options.restartBaseMs);
    QString text = QStringLiteral("%1. Restarting in %2 s").arg(what, seconds(delay));
    if (m_crashes > 1)
        text += QStringLiteral(" (attempt %1)").arg(m_crashes);
    text += QLatin1Char('.');
    if (!m_lastStderr.isEmpty())
        text += QStringLiteral(" Its last message: %1").arg(m_lastStderr);
    qWarning("xmr_attestation_alpha: %s", qPrintable(text));
    m_phase = Phase::Restarting;
    setError(text);
    m_restartTimer.start(delay);
}

void PilotBridge::block(const QString& why)
{
    qWarning("xmr_attestation_alpha: %s", qPrintable(why));
    m_phase = Phase::Blocked;
    m_helloTimer.stop();
    m_restartTimer.stop();
    m_recheckTimer.stop();
    m_stableTimer.stop();
    setRunning(false);
    m_havePilotState = false;
    m_pilotState = QJsonObject();
    m_nodePins.clear();
    setState(QString());
    failPending(why);
    setError(why);
    endProcess();
}

void PilotBridge::endProcess()
{
    if (!m_process || m_process->state() == QProcess::NotRunning)
        return;
    if (!m_stdinClosed) {
        m_process->write(encodeCommand(nextId(), QStringLiteral("shutdown")));
        if (m_phase == Phase::ShuttingDown) {
            // At unload, written now rather than by the event loop's write
            // notifier: the host may not dispatch this module's events while
            // it waits (review-app M1). At most half a second, once.
            m_process->waitForBytesWritten(500);
        }
        m_process->closeWriteChannel();
        m_stdinClosed = true;
    }
    if (!m_killTimer.isActive())
        m_killTimer.start(m_options.shutdownGraceMs);
}

bool PilotBridge::beginShutdown()
{
    m_restartTimer.stop();
    m_recheckTimer.stop();
    m_helloTimer.stop();
    m_stableTimer.stop();
    if (!m_process || m_process->state() == QProcess::NotRunning) {
        m_phase = Phase::Stopped;
        // A pilot that crashed and was waiting for its restart may have left
        // the children it reported; no restart will sweep them now.
        killChildGroups();
        return false;
    }
    m_phase = Phase::ShuttingDown;
    m_shutdownClock.start();
    qInfo("xmr_attestation_alpha: unloading: telling xmr-pilot to stop (%s s at most)",
          qPrintable(seconds(m_options.shutdownGraceMs)));
    endProcess();
    startWatchdog();
    return true;
}

void PilotBridge::onKillDeadline()
{
    qWarning("xmr_attestation_alpha: xmr-pilot did not stop within %s s; killing its process group%s",
             qPrintable(seconds(m_options.shutdownGraceMs)),
             m_phase == Phase::ShuttingDown ? " and its children's groups" : "");
    if (m_phase == Phase::ShuttingDown)
        finishShutdown();
    else
        killGroup();
}

void PilotBridge::finishShutdown()
{
    if (m_phase != Phase::ShuttingDown)
        return;
    m_killTimer.stop();
    stopWatchdog();
    // Anything still in the pilot's own group goes with it: the processes it
    // started without a group of their own (the wallet RPCs of xmr-monero).
    // Coordinator commands, LEZ CLIs and lez_standalone.py run in groups of
    // their own, as do the long-running children: only the groups the pilot
    // reported in its "children" events (spec section 2), and those an
    // earlier, crashed pilot reported, are killed here. A pilot that stopped
    // cleanly reported none left. (review-app H3: the pilot's children event
    // must name its running CLIs' groups too; that is the pilot's part.)
    killGroup();
    killChildGroups();
    m_phase = Phase::Stopped;
    setRunning(false);
    qInfo("xmr_attestation_alpha: unloaded: xmr-pilot stopped after %lld ms",
          m_shutdownClock.isValid() ? (long long)m_shutdownClock.elapsed() : -1LL);
    Q_EMIT shutdownFinished();
}

void PilotBridge::killGroup()
{
    // pid 0 or 1 would make kill(-pid) reach this process's group or every
    // process the user owns.
    if (m_pid > 1)
        ::kill(-pid_t(m_pid), SIGKILL);
    // And the pilot itself, should it have left its own group.
    if (m_process && m_process->state() != QProcess::NotRunning)
        m_process->kill();
}

void PilotBridge::killChildGroups()
{
    const QList<qint64> groups = allChildGroups();
    if (groups.isEmpty())
        return;
    // Never this process's own group, and never 0 or 1 (parsePilotLine
    // already refuses those).
    const qint64 own = qint64(::getpgrp());
    int killed = 0;
    for (const qint64 pgid : groups) {
        if (pgid <= 1 || pgid == own)
            continue;
        if (::kill(-pid_t(pgid), SIGKILL) == 0)
            ++killed;
    }
    qInfo("xmr_attestation_alpha: killed %d of %d reported child process groups",
          killed, int(groups.size()));
    m_childGroups.clear();
    m_orphanGroups.clear();
}

QList<qint64> PilotBridge::allChildGroups() const
{
    QList<qint64> all = m_childGroups;
    for (const qint64 g : m_orphanGroups) {
        if (!all.contains(g))
            all << g;
    }
    return all;
}

void PilotBridge::pruneOrphanGroups()
{
    // A group with no process left is forgotten, so its number is never
    // signalled after it could be reused; one the current pilot reports is
    // its own again.
    for (qsizetype i = m_orphanGroups.size() - 1; i >= 0; --i) {
        const qint64 g = m_orphanGroups.at(i);
        const bool gone = g <= 1 || (::kill(-pid_t(g), 0) == -1 && errno == ESRCH);
        if (gone || m_childGroups.contains(g))
            m_orphanGroups.removeAt(i);
    }
}

// The unload backstop that needs no event loop (review-app M1): a thread
// with copies of the pilot's pid and every reported group. It polls every
// 50 ms; once the pilot has exited (a zombie or reaped), or at the deadline
// (shutdownGraceMs + 0.5 s),
// it kills the pilot's group and every reported group and calls the
// finisher, which ends the host's wait. Without a finisher it still kills.
void PilotBridge::startWatchdog()
{
    stopWatchdog();
    auto dog = std::make_shared<Watchdog>();
    m_watchdog = dog;
    const pid_t pid = pid_t(m_pid);
    const pid_t own = ::getpgrp();
    std::vector<pid_t> groups;
    for (const qint64 g : allChildGroups()) {
        if (g > 1 && pid_t(g) != own)
            groups.push_back(pid_t(g));
    }
    // Half a second after the event loop's own deadline (m_killTimer), so a
    // host that dispatches events always ends the unload the usual way; still
    // inside the host's 10 s with the default 8 s grace.
    const auto deadline = std::chrono::steady_clock::now()
        + std::chrono::milliseconds(m_options.shutdownGraceMs + 500);
    const std::function<void()> finisher = m_finisher;
    std::thread([dog, pid, own, groups, deadline, finisher] {
        for (;;) {
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
            bool gone = pid <= 1;
            if (!gone) {
                siginfo_t info {};
                // WNOWAIT: looks without reaping, so QProcess still sees the exit.
                const int r = ::waitid(P_PID, id_t(pid), &info, WEXITED | WNOHANG | WNOWAIT);
                gone = (r == 0 && info.si_pid == pid) || (::kill(pid, 0) == -1 && errno == ESRCH);
            }
            const bool late = std::chrono::steady_clock::now() >= deadline;
            std::lock_guard<std::recursive_mutex> lock(dog->mutex);
            if (dog->cancelled)
                return;
            if (!gone && !late)
                continue;
            if (pid > 1 && pid != own) {
                ::kill(-pid, SIGKILL);
                if (late)
                    ::kill(pid, SIGKILL);
            }
            for (const pid_t g : groups)
                ::kill(-g, SIGKILL);
            dog->cancelled = true;
            if (finisher)
                finisher();
            return;
        }
    }).detach();
}

void PilotBridge::stopWatchdog()
{
    if (!m_watchdog)
        return;
    {
        std::lock_guard<std::recursive_mutex> lock(m_watchdog->mutex);
        m_watchdog->cancelled = true;
    }
    m_watchdog.reset();
}

QString PilotBridge::withFake(const QJsonObject& state) const
{
    // The supervisor's state unchanged, except that a fake pilot's flag is
    // always there (spec section 4, "Hello"; the view's FAKE PILOT badge).
    if (!m_fake)
        return compact(state);
    QJsonObject copy = state;
    copy.insert(QStringLiteral("fake"), true);
    return compact(copy);
}

void PilotBridge::takeState(const QJsonObject& state)
{
    m_pilotState = state;
    m_havePilotState = true;
    // 0.2.1 (design 1.7): a running stack no longer drops its mode's
    // questions. It may run with some observers waiting for a node, and
    // those wait for the user's answer while it runs (D1, D4).
    const QString mode = state.value(QLatin1String("mode")).toString();
    // The pilot's state now names the mode a set_mode asked for.
    if (mode == m_requestedMode)
        m_requestedMode.clear();
    publishState();
}

bool PilotBridge::dropModeNodePins(const QString& mode)
{
    bool dropped = false;
    for (int i = m_nodePins.size() - 1; i >= 0; --i) {
        if (m_nodePins.at(i).mode == mode) {
            m_nodePins.removeAt(i);
            dropped = true;
        }
    }
    return dropped;
}

void PilotBridge::publishState()
{
    if (!m_havePilotState)
        return;
    setState(withNodePins(withFake(m_pilotState), m_nodePins));
}

bool PilotBridge::removeNodePins(const QString& mode, const QString& node, const QString& got)
{
    bool dropped = false;
    for (int i = m_nodePins.size() - 1; i >= 0; --i) {
        const NodePin& pin = m_nodePins.at(i);
        if (pin.mode == mode && pin.node == node && (got.isEmpty() || pin.got == got)) {
            m_nodePins.removeAt(i);
            dropped = true;
        }
    }
    return dropped;
}

void PilotBridge::clearNodePins()
{
    if (m_nodePins.isEmpty())
        return;
    m_nodePins.clear();
    publishState();
}

QString PilotBridge::nextId()
{
    return QString::number(++m_nextId);
}

void PilotBridge::setRunning(bool running)
{
    if (m_running == running)
        return;
    m_running = running;
    Q_EMIT runningChanged(running);
}

void PilotBridge::setError(const QString& error)
{
    if (m_error == error)
        return;
    m_error = error;
    Q_EMIT errorChanged(error);
}

void PilotBridge::setState(const QString& stateJson)
{
    // Every state event or status reply: forget the orphan groups that are gone.
    if (!m_orphanGroups.isEmpty())
        pruneOrphanGroups();
    if (m_stateJson == stateJson)
        return;
    m_stateJson = stateJson;
    Q_EMIT stateChanged(stateJson);
}

} // namespace xmr_alpha
