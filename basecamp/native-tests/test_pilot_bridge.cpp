// Native tests of PilotBridge against the fake pilot (spec/APP-v1-alpha.md
// section 8, "Backend native tests"): hello and its timeout, the protocol
// check, restart with backoff, the reply timeout, the children event and the
// shutdown kill, the curated environment and the redaction of what is logged,
// and the node certificate questions (0.2.1: one per node, kept while the
// stack runs; one test drives a scripted pilot instead of the fake).
//
// Each test runs the fake in its own scratch root (data/, plugin/, home/,
// tmp/) under $TMPDIR, with a short tick, and checks afterwards that no
// process it started is left. plugin/ stands for the installed package's
// folder (modulePath(), design phase G, D10): its xmr-pilot is a small script
// that records its arguments and runs the fake, so the default lookup is the
// one under test, with no XMR_* override.

#include "pilot_bridge.h"
#include "pilot_protocol.h"

#include <QCryptographicHash>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMutex>
#include <QSignalSpy>
#include <QTemporaryDir>
#include <QtTest>

#include <atomic>
#include <cerrno>
#include <chrono>
#include <functional>
#include <memory>
#include <thread>
#include <signal.h>
#include <sys/stat.h>
#include <unistd.h>

using namespace xmr_alpha;

namespace {

QMutex g_logMutex;
QStringList g_log;
QtMessageHandler g_previous = nullptr;

void captureMessages(QtMsgType type, const QMessageLogContext& context, const QString& message)
{
    {
        QMutexLocker lock(&g_logMutex);
        g_log << message;
    }
    if (g_previous)
        g_previous(type, context, message);
}

QStringList logSnapshot()
{
    QMutexLocker lock(&g_logMutex);
    return g_log;
}

int countLog(const QString& needle)
{
    int n = 0;
    for (const QString& m : logSnapshot())
        n += m.contains(needle) ? 1 : 0;
    return n;
}

int countLogMatching(const QRegularExpression& re)
{
    int n = 0;
    for (const QString& m : logSnapshot())
        n += re.match(m).hasMatch() ? 1 : 0;
    return n;
}

bool alive(qint64 pid)
{
    if (pid <= 1)
        return false;
    return ::kill(pid_t(pid), 0) == 0 || errno == EPERM;
}

QString fakePilot()
{
    const QString fromEnv = qEnvironmentVariable("XMR_TEST_FAKE_PILOT");
    return fromEnv.isEmpty() ? QStringLiteral(XMR_FAKE_PILOT_DEFAULT) : fromEnv;
}

QJsonValue readJson(const QString& path)
{
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly))
        return QJsonValue();
    const QByteArray bytes = f.readAll();
    // The fake writes either an object or a bare number.
    const QJsonDocument doc = QJsonDocument::fromJson("[" + bytes + "]");
    return doc.isArray() && !doc.array().isEmpty() ? doc.array().at(0) : QJsonValue();
}

// Whether the fake pilot takes PILOT_CLI's --resources itself. Until it does
// (it is the view task's to change), the stand-in below turns --resources
// into the fake's --alpha.
bool fakeTakesResources()
{
    QFile f(fakePilot());
    return f.open(QIODevice::ReadOnly) && f.readAll().contains("--resources");
}

// The package's xmr-pilot for these tests: writes its arguments, one per
// line, to <data>/pilot-argv, then runs the fake in its place (same pid).
bool writePackagePilot(const QString& path)
{
    const QString fake = fakePilot();
    if (fake.contains(QLatin1Char('\'')))
        return false;
    QByteArray script = "#!/bin/sh\n"
                        "printf '%s\\n' \"$@\" > \"$3/pilot-argv\"\n";
    if (fakeTakesResources()) {
        script += "exec '" + QFile::encodeName(fake) + "' \"$@\"\n";
    } else {
        script += "[ $# -eq 5 ] && [ \"$1 $2 $4\" = 'serve --data --resources' ] || { echo 'unexpected arguments' >&2; exit 64; }\n"
                  "exec '" + QFile::encodeName(fake) + "' serve --data \"$3\" --alpha \"$5\"\n";
    }
    QFile f(path);
    if (!f.open(QIODevice::WriteOnly) || f.write(script) != script.size())
        return false;
    f.close();
    return QFile::setPermissions(path, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);
}

// Whether the fake takes several nodes in XMR_FAKE_NODE_PIN and runs with the
// observers 0.2.1's D1 allows (design 1.8; the fake is F1's to change).
bool fakeTakesSeveralNodePins()
{
    QFile f(fakePilot());
    return f.open(QIODevice::ReadOnly) && f.readAll().contains("def parse_node_pins");
}

} // namespace

class TestPilotBridge : public QObject
{
    Q_OBJECT

    std::unique_ptr<QTemporaryDir> m_root;
    QString m_rootPath;
    QList<qint64> m_pids;   // every pid a test learned of; none may outlive it

    QString data() const { return m_rootPath + "/data"; }
    QString home() const { return m_rootPath + "/home"; }
    QString plugin() const { return m_rootPath + "/plugin"; }

    // The fake with the given knobs, through the backend's own curation: the
    // test environment also carries variables the backend must drop.
    PilotBridge::Options options(const QHash<QString, QString>& knobs)
    {
        QProcessEnvironment from;
        from.insert("HOME", home());
        from.insert("TMPDIR", m_rootPath + "/tmp");
        from.insert("PATH", qEnvironmentVariable("PATH", "/usr/bin:/bin"));
        from.insert("LANG", "C.UTF-8");
        from.insert("XMR_FAKE_TICK", "0.05");
        from.insert("XMR_STRAY", "must-not-pass");
        from.insert("XMR_OBSERVER_TOKEN", "must-not-pass");
        from.insert("QT_PLUGIN_PATH", "/must/not/pass");
        from.insert("DYLD_LIBRARY_PATH", "/must/not/pass");
        from.insert("LOGOS_TOKEN", "must-not-pass");
        for (auto it = knobs.begin(); it != knobs.end(); ++it)
            from.insert(it.key(), it.value());

        // No XMR_* override: the package's own pilot in plugin/.
        PilotBridge::Options o;
        o.dataDir = data();
        o.paths = resolvePilotPaths(QProcessEnvironment(), home(), plugin());
        o.environment = curatedEnvironment(from);
        o.homeDir = home();
        o.helloTimeoutMs = 10000;
        o.replyTimeoutMs = 10000;
        o.shutdownGraceMs = 8000;
        o.stableRunMs = 60000;
        o.recheckMs = 200;
        o.restartBaseMs = 200;
        return o;
    }

    qint64 fakePid()
    {
        const qint64 pid = readJson(data() + "/fake-pilot.pid").toObject().value("pid").toInteger();
        if (pid > 1 && !m_pids.contains(pid))
            m_pids << pid;
        return pid;
    }

    int starts() { return readJson(data() + "/fake-starts").toInt(); }

    void track(qint64 pid)
    {
        if (pid > 1 && !m_pids.contains(pid))
            m_pids << pid;
    }

    // Runs the event loop until the bridge has finished shutting down, so the
    // QProcess reaps the fake before the next test.
    void shutDown(PilotBridge& bridge)
    {
        QSignalSpy done(&bridge, &PilotBridge::shutdownFinished);
        if (bridge.beginShutdown())
            QVERIFY(done.wait(15000) || done.count() == 1);
        QTest::qWait(100);
    }

private Q_SLOTS:
    void initTestCase()
    {
        g_previous = qInstallMessageHandler(captureMessages);
        const QFileInfo fake(fakePilot());
        QVERIFY2(fake.isFile() && fake.isExecutable(), qPrintable("fake pilot not executable: " + fake.filePath()));
    }

    void init()
    {
        m_root = std::make_unique<QTemporaryDir>(QDir::tempPath() + "/xmr-b03-XXXXXX");
        QVERIFY(m_root->isValid());
        // Canonical: the fake reports getcwd(), which resolves /var to /private/var.
        m_rootPath = QFileInfo(m_root->path()).canonicalFilePath();
        for (const char* sub : { "home", "plugin", "tmp" })
            QVERIFY(QDir().mkpath(m_rootPath + "/" + sub));
        QVERIFY(writePackagePilot(plugin() + "/xmr-pilot"));
        m_pids.clear();
        QMutexLocker lock(&g_logMutex);
        g_log.clear();
    }

    void cleanup()
    {
        // Nothing a test started outlives it.
        for (const qint64 pid : std::as_const(m_pids))
            QTRY_VERIFY2_WITH_TIMEOUT(!alive(pid), qPrintable(QString("pid %1 still alive").arg(pid)), 5000);
        // Spec section 5: nothing logged names the scratch root (the home
        // folder, the data folder) or the fake's own path.
        for (const QString& m : logSnapshot()) {
            QVERIFY2(!m.contains(m_rootPath), qPrintable("log names the scratch root: " + m));
            QVERIFY2(!m.contains(fakePilot()), qPrintable("log names the pilot's path: " + m));
        }
        m_root.reset();
    }

    // ------------------------------------------------------------- hello
    void helloStatusEnvironmentAndCleanShutdown()
    {
        PilotBridge bridge(options({ { "XMR_FAKE_DUMP", "1" } }));
        QSignalSpy states(&bridge, &PilotBridge::stateChanged);
        bridge.start();
        QTRY_VERIFY_WITH_TIMEOUT(bridge.isRunning(), 15000);
        QVERIFY(bridge.isFake());
        QVERIFY(bridge.error().isEmpty());
        // The status reply arrives as state, with the hello's fake flag.
        QTRY_VERIFY_WITH_TIMEOUT(!bridge.stateJson().isEmpty(), 10000);
        const QJsonObject state = QJsonDocument::fromJson(bridge.stateJson().toUtf8()).object();
        QCOMPARE(state.value("fake").toBool(), true);
        QCOMPARE(state.value("mode").toString(), QStringLiteral("dev"));
        QVERIFY(state.contains("lez"));
        // Exactly one hello log line, with the protocol number, and (0.2.1,
        // design D24) the package's version, platform and resources: the
        // package's own pilot, so "resources bundled".
        QCOMPARE(countLogMatching(QRegularExpression(
                     QStringLiteral("^xmr_attestation_alpha: xmr-pilot said hello: protocol 2, version 0\\.2\\.1-fake, "
                                    "package 0\\.2\\.1, platform (darwin|linux)-[a-z0-9_]+, resources bundled, fake$"))),
                 1);
        QCOMPARE(countLog("said hello"), 1);
        track(fakePid());

        // The data folder is owner-only.
        struct stat st;
        QCOMPARE(::stat(QFile::encodeName(data()).constData(), &st), 0);
        QCOMPARE(int(st.st_mode & 0777), 0700);

        // How the pilot was started: argv, working folder, its own session and
        // group, and only the allowed environment.
        // PILOT_CLI: serve --data <data> --resources <plugin folder>, as the
        // package's xmr-pilot received them (design phase G, D10).
        QFile argvFile(data() + "/pilot-argv");
        QVERIFY(argvFile.open(QIODevice::ReadOnly));
        QCOMPARE(QString::fromUtf8(argvFile.readAll()).split('\n', Qt::SkipEmptyParts),
                 (QStringList { "serve", "--data", data(), "--resources", plugin() }));
        const QJsonObject dump = readJson(data() + "/fake-dump.json").toObject();
        QVERIFY2(!dump.isEmpty(), "no fake-dump.json");
        QCOMPARE(dump.value("argv").toArray(),
                 (QJsonArray { "serve", "--data", data(), fakeTakesResources() ? "--resources" : "--alpha", plugin() }));
        QCOMPARE(QFileInfo(dump.value("cwd").toString()).canonicalFilePath(), data());
        const qint64 pid = dump.value("pid").toInteger();
        QCOMPARE(dump.value("sid").toInteger(), pid);
        QCOMPARE(dump.value("pgid").toInteger(), pid);
        const QJsonObject env = dump.value("env").toObject();
        for (const QString& key : env.keys()) {
            if (key.startsWith("XMR_"))
                QVERIFY2(isForwardedXmrVariable(key), qPrintable("forwarded: " + key));
            QVERIFY2(!key.startsWith("QT_") && !key.startsWith("DYLD_") && !key.startsWith("LOGOS_"),
                     qPrintable("forwarded: " + key));
        }
        QCOMPARE(env.value("XMR_FAKE_DUMP").toString(), QStringLiteral("1"));
        QCOMPARE(env.value("XMR_FAKE_TICK").toString(), QStringLiteral("0.05"));
        QCOMPARE(env.value("XMR_PILOT_BIN").toString(), QString());   // not in the test env
        QCOMPARE(env.value("HOME").toString(), home());
        QVERIFY(!env.contains("XMR_STRAY"));
        QVERIFY(!env.contains("XMR_OBSERVER_TOKEN"));

        // A clean shutdown: the fake exits by itself, well before the grace time.
        QElapsedTimer t;
        t.start();
        QSignalSpy done(&bridge, &PilotBridge::shutdownFinished);
        QVERIFY(bridge.beginShutdown());
        QVERIFY(done.wait(10000));
        QVERIFY2(t.elapsed() < 5000, qPrintable(QString("shutdown took %1 ms").arg(t.elapsed())));
        QVERIFY(!bridge.isRunning());
        QCOMPARE(readJson(data() + "/fake-pilot.exit").toObject().value("reason").toString(), QStringLiteral("shutdown"));
        QCOMPARE(countLog("did not stop within"), 0);
    }

    void helloTimeoutKillsAndRestarts()
    {
        // A pilot that says nothing at all. (The fake's XMR_FAKE_NO_HELLO
        // still sends state events, which the bridge rightly refuses as "no
        // hello line": that is a block, not a timeout.) Each start is counted
        // in the data folder given as its third argument.
        QVERIFY(QDir().mkpath(home() + "/bin"));
        const QString silent = home() + "/bin/silent-pilot";
        QFile f(silent);
        QVERIFY(f.open(QIODevice::WriteOnly));
        f.write("#!/bin/sh\necho $$ >> \"$3/silent-starts\"\nexec /bin/sleep 30\n");
        f.close();
        QVERIFY(QFile::setPermissions(silent, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner));
        QProcessEnvironment lookup;
        lookup.insert("XMR_PILOT_BIN", silent);
        auto o = options({});
        o.paths = resolvePilotPaths(lookup, home(), plugin());
        // 1.5 s, not less: the silent pilot must have written its pid before
        // the hello timeout kills it, also on a loaded machine (U02 saw a
        // 0.6 s timeout lose that race once while other builds ran).
        o.helloTimeoutMs = 1500;
        o.restartBaseMs = 400;
        o.shutdownGraceMs = 1000;   // it ignores shutdown, too
        PilotBridge bridge(o);
        QElapsedTimer t;
        t.start();
        bridge.start();
        QTRY_VERIFY_WITH_TIMEOUT(bridge.error().contains("did not say hello within 1.5 s. Restarting in 0.4 s."), 10000);
        QVERIFY2(t.elapsed() >= 1460, qPrintable(QString::number(t.elapsed())));
        QVERIFY(!bridge.isRunning());
        // The silent pilot was killed, and started again after the delay.
        auto startPids = [&] {
            QList<qint64> pids;
            QFile s(data() + "/silent-starts");
            if (s.open(QIODevice::ReadOnly))
                for (const QByteArray& l : s.readAll().split('\n'))
                    if (!l.trimmed().isEmpty())
                        pids << l.trimmed().toLongLong();
            return pids;
        };
        QTRY_VERIFY_WITH_TIMEOUT(startPids().size() >= 1, 5000);
        const qint64 first = startPids().at(0);
        track(first);
        QTRY_VERIFY_WITH_TIMEOUT(!alive(first), 5000);
        QTRY_VERIFY_WITH_TIMEOUT(bridge.error().contains("Restarting in 0.8 s (attempt 2)."), 10000);
        QVERIFY(startPids().size() >= 2);
        for (const qint64 pid : startPids())
            track(pid);
        QCOMPARE(countLog("said hello"), 0);
        shutDown(bridge);
        QVERIFY(!bridge.isRunning());
    }

    void protocolMismatchBlocksWithoutRestart()
    {
        PilotBridge bridge(options({ { "XMR_FAKE_PROTOCOL", "1" } }));
        bridge.start();
        QTRY_VERIFY_WITH_TIMEOUT(bridge.error().contains("speaks protocol 1 and this app speaks protocol 2"), 10000);
        // VR2-5: advice that fits an installed app; no alpha folder.
        QVERIFY2(bridge.error().contains("Reinstall XMR Attestation (Alpha); in a developer checkout, rebuild xmr-pilot and this app together."),
                 qPrintable(bridge.error()));
        QVERIFY(!bridge.error().contains("alpha folder"));
        QVERIFY(!bridge.isRunning());
        QVERIFY(bridge.stateJson().isEmpty());
        QCOMPARE(countLog("said hello: protocol 1"), 1);
        track(fakePid());
        // Told to shut down, it exits; no restart follows.
        QTRY_COMPARE_WITH_TIMEOUT(readJson(data() + "/fake-pilot.exit").toObject().value("reason").toString(),
                                  QStringLiteral("shutdown"), 10000);
        QTest::qWait(1000);
        QCOMPARE(starts(), 1);
        // A command now is refused locally.
        QSignalSpy notices(&bridge, &PilotBridge::notice);
        bridge.command("mine", QJsonObject { { "blocks", 1 } });
        QCOMPARE(notices.count(), 1);
        QCOMPARE(notices.at(0).at(0).toString(), QStringLiteral("error"));
        QCOMPARE(notices.at(0).at(1).toString(), QStringLiteral("xmr-pilot is not running, so nothing was sent."));
        shutDown(bridge);
    }

    void garbageFirstLineBlocks()
    {
        PilotBridge bridge(options({ { "XMR_FAKE_FIRST_LINE", "garbage" } }));
        bridge.start();
        QTRY_VERIFY_WITH_TIMEOUT(bridge.error().contains("did not start with its hello line"), 10000);
        QVERIFY2(bridge.error().contains("Reinstall XMR Attestation (Alpha); in a developer checkout"), qPrintable(bridge.error()));
        QVERIFY(!bridge.error().contains("alpha folder"));
        QVERIFY(!bridge.isRunning());
        QCOMPARE(countLog("ignored a line that is not a JSON object from xmr-pilot"), 1);
        QCOMPARE(countLog("this is not json"), 0);   // never the line itself
        track(fakePid());
        QTest::qWait(800);
        QCOMPARE(starts(), 1);
        shutDown(bridge);
    }

    // ----------------------------------------------------------- restarts
    void restartWithBackoff()
    {
        auto o = options({ { "XMR_FAKE_CRASH_TIMES", "2" } });
        o.restartBaseMs = 300;
        PilotBridge bridge(o);
        QSignalSpy notices(&bridge, &PilotBridge::notice);
        QElapsedTimer clock;
        QList<QPair<qint64, QString>> errors;   // (when, text) of each error change
        connect(&bridge, &PilotBridge::errorChanged, this,
                [&](const QString& text) { errors << qMakePair(clock.elapsed(), text); });
        clock.start();
        bridge.start();
        QTRY_VERIFY_WITH_TIMEOUT(bridge.isRunning() && starts() == 3, 20000);
        track(fakePid());

        // Two crash messages (each crash follows a hello, which clears the
        // error), and the error is clear at the end.
        QList<QPair<qint64, QString>> crashes;
        for (const auto& e : std::as_const(errors))
            if (!e.second.isEmpty())
                crashes << e;
        QCOMPARE(crashes.size(), 2);
        QVERIFY(bridge.error().isEmpty());
        QVERIFY(errors.last().second.isEmpty());
        QVERIFY2(crashes.at(0).second.startsWith("xmr-pilot stopped unexpectedly (exit code 70). Restarting in 0.3 s."),
                 qPrintable(crashes.at(0).second));
        QVERIFY2(!crashes.at(0).second.contains("attempt"), qPrintable(crashes.at(0).second));
        QVERIFY2(crashes.at(1).second.startsWith("xmr-pilot stopped unexpectedly (exit code 70). Restarting in 0.6 s (attempt 2)."),
                 qPrintable(crashes.at(1).second));
        // The backoff is honoured: each relaunch waits at least its delay.
        const qint64 firstGap = crashes.at(1).first - crashes.at(0).first;
        const qint64 secondGap = errors.last().first - crashes.at(1).first;
        QVERIFY2(firstGap >= 280, qPrintable(QString::number(firstGap)));
        QVERIFY2(secondGap >= 560, qPrintable(QString::number(secondGap)));
        // The view hears that the pilot restarted.
        bool restarted = false;
        for (const auto& args : std::as_const(notices))
            restarted |= args.at(0).toString() == "warning"
                && args.at(1).toString() == "xmr-pilot restarted after it stopped unexpectedly.";
        QVERIFY(restarted);
        QTRY_VERIFY_WITH_TIMEOUT(!bridge.stateJson().isEmpty(), 10000);
        shutDown(bridge);
    }

    void stableRunResetsBackoffAndCrashClearsState()
    {
        auto o = options({ { "XMR_FAKE_CRASH_TIMES", "1" } });
        o.restartBaseMs = 200;
        o.stableRunMs = 400;
        PilotBridge bridge(o);
        bridge.start();
        // Start 1 says hello before it exits, so the bridge may be running
        // for a moment with starts() 1: wait for the second start (seen once
        // under load in `nix build .#backend-tests`, 17 Dec, U1).
        QTRY_VERIFY_WITH_TIMEOUT(bridge.isRunning() && starts() == 2, 15000);
        QTRY_VERIFY_WITH_TIMEOUT(!bridge.stateJson().isEmpty(), 10000);
        QTest::qWait(800);   // longer than stableRunMs: the crash count is reset
        const qint64 pid = fakePid();
        QVERIFY(alive(pid));
        QCOMPARE(::kill(pid_t(pid), SIGKILL), 0);
        QTRY_VERIFY_WITH_TIMEOUT(bridge.error().startsWith("xmr-pilot crashed. Restarting in 0.2 s."), 10000);
        QVERIFY2(!bridge.error().contains("attempt"), qPrintable(bridge.error()));
        // No supervisor, no state.
        QVERIFY(!bridge.isRunning());
        QVERIFY(bridge.stateJson().isEmpty());
        QTRY_VERIFY_WITH_TIMEOUT(bridge.isRunning(), 15000);
        QCOMPARE(starts(), 3);
        track(fakePid());
        shutDown(bridge);
    }

    void missingPilotIsLookedForAgain()
    {
        QProcessEnvironment lookup;
        lookup.insert("XMR_PILOT_BIN", home() + "/bin/xmr-pilot");
        auto o = options({});
        o.paths = resolvePilotPaths(lookup, home(), plugin());
        PilotBridge bridge(o);
        bridge.start();
        QCOMPARE(bridge.error(), QStringLiteral("xmr-pilot was not found at ~/bin/xmr-pilot. Check XMR_PILOT_BIN. "
                                                "The app checks again every few seconds."));
        QVERIFY(!bridge.isRunning());
        QTest::qWait(500);
        QVERIFY(!bridge.isRunning());
        QVERIFY(QDir().mkpath(home() + "/bin"));
        // The package's stand-in: it speaks PILOT_CLI's --resources.
        QVERIFY(QFile::link(plugin() + "/xmr-pilot", home() + "/bin/xmr-pilot"));
        QTRY_VERIFY_WITH_TIMEOUT(bridge.isRunning(), 15000);
        QVERIFY(bridge.error().isEmpty());
        track(fakePid());
        shutDown(bridge);
    }

    void missingPackagePilotNamesThePackage()
    {
        // The package's own xmr-pilot missing: the card names the package
        // (design phase G, 3.2), and the pilot starts once it is back.
        QVERIFY(QFile::remove(plugin() + "/xmr-pilot"));
        PilotBridge bridge(options({}));
        bridge.start();
        QCOMPARE(bridge.error(), QStringLiteral("xmr-pilot is missing from the app's package, xmr_attestation_alpha. "
                                                "Reinstall the xmr_attestation_alpha package from the catalogue in Basecamp. "
                                                "The app checks again every few seconds."));
        QVERIFY(!bridge.isRunning());
        QTest::qWait(500);
        QVERIFY(!bridge.isRunning());
        QVERIFY(writePackagePilot(plugin() + "/xmr-pilot"));
        QTRY_VERIFY_WITH_TIMEOUT(bridge.isRunning(), 15000);
        QVERIFY(bridge.error().isEmpty());
        track(fakePid());
        shutDown(bridge);
    }

    void noDataFolderBlocks()
    {
        auto o = options({});
        o.dataDir.clear();
        PilotBridge bridge(o);
        bridge.start();
        QVERIFY(bridge.error().contains("no data folder"));
        QTest::qWait(400);
        QVERIFY(!bridge.isRunning());
        QVERIFY(!QFileInfo::exists(data()));
        QVERIFY(!bridge.beginShutdown());
    }

    // ------------------------------------------------------------ replies
    void replyTimeoutAndRefusals()
    {
        auto o = options({ { "XMR_FAKE_IGNORE_CMD", "mine" } });
        o.replyTimeoutMs = 500;
        PilotBridge bridge(o);
        QSignalSpy notices(&bridge, &PilotBridge::notice);
        bridge.command("mine", QJsonObject { { "blocks", 1 } });   // before start: refused here
        QCOMPARE(notices.count(), 1);
        QCOMPARE(notices.at(0).at(1).toString(), QStringLiteral("xmr-pilot is not running, so nothing was sent."));
        notices.clear();
        bridge.start();
        QTRY_VERIFY_WITH_TIMEOUT(bridge.isRunning(), 15000);
        track(fakePid());

        QElapsedTimer t;
        t.start();
        bridge.command("mine", QJsonObject { { "blocks", 1 } });
        QTRY_VERIFY_WITH_TIMEOUT(notices.count() >= 1, 5000);
        QVERIFY(t.elapsed() >= 470);   // QTimer is coarse: up to 5% early
        QCOMPARE(notices.at(0).at(0).toString(), QStringLiteral("error"));
        QCOMPARE(notices.at(0).at(1).toString(), QStringLiteral("xmr-pilot did not answer mine within 0.5 s."));
        // Still running: a late answer is not a crash.
        QVERIFY(bridge.isRunning());

        // A command the pilot refuses comes back as an error notice.
        notices.clear();
        bridge.command("no_such_command");
        QTRY_VERIFY_WITH_TIMEOUT(notices.count() >= 1, 5000);
        QCOMPARE(notices.at(0).at(0).toString(), QStringLiteral("error"));
        QCOMPARE(notices.at(0).at(1).toString(), QStringLiteral("Unknown command."));
        shutDown(bridge);
    }

    void paymentDetailsTimeoutGoesToThePanel()
    {
        auto o = options({ { "XMR_FAKE_IGNORE_CMD", "funder_details" }, { "XMR_FAKE_MODE", "stagenet" } });
        o.replyTimeoutMs = 500;
        PilotBridge bridge(o);
        QSignalSpy details(&bridge, &PilotBridge::paymentDetails);
        QSignalSpy notices(&bridge, &PilotBridge::notice);
        bridge.start();
        QTRY_VERIFY_WITH_TIMEOUT(bridge.isRunning(), 15000);
        track(fakePid());
        bridge.command("funder_details", QJsonObject(), "funder");
        QTRY_VERIFY_WITH_TIMEOUT(details.count() == 1, 5000);
        QCOMPARE(details.at(0).at(0).toString(), QStringLiteral("funder"));
        QCOMPARE(QJsonDocument::fromJson(details.at(0).at(1).toString().toUtf8()).object().value("error").toString(),
                 QStringLiteral("xmr-pilot did not answer funder_details within 0.5 s."));
        for (const auto& args : std::as_const(notices))
            QVERIFY(args.at(0).toString() != "error");
        shutDown(bridge);
    }

    void funderDetailsResultIsNeverLogged()
    {
        PilotBridge bridge(options({ { "XMR_FAKE_MODE", "stagenet" } }));
        QSignalSpy details(&bridge, &PilotBridge::paymentDetails);
        bridge.start();
        QTRY_VERIFY_WITH_TIMEOUT(bridge.isRunning(), 15000);
        track(fakePid());
        bridge.command("funder_details", QJsonObject(), "funder");
        QTRY_VERIFY_WITH_TIMEOUT(details.count() == 1, 5000);
        QCOMPARE(details.at(0).at(0).toString(), QStringLiteral("funder"));
        const QString address = QJsonDocument::fromJson(details.at(0).at(1).toString().toUtf8())
                                    .object().value("address").toString();
        QCOMPARE(address.size(), 95);
        // Neither stored in state nor logged.
        QVERIFY(!bridge.stateJson().contains(address));
        for (const QString& m : logSnapshot())
            QVERIFY2(!m.contains(address) && !m.contains(address.left(20)), "the address reached the log");
        shutDown(bridge);
    }

    void funderDetailsRefusalGoesToThePanel()
    {
        PilotBridge bridge(options({}));   // dev: the fake refuses funder_details
        QSignalSpy details(&bridge, &PilotBridge::paymentDetails);
        bridge.start();
        QTRY_VERIFY_WITH_TIMEOUT(bridge.isRunning(), 15000);
        track(fakePid());
        bridge.command("funder_details", QJsonObject(), "funder");
        QTRY_VERIFY_WITH_TIMEOUT(details.count() == 1, 5000);
        QCOMPARE(details.at(0).at(0).toString(), QStringLiteral("funder"));
        QVERIFY(QJsonDocument::fromJson(details.at(0).at(1).toString().toUtf8()).object().value("error").toString()
                    .contains("Dev mode has no funder"));
        shutDown(bridge);
    }

    // ------------------------------------------- node certificates (R3-D3)
    QJsonObject stateOf(const PilotBridge& bridge)
    {
        return QJsonDocument::fromJson(bridge.stateJson().toUtf8()).object();
    }

    static QString renewed(const char* node)
    {
        // The fake's new certificate for a node (xmr-pilot-fake new_certificate).
        return QString::fromLatin1(QCryptographicHash::hash(QByteArray("fake renewed certificate ") + node,
                                                            QCryptographicHash::Sha256).toHex());
    }

    void nodePinMismatchIsAskedAndAnsweredOnlyByTheUser()
    {
        // A stagenet start finds boldsuck with a new certificate: the
        // question reaches stateJson as node_pins; nothing is accepted by
        // itself; only exactly the certificate shown is sent; the reply drops
        // the question and, the stack being stopped, says the next start uses
        // it; the next start runs. (boldsuck serves observers 1, 3 and 4, so
        // under 0.2.1's D1 too only 2 can run and the start stops.)
        PilotBridge bridge(options({ { "XMR_FAKE_MODE", "stagenet" }, { "XMR_FAKE_NODE_PIN", "boldsuck" } }));
        QSignalSpy notices(&bridge, &PilotBridge::notice);
        bridge.start();
        QTRY_VERIFY_WITH_TIMEOUT(bridge.isRunning(), 15000);
        track(fakePid());
        QTRY_VERIFY_WITH_TIMEOUT(!bridge.stateJson().isEmpty(), 10000);
        QVERIFY(!stateOf(bridge).contains("node_pins"));
        bridge.command("start");
        QTRY_VERIFY_WITH_TIMEOUT(bridge.nodePins().size() == 1, 5000);
        const NodePin pin = bridge.nodePins().at(0);
        QCOMPARE(pin.mode, QStringLiteral("stagenet"));
        QCOMPARE(pin.node, QStringLiteral("boldsuck"));
        QCOMPARE(pin.host, QStringLiteral("xmr-lux.boldsuck.org:38081"));
        QCOMPARE(pin.expected, QStringLiteral("9d830cdf56a0df0cbbe8c9676cc5512a7c59544941ce3e63391c6ff936fe320a"));
        QCOMPARE(pin.got, renewed("boldsuck"));
        QTRY_COMPARE_WITH_TIMEOUT(stateOf(bridge).value("stack").toObject().value("phase").toString(), QStringLiteral("error"), 5000);
        QJsonArray inState = stateOf(bridge).value("node_pins").toArray();
        QCOMPARE(inState.size(), 1);
        QCOMPARE(inState.at(0).toObject().value("got").toString(), pin.got);
        QCOMPARE(inState.at(0).toObject().value("host").toString(), pin.host);
        // It stays through later states until answered.
        bridge.command("status");
        QTest::qWait(300);
        QCOMPARE(stateOf(bridge).value("node_pins").toArray().size(), 1);
        const QString accepted = data() + "/stagenet/node-pins-accepted.json";
        QVERIFY(!QFile::exists(accepted));
        // Not the certificate shown, or not a node shown: refused here, nothing sent.
        int errors = 0;
        for (const auto& [node, fp] : { std::pair<QString, QString> { "boldsuck", QString(64, 'a') },
                                        { "kernal", pin.got }, { "Boldsuck", pin.got }, { "boldsuck", pin.got.toUpper() } }) {
            const int before = notices.count();
            bridge.acceptNodePin(node, fp);
            QCOMPARE(notices.count(), before + 1);
            QCOMPARE(notices.last().at(0).toString(), QStringLiteral("error"));
            QVERIFY(notices.last().at(1).toString().contains("not a node certificate the app is asking about"));
            ++errors;
        }
        QCOMPARE(errors, 4);
        QTest::qWait(300);
        QVERIFY(!QFile::exists(accepted));
        QCOMPARE(bridge.nodePins().size(), 1);
        // The user's answer, with the stack stopped (0.2.1, design 1.7).
        bridge.acceptNodePin(pin.node, pin.got);
        QTRY_VERIFY_WITH_TIMEOUT(bridge.nodePins().isEmpty(), 5000);
        const auto heard = [&](const QString& text) {
            for (const auto& args : std::as_const(notices)) {
                if (args.at(0).toString() == "info" && args.at(1).toString() == text)
                    return true;
            }
            return false;
        };
        QTRY_VERIFY_WITH_TIMEOUT(
            heard("The new certificate of the stagenet node boldsuck is trusted. The next start uses it."), 5000);
        QVERIFY(!stateOf(bridge).contains("node_pins"));
        QCOMPARE(readJson(accepted).toObject().value("boldsuck").toString(), pin.got);
        QCOMPARE(countLog("trusts the new certificate of the node boldsuck"), 1);
        // Start again: pinned silently, the stack runs, no new question.
        bridge.command("start");
        QTRY_COMPARE_WITH_TIMEOUT(stateOf(bridge).value("stack").toObject().value("phase").toString(), QStringLiteral("running"), 10000);
        QVERIFY(bridge.nodePins().isEmpty());
        shutDown(bridge);
    }

    void vr2SeveralMismatchesStoppedAndDoubleAccept()
    {
        // VR2-1, per node in 0.2.1 (design 1.7): a start asks every node
        // again, so it drops the mode's questions. Start 1 asks about kernal
        // (the 0.2.0 fake stops; under 0.2.1's D1 the stack runs with
        // observers 2 and 5 waiting: either way the question stays); the
        // network changes; start 2 passes kernal and stops on boldsuck. Only
        // boldsuck is asked; the stale kernal question is gone and an answer
        // to it is refused here, so nothing is sent or recorded.
        const QString control = m_rootPath + "/control.json";
        PilotBridge bridge(options({ { "XMR_FAKE_MODE", "stagenet" }, { "XMR_FAKE_NODE_PIN", "kernal" },
                                     { "XMR_FAKE_CONTROL", control } }));
        QSignalSpy notices(&bridge, &PilotBridge::notice);
        bridge.start();
        QTRY_VERIFY_WITH_TIMEOUT(bridge.isRunning(), 15000);
        track(fakePid());
        QTRY_VERIFY_WITH_TIMEOUT(!bridge.stateJson().isEmpty(), 10000);
        bridge.command("start");
        QTRY_VERIFY_WITH_TIMEOUT(bridge.nodePins().size() == 1, 5000);
        QCOMPARE(bridge.nodePins().at(0).node, QStringLiteral("kernal"));
        const auto phase = [&] { return stateOf(bridge).value("stack").toObject().value("phase").toString(); };
        QTRY_VERIFY_WITH_TIMEOUT(phase() == "error" || phase() == "running", 5000);
        const NodePin stale = bridge.nodePins().at(0);
        // Stopped (from either), the question stays.
        bridge.command("stop");
        QTRY_COMPARE_WITH_TIMEOUT(phase(), QStringLiteral("stopped"), 10000);
        QTest::qWait(300);
        QCOMPARE(bridge.nodePins().size(), 1);
        {
            QFile f(control);
            QVERIFY(f.open(QIODevice::WriteOnly));
            f.write(R"({"XMR_FAKE_NODE_PIN":"boldsuck"})");
        }
        QTest::qWait(600);
        // The start itself drops the mode's question: it asks every node again.
        bridge.command("start");
        QVERIFY(bridge.nodePins().isEmpty());
        QTRY_VERIFY_WITH_TIMEOUT(bridge.nodePins().size() == 1, 5000);
        QTRY_COMPARE_WITH_TIMEOUT(stateOf(bridge).value("stack").toObject().value("phase").toString(), QStringLiteral("error"), 5000);
        QCOMPARE(bridge.nodePins().at(0).node, QStringLiteral("boldsuck"));
        QJsonArray inState = stateOf(bridge).value("node_pins").toArray();
        QCOMPARE(inState.size(), 1);
        QCOMPARE(inState.at(0).toObject().value("node").toString(), QStringLiteral("boldsuck"));
        QVERIFY(stateOf(bridge).value("stack").toObject().value("detail").toString().contains("boldsuck"));
        // Stopped while asked: the newest question stays.
        bridge.command("stop");
        QTRY_COMPARE_WITH_TIMEOUT(stateOf(bridge).value("stack").toObject().value("phase").toString(), QStringLiteral("stopped"), 10000);
        QTest::qWait(300);
        QCOMPARE(bridge.nodePins().size(), 1);
        QCOMPARE(stateOf(bridge).value("node_pins").toArray().size(), 1);
        // An answer to the stale question: refused here, nothing sent or recorded.
        const QString accepted = data() + "/stagenet/node-pins-accepted.json";
        int before = int(notices.count());
        bridge.acceptNodePin(stale.node, stale.got);
        QCOMPARE(notices.count(), before + 1);
        QCOMPARE(notices.last().at(0).toString(), QStringLiteral("error"));
        QVERIFY(notices.last().at(1).toString().contains("not a node certificate the app is asking about"));
        QCOMPARE(countLog("trusts the new certificate of the node kernal"), 0);
        QTest::qWait(300);
        QVERIFY(!QFile::exists(accepted));
        // The newest question, answered while stopped: the pilot takes it.
        const NodePin b = bridge.nodePins().at(0);
        bridge.acceptNodePin(b.node, b.got);
        QTRY_VERIFY_WITH_TIMEOUT(bridge.nodePins().isEmpty(), 5000);
        const QJsonObject file = readJson(accepted).toObject();
        QCOMPARE(file.value("boldsuck").toString(), b.got);
        QVERIFY(!file.contains("kernal"));
        // A second answer to an answered question: refused here.
        before = int(notices.count());
        bridge.acceptNodePin(b.node, b.got);
        QCOMPARE(notices.count(), before + 1);
        QCOMPARE(notices.last().at(0).toString(), QStringLiteral("error"));
        QCOMPARE(countLog("trusts the new certificate of the node boldsuck"), 1);
        bridge.command("start");
        QTRY_COMPARE_WITH_TIMEOUT(stateOf(bridge).value("stack").toObject().value("phase").toString(), QStringLiteral("running"), 10000);
        QVERIFY(bridge.nodePins().isEmpty());
        shutDown(bridge);
    }

    void nodePinQuestionGoesWithAStartOrThePilot()
    {
        // The question is dropped by the next start (it asks every node
        // again) and when the pilot that showed it is gone. 0.2.1 (design
        // 1.7): no longer because a stack runs; see
        // nodePinQuestionsPerNodeKeptWhileRunning.
        const QString control = m_rootPath + "/control.json";
        PilotBridge bridge(options({ { "XMR_FAKE_MODE", "stagenet" }, { "XMR_FAKE_NODE_PIN", "kernal" },
                                     { "XMR_FAKE_CONTROL", control } }));
        bridge.start();
        QTRY_VERIFY_WITH_TIMEOUT(bridge.isRunning(), 15000);
        track(fakePid());
        bridge.command("start");
        QTRY_VERIFY_WITH_TIMEOUT(bridge.nodePins().size() == 1, 5000);
        QCOMPARE(bridge.nodePins().at(0).host, QStringLiteral("stagenet.xmr.kernal.eu:38089"));
        // Stopped (from an error, or from a stack that ran with observers 2
        // and 5 waiting): the question stays.
        const auto phase = [&] { return stateOf(bridge).value("stack").toObject().value("phase").toString(); };
        QTRY_VERIFY_WITH_TIMEOUT(phase() == "error" || phase() == "running", 5000);
        bridge.command("stop");
        QTRY_COMPARE_WITH_TIMEOUT(phase(), QStringLiteral("stopped"), 10000);
        QTest::qWait(300);
        QCOMPARE(bridge.nodePins().size(), 1);
        // The node shows the shipped certificate again: the next start drops
        // the question as it is sent, asks nothing, and runs.
        {
            QFile f(control);
            QVERIFY(f.open(QIODevice::WriteOnly));
            f.write(R"({"XMR_FAKE_NODE_PIN":"none"})");
        }
        QTest::qWait(600);
        bridge.command("start");
        QVERIFY(bridge.nodePins().isEmpty());
        QTRY_COMPARE_WITH_TIMEOUT(phase(), QStringLiteral("running"), 10000);
        QTest::qWait(300);
        QVERIFY(bridge.nodePins().isEmpty());
        QVERIFY(!stateOf(bridge).contains("node_pins"));
        // Asked again, then the pilot dies: the question goes with it.
        bridge.command("stop");
        QTRY_COMPARE_WITH_TIMEOUT(stateOf(bridge).value("stack").toObject().value("phase").toString(), QStringLiteral("stopped"), 10000);
        {
            QFile f(control);
            QVERIFY(f.open(QIODevice::WriteOnly));
            f.write(R"({"XMR_FAKE_NODE_PIN":"kernal"})");
        }
        QTest::qWait(600);
        bridge.command("start");
        QTRY_VERIFY_WITH_TIMEOUT(bridge.nodePins().size() == 1, 5000);
        const qint64 first = fakePid();
        QVERIFY(::kill(pid_t(first), SIGKILL) == 0);
        QTRY_VERIFY_WITH_TIMEOUT(!bridge.isRunning(), 5000);
        QVERIFY(bridge.nodePins().isEmpty());
        QTRY_VERIFY_WITH_TIMEOUT(bridge.isRunning(), 15000);
        track(fakePid());
        QVERIFY(bridge.nodePins().isEmpty());
        shutDown(bridge);
    }

    // A scripted stagenet pilot for 0.2.1's questions (design 1.7, D1, D4),
    // independent of the fake: it says hello as a 0.2.1 pilot on Linux,
    // answers status, start, stop and accept_node_pin, and logs each command
    // it reads to <data>/commands. Its first start asks about monerodevs-2
    // (certificate a…) and kernal (b…) and runs, as 0.2.1's D1 lets it with
    // observers 2 and 5 waiting; check_observers stands in for a later ask
    // about monerodevs-2 (c…); the answer for kernal b… is followed, before
    // its reply, by a new question about kernal (d…): a join that found yet
    // another certificate.
    QString writeScriptedPilot()
    {
        if (!QDir().mkpath(home() + "/bin"))
            return QString();
        const QString py = home() + "/bin/scripted-pilot.py";
        QFile f(py);
        if (!f.open(QIODevice::WriteOnly))
            return QString();
        f.write(R"PY(import json, sys
log = open(sys.argv[1], "a")
state = {"mode": "stagenet", "stack": {"phase": "stopped"}}
HOSTS = {"monerodevs-2": "node2.monerodevs.org:38089", "kernal": "stagenet.xmr.kernal.eu:38089"}
def send(o):
    sys.stdout.write(json.dumps(o, separators=(",", ":")) + "\n")
    sys.stdout.flush()
def ask(node, c):
    send({"event": "node_pin_mismatch", "mode": "stagenet", "node": node, "host": HOSTS[node],
          "expected": None, "got": c * 64})
def phase(p):
    state["stack"]["phase"] = p
    send({"event": "state", "state": state})
send({"event": "hello", "protocol": 2, "version": "0.2.1", "package_version": "0.2.1",
      "platform": "linux-x86_64", "resources": "bundled"})
starts = 0
while True:
    raw = sys.stdin.readline()
    if not raw:
        break
    cmd = json.loads(raw)
    log.write(raw)
    log.flush()
    name, cid = cmd["cmd"], cmd["id"]
    if name == "shutdown":
        break
    if name == "status":
        send({"id": cid, "ok": True, "result": state})
        continue
    if name == "start":
        starts += 1
        phase("starting")
        if starts == 1:
            ask("monerodevs-2", "a")
            ask("kernal", "b")
        phase("running")
    elif name == "stop":
        phase("stopped")
    elif name == "check_observers":
        ask("monerodevs-2", "c")
    elif name == "accept_node_pin" and cmd.get("node") == "kernal" and cmd.get("fingerprint") == "b" * 64:
        ask("kernal", "d")
    send({"id": cid, "ok": True, "result": {}})
)PY");
        f.close();
        // /bin/sh, then python3 from PATH (the nix build's own), as the
        // fake's patched shebang would.
        const QString sh = home() + "/bin/scripted-pilot";
        QFile w(sh);
        if (!w.open(QIODevice::WriteOnly))
            return QString();
        w.write("#!/bin/sh\nexec python3 -I -u '" + QFile::encodeName(py) + "' '" + QFile::encodeName(data() + "/commands")
                + "'\n");
        w.close();
        if (!QFile::setPermissions(sh, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner))
            return QString();
        return sh;
    }

    void nodePinQuestionsPerNodeKeptWhileRunning()
    {
        // 0.2.1 (design 1.7, D4): one question per (mode, node). Two nodes
        // asked at one start are both kept, and kept while the stack runs; a
        // new question about a node replaces only that node's; an ok answer
        // drops only the question answered, and its notice says whether the
        // waiting observers start now (stack running) or at the next start.
        const QString pilot = writeScriptedPilot();
        QVERIFY(!pilot.isEmpty());
        QProcessEnvironment lookup;
        lookup.insert("XMR_PILOT_BIN", pilot);
        auto o = options({});
        o.paths = resolvePilotPaths(lookup, home(), plugin());
        PilotBridge bridge(o);
        QSignalSpy notices(&bridge, &PilotBridge::notice);
        bridge.start();
        QTRY_VERIFY_WITH_TIMEOUT(bridge.isRunning(), 15000);
        QVERIFY(!bridge.isFake());
        // D24: a real pilot's hello on Linux ("_" in the platform is kept).
        QCOMPARE(countLog("xmr-pilot said hello: protocol 2, version 0.2.1, package 0.2.1, platform linux-x86_64, "
                          "resources bundled"),
                 1);
        QCOMPARE(countLog(", fake"), 0);
        QTRY_VERIFY_WITH_TIMEOUT(!bridge.stateJson().isEmpty(), 10000);
        const auto phase = [&] { return stateOf(bridge).value("stack").toObject().value("phase").toString(); };
        const auto pinsInState = [&] {
            QStringList seen;
            for (const QJsonValue& v : stateOf(bridge).value("node_pins").toArray())
                seen << v.toObject().value("node").toString() + "=" + v.toObject().value("got").toString().left(1);
            seen.sort();
            return seen;
        };
        const auto pins = [&] {
            QStringList seen;
            for (const NodePin& p : bridge.nodePins())
                seen << p.node + "=" + p.got.left(1);
            seen.sort();
            return seen;
        };
        const QString a(64, 'a'), b(64, 'b'), c(64, 'c'), d(64, 'd');

        // Two questions at one start, kept while it runs.
        bridge.command("start");
        QTRY_COMPARE_WITH_TIMEOUT(phase(), QStringLiteral("running"), 5000);
        QTRY_COMPARE_WITH_TIMEOUT(pins(), (QStringList { "kernal=b", "monerodevs-2=a" }), 5000);
        QCOMPARE(pinsInState(), (QStringList { "kernal=b", "monerodevs-2=a" }));
        for (const NodePin& p : bridge.nodePins()) {
            QCOMPARE(p.mode, QStringLiteral("stagenet"));
            QVERIFY(p.expected.isEmpty());
        }
        bridge.command("status");
        QTest::qWait(300);
        QCOMPARE(phase(), QStringLiteral("running"));
        QCOMPARE(pinsInState(), (QStringList { "kernal=b", "monerodevs-2=a" }));

        // A new question about monerodevs-2 replaces only its own.
        bridge.command("check_observers");
        QTRY_COMPARE_WITH_TIMEOUT(pins(), (QStringList { "kernal=b", "monerodevs-2=c" }), 5000);
        QCOMPARE(pinsInState(), (QStringList { "kernal=b", "monerodevs-2=c" }));
        // The replaced certificate is no longer one the app asks about.
        int before = int(notices.count());
        bridge.acceptNodePin("monerodevs-2", a);
        QCOMPARE(notices.count(), before + 1);
        QCOMPARE(notices.last().at(0).toString(), QStringLiteral("error"));

        // An ok answer while running: only that question goes; the notice
        // says the waiting observers start now.
        bridge.acceptNodePin("monerodevs-2", c);
        QTRY_COMPARE_WITH_TIMEOUT(pins(), (QStringList { "kernal=b" }), 5000);
        QCOMPARE(pinsInState(), (QStringList { "kernal=b" }));
        QTRY_VERIFY_WITH_TIMEOUT(notices.count() > before + 1 && notices.last().at(0).toString() == "info", 5000);
        QCOMPARE(notices.last().at(1).toString(),
                 QStringLiteral("The new certificate of the stagenet node monerodevs-2 is trusted. "
                                "The observers that waited only for it start now."));

        // kernal b… answered; the join finds d… and asks again before the
        // reply: the reply drops b… only, so the question about d… stays.
        before = int(notices.count());
        bridge.acceptNodePin("kernal", b);
        QTRY_VERIFY_WITH_TIMEOUT(notices.count() == before + 1, 5000);
        QCOMPARE(notices.last().at(1).toString(),
                 QStringLiteral("The new certificate of the stagenet node kernal is trusted. "
                                "The observers that waited only for it start now."));
        QCOMPARE(pins(), (QStringList { "kernal=d" }));
        QCOMPARE(pinsInState(), (QStringList { "kernal=d" }));

        // Stopped, the question stays; answered, the next start uses it.
        bridge.command("stop");
        QTRY_COMPARE_WITH_TIMEOUT(phase(), QStringLiteral("stopped"), 5000);
        QTest::qWait(300);
        QCOMPARE(pins(), (QStringList { "kernal=d" }));
        before = int(notices.count());
        bridge.acceptNodePin("kernal", d);
        QTRY_VERIFY_WITH_TIMEOUT(notices.count() == before + 1, 5000);
        QCOMPARE(notices.last().at(0).toString(), QStringLiteral("info"));
        QCOMPARE(notices.last().at(1).toString(),
                 QStringLiteral("The new certificate of the stagenet node kernal is trusted. The next start uses it."));
        QVERIFY(bridge.nodePins().isEmpty());
        QVERIFY(!stateOf(bridge).contains("node_pins"));

        // What the pilot was sent: each answer names exactly the node and the
        // certificate shown, and nothing else.
        QFile commands(data() + "/commands");
        QVERIFY(commands.open(QIODevice::ReadOnly));
        QStringList accepts;
        for (const QByteArray& raw : commands.readAll().split('\n')) {
            const QJsonObject cmd = QJsonDocument::fromJson(raw).object();
            if (cmd.value("cmd").toString() != "accept_node_pin")
                continue;
            QCOMPARE(cmd.keys(), (QStringList { "cmd", "fingerprint", "id", "node" }));
            accepts << cmd.value("node").toString() + "=" + cmd.value("fingerprint").toString().left(1);
        }
        QCOMPARE(accepts, (QStringList { "monerodevs-2=c", "kernal=b", "kernal=d" }));
        QCOMPARE(countLog("trusts the new certificate of the node"), 3);
        shutDown(bridge);
    }

    void twoWaitingNodesJoinWhileTheFakeRuns()
    {
        // 0.2.1 end to end with the fake (design 1.8, 1.10, D4): monerodevs-2
        // and kernal show new certificates, so observers 2 and 5 wait and 1,
        // 3 and 4 run. Both questions are kept while the stack runs; each
        // answer drops only its own question and says the observers start
        // now; the stack keeps running throughout.
        if (!fakeTakesSeveralNodePins())
            QSKIP("the fake does not take a list in XMR_FAKE_NODE_PIN yet");
        PilotBridge bridge(options({ { "XMR_FAKE_MODE", "stagenet" }, { "XMR_FAKE_NODE_PIN", "monerodevs-2,kernal" } }));
        QSignalSpy notices(&bridge, &PilotBridge::notice);
        bridge.start();
        QTRY_VERIFY_WITH_TIMEOUT(bridge.isRunning(), 15000);
        track(fakePid());
        QTRY_VERIFY_WITH_TIMEOUT(!bridge.stateJson().isEmpty(), 10000);
        const auto phase = [&] { return stateOf(bridge).value("stack").toObject().value("phase").toString(); };
        const auto nodes = [&] {
            QStringList seen;
            for (const QJsonValue& v : stateOf(bridge).value("node_pins").toArray())
                seen << v.toObject().value("node").toString();
            seen.sort();
            return seen;
        };
        bridge.command("start");
        QTRY_COMPARE_WITH_TIMEOUT(phase(), QStringLiteral("running"), 10000);
        QTRY_COMPARE_WITH_TIMEOUT(nodes(), (QStringList { "kernal", "monerodevs-2" }), 5000);
        bridge.command("status");
        QTest::qWait(300);
        QCOMPARE(phase(), QStringLiteral("running"));
        QCOMPARE(nodes(), (QStringList { "kernal", "monerodevs-2" }));
        const auto answer = [&](const char* node) {
            QString got;
            for (const NodePin& p : bridge.nodePins())
                got = p.node == QLatin1String(node) ? p.got : got;
            QCOMPARE(got, renewed(node));
            // The fake's other notices (its LEZ setup) come in between: the
            // answer's is looked for among those after the call.
            const int before = int(notices.count());
            const QString text = QStringLiteral("The new certificate of the stagenet node %1 is trusted. "
                                                "The observers that waited only for it start now.").arg(QLatin1String(node));
            const auto heard = [&] {
                for (int i = before; i < notices.count(); ++i) {
                    if (notices.at(i).at(0).toString() == "info" && notices.at(i).at(1).toString() == text)
                        return true;
                }
                return false;
            };
            bridge.acceptNodePin(QString::fromLatin1(node), got);
            QTRY_VERIFY2_WITH_TIMEOUT(heard(), qPrintable(text), 5000);
        };
        // A QCOMPARE in the lambda returns from it only.
        answer("monerodevs-2");
        if (QTest::currentTestFailed())
            return;
        QTRY_COMPARE_WITH_TIMEOUT(nodes(), (QStringList { "kernal" }), 5000);
        QCOMPARE(phase(), QStringLiteral("running"));
        answer("kernal");
        if (QTest::currentTestFailed())
            return;
        QTRY_VERIFY_WITH_TIMEOUT(bridge.nodePins().isEmpty(), 5000);
        QVERIFY(!stateOf(bridge).contains("node_pins"));
        QTest::qWait(300);
        QCOMPARE(phase(), QStringLiteral("running"));
        const QJsonObject accepted = readJson(data() + "/stagenet/node-pins-accepted.json").toObject();
        QCOMPARE(accepted.value("monerodevs-2").toString(), renewed("monerodevs-2"));
        QCOMPARE(accepted.value("kernal").toString(), renewed("kernal"));
        shutDown(bridge);
    }

    // ---------------------------------------------------------- redaction
    void stderrAndNoticesAreRedacted()
    {
        PilotBridge bridge(options({ { "XMR_FAKE_NOTICE_HOME", "1" } }));
        QSignalSpy notices(&bridge, &PilotBridge::notice);
        bridge.start();
        QTRY_VERIFY_WITH_TIMEOUT(bridge.isRunning(), 15000);
        track(fakePid());
        QTRY_VERIFY_WITH_TIMEOUT(notices.count() >= 1, 5000);
        bool seen = false;
        for (const auto& args : std::as_const(notices)) {
            const QString text = args.at(1).toString();
            QVERIFY2(!text.contains(home()), qPrintable(text));
            seen |= args.at(0).toString() == "warning" && text == "fake pilot: a path under ~/alpha-notice";
        }
        QVERIFY(seen);
        QTRY_COMPARE_WITH_TIMEOUT(countLog("xmr-pilot: fake pilot: a path under ~/alpha-stderr"), 1, 5000);
        shutDown(bridge);
    }

    void overlongLineIsDropped()
    {
        PilotBridge bridge(options({ { "XMR_FAKE_LONG_LINE", QString::number(kMaxLineBytes + 1024) } }));
        bridge.start();
        QTRY_VERIFY_WITH_TIMEOUT(bridge.isRunning(), 15000);
        track(fakePid());
        QTRY_VERIFY_WITH_TIMEOUT(countLog("wrote a line over 8388608 bytes; dropped it") == 1
                                     || countLog("ignored a line that is not a JSON object") == 1, 15000);
        // Still running and still answering.
        QTest::qWait(300);
        QVERIFY(bridge.isRunning());
        QVERIFY(bridge.error().isEmpty());
        QSignalSpy notices(&bridge, &PilotBridge::notice);
        bridge.command("no_such_command");
        QTRY_VERIFY_WITH_TIMEOUT(notices.count() >= 1, 5000);
        QCOMPARE(notices.at(0).at(1).toString(), QStringLiteral("Unknown command."));
        shutDown(bridge);
    }

    void lineOverTheLimitArrivingInPiecesIsSkipped()
    {
        // A scripted pilot: hello (its version holds an absolute path), then
        // a 9 MiB line in two pieces, then a notice. The bridge drops the long
        // line once it passes kMaxLineBytes without a newline, skips the rest
        // of it, and handles the next line normally.
        QVERIFY(QDir().mkpath(home() + "/bin"));
        const QString script = home() + "/bin/long-line-pilot";
        QFile f(script);
        QVERIFY(f.open(QIODevice::WriteOnly));
        f.write("#!/bin/sh\n"
                "printf '{\"event\":\"hello\",\"protocol\":2,\"version\":\"/opt/secret-build/v2\"}\\n'\n"
                "head -c 4718592 /dev/zero | tr '\\000' x\n"
                "sleep 0.5\n"
                "head -c 4718592 /dev/zero | tr '\\000' x\n"
                "sleep 0.5\n"
                "printf '\\n{\"event\":\"notice\",\"level\":\"info\",\"text\":\"after the long line\"}\\n'\n"
                "while read -r line; do case \"$line\" in *shutdown*) exit 0;; esac; done\n");
        f.close();
        QVERIFY(QFile::setPermissions(script, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner));
        QProcessEnvironment lookup;
        lookup.insert("XMR_PILOT_BIN", script);
        auto o = options({});
        o.paths = resolvePilotPaths(lookup, home(), plugin());
        PilotBridge bridge(o);
        QSignalSpy notices(&bridge, &PilotBridge::notice);
        bridge.start();
        QTRY_VERIFY_WITH_TIMEOUT(bridge.isRunning(), 15000);
        QVERIFY(!bridge.isFake());
        QCOMPARE(countLog("xmr-pilot said hello: protocol 2, version <path>"), 1);
        // A hello without the package's words (D24): each "?", and no ", fake".
        QCOMPARE(countLog("said hello: protocol 2, version <path>, package ?, platform ?, resources ?"), 1);
        QCOMPARE(countLog(", fake"), 0);
        QCOMPARE(countLog("secret-build"), 0);
        QTRY_VERIFY_WITH_TIMEOUT(notices.count() >= 1, 15000);
        QCOMPARE(notices.at(0).at(1).toString(), QStringLiteral("after the long line"));
        QCOMPARE(countLog("xmr-pilot wrote a line over 8388608 bytes; dropped it"), 1);
        QCOMPARE(countLog("ignored"), 0);
        QVERIFY(bridge.isRunning());
        QVERIFY(bridge.error().isEmpty());
        shutDown(bridge);
    }

    // ----------------------------------------------- children and shutdown
    // review-app L1: a stderr line over 64 KiB is cut; its rest is dropped up
    // to the line's end, never logged as a line of its own.
    void overlongStderrLineTailIsDropped()
    {
        PilotBridge bridge(options({ { "XMR_FAKE_LONG_STDERR", "1" } }));
        bridge.start();
        QTRY_VERIFY_WITH_TIMEOUT(bridge.isRunning(), 15000);
        track(fakePid());
        QTRY_COMPARE_WITH_TIMEOUT(countLog("xmr-pilot: fake pilot: the next stderr line"), 1, 5000);
        QCOMPARE(countLog("fake-secret-tail"), 0);
        QCOMPARE(countLog("folders/zz"), 0);
        shutDown(bridge);
    }

    void childrenEventIsKeptAndReplaced()
    {
        PilotBridge bridge(options({ { "XMR_FAKE_CHILD_STAYS", "1" } }));
        QSignalSpy states(&bridge, &PilotBridge::stateChanged);
        bridge.start();
        QTRY_VERIFY_WITH_TIMEOUT(bridge.isRunning(), 15000);
        track(fakePid());
        QVERIFY(bridge.childGroups().isEmpty());
        bridge.command("start");
        QTRY_COMPARE_WITH_TIMEOUT(bridge.childGroups().size(), 1, 5000);
        const qint64 pgid = bridge.childGroups().at(0);
        track(pgid);
        QVERIFY(alive(pgid));
        QCOMPARE(qint64(::getpgid(pid_t(pgid))), pgid);   // its own group
        // Never forwarded to the view.
        for (const auto& args : std::as_const(states))
            QVERIFY(!args.at(0).toString().contains("pgids"));
        QVERIFY(!bridge.stateJson().contains("pgids"));
        // stop: the fake kills it and reports an empty list.
        bridge.command("stop");
        QTRY_VERIFY_WITH_TIMEOUT(bridge.childGroups().isEmpty(), 5000);
        QTRY_VERIFY_WITH_TIMEOUT(!alive(pgid), 5000);
        shutDown(bridge);
        QCOMPARE(countLog("reported child process groups"), 0);
    }

    void cleanShutdownStopsChildren()
    {
        PilotBridge bridge(options({ { "XMR_FAKE_CHILD_STAYS", "1" } }));
        bridge.start();
        QTRY_VERIFY_WITH_TIMEOUT(bridge.isRunning(), 15000);
        track(fakePid());
        bridge.command("start");
        QTRY_COMPARE_WITH_TIMEOUT(bridge.childGroups().size(), 1, 5000);
        const qint64 pgid = bridge.childGroups().at(0);
        track(pgid);
        QElapsedTimer t;
        t.start();
        QSignalSpy done(&bridge, &PilotBridge::shutdownFinished);
        QVERIFY(bridge.beginShutdown());
        QVERIFY(done.wait(10000));
        QVERIFY2(t.elapsed() < 5000, qPrintable(QString("shutdown took %1 ms").arg(t.elapsed())));
        QTRY_VERIFY_WITH_TIMEOUT(!alive(pgid), 5000);
        QCOMPARE(countLog("did not stop within"), 0);
    }

    void unloadDeadlineKillsPilotGroupAndChildren()
    {
        auto o = options({ { "XMR_FAKE_CHILD_STAYS", "1" }, { "XMR_FAKE_IGNORE_SHUTDOWN", "1" } });
        o.shutdownGraceMs = 1500;
        PilotBridge bridge(o);
        bridge.start();
        QTRY_VERIFY_WITH_TIMEOUT(bridge.isRunning(), 15000);
        const qint64 pilot = fakePid();
        const qint64 grandchild = readJson(data() + "/fake-grandchild.pid").toObject().value("pid").toInteger();
        QVERIFY(grandchild > 1);
        track(grandchild);
        QCOMPARE(qint64(::getpgid(pid_t(grandchild))), pilot);   // in the pilot's group
        bridge.command("start");
        QTRY_COMPARE_WITH_TIMEOUT(bridge.childGroups().size(), 1, 5000);
        const qint64 child = bridge.childGroups().at(0);
        track(child);
        QVERIFY(child != pilot);

        QElapsedTimer t;
        t.start();
        QSignalSpy done(&bridge, &PilotBridge::shutdownFinished);
        QVERIFY(bridge.beginShutdown());
        // It ignores shutdown and end of input: nothing dies before the deadline.
        QTest::qWait(800);
        QVERIFY(alive(pilot));
        QVERIFY(alive(grandchild));
        QVERIFY(alive(child));
        QCOMPARE(done.count(), 0);
        QVERIFY(done.wait(10000));
        QVERIFY2(t.elapsed() >= 1400, qPrintable(QString::number(t.elapsed())));
        QVERIFY2(t.elapsed() < 4000, qPrintable(QString::number(t.elapsed())));
        QTRY_VERIFY_WITH_TIMEOUT(!alive(pilot), 5000);
        QTRY_VERIFY_WITH_TIMEOUT(!alive(grandchild), 5000);
        QTRY_VERIFY_WITH_TIMEOUT(!alive(child), 5000);
        QVERIFY(bridge.childGroups().isEmpty());
        QCOMPARE(countLog("xmr-pilot did not stop within 1.5 s; killing its process group and its children's groups"), 1);
        QCOMPARE(countLog("killed 1 of 1 reported child process groups"), 1);
    }

    void crashedPilotsChildrenKilledAtShutdown()
    {
        auto o = options({ { "XMR_FAKE_CHILD_STAYS", "1" } });
        o.restartBaseMs = 60000;   // no restart within the test
        PilotBridge bridge(o);
        bridge.start();
        QTRY_VERIFY_WITH_TIMEOUT(bridge.isRunning(), 15000);
        const qint64 pilot = fakePid();
        bridge.command("start");
        QTRY_COMPARE_WITH_TIMEOUT(bridge.childGroups().size(), 1, 5000);
        const qint64 child = bridge.childGroups().at(0);
        track(child);
        QCOMPARE(::kill(pid_t(pilot), SIGKILL), 0);
        QTRY_VERIFY_WITH_TIMEOUT(bridge.error().startsWith("xmr-pilot crashed. Restarting in 60 s."), 10000);
        QTRY_VERIFY_WITH_TIMEOUT(!alive(pilot), 5000);
        // The child outlived its pilot; the backend still knows its group.
        QVERIFY(alive(child));
        QCOMPARE(bridge.childGroups(), QList<qint64> { child });
        // Unload with no live pilot: the reported groups are killed at once.
        QVERIFY(!bridge.beginShutdown());
        QTRY_VERIFY_WITH_TIMEOUT(!alive(child), 5000);
        QCOMPARE(countLog("killed 1 of 1 reported child process groups"), 1);
        QVERIFY(bridge.childGroups().isEmpty());
    }

    void relaunchKeepsACrashedPilotsChildrenForTheUnload()
    {
        auto o = options({ { "XMR_FAKE_CHILD_STAYS", "1" } });
        o.restartBaseMs = 300;
        PilotBridge bridge(o);
        bridge.start();
        QTRY_VERIFY_WITH_TIMEOUT(bridge.isRunning(), 15000);
        const qint64 pilot = fakePid();
        bridge.command("start");
        QTRY_COMPARE_WITH_TIMEOUT(bridge.childGroups().size(), 1, 5000);
        const qint64 child = bridge.childGroups().at(0);
        track(child);
        QCOMPARE(::kill(pid_t(pilot), SIGKILL), 0);
        QTRY_VERIFY_WITH_TIMEOUT(starts() == 2 && bridge.isRunning(), 15000);
        track(fakePid());
        // The new pilot reports its own; the crashed one's are kept until
        // they are gone, because the new pilot's stale sweep does not reach
        // every group (review-app H2).
        QVERIFY(bridge.childGroups().isEmpty());
        QCOMPARE(bridge.orphanGroups(), QList<qint64> { child });
        QVERIFY(alive(child));
        shutDown(bridge);
        QTRY_VERIFY_WITH_TIMEOUT(!alive(child), 5000);   // killed at the unload
        QCOMPARE(countLog("killed 1 of 1 reported child process groups"), 1);
        QVERIFY(bridge.orphanGroups().isEmpty());
    }

    void orphanGroupsArePrunedOnceGone()
    {
        auto o = options({ { "XMR_FAKE_CHILD_STAYS", "1" } });
        o.restartBaseMs = 300;
        PilotBridge bridge(o);
        bridge.start();
        QTRY_VERIFY_WITH_TIMEOUT(bridge.isRunning(), 15000);
        const qint64 pilot = fakePid();
        bridge.command("start");
        QTRY_COMPARE_WITH_TIMEOUT(bridge.childGroups().size(), 1, 5000);
        const qint64 child = bridge.childGroups().at(0);
        track(child);
        QCOMPARE(::kill(-pid_t(pilot), SIGKILL), 0);
        QTRY_VERIFY_WITH_TIMEOUT(starts() == 2 && bridge.isRunning(), 15000);
        track(fakePid());
        QCOMPARE(bridge.orphanGroups(), QList<qint64> { child });
        // Gone by other means (the new pilot's sweep, say): forgotten at the
        // next state event, so the number is never signalled again.
        QCOMPARE(::kill(-pid_t(child), SIGKILL), 0);
        QTRY_VERIFY_WITH_TIMEOUT(!alive(child), 5000);
        bridge.command("status");
        QTRY_VERIFY_WITH_TIMEOUT(bridge.orphanGroups().isEmpty(), 5000);
        shutDown(bridge);
        QCOMPARE(countLog("reported child process groups"), 0);
    }

    // review-app H1: a crashed pilot's own group holds what it started without
    // a group of its own (the wallet RPCs). Nothing else stops those.
    void crashedPilotsOwnGroupKilledAtOnce()
    {
        auto o = options({ { "XMR_FAKE_IGNORE_SHUTDOWN", "1" } });
        o.restartBaseMs = 60000;   // no restart within the test
        PilotBridge bridge(o);
        bridge.start();
        QTRY_VERIFY_WITH_TIMEOUT(bridge.isRunning(), 15000);
        const qint64 pilot = fakePid();
        const qint64 grandchild = readJson(data() + "/fake-grandchild.pid").toObject().value("pid").toInteger();
        QVERIFY(grandchild > 1);
        track(grandchild);
        QCOMPARE(qint64(::getpgid(pid_t(grandchild))), pilot);   // in the pilot's group
        QCOMPARE(::kill(pid_t(pilot), SIGKILL), 0);               // the pilot alone
        QTRY_VERIFY_WITH_TIMEOUT(bridge.error().startsWith("xmr-pilot crashed. Restarting in 60 s."), 10000);
        // Killed at once, not at a later unload or restart.
        QTRY_VERIFY_WITH_TIMEOUT(!alive(grandchild), 2000);
        QVERIFY(!bridge.beginShutdown());
    }

    // S1's negative control: the host unloaded the backend before the pilot
    // said hello, and the unload took the host's whole grace (10.5 s). The
    // hello arriving during the unload turned the bridge back to Running, so
    // the pilot's clean exit looked like a crash and scheduled a restart.
    void helloDuringUnloadStillFinishesPromptly()
    {
        PilotBridge bridge(options({}));
        QSignalSpy done(&bridge, &PilotBridge::shutdownFinished);
        QSignalSpy running(&bridge, &PilotBridge::runningChanged);
        QElapsedTimer t;
        bridge.start();
        t.start();
        QVERIFY(bridge.beginShutdown());   // before the hello
        QVERIFY(done.wait(5000) || done.count() == 1);
        QVERIFY2(t.elapsed() < 3000, qPrintable(QString("unload took %1 ms").arg(t.elapsed())));
        track(fakePid());
        QCOMPARE(readJson(data() + "/fake-pilot.exit").toObject().value("reason").toString(), QStringLiteral("shutdown"));
        QTest::qWait(1500);                // no restart follows
        QCOMPARE(starts(), 1);
        QVERIFY(!bridge.isRunning());
        QCOMPARE(countLog("Restarting"), 0);
        QCOMPARE(countLog("(while unloading)"), 1);
        QCOMPARE(countLog("unloaded: xmr-pilot stopped after"), 1);
    }

    // review-app M1: the unload must not depend on the host dispatching this
    // module's events. With the event loop blocked, the shutdown line is still
    // written, and the watchdog thread sees the pilot exit and calls the
    // finisher from its own thread.
    void watchdogSeesTheExitWithoutAnEventLoop()
    {
        PilotBridge bridge(options({}));
        bridge.start();
        QTRY_VERIFY_WITH_TIMEOUT(bridge.isRunning(), 15000);
        const qint64 pilot = fakePid();
        auto finished = std::make_shared<std::atomic<int>>(0);
        auto onOtherThread = std::make_shared<std::atomic<bool>>(false);
        const std::thread::id mainThread = std::this_thread::get_id();
        bridge.setUnloadFinisher([finished, onOtherThread, mainThread] {
            *onOtherThread = std::this_thread::get_id() != mainThread;
            ++*finished;
        });
        QElapsedTimer t;
        t.start();
        QVERIFY(bridge.beginShutdown());
        // No event is dispatched from here on (std::this_thread, not QTest::qWait).
        while (finished->load() == 0 && t.elapsed() < 4000)
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        QCOMPARE(finished->load(), 1);
        QVERIFY2(t.elapsed() < 3000, qPrintable(QString("finisher after %1 ms").arg(t.elapsed())));
        QVERIFY(onOtherThread->load());
        QCOMPARE(readJson(data() + "/fake-pilot.exit").toObject().value("reason").toString(), QStringLiteral("shutdown"));
        QSignalSpy done(&bridge, &PilotBridge::shutdownFinished);
        QVERIFY(done.wait(5000) || done.count() == 1);   // the event loop's path too, harmlessly
        QTRY_VERIFY_WITH_TIMEOUT(!alive(pilot), 5000);
    }

    void watchdogKillsAtTheDeadlineWithoutAnEventLoop()
    {
        auto o = options({ { "XMR_FAKE_CHILD_STAYS", "1" }, { "XMR_FAKE_IGNORE_SHUTDOWN", "1" } });
        o.shutdownGraceMs = 1000;
        PilotBridge bridge(o);
        bridge.start();
        QTRY_VERIFY_WITH_TIMEOUT(bridge.isRunning(), 15000);
        const qint64 pilot = fakePid();
        const qint64 grandchild = readJson(data() + "/fake-grandchild.pid").toObject().value("pid").toInteger();
        QVERIFY(grandchild > 1);
        track(grandchild);
        bridge.command("start");
        QTRY_COMPARE_WITH_TIMEOUT(bridge.childGroups().size(), 1, 5000);
        const qint64 child = bridge.childGroups().at(0);
        track(child);
        auto finished = std::make_shared<std::atomic<int>>(0);
        bridge.setUnloadFinisher([finished] { ++*finished; });
        QElapsedTimer t;
        t.start();
        QVERIFY(bridge.beginShutdown());
        while (finished->load() == 0 && t.elapsed() < 5000)
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        QCOMPARE(finished->load(), 1);
        // grace 1 s + 0.5 s: after the event loop's own deadline.
        QVERIFY2(t.elapsed() >= 1400 && t.elapsed() < 2500, qPrintable(QString::number(t.elapsed())));
        // Killed by the watchdog, with the event loop still blocked.
        const auto gone = [](pid_t target) {
            for (int i = 0; i < 150; ++i) {
                if (::kill(target, 0) == -1 && errno == ESRCH)
                    return true;
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
            }
            return false;
        };
        QVERIFY(gone(pid_t(grandchild)));
        QVERIFY(gone(-pid_t(child)));
        QSignalSpy done(&bridge, &PilotBridge::shutdownFinished);
        QVERIFY(done.wait(5000) || done.count() == 1);
        QTRY_VERIFY_WITH_TIMEOUT(!alive(pilot), 5000);
        QTRY_VERIFY_WITH_TIMEOUT(!alive(grandchild), 5000);
        QTRY_VERIFY_WITH_TIMEOUT(!alive(child), 5000);
    }

    void destructorTellsThePilotToStop()
    {
        auto bridge = std::make_unique<PilotBridge>(options({}));
        bridge->start();
        QTRY_VERIFY_WITH_TIMEOUT(bridge->isRunning(), 15000);
        track(fakePid());
        bridge.reset();
        // shutdown, then end of input: the fake exits by itself.
        QTRY_COMPARE_WITH_TIMEOUT(readJson(data() + "/fake-pilot.exit").toObject().value("reason").toString(),
                                  QStringLiteral("shutdown"), 10000);
    }

    void cleanupTestCase()
    {
        qInstallMessageHandler(g_previous);
    }
};

QTEST_GUILESS_MAIN(TestPilotBridge)
#include "test_pilot_bridge.moc"
