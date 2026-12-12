// Native tests of pilot_protocol (spec/APP-v1-alpha.md section 8, "Backend
// native tests"): path resolution with XMR_PILOT_BIN and XMR_PILOT_PROGRAMS, the
// environment allow list, input validation, line parsing and the redaction.

#include "pilot_protocol.h"

#include <QDir>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QTemporaryDir>
#include <QtTest>

using namespace xmr_alpha;

namespace {

const QString kHome = QStringLiteral("/Users/alice");

QProcessEnvironment envOf(std::initializer_list<std::pair<const char*, const char*>> vars)
{
    QProcessEnvironment env;
    for (const auto& [k, v] : vars)
        env.insert(QString::fromUtf8(k), QString::fromUtf8(v));
    return env;
}

QByteArray json(const QJsonObject& o)
{
    return QJsonDocument(o).toJson(QJsonDocument::Compact);
}

} // namespace

class TestPilotProtocol : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    // ---------------------------------------------------------------- paths
    void pathsDefault()
    {
        const PilotPaths p = resolvePilotPaths(QProcessEnvironment(), kHome);
        QCOMPARE(p.alphaDir, kHome + "/" + kDefaultAlphaDir);
        QCOMPARE(p.programsDir, p.alphaDir + "/target/release");
        QCOMPARE(p.pilotBin, p.alphaDir + "/target/release/xmr-pilot");
        QVERIFY(!p.pilotFromEnv);
        QVERIFY(!p.programsFromEnv);
    }

    void pathsAlphaDir()
    {
        PilotPaths p = resolvePilotPaths(envOf({ { "XMR_ALPHA_DIR", "~/a/../alpha/" } }), kHome);
        QCOMPARE(p.alphaDir, QStringLiteral("/Users/alice/alpha"));
        QCOMPARE(p.pilotBin, QStringLiteral("/Users/alice/alpha/target/release/xmr-pilot"));
        p = resolvePilotPaths(envOf({ { "XMR_ALPHA_DIR", "  /opt/alpha  " } }), kHome);
        QCOMPARE(p.alphaDir, QStringLiteral("/opt/alpha"));
        p = resolvePilotPaths(envOf({ { "XMR_ALPHA_DIR", "~" } }), kHome);
        QCOMPARE(p.alphaDir, kHome);
        // Relative: from the current folder, absolute and cleaned.
        p = resolvePilotPaths(envOf({ { "XMR_ALPHA_DIR", "rel/x" } }), kHome);
        QCOMPARE(p.alphaDir, QDir::cleanPath(QDir::currentPath() + "/rel/x"));
        // Empty (only spaces) is unset.
        p = resolvePilotPaths(envOf({ { "XMR_ALPHA_DIR", "   " } }), kHome);
        QCOMPARE(p.alphaDir, kHome + "/" + kDefaultAlphaDir);
    }

    void pathsPrograms()
    {
        const PilotPaths p = resolvePilotPaths(
            envOf({ { "XMR_ALPHA_DIR", "/opt/alpha" }, { "XMR_PILOT_PROGRAMS", "/tmp/t/release/" } }), kHome);
        QVERIFY(p.programsFromEnv);
        QVERIFY(!p.pilotFromEnv);
        QCOMPARE(p.programsDir, QStringLiteral("/tmp/t/release"));
        QCOMPARE(p.pilotBin, QStringLiteral("/tmp/t/release/xmr-pilot"));
        QCOMPARE(p.alphaDir, QStringLiteral("/opt/alpha"));
    }

    void pathsPilotBinWins()
    {
        const PilotPaths p = resolvePilotPaths(
            envOf({ { "XMR_PILOT_PROGRAMS", "/tmp/t/release" }, { "XMR_PILOT_BIN", "~/fake//xmr-pilot-fake" } }), kHome);
        QVERIFY(p.pilotFromEnv);
        QVERIFY(p.programsFromEnv);
        QCOMPARE(p.pilotBin, QStringLiteral("/Users/alice/fake/xmr-pilot-fake"));
        QCOMPARE(p.programsDir, QStringLiteral("/tmp/t/release"));
    }

    void requiredIsOnlyThePilot()
    {
        const PilotPaths p = resolvePilotPaths(envOf({ { "XMR_PILOT_PROGRAMS", "/x" } }), kHome);
        QCOMPARE(requiredPrograms(p), QStringList { QStringLiteral("/x/xmr-pilot") });
    }

    void missingPrograms_()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        PilotPaths p;
        p.pilotBin = dir.filePath("xmr-pilot");
        QCOMPARE(missingPrograms(p), QStringList { p.pilotBin });   // absent
        QFile f(p.pilotBin);
        QVERIFY(f.open(QIODevice::WriteOnly));
        f.write("#!/bin/sh\n");
        f.close();
        QFile::setPermissions(p.pilotBin, QFile::ReadOwner | QFile::WriteOwner);
        QCOMPARE(missingPrograms(p), QStringList { p.pilotBin });   // not executable
        QFile::setPermissions(p.pilotBin, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);
        QVERIFY(missingPrograms(p).isEmpty());
        p.pilotBin = dir.path();                                    // a directory
        QCOMPARE(missingPrograms(p).size(), 1);
    }

    void homeRelative()
    {
        const QString out = QStringLiteral("OUT");
        QCOMPARE(homeRelativeOr("/Users/alice", kHome, out), QStringLiteral("~"));
        QCOMPARE(homeRelativeOr("/Users/alice/a/b/", kHome, out), QStringLiteral("~/a/b"));
        QCOMPARE(homeRelativeOr("/Users/alicex/a", kHome, out), out);
        QCOMPARE(homeRelativeOr("/opt/a", kHome, out), out);
        QCOMPARE(homeRelativeOr("/opt/a", QString(), out), out);
        QCOMPARE(homeRelativeOr("/opt/a", "/", out), out);
        QCOMPARE(homeRelativeOr("/opt/a", "relative", out), out);
    }

    void errorCardWording()
    {
        // Default alpha folder under home.
        PilotPaths p = resolvePilotPaths(QProcessEnvironment(), kHome);
        QString t = describeMissingPrograms(p, missingPrograms(p), kHome);
        QVERIFY2(t.contains("target/release of ~/" + QString::fromLatin1(kDefaultAlphaDir)), qPrintable(t));
        QVERIFY(t.contains("XMR_ALPHA_DIR"));
        QVERIFY(!t.contains("/Users/"));
        // XMR_ALPHA_DIR outside home.
        p = resolvePilotPaths(envOf({ { "XMR_ALPHA_DIR", "/opt/secret-name/alpha" } }), kHome);
        t = describeMissingPrograms(p, { p.pilotBin }, kHome);
        QVERIFY2(t.contains("the folder XMR_ALPHA_DIR names"), qPrintable(t));
        QVERIFY(!t.contains("secret-name"));
        // XMR_PILOT_PROGRAMS outside and inside home.
        p = resolvePilotPaths(envOf({ { "XMR_PILOT_PROGRAMS", "/private/tmp/xyz/release" } }), kHome);
        t = describeMissingPrograms(p, { p.pilotBin }, kHome);
        QVERIFY2(t.contains("the folder XMR_PILOT_PROGRAMS names"), qPrintable(t));
        QVERIFY(!t.contains("/private"));
        p = resolvePilotPaths(envOf({ { "XMR_PILOT_PROGRAMS", "~/rel" } }), kHome);
        t = describeMissingPrograms(p, { p.pilotBin }, kHome);
        QVERIFY2(t.contains("missing in ~/rel."), qPrintable(t));
        // XMR_PILOT_BIN outside and inside home.
        p = resolvePilotPaths(envOf({ { "XMR_PILOT_BIN", "/var/folders/zz/fake" } }), kHome);
        t = describeMissingPrograms(p, { p.pilotBin }, kHome);
        QVERIFY2(t.contains("the path XMR_PILOT_BIN names"), qPrintable(t));
        QVERIFY(!t.contains("/var/"));
        p = resolvePilotPaths(envOf({ { "XMR_PILOT_BIN", "~/bin/fake" } }), kHome);
        t = describeMissingPrograms(p, { p.pilotBin }, kHome);
        QVERIFY2(t.contains("not found at ~/bin/fake."), qPrintable(t));
        // Nothing missing, no text.
        QVERIFY(describeMissingPrograms(p, {}, kHome).isEmpty());
    }

    // --------------------------------------------------------- environment
    void allowList()
    {
        for (const char* yes : { "XMR_ALPHA_DIR", "XMR_PILOT_PORT_BASE", "XMR_LEZ_BIN_DIR", "XMR_PILOT_PROGRAMS",
                                 "XMR_PILOT_BIN", "XMR_FAKE_LEZ", "XMR_FAKE_CONTROL", "XMR_FAKE_X" })
            QVERIFY2(isForwardedXmrVariable(QString::fromLatin1(yes)), yes);
        for (const char* no : { "XMR_FAKE_", "XMR_FAKE", "XMR_STRAY", "XMR_ALPHA_DIRX", "xmr_alpha_dir",
                                "XMR_PILOT_PORT", "XMR_OBSERVER_URL", "MY_XMR_ALPHA_DIR", "" })
            QVERIFY2(!isForwardedXmrVariable(QString::fromLatin1(no)), no);
    }

    void curatedEnv()
    {
        const QProcessEnvironment from = envOf({
            { "HOME", "/Users/alice" }, { "USER", "alice" }, { "TMPDIR", "/tmp/x" }, { "LANG", "en_GB.UTF-8" },
            { "PATH", "/a:/b" }, { "CARGO", "/c/cargo" }, { "RUST_LOG", "info" },
            { "XMR_ALPHA_DIR", "/alpha" }, { "XMR_PILOT_PORT_BASE", "19000" }, { "XMR_FAKE_LEZ", "down" },
            { "XMR_STRAY", "1" }, { "XMR_OBSERVER_TOKEN", "t" }, { "XMR_FAKE_", "bare" },
            { "QT_PLUGIN_PATH", "/q" }, { "QML2_IMPORT_PATH", "/q" }, { "DYLD_LIBRARY_PATH", "/d" },
            { "LOGOS_TOKEN", "x" }, { "SSH_AUTH_SOCK", "/s" }, { "AWS_SECRET_ACCESS_KEY", "k" },
        });
        const QProcessEnvironment env = curatedEnvironment(from);
        QStringList keys = env.keys();
        keys.sort();
        // Not RUST_LOG or RUST_BACKTRACE (review-app L5).
        QStringList want = { "CARGO", "HOME", "LANG", "PATH", "TMPDIR", "USER",
                             "XMR_ALPHA_DIR", "XMR_FAKE_LEZ", "XMR_PILOT_PORT_BASE" };
        want.sort();
        QCOMPARE(keys, want);
        QCOMPARE(env.value("PATH"), QStringLiteral("/a:/b"));
        QCOMPARE(env.value("XMR_PILOT_PORT_BASE"), QStringLiteral("19000"));
        // PATH defaults when unset or empty.
        QCOMPARE(curatedEnvironment(QProcessEnvironment()).value("PATH"), QStringLiteral("/usr/bin:/bin:/usr/sbin:/sbin"));
        QCOMPARE(curatedEnvironment(envOf({ { "PATH", "" } })).value("PATH"), QStringLiteral("/usr/bin:/bin:/usr/sbin:/sbin"));
        QCOMPARE(curatedEnvironment(QProcessEnvironment()).keys(), QStringList { "PATH" });
    }

    // ----------------------------------------------------------- redaction
    void redactHome_()
    {
        QCOMPARE(redactHome("at /Users/alice/x and /Users/alice.", kHome), QStringLiteral("at ~/x and /Users/alice."));
        QCOMPARE(redactHome("/Users/alice", kHome), QStringLiteral("~"));
        QCOMPARE(redactHome("/Users/alicex/y /Users/alice-2 /Users/alice_b", kHome),
                 QStringLiteral("/Users/alicex/y /Users/alice-2 /Users/alice_b"));
        QCOMPARE(redactHome("a /Users/alice/ b", kHome + "/"), QStringLiteral("a ~/ b"));
        QCOMPARE(redactHome("/x/y", "/"), QStringLiteral("/x/y"));
        QCOMPARE(redactHome("/x/y", QString()), QStringLiteral("/x/y"));
    }

    void redactPathsTable_data()
    {
        QTest::addColumn<QString>("in");
        QTest::addColumn<QString>("out");
        QTest::newRow("home") << "open /Users/alice/alpha/x failed" << "open ~/alpha/x failed";
        QTest::newRow("abs") << "open /private/tmp/a/b failed" << "open <path> failed";
        QTest::newRow("start") << "/var/folders/x: no" << "<path>: no";
        QTest::newRow("full stop") << "missing /opt/a/b." << "missing <path>.";
        QTest::newRow("colon") << "in /opt/a/b: denied" << "in <path>: denied";
        QTest::newRow("quotes") << "file \"/opt/a\" and '/opt/b'" << "file \"<path>\" and '<path>'";
        QTest::newRow("equals") << "--data=/opt/a/b" << "--data=<path>";
        QTest::newRow("brackets") << "(/opt/a) [/opt/b] {/opt/c} </opt/d>" << "(<path>) [<path>] {<path>} <<path>>";
        QTest::newRow("comma") << "a,/opt/b,c" << "a,<path>,c";
        QTest::newRow("key colon") << "path:/opt/x" << "path:<path>";
        QTest::newRow("app support") << "data /Users/bob/Library/Application Support/x/y here"
                                     << "data <path> here";
        QTest::newRow("app support home") << "data /Users/alice/Library/Application Support/x/y here"
                                          << "data ~/Library/Application Support/x/y here";
        QTest::newRow("url") << "see https://example.org/a/b" << "see https://example.org/a/b";
        QTest::newRow("relative") << "in a/b/c and ./d" << "in a/b/c and ./d";
        QTest::newRow("lone slash") << "a / b" << "a / b";
        QTest::newRow("double slash") << "//comment" << "//comment";
        QTest::newRow("fraction") << "3/4 done" << "3/4 done";
        QTest::newRow("two") << "/a/b to /c/d" << "<path> to <path>";
        QTest::newRow("empty") << "" << "";
        // review-app L1: shell operators open a path; "scheme:///path" is a
        // local path; a URL's "scheme://host" is not.
        QTest::newRow("semicolon") << "a;/private/var/x" << "a;<path>";
        QTest::newRow("pipe") << "a|/Volumes/Data/x" << "a|<path>";
        QTest::newRow("redirect") << "log>/private/var/x" << "log><path>";
        QTest::newRow("and") << "x&/opt/a" << "x&<path>";
        QTest::newRow("bang") << "!/opt/a" << "!<path>";
        QTest::newRow("star") << "*/opt/b" << "*<path>";
        QTest::newRow("file url") << "file:///private/var/folders/x" << "file:<path>";
        QTest::newRow("file url quoted") << "\"file:///Users/bob/a\"" << "\"file:<path>\"";
        QTest::newRow("address") << QString("to 4" + QString(94, QLatin1Char('A')) + ".") << "to <address>.";
        QTest::newRow("address glued") << QString("a 4" + QString(94, QLatin1Char('A')) + "B") << "a <address>";
        QTest::newRow("account id kept") << "admin 7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU"
                                         << "admin 7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU";
    }

    void redactPathsTable()
    {
        QFETCH(QString, in);
        QFETCH(QString, out);
        QCOMPARE(redactPaths(in, kHome), out);
    }

    void redactPathsNeverLeaksUsersOrPrivate()
    {
        const QStringList lines = {
            "error: /Users/bob/x", "\"/private/var/folders/x\"", "cwd=/Users/alice/../bob",
            "at (/private/tmp/a b/c)", "x:/Users/bob", "/Users/alice/Library/Application Support/p/q.",
        };
        for (const QString& line : lines) {
            const QString r = redactPaths(line, kHome);
            QVERIFY2(!r.contains("/Users/") && !r.contains("/private/"), qPrintable(r));
        }
    }

    // ---------------------------------------------------------- validation
    void validation()
    {
        QVERIFY(isMode("dev"));
        QVERIFY(isMode("stagenet"));
        for (const char* m : { "", "Dev", "mainnet", "dev ", "testnet" })
            QVERIFY2(!isMode(m), m);

        const QString id = QString(64, QLatin1Char('a'));
        QVERIFY(isAgreementId(id));
        QVERIFY(isAgreementId(QStringLiteral("0123456789abcdef").repeated(4)));
        QVERIFY(!isAgreementId(QString(63, 'a')));
        QVERIFY(!isAgreementId(QString(65, 'a')));
        QVERIFY(!isAgreementId(QString(64, 'A')));
        QVERIFY(!isAgreementId(QString(63, 'a') + "g"));
        QVERIFY(!isAgreementId(QString(63, 'a') + " "));
        QVERIFY(!isAgreementId("funder"));
        QVERIFY(!isAgreementId(QString()));

        for (const char* yes : { "1", "404000000000", "999999999999", "18446744073709551615", "9999999999999999999" })
            QVERIFY2(isAtomicAmount(yes), yes);
        for (const char* no : { "", "0", "00", "01", "-1", "+1", "1.5", "1e9", " 1", "1 ", "18446744073709551616",
                                "99999999999999999999", "184467440737095516150", "abc", "0x10" })
            QVERIFY2(!isAtomicAmount(no), no);

        QVERIFY(isMineCount(1));
        QVERIFY(isMineCount(100));
        QVERIFY(!isMineCount(0));
        QVERIFY(!isMineCount(101));
        QVERIFY(!isMineCount(-1));
    }

    // ------------------------------------------------------- line parsing
    void parseHello()
    {
        PilotLine l = parsePilotLine(R"({"event":"hello","protocol":2,"version":"0.2.0","fake":true})");
        QCOMPARE(l.kind, PilotLine::Kind::Hello);
        QCOMPARE(l.protocol, 2);
        QCOMPARE(l.version, QStringLiteral("0.2.0"));
        QVERIFY(l.fake);
        l = parsePilotLine(R"({"event":"hello","protocol":2,"version":"0.2.0"})");
        QCOMPARE(l.kind, PilotLine::Kind::Hello);
        QVERIFY(!l.fake);
        for (const char* notTrue : { R"("true")", "1", "null", "false", "{}" }) {
            l = parsePilotLine(QByteArray(R"({"event":"hello","protocol":2,"fake":)") + notTrue + "}");
            QCOMPARE(l.kind, PilotLine::Kind::Hello);
            QVERIFY2(!l.fake, notTrue);
        }
        l = parsePilotLine(R"({"event":"hello","protocol":1})");
        QCOMPARE(l.kind, PilotLine::Kind::Hello);
        QCOMPARE(l.protocol, 1);
        for (const char* bad : { R"("2")", "2.5", "-1", "null", "1e7" }) {
            l = parsePilotLine(QByteArray(R"({"event":"hello","protocol":)") + bad + "}");
            QVERIFY2(l.kind == PilotLine::Kind::Invalid, bad);
        }
        l = parsePilotLine(R"({"event":"hello"})");
        QCOMPARE(l.kind, PilotLine::Kind::Invalid);
        // Version capped at 64 characters.
        l = parsePilotLine(json({ { "event", "hello" }, { "protocol", 2 }, { "version", QString(200, 'v') } }));
        QCOMPARE(l.kind, PilotLine::Kind::Hello);
        QCOMPARE(l.version.size(), 64);
    }

    void parseChildren()
    {
        PilotLine l = parsePilotLine(R"({"event":"children","pgids":[123,456,123,2147483647,2]})");
        QCOMPARE(l.kind, PilotLine::Kind::Children);
        QCOMPARE(l.pgids, (QList<qint64> { 123, 456, 2147483647, 2 }));
        l = parsePilotLine(R"({"event":"children","pgids":[]})");
        QCOMPARE(l.kind, PilotLine::Kind::Children);
        QVERIFY(l.pgids.isEmpty());
        for (const char* bad : { "[0]", "[1]", "[-5]", "[12.5]", R"(["123"])", "[null]", "[2147483648]", "[true]",
                                 "[[3]]", "123", R"("1,2")", "null", "{}" }) {
            l = parsePilotLine(QByteArray(R"({"event":"children","pgids":)") + bad + "}");
            QVERIFY2(l.kind == PilotLine::Kind::Invalid, bad);
        }
        l = parsePilotLine(R"({"event":"children"})");
        QCOMPARE(l.kind, PilotLine::Kind::Invalid);
        QJsonArray many;
        for (int i = 0; i < kMaxChildGroups; ++i)
            many.append(1000 + i);
        l = parsePilotLine(json({ { "event", "children" }, { "pgids", many } }));
        QCOMPARE(l.kind, PilotLine::Kind::Children);
        QCOMPARE(l.pgids.size(), kMaxChildGroups);
        many.append(99999);
        l = parsePilotLine(json({ { "event", "children" }, { "pgids", many } }));
        QCOMPARE(l.kind, PilotLine::Kind::Invalid);
        // A bad entry after good ones invalidates the whole line.
        l = parsePilotLine(R"({"event":"children","pgids":[100,200,1]})");
        QCOMPARE(l.kind, PilotLine::Kind::Invalid);
    }

    void parseStateNotice()
    {
        PilotLine l = parsePilotLine(R"({"event":"state","state":{"mode":"dev","lez":{"ready":true}}})");
        QCOMPARE(l.kind, PilotLine::Kind::State);
        QCOMPARE(l.state.value("mode").toString(), QStringLiteral("dev"));
        QVERIFY(l.state.value("lez").toObject().value("ready").toBool());
        for (const char* bad : { R"({"event":"state"})", R"({"event":"state","state":[1]})", R"({"event":"state","state":"x"})" })
            QVERIFY2(parsePilotLine(bad).kind == PilotLine::Kind::Invalid, bad);

        l = parsePilotLine(R"({"event":"notice","level":"error","text":"  boom  "})");
        QCOMPARE(l.kind, PilotLine::Kind::Notice);
        QCOMPARE(l.level, QStringLiteral("error"));
        QCOMPARE(l.text, QStringLiteral("boom"));
        QCOMPARE(parsePilotLine(R"({"event":"notice","level":"warning","text":"w"})").level, QStringLiteral("warning"));
        QCOMPARE(parsePilotLine(R"({"event":"notice","level":"critical","text":"w"})").level, QStringLiteral("info"));
        QCOMPARE(parsePilotLine(R"({"event":"notice","text":"w"})").level, QStringLiteral("info"));
        QCOMPARE(parsePilotLine(R"({"event":"notice","level":"info","text":"   "})").kind, PilotLine::Kind::Invalid);
        QCOMPARE(parsePilotLine(R"({"event":"notice","level":"info"})").kind, PilotLine::Kind::Invalid);
        l = parsePilotLine(json({ { "event", "notice" }, { "text", QString(5000, 'n') } }));
        QCOMPARE(l.text.size(), 1000);
        QCOMPARE(l.text.back(), QChar(0x2026));

        QCOMPARE(parsePilotLine(R"({"event":"telemetry"})").kind, PilotLine::Kind::Invalid);
    }

    void parseReply()
    {
        PilotLine l = parsePilotLine(R"({"id":"7","ok":true,"result":{"address":"5abc"}})");
        QCOMPARE(l.kind, PilotLine::Kind::Reply);
        QCOMPARE(l.id, QStringLiteral("7"));
        QVERIFY(l.ok);
        QCOMPARE(l.result.value("address").toString(), QStringLiteral("5abc"));
        l = parsePilotLine(R"({"id":"7","ok":true})");
        QVERIFY(l.ok);
        QVERIFY(l.result.isEmpty());
        l = parsePilotLine(R"({"id":"8","ok":false,"error":"Not now."})");
        QCOMPARE(l.kind, PilotLine::Kind::Reply);
        QVERIFY(!l.ok);
        QCOMPARE(l.error, QStringLiteral("Not now."));
        l = parsePilotLine(R"({"id":"8","ok":false})");
        QCOMPARE(l.error, QStringLiteral("xmr-pilot refused the command without saying why."));
        l = parsePilotLine(json({ { "id", "9" }, { "ok", false }, { "error", QString(900, 'e') } }));
        QCOMPARE(l.error.size(), 500);
        for (const char* bad : { R"({"id":7,"ok":true})", R"({"id":"7","ok":"true"})", R"({"id":"7"})", R"({"ok":true})" })
            QVERIFY2(parsePilotLine(bad).kind == PilotLine::Kind::Invalid, bad);
    }

    void parseInvalidNeverKeepsText()
    {
        // A reveal_payment reply's address must never reach a log: problem is
        // a fixed phrase, never the line.
        const QByteArray secret = "5SECRETADDRESSxyz";
        const QList<QByteArray> lines = {
            "", "   ", "not json " + secret, "[\"" + secret + "\"]", "\"" + secret + "\"",
            "{\"event\":\"" + secret + "\"}", "{\"x\":\"" + secret + "\"}",
            "{\"event\":\"notice\",\"level\":\"" + secret + "\"}",
            "{\"event\":\"children\",\"pgids\":[\"" + secret + "\"]}",
            "{\"event\":\"hello\",\"protocol\":\"" + secret + "\"}",
            "{\"id\":\"1\",\"ok\":\"" + secret + "\"}",
        };
        for (const QByteArray& b : lines) {
            const PilotLine l = parsePilotLine(b);
            QCOMPARE(l.kind, PilotLine::Kind::Invalid);
            QVERIFY(!l.problem.isEmpty());
            QVERIFY2(!l.problem.contains(QString::fromLatin1(secret)), b.constData());
        }
    }

    void encode()
    {
        const QByteArray b = encodeCommand("3", "create",
                                           QJsonObject { { "amount_atomic", "1" }, { "id", "evil" }, { "cmd", "shutdown" } });
        QVERIFY(b.endsWith('\n'));
        QCOMPARE(b.count('\n'), 1);
        const QJsonObject o = QJsonDocument::fromJson(b).object();
        QCOMPARE(o.value("id").toString(), QStringLiteral("3"));
        QCOMPARE(o.value("cmd").toString(), QStringLiteral("create"));
        QCOMPARE(o.value("amount_atomic").toString(), QStringLiteral("1"));
        // A newline inside a field stays escaped: one command, one line.
        const QByteArray n = encodeCommand("4", "x", QJsonObject { { "f", "a\nb" } });
        QCOMPARE(n.count('\n'), 1);
    }

    void restartDelay()
    {
        QCOMPARE(restartDelayMs(1, 1000), 1000);
        QCOMPARE(restartDelayMs(2, 1000), 2000);
        QCOMPARE(restartDelayMs(3, 1000), 4000);
        QCOMPARE(restartDelayMs(6, 1000), 32000);
        QCOMPARE(restartDelayMs(7, 1000), 60000);
        QCOMPARE(restartDelayMs(1000, 1000), 60000);
        QCOMPARE(restartDelayMs(0, 1000), 1000);
        QCOMPARE(restartDelayMs(1, 0), 1);
        QCOMPARE(restartDelayMs(1, 120000), 60000);
        QCOMPARE(restartDelayMs(2, 200), 400);
    }

    void constants()
    {
        QCOMPARE(kProtocol, 2);
        QCOMPARE(kMaxChildGroups, 256);
    }
};

QTEST_GUILESS_MAIN(TestPilotProtocol)
#include "test_pilot_protocol.moc"
