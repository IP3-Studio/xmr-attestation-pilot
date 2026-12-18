// Native tests of pilot_protocol (spec/APP-v1-alpha.md section 8, "Backend
// native tests"): the program lookup of design phase G, D10 (the plugin
// folder, then the overrides), the pilot's arguments and the override flag, the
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
// Where Basecamp installs the plugin (design phase G, D9).
const QString kModule = QStringLiteral("/Users/alice/Library/Application Support/Logos/LogosBasecamp/plugins/xmr_attestation_alpha");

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
        // No override: the package's own pilot, beside the plugin; no
        // compiled-in alpha folder anywhere (design phase G, D10).
        const PilotPaths p = resolvePilotPaths(QProcessEnvironment(), kHome, kModule);
        QCOMPARE(p.source, PilotPaths::Source::Bundled);
        QCOMPARE(p.moduleDir, kModule);
        QCOMPARE(p.resourcesDir, kModule);
        QCOMPARE(p.programsDir, kModule);
        QCOMPARE(p.pilotBin, kModule + "/xmr-pilot");
        QVERIFY(p.alphaDir.isEmpty());
        QVERIFY(!p.pilotFromEnv);
        QVERIFY(!p.programsFromEnv);
        QVERIFY(p.overrides.isEmpty());
        // A trailing slash and "..": cleaned.
        QCOMPARE(resolvePilotPaths(QProcessEnvironment(), kHome, "/opt/p/x/../plugin/").pilotBin,
                 QStringLiteral("/opt/p/plugin/xmr-pilot"));
        // Whatever the home folder: the old default alpha folder is never used.
        const PilotPaths q = resolvePilotPaths(QProcessEnvironment(), kHome, QString());
        QVERIFY(q.pilotBin.isEmpty());
        QVERIFY(q.resourcesDir.isEmpty());
    }

    void pluginFolderFromFile()
    {
        // modulePath() is the folder; a host handing over the plugin file
        // (or the dladdr fallback, which names the file) gives its folder.
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        const QString folder = QDir::cleanPath(dir.path());
        const QString file = folder + "/xmr_attestation_alpha_backend_plugin.dylib";
        QFile f(file);
        QVERIFY(f.open(QIODevice::WriteOnly));
        f.close();
        QCOMPARE(pluginFolder(file), folder);
        QCOMPARE(pluginFolder(folder + "/"), folder);
        QCOMPARE(pluginFolder("  "), QString());
        QCOMPARE(pluginFolder(QString()), QString());
        QCOMPARE(resolvePilotPaths(QProcessEnvironment(), kHome, file).pilotBin, folder + "/xmr-pilot");
    }

    void pathsAlphaDir()
    {
        // XMR_ALPHA_DIR only when set: its target/release.
        PilotPaths p = resolvePilotPaths(envOf({ { "XMR_ALPHA_DIR", "~/a/../alpha/" } }), kHome, kModule);
        QCOMPARE(p.source, PilotPaths::Source::AlphaDir);
        QCOMPARE(p.alphaDir, QStringLiteral("/Users/alice/alpha"));
        QCOMPARE(p.pilotBin, QStringLiteral("/Users/alice/alpha/target/release/xmr-pilot"));
        QCOMPARE(p.resourcesDir, kModule);   // --resources is always the plugin folder
        QCOMPARE(p.overrides, QStringList { "XMR_ALPHA_DIR" });
        p = resolvePilotPaths(envOf({ { "XMR_ALPHA_DIR", "  /opt/alpha  " } }), kHome, kModule);
        QCOMPARE(p.alphaDir, QStringLiteral("/opt/alpha"));
        p = resolvePilotPaths(envOf({ { "XMR_ALPHA_DIR", "~" } }), kHome, kModule);
        QCOMPARE(p.alphaDir, kHome);
        // Relative: from the current folder, absolute and cleaned.
        p = resolvePilotPaths(envOf({ { "XMR_ALPHA_DIR", "rel/x" } }), kHome, kModule);
        QCOMPARE(p.alphaDir, QDir::cleanPath(QDir::currentPath() + "/rel/x"));
        // Empty (only spaces) is unset: the package's own pilot, no override.
        p = resolvePilotPaths(envOf({ { "XMR_ALPHA_DIR", "   " } }), kHome, kModule);
        QCOMPARE(p.source, PilotPaths::Source::Bundled);
        QVERIFY(p.alphaDir.isEmpty());
        QCOMPARE(p.pilotBin, kModule + "/xmr-pilot");
        QVERIFY(p.overrides.isEmpty());
    }

    void pathsPrograms()
    {
        const PilotPaths p = resolvePilotPaths(
            envOf({ { "XMR_ALPHA_DIR", "/opt/alpha" }, { "XMR_PILOT_PROGRAMS", "/tmp/t/release/" } }), kHome, kModule);
        QCOMPARE(p.source, PilotPaths::Source::Programs);
        QVERIFY(p.programsFromEnv);
        QVERIFY(!p.pilotFromEnv);
        QCOMPARE(p.programsDir, QStringLiteral("/tmp/t/release"));
        QCOMPARE(p.pilotBin, QStringLiteral("/tmp/t/release/xmr-pilot"));
        QCOMPARE(p.alphaDir, QStringLiteral("/opt/alpha"));
        QCOMPARE(p.resourcesDir, kModule);
        QCOMPARE(p.overrides, (QStringList { "XMR_ALPHA_DIR", "XMR_PILOT_PROGRAMS" }));
    }

    void pathsPilotBinWins()
    {
        const PilotPaths p = resolvePilotPaths(
            envOf({ { "XMR_PILOT_PROGRAMS", "/tmp/t/release" }, { "XMR_PILOT_BIN", "~/fake//xmr-pilot-fake" },
                    { "XMR_ALPHA_DIR", "/opt/alpha" } }), kHome, kModule);
        QCOMPARE(p.source, PilotPaths::Source::PilotBin);
        QVERIFY(p.pilotFromEnv);
        QVERIFY(p.programsFromEnv);
        QCOMPARE(p.pilotBin, QStringLiteral("/Users/alice/fake/xmr-pilot-fake"));
        QCOMPARE(p.programsDir, QStringLiteral("/tmp/t/release"));
        QCOMPARE(p.resourcesDir, kModule);
        // Also without a known plugin folder.
        QCOMPARE(resolvePilotPaths(envOf({ { "XMR_PILOT_BIN", "/x/p" } }), kHome, QString()).pilotBin,
                 QStringLiteral("/x/p"));
    }

    void overridesAreEveryForwardedVariable()
    {
        // Any forwarded XMR_* set to a non-blank value is an override (design
        // phase G, D5; review-security M5): names only, sorted.
        const PilotPaths p = resolvePilotPaths(
            envOf({ { "XMR_PILOT_PORT_BASE", "19000" }, { "XMR_LEZ_BIN_DIR", "/l" }, { "XMR_FAKE_LEZ", "down" },
                    { "XMR_STRAY", "1" }, { "XMR_PILOT_BIN", " " }, { "HOME", "/Users/alice" } }), kHome, kModule);
        QCOMPARE(p.source, PilotPaths::Source::Bundled);
        QCOMPARE(p.overrides, (QStringList { "XMR_FAKE_LEZ", "XMR_LEZ_BIN_DIR", "XMR_PILOT_PORT_BASE" }));
        QCOMPARE(xmrOverrides(QProcessEnvironment()), QStringList());
        QCOMPARE(xmrOverrides(envOf({ { "XMR_OBSERVER_TOKEN", "t" } })), QStringList());
    }

    void pathsResourcesOverride()
    {
        // Round 3 (U02, U01's harness gap): XMR_PILOT_RESOURCES stands in for
        // the plugin folder: the pilot is looked for there, and it is what
        // --resources names. An override like the others (D5).
        PilotPaths p = resolvePilotPaths(envOf({ { "XMR_PILOT_RESOURCES", "~/lgx/variants/darwin-arm64/" } }), kHome, kModule);
        QCOMPARE(p.source, PilotPaths::Source::Resources);
        QVERIFY(p.resourcesFromEnv);
        QCOMPARE(p.moduleDir, kModule);
        QCOMPARE(p.resourcesDir, QStringLiteral("/Users/alice/lgx/variants/darwin-arm64"));
        QCOMPARE(p.programsDir, p.resourcesDir);
        QCOMPARE(p.pilotBin, QStringLiteral("/Users/alice/lgx/variants/darwin-arm64/xmr-pilot"));
        QCOMPARE(p.overrides, QStringList { "XMR_PILOT_RESOURCES" });
        QCOMPARE(pilotArguments("/d/data", p),
                 (QStringList { "serve", "--data", "/d/data", "--resources", "/Users/alice/lgx/variants/darwin-arm64" }));
        // Even with no plugin folder known.
        p = resolvePilotPaths(envOf({ { "XMR_PILOT_RESOURCES", "/v" } }), kHome, QString());
        QCOMPARE(p.pilotBin, QStringLiteral("/v/xmr-pilot"));
        QCOMPARE(pilotArguments("/d", p), (QStringList { "serve", "--data", "/d", "--resources", "/v" }));
        // XMR_PILOT_BIN, XMR_PILOT_PROGRAMS and XMR_ALPHA_DIR still choose the pilot.
        p = resolvePilotPaths(envOf({ { "XMR_PILOT_RESOURCES", "/v" }, { "XMR_PILOT_BIN", "/x/p" } }), kHome, kModule);
        QCOMPARE(p.source, PilotPaths::Source::PilotBin);
        QCOMPARE(p.pilotBin, QStringLiteral("/x/p"));
        QCOMPARE(p.resourcesDir, QStringLiteral("/v"));
        p = resolvePilotPaths(envOf({ { "XMR_PILOT_RESOURCES", "/v" }, { "XMR_PILOT_PROGRAMS", "/t" } }), kHome, kModule);
        QCOMPARE(p.pilotBin, QStringLiteral("/t/xmr-pilot"));
        QCOMPARE(p.resourcesDir, QStringLiteral("/v"));
        p = resolvePilotPaths(envOf({ { "XMR_PILOT_RESOURCES", "/v" }, { "XMR_ALPHA_DIR", "/a" } }), kHome, kModule);
        QCOMPARE(p.pilotBin, QStringLiteral("/a/target/release/xmr-pilot"));
        QCOMPARE(p.resourcesDir, QStringLiteral("/v"));
        // Blank is unset.
        p = resolvePilotPaths(envOf({ { "XMR_PILOT_RESOURCES", "  " } }), kHome, kModule);
        QCOMPARE(p.source, PilotPaths::Source::Bundled);
        QCOMPARE(p.resourcesDir, kModule);
        QVERIFY(!p.resourcesFromEnv);
        // The error card names it, never a path outside the home folder.
        p = resolvePilotPaths(envOf({ { "XMR_PILOT_RESOURCES", "/opt/v" } }), kHome, kModule);
        const QString text = describeMissingPrograms(p, missingPrograms(p), kHome);
        QVERIFY2(text.contains("the folder XMR_PILOT_RESOURCES names") && !text.contains("/opt"), qPrintable(text));
        p = resolvePilotPaths(envOf({ { "XMR_PILOT_RESOURCES", "~/v" } }), kHome, kModule);
        QVERIFY(describeMissingPrograms(p, missingPrograms(p), kHome).contains("~/v"));
    }

    void pilotArgumentsCarryResources()
    {
        // PILOT_CLI: serve --data D --resources DIR; never --alpha.
        PilotPaths p = resolvePilotPaths(QProcessEnvironment(), kHome, kModule);
        QCOMPARE(pilotArguments("/d/data", p),
                 (QStringList { "serve", "--data", "/d/data", "--resources", kModule }));
        p = resolvePilotPaths(envOf({ { "XMR_ALPHA_DIR", "/opt/alpha" }, { "XMR_PILOT_BIN", "/x/p" } }), kHome, kModule);
        QCOMPARE(pilotArguments("/d/data", p),
                 (QStringList { "serve", "--data", "/d/data", "--resources", kModule }));
        QVERIFY(!pilotArguments("/d/data", p).contains("--alpha"));
        // No plugin folder known: no --resources (the pilot then names what it misses).
        p = resolvePilotPaths(envOf({ { "XMR_PILOT_BIN", "/x/p" } }), kHome, QString());
        QCOMPARE(pilotArguments("/d/data", p), (QStringList { "serve", "--data", "/d/data" }));
    }

    void stateCarriesOverride()
    {
        const QString state = QStringLiteral(R"({"mode":"dev","fake":true,"lez":{}})");
        // No override: the state unchanged, byte for byte.
        QCOMPARE(withOverride(state, {}), state);
        const QJsonObject o = QJsonDocument::fromJson(withOverride(state, { "XMR_PILOT_BIN" }).toUtf8()).object();
        QCOMPARE(o.value("override").toBool(), true);
        QCOMPARE(o.value("overrides").toArray(), (QJsonArray { "XMR_PILOT_BIN" }));
        QCOMPARE(o.value("mode").toString(), QStringLiteral("dev"));
        QCOMPARE(o.value("fake").toBool(), true);
        QVERIFY(o.contains("lez"));
        // The pilot cannot clear it.
        const QJsonObject c = QJsonDocument::fromJson(
            withOverride(R"({"override":false,"overrides":[]})", { "XMR_ALPHA_DIR" }).toUtf8()).object();
        QCOMPARE(c.value("override").toBool(), true);
        QCOMPARE(c.value("overrides").toArray(), (QJsonArray { "XMR_ALPHA_DIR" }));
        // Not an object: unchanged.
        QCOMPARE(withOverride("[1]", { "XMR_PILOT_BIN" }), QStringLiteral("[1]"));
        QCOMPARE(withOverride("", { "XMR_PILOT_BIN" }), QString());
    }

    void requiredIsOnlyThePilot()
    {
        const PilotPaths p = resolvePilotPaths(envOf({ { "XMR_PILOT_PROGRAMS", "/x" } }), kHome, kModule);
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
        p.pilotBin.clear();                                         // no plugin folder known
        QCOMPARE(missingPrograms(p).size(), 1);
        // The package's own: found beside the plugin.
        QVERIFY(QDir().mkpath(dir.filePath("plugin")));
        const PilotPaths q = resolvePilotPaths(QProcessEnvironment(), kHome, dir.filePath("plugin"));
        QFile g(q.pilotBin);
        QVERIFY(g.open(QIODevice::WriteOnly));
        g.close();
        QCOMPARE(missingPrograms(q).size(), 1);
        QFile::setPermissions(q.pilotBin, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);
        QVERIFY(missingPrograms(q).isEmpty());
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
        // The package's own pilot missing: the card names the package and
        // says to reinstall it, never a path or the alpha (design phase G, 3.2).
        PilotPaths p = resolvePilotPaths(QProcessEnvironment(), kHome, kModule);
        QString t = describeMissingPrograms(p, missingPrograms(p), kHome);
        QCOMPARE(t, QStringLiteral("xmr-pilot is missing from the app's package, xmr_attestation_alpha. "
                                   "Reinstall the xmr_attestation_alpha package from the catalogue in Basecamp. "
                                   "The app checks again every few seconds."));
        QVERIFY(!t.contains("/") && !t.contains("~") && !t.contains("alpha folder") && !t.contains("cargo"));
        // The plugin folder unknown: still the package, no path.
        p = resolvePilotPaths(QProcessEnvironment(), kHome, QString());
        t = describeMissingPrograms(p, missingPrograms(p), kHome);
        QVERIFY2(t.contains("could not find its own folder"), qPrintable(t));
        QVERIFY2(t.contains("Reinstall the xmr_attestation_alpha package"), qPrintable(t));
        QVERIFY(!t.contains("/"));
        // XMR_ALPHA_DIR inside and outside home.
        p = resolvePilotPaths(envOf({ { "XMR_ALPHA_DIR", "~/alpha" } }), kHome, kModule);
        t = describeMissingPrograms(p, { p.pilotBin }, kHome);
        QVERIFY2(t.contains("target/release of ~/alpha."), qPrintable(t));
        QVERIFY2(t.contains("unset XMR_ALPHA_DIR"), qPrintable(t));
        p = resolvePilotPaths(envOf({ { "XMR_ALPHA_DIR", "/opt/secret-name/alpha" } }), kHome, kModule);
        t = describeMissingPrograms(p, { p.pilotBin }, kHome);
        QVERIFY2(t.contains("the folder XMR_ALPHA_DIR names"), qPrintable(t));
        QVERIFY(!t.contains("secret-name"));
        // XMR_PILOT_PROGRAMS outside and inside home.
        p = resolvePilotPaths(envOf({ { "XMR_PILOT_PROGRAMS", "/private/tmp/xyz/release" } }), kHome, kModule);
        t = describeMissingPrograms(p, { p.pilotBin }, kHome);
        QVERIFY2(t.contains("the folder XMR_PILOT_PROGRAMS names"), qPrintable(t));
        QVERIFY(!t.contains("/private"));
        p = resolvePilotPaths(envOf({ { "XMR_PILOT_PROGRAMS", "~/rel" } }), kHome, kModule);
        t = describeMissingPrograms(p, { p.pilotBin }, kHome);
        QVERIFY2(t.contains("missing in ~/rel."), qPrintable(t));
        // XMR_PILOT_BIN outside and inside home.
        p = resolvePilotPaths(envOf({ { "XMR_PILOT_BIN", "/var/folders/zz/fake" } }), kHome, kModule);
        t = describeMissingPrograms(p, { p.pilotBin }, kHome);
        QVERIFY2(t.contains("the path XMR_PILOT_BIN names"), qPrintable(t));
        QVERIFY(!t.contains("/var/"));
        p = resolvePilotPaths(envOf({ { "XMR_PILOT_BIN", "~/bin/fake" } }), kHome, kModule);
        t = describeMissingPrograms(p, { p.pilotBin }, kHome);
        QVERIFY2(t.contains("not found at ~/bin/fake."), qPrintable(t));
        // Nothing missing, no text.
        QVERIFY(describeMissingPrograms(p, {}, kHome).isEmpty());
    }

    // --------------------------------------------------------- environment
    void allowList()
    {
        for (const char* yes : { "XMR_ALPHA_DIR", "XMR_PILOT_PORT_BASE", "XMR_LEZ_BIN_DIR", "XMR_PILOT_PROGRAMS",
                                 "XMR_PILOT_BIN", "XMR_PILOT_RESOURCES", "XMR_FAKE_LEZ", "XMR_FAKE_CONTROL", "XMR_FAKE_X" })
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
        PilotLine l = parsePilotLine(R"({"event":"hello","protocol":2,"version":"0.2.1","fake":true})");
        QCOMPARE(l.kind, PilotLine::Kind::Hello);
        QCOMPARE(l.protocol, 2);
        QCOMPARE(l.version, QStringLiteral("0.2.1"));
        QVERIFY(l.fake);
        l = parsePilotLine(R"({"event":"hello","protocol":2,"version":"0.2.1"})");
        QCOMPARE(l.kind, PilotLine::Kind::Hello);
        QVERIFY(!l.fake);
        // 0.2.1 (D24): without the package's three words, each is "?".
        QCOMPARE(l.packageVersion, QStringLiteral("?"));
        QCOMPARE(l.platform, QStringLiteral("?"));
        QCOMPARE(l.resources, QStringLiteral("?"));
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

    // 0.2.1 (design D24): the hello's package_version, platform and
    // resources, each kept only when it is 1 to 32 of [0-9a-z._-], else "?".
    // A bad or missing one never makes the hello invalid.
    void parseHelloPackageWords()
    {
        PilotLine l = parsePilotLine(R"({"event":"hello","protocol":2,"version":"0.2.1","fake":false,)"
                                     R"("package_version":"0.2.1","platform":"darwin-arm64","resources":"bundled"})");
        QCOMPARE(l.kind, PilotLine::Kind::Hello);
        QCOMPARE(l.packageVersion, QStringLiteral("0.2.1"));
        QCOMPARE(l.platform, QStringLiteral("darwin-arm64"));
        QCOMPARE(l.resources, QStringLiteral("bundled"));
        // Every platform the package names (protocol.rs PLATFORM), and the
        // other resources value.
        for (const char* platform : { "darwin-arm64", "darwin-x86_64", "linux-x86_64", "linux-aarch64", "unknown" }) {
            l = parsePilotLine(json({ { "event", "hello" }, { "protocol", 2 }, { "platform", platform } }));
            QCOMPARE(l.kind, PilotLine::Kind::Hello);
            QCOMPARE(l.platform, QString::fromLatin1(platform));
        }
        l = parsePilotLine(json({ { "event", "hello" }, { "protocol", 2 }, { "resources", "override" },
                                  { "package_version", "0.2.1-rc.1" } }));
        QCOMPARE(l.resources, QStringLiteral("override"));
        QCOMPARE(l.packageVersion, QStringLiteral("0.2.1-rc.1"));
        QCOMPARE(l.platform, QStringLiteral("?"));
        // Bad values: "?" each, the hello still a hello.
        const QList<QJsonValue> bad { QJsonValue(QString()), QJsonValue("0.2.1 "), QJsonValue("Darwin-arm64"),
                                      QJsonValue("/Users/someone/bin"), QJsonValue("a\nb"), QJsonValue("0.2.1\n"),
                                      QJsonValue("bundled;rm"), QJsonValue("%1"), QJsonValue(QString(33, 'a')),
                                      QJsonValue(QString::fromUtf8("b\u00fcndled")), QJsonValue(2), QJsonValue(true),
                                      QJsonValue(QJsonValue::Null), QJsonValue(QJsonArray { "bundled" }),
                                      QJsonValue(QJsonObject { { "v", "bundled" } }) };
        for (const QJsonValue& value : bad) {
            for (const char* key : { "package_version", "platform", "resources" }) {
                l = parsePilotLine(json({ { "event", "hello" }, { "protocol", 2 }, { "version", "0.2.1" },
                                          { "package_version", "0.2.1" }, { "platform", "darwin-arm64" },
                                          { "resources", "bundled" }, { key, value } }));
                const QString what = QString::fromLatin1(key) + " = " + QString::fromUtf8(QJsonDocument(QJsonArray { value }).toJson(QJsonDocument::Compact));
                QVERIFY2(l.kind == PilotLine::Kind::Hello, qPrintable(what));
                QCOMPARE(l.protocol, 2);
                const QString seen = QLatin1String(key) == QLatin1String("package_version") ? l.packageVersion
                    : QLatin1String(key) == QLatin1String("platform")                       ? l.platform
                                                                                            : l.resources;
                QVERIFY2(seen == QStringLiteral("?"), qPrintable(what + " gave " + seen));
            }
        }
        // 32 characters is the longest kept.
        l = parsePilotLine(json({ { "event", "hello" }, { "protocol", 2 }, { "package_version", QString(32, '9') } }));
        QCOMPARE(l.packageVersion, QString(32, '9'));
        QVERIFY(isHelloWord("linux-x86_64"));
        QVERIFY(!isHelloWord(QString()));
        QVERIFY(!isHelloWord("A"));
        QVERIFY(!isHelloWord(QString(33, 'a')));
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

    void parseNodePinMismatch()
    {
        // R3-D3: pins.rs mismatch_event, every field checked.
        const QString exp = QString(64, 'a');
        const QString got = QStringLiteral("0123456789abcdef").repeated(4);
        PilotLine l = parsePilotLine(json({ { "event", "node_pin_mismatch" }, { "mode", "stagenet" },
                                            { "node", "monerodevs-1" }, { "host", "node.monerodevs.org:38089" },
                                            { "expected", exp }, { "got", got } }));
        QCOMPARE(l.kind, PilotLine::Kind::NodePinMismatch);
        QCOMPARE(l.pin.mode, QStringLiteral("stagenet"));
        QCOMPARE(l.pin.node, QStringLiteral("monerodevs-1"));
        QCOMPARE(l.pin.host, QStringLiteral("node.monerodevs.org:38089"));
        QCOMPARE(l.pin.expected, exp);
        QCOMPARE(l.pin.got, got);
        // expected null: no pinned value.
        l = parsePilotLine(json({ { "event", "node_pin_mismatch" }, { "mode", "stagenet" }, { "node", "kernal" },
                                  { "host", "stagenet.xmr.kernal.eu:38089" }, { "expected", QJsonValue::Null }, { "got", got } }));
        QCOMPARE(l.kind, PilotLine::Kind::NodePinMismatch);
        QVERIFY(l.pin.expected.isEmpty());
        // Any malformed field drops the whole event, and never keeps its text.
        const QJsonObject good { { "event", "node_pin_mismatch" }, { "mode", "stagenet" }, { "node", "boldsuck" },
                                 { "host", "xmr-lux.boldsuck.org:38081" }, { "expected", exp }, { "got", got } };
        const QList<QPair<QString, QJsonValue>> bad = {
            { "mode", "mainnet" }, { "node", "Boldsuck" }, { "node", "a/b" }, { "node", QString(33, 'a') }, { "node", 1 },
            { "host", "xmr-lux.boldsuck.org" }, { "host", "https://x:1" }, { "host", "x:0" }, { "host", "x:70000" },
            { "host", "/Users/alice:1" }, { "expected", QString(64, 'A') }, { "expected", "ab" }, { "expected", 7 },
            { "got", QString(63, 'a') }, { "got", QString(64, 'g') }, { "got", QJsonValue::Null },
            // 0.2.1 (U1): a trailing newline passed the "$" of each check.
            { "node", "kernal\n" }, { "host", "xmr-lux.boldsuck.org:38081\n" }, { "expected", exp + "\n" },
            { "got", got + "\n" },
        };
        for (const auto& [key, value] : bad) {
            QJsonObject o = good;
            o.insert(key, value);
            const PilotLine b = parsePilotLine(json(o));
            QVERIFY2(b.kind == PilotLine::Kind::Invalid, qPrintable(key));
            QVERIFY(!b.problem.contains("Users"));
        }
        QJsonObject missing = good;
        missing.remove("got");
        QCOMPARE(parsePilotLine(json(missing)).kind, PilotLine::Kind::Invalid);
        QVERIFY(isNodeName("monerodevs-3") && isNodeName("kernal") && !isNodeName("") && !isNodeName("-x") && !isNodeName("A"));
        QVERIFY(isFingerprint(got) && !isFingerprint(got.toUpper()) && !isFingerprint(got + "0"));
        QVERIFY(!isNodeName("kernal\n") && !isFingerprint(got + "\n") && !isHelloWord("bundled\n"));
    }

    void stateCarriesNodePins()
    {
        // R3-D3: the waiting certificates travel in stateJson, inserted last.
        const QString state = QStringLiteral(R"({"mode":"stagenet","node_pins":"from the pilot","stack":{}})");
        QCOMPARE(withNodePins(state, {}), state);
        const NodePin pin { "stagenet", "monerodevs-1", "node.monerodevs.org:38089", QString(64, 'a'), QString(64, 'b') };
        const NodePin none { "stagenet", "kernal", "stagenet.xmr.kernal.eu:38089", QString(), QString(64, 'c') };
        const QJsonObject o = QJsonDocument::fromJson(withNodePins(state, { pin, none }).toUtf8()).object();
        QCOMPARE(o.value("mode").toString(), QStringLiteral("stagenet"));
        const QJsonArray list = o.value("node_pins").toArray();
        QCOMPARE(list.size(), 2);
        QCOMPARE(list.at(0).toObject().value("node").toString(), QStringLiteral("monerodevs-1"));
        QCOMPARE(list.at(0).toObject().value("host").toString(), QStringLiteral("node.monerodevs.org:38089"));
        QCOMPARE(list.at(0).toObject().value("expected").toString(), QString(64, 'a'));
        QCOMPARE(list.at(0).toObject().value("got").toString(), QString(64, 'b'));
        QVERIFY(list.at(1).toObject().value("expected").isNull());
        // Not an object: unchanged.
        QCOMPARE(withNodePins("[1]", { pin }), QStringLiteral("[1]"));
        QCOMPARE(withNodePins(QString(), { pin }), QString());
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
