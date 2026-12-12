#pragma once

// Pure helpers for the bridge between the app's backend and xmr-pilot
// (spec/APP-v1-alpha.md sections 3 and 4). Nothing here starts a process or
// touches the event loop, so native-tests/ checks all of it directly.

#include <QByteArray>
#include <QJsonObject>
#include <QList>
#include <QProcessEnvironment>
#include <QString>
#include <QStringList>

namespace xmr_alpha {

// The protocol version this app speaks; xmr-pilot names its own in "hello".
// Draft 1 spoke 1; draft 2 and 3 (LEZ, funder_details, children) speak 2. The
// bridge refuses any other number (spec section 4, "Hello").
inline constexpr int kProtocol = 2;

// Each reported process group is killed at the unload deadline; a pilot cannot
// make the backend hold or kill more than this many.
inline constexpr int kMaxChildGroups = 256;

// Where the alpha folder is when XMR_ALPHA_DIR is not set, relative to $HOME.
inline constexpr const char* kDefaultAlphaDir = "logos-standalone/XMR_Attestation_Pilot_Basecamp_Bundle/alpha";

// The Monero tools the alpha pins (alpha/tools/hashes.txt).
inline constexpr const char* kMoneroToolsDir = "tools/monero-aarch64-apple-darwin11-v0.18.5.5";

// A stdout line longer than this is dropped: a QR of the largest stagenet URI is
// a few KiB and a state with 64 agreements well under 1 MiB.
inline constexpr int kMaxLineBytes = 8 * 1024 * 1024;

struct PilotPaths {
    QString alphaDir;               // absolute, cleaned
    QString pilotBin;               // absolute, cleaned
    bool pilotFromEnv = false;      // XMR_PILOT_BIN named it
    QString programsDir;            // absolute, cleaned: $XMR_PILOT_PROGRAMS or <alpha>/target/release
    bool programsFromEnv = false;   // XMR_PILOT_PROGRAMS named programsDir
};

// The pilot is XMR_PILOT_BIN if set, else $XMR_PILOT_PROGRAMS/xmr-pilot if
// XMR_PILOT_PROGRAMS is set, else <alpha>/target/release/xmr-pilot (spec
// section 3). The alpha folder is XMR_ALPHA_DIR if set, else
// ~/<kDefaultAlphaDir>. A leading "~/" is expanded, because a shell would have
// done it for a path typed by hand.
PilotPaths resolvePilotPaths(const QProcessEnvironment& env, const QString& homeDir);

// What the backend checks before it starts the pilot: xmr-pilot only. The
// pilot checks the rest when it starts a mode and names what is missing in
// state (spec section 3, "The backend checks that xmr-pilot exists").
QStringList requiredPrograms(const PilotPaths& paths);

// The programs from requiredPrograms() that are not executable files.
QStringList missingPrograms(const PilotPaths& paths);

// What the error card says about a missing xmr-pilot: where it was looked for,
// named as "~/..." when that is under the home folder, and otherwise only by
// the variable that named it ("the folder XMR_ALPHA_DIR names"): never a path
// outside the home folder (spec section 3, L8).
QString describeMissingPrograms(const PilotPaths& paths, const QStringList& missing, const QString& homeDir);

// `path` as "~" or "~/..." when it is the home folder or under it; otherwise
// `outside` (a phrase such as "the folder XMR_ALPHA_DIR names").
QString homeRelativeOr(const QString& path, const QString& homeDir, const QString& outside);

// The XMR_* variables the backend passes on to xmr-pilot (spec section 3):
// exactly these five, plus every XMR_FAKE_* (the fake pilot's knobs).
bool isForwardedXmrVariable(const QString& name);

// The environment xmr-pilot runs with. Basecamp's own (QT_PLUGIN_PATH,
// QML2_IMPORT_PATH, QML_DISABLE_DISK_CACHE, DYLD_*, LOGOS_*) is left out: it
// describes Basecamp's Qt, not the pilot's. Kept: the locale, the user's home
// and temp folders, PATH (a default when unset), CARGO (the pilot resolves
// cargo from it for dev LEZ setup, spec section 3), Rust's diagnostics
// switches, and the XMR_* variables isForwardedXmrVariable() allows; no other
// XMR_* variable.
QProcessEnvironment curatedEnvironment(const QProcessEnvironment& from);

// Writes the home folder as "~" wherever it starts a path, so what reaches the
// view or the log carries no user name.
QString redactHome(const QString& text, const QString& homeDir);

// redactHome(), then every absolute path that is left (one starting with "/"
// at the start of the text or after a space, quote, "=", or an opening
// bracket) replaced by "<path>". A path with spaces in it ("Application
// Support") is followed across a space while the next word holds a "/".
// Used on the pilot's stderr before it is logged, and on notices and error
// replies before they reach the view (spec section 5).
QString redactPaths(const QString& text, const QString& homeDir);

// Checks on what the view sends, before anything reaches xmr-pilot. The view
// is another process; these keep a malformed call from becoming a command.
bool isMode(const QString& mode);                // "dev" or "stagenet"
bool isAgreementId(const QString& id);           // 64 lowercase hex digits
bool isAtomicAmount(const QString& amount);      // canonical decimal, 1..2^64-1
bool isMineCount(int blocks);                    // 1..100

// One line from xmr-pilot's stdout.
struct PilotLine {
    enum class Kind { Hello, State, Notice, Reply, Invalid, Children };
    Kind kind = Kind::Invalid;
    int protocol = 0;      // Hello
    QString version;       // Hello
    bool fake = false;     // Hello: "fake": true (the fake pilot)
    QList<qint64> pgids;   // Children: each > 1, at most kMaxChildGroups, no duplicates
    QJsonObject state;     // State
    QString level;         // Notice: info, warning or error
    QString text;          // Notice
    QString id;            // Reply
    bool ok = false;       // Reply
    QJsonObject result;    // Reply with ok
    QString error;         // Reply without ok
    QString problem;       // Invalid: why, never the line itself
};

// Never throws and never keeps the line's text in `problem`: a reveal_payment
// reply carries an agreement address, which must not reach a log.
PilotLine parsePilotLine(const QByteArray& line);

// One command line for xmr-pilot's stdin: {"id":..,"cmd":..,<fields>}\n.
QByteArray encodeCommand(const QString& id, const QString& cmd, const QJsonObject& fields = QJsonObject());

// Delay before restart number `crashes` (1, 2, ...): base, 2*base, 4*base, ...
// capped at one minute, so a pilot that keeps failing is retried but cannot spin.
int restartDelayMs(int crashes, int baseMs);

} // namespace xmr_alpha
