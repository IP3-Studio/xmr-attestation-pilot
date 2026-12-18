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

// The app's package (and its plugin folder's name): what the error card tells
// a catalogue user to reinstall (design phase G, 3.2).
inline constexpr const char* kPackageName = "xmr_attestation_alpha";

// A stdout line longer than this is dropped: a QR of the largest stagenet URI is
// a few KiB and a state with 64 agreements well under 1 MiB.
inline constexpr int kMaxLineBytes = 8 * 1024 * 1024;

struct PilotPaths {
    // Where xmr-pilot comes from (design phase G, D10).
    enum class Source {
        Bundled,    // <module>/xmr-pilot: the package's own
        PilotBin,   // XMR_PILOT_BIN
        Programs,   // $XMR_PILOT_PROGRAMS/xmr-pilot
        AlphaDir,   // $XMR_ALPHA_DIR/target/release/xmr-pilot
        Resources,  // $XMR_PILOT_RESOURCES/xmr-pilot (round 3, U02)
    };
    Source source = Source::Bundled;
    QString moduleDir;              // the plugin's own folder, absolute, cleaned; empty if unknown
    // What the pilot gets as --resources: XMR_PILOT_RESOURCES when set (a
    // built package's variant folder, used in place of the plugin folder),
    // else moduleDir.
    QString resourcesDir;
    bool resourcesFromEnv = false;  // XMR_PILOT_RESOURCES named resourcesDir
    QString pilotBin;               // absolute, cleaned; empty when no folder is known
    bool pilotFromEnv = false;      // XMR_PILOT_BIN named it
    QString programsDir;            // the folder xmr-pilot is looked for in (not for XMR_PILOT_BIN)
    bool programsFromEnv = false;   // XMR_PILOT_PROGRAMS named programsDir
    QString alphaDir;               // XMR_ALPHA_DIR, absolute, cleaned; empty when unset
    // Every forwarded XMR_* variable set to a non-blank value, sorted: the
    // developer overrides (design phase G, D5). Names only, never values.
    QStringList overrides;
};

// The lookup of design phase G, D10: XMR_PILOT_BIN if set, else
// $XMR_PILOT_PROGRAMS/xmr-pilot if set, else $XMR_ALPHA_DIR/target/release/
// xmr-pilot if XMR_ALPHA_DIR is set, else <moduleDir>/xmr-pilot (the
// package's own). There is no compiled-in alpha folder. A leading "~/" is
// expanded, because a shell would have done it for a path typed by hand.
// `moduleDir` is modulePath() (or the dladdr fallback); a path to a file is
// taken as that file's folder.
//
// Round 3 (U02, U01's harness gap): XMR_PILOT_RESOURCES names a folder used
// in place of the plugin folder, as a built package's variant folder is laid
// out (xmr-pilot, Monero, LEZ and programs/): the pilot is looked for there
// instead of in moduleDir, and it is what --resources names. A developer
// override like the others (the badge lists it); the first three still
// choose the pilot when set.
PilotPaths resolvePilotPaths(const QProcessEnvironment& env, const QString& homeDir, const QString& moduleDir);

// The plugin folder from modulePath(): a folder is kept, a file becomes its
// folder; absolute and cleaned; empty stays empty.
QString pluginFolder(const QString& modulePathOrFile);

// The forwarded XMR_* variables set to a non-blank value in `env`, sorted.
QStringList xmrOverrides(const QProcessEnvironment& env);

// xmr-pilot's arguments (PILOT_CLI): serve --data <data> --resources <dir>,
// where <dir> is the plugin folder (or XMR_PILOT_RESOURCES). --resources is
// left out only when neither is known.
QStringList pilotArguments(const QString& dataDir, const PilotPaths& paths);

// The state the view gets: `stateJson` unchanged when no override is set;
// otherwise the same object with "override": true and "overrides": [names]
// (design phase G, 5.1 section 5: the override flag travels in stateJson). A
// state that is not a JSON object is returned unchanged.
QString withOverride(const QString& stateJson, const QStringList& overrides);

// What the backend checks before it starts the pilot: xmr-pilot only. The
// pilot checks the rest when it starts a mode and names what is missing in
// state (spec section 3, "The backend checks that xmr-pilot exists").
QStringList requiredPrograms(const PilotPaths& paths);

// The programs from requiredPrograms() that are not executable files.
QStringList missingPrograms(const PilotPaths& paths);

// What the error card says about a missing xmr-pilot. For the package's own
// pilot: that the package is incomplete, by its name, and to reinstall it;
// never a path. For an override: where it was looked for, named as "~/..."
// when that is under the home folder, and otherwise only by the variable that
// named it ("the folder XMR_ALPHA_DIR names"): never a path outside the home
// folder (spec section 3, L8).
QString describeMissingPrograms(const PilotPaths& paths, const QStringList& missing, const QString& homeDir);

// `path` as "~" or "~/..." when it is the home folder or under it; otherwise
// `outside` (a phrase such as "the folder XMR_ALPHA_DIR names").
QString homeRelativeOr(const QString& path, const QString& homeDir, const QString& outside);

// The XMR_* variables the backend passes on to xmr-pilot (spec section 3):
// exactly these six (round 3: XMR_PILOT_RESOURCES), plus every XMR_FAKE_*
// (the fake pilot's knobs).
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
// Round 3 (R3-D3, pins.rs): a stagenet node's name as the pilot sends it
// ("monerodevs-1", "boldsuck"): 1 to 32 of [a-z0-9-], starting with a letter
// or digit; and a certificate fingerprint: 64 lowercase hex digits (the
// SHA-256 of the DER, as accept_node_pin takes it).
bool isNodeName(const QString& node);
bool isFingerprint(const QString& fingerprint);
// 0.2.1 (design D24): a hello's package_version, platform or resources
// ("0.2.1", "darwin-arm64", "linux-x86_64", "bundled"): 1 to 32 of
// [0-9a-z._-]. The "_" is not in D24's list, but the Linux platforms carry
// it (protocol.rs PLATFORM).
bool isHelloWord(const QString& word);

// A node certificate the pilot showed and refused (R3-D3): the
// node_pin_mismatch event of pins.rs, {"event":"node_pin_mismatch","mode":…,
// "node":…,"host":"H:P","expected":HEX|null,"got":HEX}. Public data only
// (node names, host names and certificate hashes).
struct NodePin {
    QString mode;      // "stagenet" (or "dev")
    QString node;      // isNodeName
    QString host;      // "host:port"
    QString expected;  // the pinned (shipped or accepted) fingerprint, or "" if none
    QString got;       // the certificate the node showed: isFingerprint
};

// The state the view gets, with the certificates waiting for the user's
// answer: `stateJson` unchanged when `pins` is empty; otherwise the same
// object with "node_pins": [{mode, node, host, expected, got}, …] inserted
// last (as withOverride does), so the pilot's own state cannot clear them. A
// state that is not a JSON object is returned unchanged.
QString withNodePins(const QString& stateJson, const QList<NodePin>& pins);

// One line from xmr-pilot's stdout.
struct PilotLine {
    enum class Kind { Hello, State, Notice, Reply, Invalid, Children, NodePinMismatch };
    Kind kind = Kind::Invalid;
    int protocol = 0;      // Hello
    QString version;       // Hello
    bool fake = false;     // Hello: "fake": true (the fake pilot)
    // Hello (0.2.1, design D24): what the pilot says of its package, each
    // optional. A value that is not isHelloWord, or is missing, is "?": it
    // only reaches the log, where a bad value must not land as such.
    QString packageVersion = QStringLiteral("?");
    QString platform = QStringLiteral("?");
    QString resources = QStringLiteral("?");
    QList<qint64> pgids;   // Children: each > 1, at most kMaxChildGroups, no duplicates
    QJsonObject state;     // State
    QString level;         // Notice: info, warning or error
    QString text;          // Notice
    QString id;            // Reply
    bool ok = false;       // Reply
    QJsonObject result;    // Reply with ok
    QString error;         // Reply without ok
    NodePin pin;           // NodePinMismatch: every field checked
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
