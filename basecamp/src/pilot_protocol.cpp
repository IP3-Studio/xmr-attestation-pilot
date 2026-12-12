#include "pilot_protocol.h"

#include <QRegularExpression>

#include <QDir>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonParseError>
#include <QJsonValue>

#include <algorithm>
#include <cmath>

namespace xmr_alpha {

namespace {

// Notices and errors are short sentences (spec section 4); a longer one is cut
// so a misbehaving pilot cannot fill the view.
constexpr int kMaxNoticeChars = 1000;
constexpr int kMaxErrorChars = 500;
constexpr int kMaxRestartDelayMs = 60 * 1000;

const char kDefaultPath[] = "/usr/bin:/bin:/usr/sbin:/sbin";

QString expandHome(const QString& path, const QString& homeDir)
{
    if (path == QLatin1String("~"))
        return homeDir;
    if (path.startsWith(QLatin1String("~/")))
        return homeDir + path.mid(1);
    return path;
}

// Absolute and cleaned. A relative path is taken from the current folder, as
// a shell that set the variable would mean it.
QString absoluteClean(const QString& path, const QString& homeDir)
{
    return QDir::cleanPath(QFileInfo(expandHome(path, homeDir)).absoluteFilePath());
}

QString capped(QString text, int maxChars)
{
    text = text.trimmed();
    if (text.size() > maxChars)
        text = text.left(maxChars - 1) + QChar(0x2026);
    return text;
}

} // namespace

PilotPaths resolvePilotPaths(const QProcessEnvironment& env, const QString& homeDir)
{
    PilotPaths paths;
    const QString alpha = env.value(QStringLiteral("XMR_ALPHA_DIR")).trimmed();
    paths.alphaDir = alpha.isEmpty()
        ? QDir::cleanPath(QDir(homeDir).filePath(QLatin1String(kDefaultAlphaDir)))
        : absoluteClean(alpha, homeDir);
    const QString programs = env.value(QStringLiteral("XMR_PILOT_PROGRAMS")).trimmed();
    paths.programsFromEnv = !programs.isEmpty();
    paths.programsDir = paths.programsFromEnv
        ? absoluteClean(programs, homeDir)
        : paths.alphaDir + QStringLiteral("/target/release");
    // The order of spec section 3: XMR_PILOT_BIN, then XMR_PILOT_PROGRAMS,
    // then the alpha folder's target/release.
    const QString pilot = env.value(QStringLiteral("XMR_PILOT_BIN")).trimmed();
    paths.pilotFromEnv = !pilot.isEmpty();
    paths.pilotBin = paths.pilotFromEnv
        ? absoluteClean(pilot, homeDir)
        : paths.programsDir + QStringLiteral("/xmr-pilot");
    return paths;
}

QStringList requiredPrograms(const PilotPaths& paths)
{
    return { paths.pilotBin };
}

QStringList missingPrograms(const PilotPaths& paths)
{
    QStringList missing;
    for (const QString& program : requiredPrograms(paths)) {
        const QFileInfo info(program);
        if (!info.isFile() || !info.isExecutable())
            missing << program;
    }
    return missing;
}

QString homeRelativeOr(const QString& path, const QString& homeDir, const QString& outside)
{
    const QString home = QDir::cleanPath(homeDir);
    const QString clean = QDir::cleanPath(path);
    if (home.isEmpty() || home == QLatin1String("/") || home == QLatin1String(".") || !home.startsWith(QLatin1Char('/')))
        return outside;
    if (clean == home)
        return QStringLiteral("~");
    if (clean.startsWith(home + QLatin1Char('/')))
        return QStringLiteral("~") + clean.mid(home.size());
    return outside;
}

QString describeMissingPrograms(const PilotPaths& paths, const QStringList& missing, const QString& homeDir)
{
    if (missing.isEmpty())
        return QString();
    QString text;
    if (paths.pilotFromEnv) {
        text = QStringLiteral("xmr-pilot was not found at %1. Check XMR_PILOT_BIN. ")
                   .arg(homeRelativeOr(paths.pilotBin, homeDir, QStringLiteral("the path XMR_PILOT_BIN names")));
    } else if (paths.programsFromEnv) {
        text = QStringLiteral("xmr-pilot is missing in %1. Build the alpha's programs there "
                              "(cargo build --release), or unset XMR_PILOT_PROGRAMS. ")
                   .arg(homeRelativeOr(paths.programsDir, homeDir, QStringLiteral("the folder XMR_PILOT_PROGRAMS names")));
    } else {
        text = QStringLiteral("xmr-pilot is missing in target/release of %1. Build the alpha there "
                              "(cargo build --release), or set XMR_ALPHA_DIR to the alpha folder. ")
                   .arg(homeRelativeOr(paths.alphaDir, homeDir, QStringLiteral("the folder XMR_ALPHA_DIR names")));
    }
    text += QStringLiteral("The app checks again every few seconds.");
    return text;
}

bool isForwardedXmrVariable(const QString& name)
{
    static const char* const kForwarded[] = {
        "XMR_ALPHA_DIR", "XMR_PILOT_PORT_BASE", "XMR_LEZ_BIN_DIR", "XMR_PILOT_PROGRAMS", "XMR_PILOT_BIN",
    };
    for (const char* allowed : kForwarded) {
        if (name == QLatin1String(allowed))
            return true;
    }
    // The fake pilot's knobs (spec section 8): XMR_FAKE_LEZ, XMR_FAKE_MODE,
    // XMR_FAKE_CONTROL and the rest. A real pilot ignores them.
    return name.startsWith(QLatin1String("XMR_FAKE_")) && name.size() > int(sizeof("XMR_FAKE_")) - 1;
}

QProcessEnvironment curatedEnvironment(const QProcessEnvironment& from)
{
    static const char* const kKept[] = {
        // Not RUST_LOG or RUST_BACKTRACE: the pilot has no logger, and a
        // backtrace only lengthens unscrubbed panic output (review-app L5).
        "HOME", "USER", "LOGNAME", "TMPDIR", "LANG", "LC_ALL", "LC_CTYPE", "LC_MESSAGES", "TZ",
        "CARGO",
    };
    QProcessEnvironment env;
    for (const char* name : kKept) {
        const QString key = QLatin1String(name);
        if (from.contains(key))
            env.insert(key, from.value(key));
    }
    const QString path = from.value(QStringLiteral("PATH"));
    env.insert(QStringLiteral("PATH"), path.isEmpty() ? QString::fromLatin1(kDefaultPath) : path);
    // The allow list of spec section 3, never every XMR_* (F4): a stray
    // variable in Basecamp's environment cannot reconfigure the pilot or the
    // tools it runs.
    for (const QString& key : from.keys()) {
        if (isForwardedXmrVariable(key))
            env.insert(key, from.value(key));
    }
    return env;
}

QString redactHome(const QString& text, const QString& homeDir)
{
    const QString home = QDir::cleanPath(homeDir);
    if (home.isEmpty() || home == QLatin1String("/") || home == QLatin1String("."))
        return text;
    QString out;
    out.reserve(text.size());
    int from = 0;
    while (from < text.size()) {
        const int at = text.indexOf(home, from);
        if (at < 0) {
            out += text.mid(from);
            break;
        }
        const int end = at + home.size();
        // "/Users/al" must not turn "/Users/alice" into "~ice".
        const bool boundary = end == text.size() || !(text.at(end).isLetterOrNumber()
                                                       || text.at(end) == QLatin1Char('_')
                                                       || text.at(end) == QLatin1Char('-')
                                                       || text.at(end) == QLatin1Char('.'));
        out += text.mid(from, at - from);
        out += boundary ? QStringLiteral("~") : home;
        from = end;
    }
    return out;
}

namespace {

// Characters that may open an absolute path (besides the start of the text):
// white space, quotes, "=", ":", ",", opening brackets and the shell's
// operators ";", "|", ">", "&", "!", "*". Not a letter or digit, so a relative
// "a/b" is left alone; a URL's "scheme://host" is skipped because a path's
// second character may not be another "/", while "scheme:///path" (an empty
// authority: a local path) is a path (review-app L1).
bool opensPath(QChar before)
{
    return before.isSpace() || before == QLatin1Char('"') || before == QLatin1Char('\'')
        || before == QLatin1Char('=') || before == QLatin1Char('(') || before == QLatin1Char('[')
        || before == QLatin1Char('{') || before == QLatin1Char('<') || before == QLatin1Char(',')
        || before == QLatin1Char('`') || before == QLatin1Char(':') || before == QLatin1Char(';')
        || before == QLatin1Char('|') || before == QLatin1Char('>') || before == QLatin1Char('&')
        || before == QLatin1Char('!') || before == QLatin1Char('*');
}

// Characters that end a path: white space, quotes and closing brackets.
bool endsPath(QChar c)
{
    return c.isSpace() || c == QLatin1Char('"') || c == QLatin1Char('\'') || c == QLatin1Char('`')
        || c == QLatin1Char(')') || c == QLatin1Char(']') || c == QLatin1Char('}') || c == QLatin1Char('>')
        || c == QLatin1Char(',') || c == QLatin1Char(';');
}

} // namespace

QString redactPaths(const QString& text, const QString& homeDir)
{
    const QString in = redactHome(text, homeDir);
    QString out;
    out.reserve(in.size());
    int i = 0;
    const int n = in.size();
    while (i < n) {
        const QChar c = in.at(i);
        if (c != QLatin1Char('/')) {
            out += c;
            ++i;
            continue;
        }
        // A run of slashes: one opens a path, two a URL's authority (left
        // alone), three or more "scheme:///path", a local path.
        int run = 1;
        while (i + run < n && in.at(i + run) == QLatin1Char('/'))
            ++run;
        const bool starts = (i == 0 || opensPath(in.at(i - 1))) && run != 2
            && i + run < n && !endsPath(in.at(i + run));
        if (!starts) {
            out += in.mid(i, run);
            i += run;
            continue;
        }
        int end = i + 1;
        for (;;) {
            while (end < n && !endsPath(in.at(end)))
                ++end;
            // "/Users/x/Library/Application Support/y": go on across one space
            // while the next word holds a "/" before its end.
            if (end < n && in.at(end) == QLatin1Char(' ')) {
                int next = end + 1;
                bool slash = false;
                while (next < n && !endsPath(in.at(next))) {
                    if (in.at(next) == QLatin1Char('/'))
                        slash = true;
                    ++next;
                }
                if (slash && next > end + 1) {
                    end = next;
                    continue;
                }
            }
            break;
        }
        // A trailing full stop or colon ends the sentence, not the path.
        int keep = end;
        while (keep > i + 1 && (in.at(keep - 1) == QLatin1Char('.') || in.at(keep - 1) == QLatin1Char(':')))
            --keep;
        out += QStringLiteral("<path>");
        out += in.mid(keep, end - keep);
        i = end;
    }
    // A Monero address (95 or 106 base58 characters; any run of 95 or more,
    // so one glued to another base58 character too): a Rust panic message
    // bypasses the pilot's own scrub, and stderr's last line reaches the
    // pilotError PROP (review-app L1).
    static const QRegularExpression kAddress(QStringLiteral("[1-9A-HJ-NP-Za-km-z]{95,}"));
    out.replace(kAddress, QStringLiteral("<address>"));
    return out;
}

bool isMode(const QString& mode)
{
    return mode == QLatin1String("dev") || mode == QLatin1String("stagenet");
}

bool isAgreementId(const QString& id)
{
    if (id.size() != 64)
        return false;
    return std::all_of(id.begin(), id.end(), [](QChar c) {
        return (c >= QLatin1Char('0') && c <= QLatin1Char('9')) || (c >= QLatin1Char('a') && c <= QLatin1Char('f'));
    });
}

bool isAtomicAmount(const QString& amount)
{
    // u64, as Monero amounts are: 1 .. 18446744073709551615, no sign, no
    // leading zero, no spaces. The observers' 10 XMR limit is the pilot's to
    // enforce; this only keeps what is not a number from becoming a command.
    static const QString kMax = QStringLiteral("18446744073709551615");
    if (amount.isEmpty() || amount.size() > kMax.size() || amount.at(0) == QLatin1Char('0'))
        return false;
    const bool digits = std::all_of(amount.begin(), amount.end(), [](QChar c) {
        return c >= QLatin1Char('0') && c <= QLatin1Char('9');
    });
    if (!digits)
        return false;
    return amount.size() < kMax.size() || amount <= kMax;
}

bool isMineCount(int blocks)
{
    return blocks >= 1 && blocks <= 100;
}

PilotLine parsePilotLine(const QByteArray& raw)
{
    PilotLine line;
    const QByteArray bytes = raw.trimmed();
    if (bytes.isEmpty()) {
        line.problem = QStringLiteral("an empty line");
        return line;
    }
    QJsonParseError parseError;
    const QJsonDocument doc = QJsonDocument::fromJson(bytes, &parseError);
    if (parseError.error != QJsonParseError::NoError || !doc.isObject()) {
        line.problem = QStringLiteral("a line that is not a JSON object");
        return line;
    }
    const QJsonObject object = doc.object();

    if (object.contains(QLatin1String("event"))) {
        const QString event = object.value(QLatin1String("event")).toString();
        if (event == QLatin1String("hello")) {
            const QJsonValue protocol = object.value(QLatin1String("protocol"));
            const double number = protocol.toDouble(-1);
            if (!protocol.isDouble() || number < 0 || number > 1e6 || std::floor(number) != number) {
                line.problem = QStringLiteral("a hello without a protocol number");
                return line;
            }
            line.kind = PilotLine::Kind::Hello;
            line.protocol = int(number);
            line.version = capped(object.value(QLatin1String("version")).toString(), 64);
            // Only a JSON true counts; a missing or other value is not fake.
            line.fake = object.value(QLatin1String("fake")).toBool(false);
            return line;
        }
        if (event == QLatin1String("children")) {
            const QJsonValue pgids = object.value(QLatin1String("pgids"));
            if (!pgids.isArray()) {
                line.problem = QStringLiteral("a children event without a pgids list");
                return line;
            }
            const QJsonArray list = pgids.toArray();
            if (list.size() > kMaxChildGroups) {
                line.problem = QStringLiteral("a children event with too many process groups");
                return line;
            }
            for (const QJsonValue& value : list) {
                const double number = value.toDouble(-1);
                // pid_t is 32 bits; 0 and 1 would make kill(-pgid) reach this
                // process's group or every process the user owns.
                if (!value.isDouble() || std::floor(number) != number || number <= 1 || number > 2147483647.0) {
                    line.problem = QStringLiteral("a children event with a value that is not a process group id");
                    return line;
                }
                const qint64 pgid = qint64(number);
                if (!line.pgids.contains(pgid))
                    line.pgids << pgid;
            }
            line.kind = PilotLine::Kind::Children;
            return line;
        }
        if (event == QLatin1String("state")) {
            const QJsonValue state = object.value(QLatin1String("state"));
            if (!state.isObject()) {
                line.problem = QStringLiteral("a state event without a state object");
                return line;
            }
            line.kind = PilotLine::Kind::State;
            line.state = state.toObject();
            return line;
        }
        if (event == QLatin1String("notice")) {
            const QString text = capped(object.value(QLatin1String("text")).toString(), kMaxNoticeChars);
            if (text.isEmpty()) {
                line.problem = QStringLiteral("a notice without text");
                return line;
            }
            const QString level = object.value(QLatin1String("level")).toString();
            line.kind = PilotLine::Kind::Notice;
            line.level = (level == QLatin1String("warning") || level == QLatin1String("error"))
                ? level : QStringLiteral("info");
            line.text = text;
            return line;
        }
        line.problem = QStringLiteral("an unknown event");
        return line;
    }

    const QJsonValue id = object.value(QLatin1String("id"));
    const QJsonValue ok = object.value(QLatin1String("ok"));
    if (id.isString() && ok.isBool()) {
        line.kind = PilotLine::Kind::Reply;
        line.id = id.toString();
        line.ok = ok.toBool();
        if (line.ok) {
            line.result = object.value(QLatin1String("result")).toObject();
        } else {
            line.error = capped(object.value(QLatin1String("error")).toString(), kMaxErrorChars);
            if (line.error.isEmpty())
                line.error = QStringLiteral("xmr-pilot refused the command without saying why.");
        }
        return line;
    }
    line.problem = QStringLiteral("a line that is neither an event nor a reply");
    return line;
}

QByteArray encodeCommand(const QString& id, const QString& cmd, const QJsonObject& fields)
{
    QJsonObject object = fields;
    // Inserted last, so no field can replace them.
    object.insert(QStringLiteral("id"), id);
    object.insert(QStringLiteral("cmd"), cmd);
    QByteArray bytes = QJsonDocument(object).toJson(QJsonDocument::Compact);
    bytes.append('\n');
    return bytes;
}

int restartDelayMs(int crashes, int baseMs)
{
    qint64 delay = std::max(baseMs, 1);
    for (int i = 1; i < crashes && delay < kMaxRestartDelayMs; ++i)
        delay *= 2;
    return int(std::min<qint64>(delay, kMaxRestartDelayMs));
}

} // namespace xmr_alpha
