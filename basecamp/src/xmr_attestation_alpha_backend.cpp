#include "xmr_attestation_alpha_backend.h"

#include "pilot_bridge.h"
#include "pilot_protocol.h"

#include <QDir>
#include <QFile>
#include <QJsonDocument>
#include <QProcessEnvironment>
#include <QTimer>

#include <dlfcn.h>

using xmr_alpha::PilotBridge;

namespace {

// A symbol of this plugin, for dladdr.
void pluginAnchor() {}

// The plugin file this code was loaded from, through dladdr: the fallback
// when the host leaves modulePath() empty (design phase G, 3.2). Empty if
// dladdr cannot say.
QString pluginFileFromDladdr()
{
    Dl_info info {};
    if (::dladdr(reinterpret_cast<const void*>(&pluginAnchor), &info) == 0 || !info.dli_fname)
        return QString();
    return QFile::decodeName(info.dli_fname);
}

} // namespace

QString XmrAttestationAlphaBackend::pluginFolder() const
{
    const QString fromHost = xmr_alpha::pluginFolder(QString::fromStdString(modulePath()));
    if (!fromHost.isEmpty())
        return fromHost;
    // A relative dli_fname would be resolved against Basecamp's working
    // folder: only an absolute one is used.
    const QString file = pluginFileFromDladdr();
    if (!QDir::isAbsolutePath(file))
        return QString();
    return xmr_alpha::pluginFolder(file);
}

XmrAttestationAlphaBackend::XmrAttestationAlphaBackend() = default;

// Basecamp's host is not known to delete a module at all; aboutToUnload() is
// where the pilot is stopped. The bridge is deleted here, before the
// LogosModuleContext base: its unload watchdog may call unloadFinished() from
// its own thread until the bridge cancels it.
XmrAttestationAlphaBackend::~XmrAttestationAlphaBackend()
{
    delete m_bridge;
    m_bridge = nullptr;
}

void XmrAttestationAlphaBackend::onContextReady()
{
    const QProcessEnvironment env = QProcessEnvironment::systemEnvironment();
    PilotBridge::Options options;
    options.dataDir = QString::fromStdString(instancePersistencePath());
    options.homeDir = QDir::homePath();
    // Design phase G, D10: the pilot and its programs are the package's own,
    // in the plugin folder, unless a developer override names others.
    options.paths = xmr_alpha::resolvePilotPaths(env, options.homeDir, pluginFolder());
    options.environment = xmr_alpha::curatedEnvironment(env);
    m_overrides = options.paths.overrides;
    if (!m_overrides.isEmpty())
        qInfo("xmr_attestation_alpha: developer override: %s", qPrintable(m_overrides.join(QStringLiteral(", "))));

    m_bridge = new PilotBridge(options, this);
    QObject::connect(m_bridge, &PilotBridge::stateChanged, this,
                     [this](const QString& state) { setStateJson(xmr_alpha::withOverride(state, m_overrides)); });
    QObject::connect(m_bridge, &PilotBridge::runningChanged, this,
                     [this](bool running) { setPilotRunning(running); });
    QObject::connect(m_bridge, &PilotBridge::errorChanged, this,
                     [this](const QString& error) { setPilotError(error); });
    QObject::connect(m_bridge, &PilotBridge::notice, this,
                     [this](const QString& level, const QString& text) { Q_EMIT notice(level, text); });
    QObject::connect(m_bridge, &PilotBridge::paymentDetails, this,
                     [this](const QString& id, const QString& json) { Q_EMIT paymentDetails(id, json); });
    QObject::connect(m_bridge, &PilotBridge::shutdownFinished, this, [this] { unloadFinished(); });
    // The same from the bridge's watchdog thread, should the host not
    // dispatch this module's events while it waits (unloadFinished() is safe
    // from any thread, and a second call is harmless).
    m_bridge->setUnloadFinisher([this] { unloadFinished(); });

    // onContextReady runs while the host registers the module, before it
    // reports "loaded": start the pilot from the event loop instead.
    QTimer::singleShot(0, m_bridge, &PilotBridge::start);
}

LogosShutdown XmrAttestationAlphaBackend::aboutToUnload()
{
    // The host is expected to run an event loop while it waits for
    // unloadFinished(), so the pilot's exit is seen as it happens. Nothing
    // depends on it: the shutdown line is written at once, and the bridge's
    // watchdog thread ends the wait by itself (review-app M1).
    if (m_bridge && m_bridge->beginShutdown())
        return LogosShutdown::Asynchronous;
    qInfo("xmr_attestation_alpha: unloading: no xmr-pilot running");
    return LogosShutdown::Synchronous;
}

void XmrAttestationAlphaBackend::refuse(const QString& text)
{
    Q_EMIT notice(QStringLiteral("error"), text);
}

void XmrAttestationAlphaBackend::forward(const QString& cmd, const QJsonObject& fields,
                                         const QString& agreementId)
{
    if (!m_bridge) {
        const QString text = QStringLiteral("The app's backend is still starting; try again in a moment.");
        if (cmd == QLatin1String("reveal_payment") || cmd == QLatin1String("funder_details"))
            Q_EMIT paymentDetails(agreementId, QString::fromUtf8(QJsonDocument(QJsonObject {
                { QStringLiteral("error"), text } }).toJson(QJsonDocument::Compact)));
        else
            refuse(text);
        return;
    }
    m_bridge->command(cmd, fields, agreementId);
}

void XmrAttestationAlphaBackend::setMode(QString mode)
{
    if (!xmr_alpha::isMode(mode)) {
        refuse(QStringLiteral("The mode is either dev or stagenet."));
        return;
    }
    forward(QStringLiteral("set_mode"), { { QStringLiteral("mode"), mode } });
}

void XmrAttestationAlphaBackend::startStack()
{
    forward(QStringLiteral("start"));
}

void XmrAttestationAlphaBackend::stopStack()
{
    forward(QStringLiteral("stop"));
}

void XmrAttestationAlphaBackend::createAgreement(QString amountAtomic)
{
    if (!xmr_alpha::isAtomicAmount(amountAtomic)) {
        refuse(QStringLiteral("The amount must be a whole number of atomic units above 0."));
        return;
    }
    forward(QStringLiteral("create"), { { QStringLiteral("amount_atomic"), amountAtomic } });
}

void XmrAttestationAlphaBackend::pay(QString agreementId)
{
    if (!xmr_alpha::isAgreementId(agreementId)) {
        refuse(QStringLiteral("That is not an agreement id."));
        return;
    }
    forward(QStringLiteral("pay"), { { QStringLiteral("agreement_id"), agreementId } }, agreementId);
}

void XmrAttestationAlphaBackend::revealPayment(QString agreementId)
{
    if (!xmr_alpha::isAgreementId(agreementId)) {
        Q_EMIT paymentDetails(agreementId, QStringLiteral("{\"error\":\"That is not an agreement id.\"}"));
        return;
    }
    forward(QStringLiteral("reveal_payment"), { { QStringLiteral("agreement_id"), agreementId } }, agreementId);
}

void XmrAttestationAlphaBackend::mine(int blocks)
{
    if (!xmr_alpha::isMineCount(blocks)) {
        refuse(QStringLiteral("Mine 1 to 100 blocks at a time."));
        return;
    }
    forward(QStringLiteral("mine"), { { QStringLiteral("blocks"), blocks } });
}

void XmrAttestationAlphaBackend::setAutoMine(bool on)
{
    forward(QStringLiteral("set_auto_mine"), { { QStringLiteral("on"), on } });
}

void XmrAttestationAlphaBackend::checkObservers()
{
    forward(QStringLiteral("check_observers"));
}

void XmrAttestationAlphaBackend::closeAgreement(QString agreementId)
{
    forwardForAgreement(QStringLiteral("close"), agreementId);
}

void XmrAttestationAlphaBackend::forwardForAgreement(const QString& cmd, const QString& agreementId)
{
    if (!xmr_alpha::isAgreementId(agreementId)) {
        refuse(QStringLiteral("That is not an agreement id."));
        return;
    }
    forward(cmd, { { QStringLiteral("agreement_id"), agreementId } }, agreementId);
}

// Spec section 5: each new slot forwards one command. A refusal comes back as
// an error notice; progress comes through stateJson.

void XmrAttestationAlphaBackend::lezSetup()
{
    forward(QStringLiteral("lez_setup"));
}

void XmrAttestationAlphaBackend::lezPublish(QString agreementId)
{
    forwardForAgreement(QStringLiteral("lez_publish"), agreementId);
}

void XmrAttestationAlphaBackend::lezConsume(QString agreementId)
{
    forwardForAgreement(QStringLiteral("lez_consume"), agreementId);
}

void XmrAttestationAlphaBackend::lezStatus(QString agreementId)
{
    // An empty id reads the deployment; any other must be an agreement id.
    if (agreementId.isEmpty()) {
        forward(QStringLiteral("lez_status"));
        return;
    }
    forwardForAgreement(QStringLiteral("lez_status"), agreementId);
}

void XmrAttestationAlphaBackend::resetDev()
{
    forward(QStringLiteral("reset_dev"));
}

void XmrAttestationAlphaBackend::acceptNodePin(QString node, QString fingerprint)
{
    // R3-D3: only after the user confirmed it in the view; the bridge sends
    // it only for exactly a certificate the pilot showed (pins.rs checks the
    // same again). Nothing is ever accepted automatically.
    if (!xmr_alpha::isNodeName(node) || !xmr_alpha::isFingerprint(fingerprint)) {
        refuse(QStringLiteral("That is not a node certificate the app is asking about, so nothing was sent."));
        return;
    }
    if (!m_bridge) {
        refuse(QStringLiteral("The app's backend is still starting; try again in a moment."));
        return;
    }
    m_bridge->acceptNodePin(node, fingerprint);
}

void XmrAttestationAlphaBackend::revealFunder()
{
    // The reply (or the refusal) comes back through paymentDetails with the
    // agreement id "funder", as revealPayment's does (spec section 5).
    forward(QStringLiteral("funder_details"), QJsonObject(), QStringLiteral("funder"));
}
