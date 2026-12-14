#pragma once

#include "rep_xmr_attestation_alpha_source.h"
#include "logos_module_context.h"

#include <QJsonObject>
#include <QString>
#include <QStringList>

namespace xmr_alpha {
class PilotBridge;
}

/**
 * The app's backend, run by Basecamp as the core module
 * `xmr_attestation_alpha_backend` ("backend": "module").
 *
 * A thin bridge (spec/APP-v1-alpha.md section 2): it starts xmr-pilot, turns the
 * view's calls into the pilot's commands and publishes the pilot's state and
 * events. It holds no secret: the PROPs are copied into Basecamp's UI process,
 * and the addresses the pilot hands out (a reveal_payment or funder_details
 * reply) go to the view as the paymentDetails signal, never into a PROP or a
 * log line.
 */
class XmrAttestationAlphaBackend : public XmrAttestationAlphaSimpleSource,
                                   public LogosModuleContext
{
public:
    XmrAttestationAlphaBackend();
    ~XmrAttestationAlphaBackend() override;

    void setMode(QString mode) override;
    void startStack() override;
    void stopStack() override;
    void createAgreement(QString amountAtomic) override;
    void pay(QString agreementId) override;
    void revealPayment(QString agreementId) override;
    void mine(int blocks) override;
    void setAutoMine(bool on) override;
    void checkObservers() override;
    void closeAgreement(QString agreementId) override;
    void lezSetup() override;
    void lezPublish(QString agreementId) override;
    void lezConsume(QString agreementId) override;
    void lezStatus(QString agreementId) override;
    void resetDev() override;
    void revealFunder() override;
    // R3-D3: the user's confirmed answer to a node certificate the pilot
    // showed (state's "node_pins"); see PilotBridge::acceptNodePin.
    void acceptNodePin(QString node, QString fingerprint) override;

protected:
    void onContextReady() override;
    LogosShutdown aboutToUnload() override;

private:
    void forward(const QString& cmd, const QJsonObject& fields = QJsonObject(),
                 const QString& agreementId = QString());
    void refuse(const QString& text);
    // For a slot that takes an agreement id: refuses a malformed one, else
    // forwards `cmd` with {"agreement_id": id}.
    void forwardForAgreement(const QString& cmd, const QString& agreementId);
    // The plugin's own folder: modulePath(), else the folder of the file
    // dladdr names for this plugin; empty if neither is known.
    QString pluginFolder() const;

    xmr_alpha::PilotBridge* m_bridge = nullptr;  // a child QObject
    // The developer overrides in force (names only), copied into every
    // stateJson as "override": true (design phase G, D5).
    QStringList m_overrides;
};
