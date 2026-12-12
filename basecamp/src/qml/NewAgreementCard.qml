pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Layouts

import Logos.Theme
import Logos.Controls

import "alpha.js" as Alpha

// A new agreement: an amount in XMR, converted to atomic units on its digits
// (no floating point), at most 10 XMR (the observers' limit and C's cap, and
// lower if LEZ's consumer says so). Create is enabled only while lez.ready;
// otherwise the card says why (spec section 6).
LogosFrame {
    id: card
    objectName: "xmrAlpha.newAgreement"

    // Whether commands can go out at all (the backend is up and the pilot runs).
    property bool canCreate: false
    // The backend replica, for the state when Main.qml does not pass `st`.
    property var backend: typeof logos !== "undefined" && logos ? logos.module("xmr_attestation_alpha") : null
    // Alpha.parseState() of the pilot's state. Main.qml may pass its own.
    property var st: Alpha.parseState(backend ? backend.stateJson : "")

    signal createRequested(string amountAtomic)

    readonly property var amount: Alpha.createAmount(amountField.text, card.st)
    readonly property var gate: Alpha.createGate(card.st)
    readonly property bool running: card.st.stack.phase === "running"
    readonly property bool starting: card.st.stack.phase === "starting"
    // Why Create is off, in the order of spec section 6; "" when it is on.
    // While the stack starts, dev's LEZ setup runs: that is said, not "start".
    readonly property bool lezReason: (card.running || card.starting) && !card.gate.enabled
                                      && card.gate.reason !== "start the stack first"
    readonly property string reason: card.lezReason ? Alpha.noPath(card.gate.reason)
                                   : card.starting ? qsTr("the stack is starting")
                                   : !card.running ? qsTr("Start the stack to create an agreement.")
                                   : !card.canCreate ? qsTr("waiting for xmr-pilot") : ""

    contentItem: ColumnLayout {
        spacing: Theme.spacing.medium

        LogosText {
            Layout.fillWidth: true
            text: qsTr("New agreement")
            font.pixelSize: Theme.typography.panelTitleText
            font.weight: Theme.typography.weightBold
            wrapMode: Text.Wrap
        }
        LogosText {
            Layout.fillWidth: true
            text: qsTr("The coordinator makes a fresh agreement wallet, the consumer agreement is created on LEZ, and only then does each observer get its view key and the address exist. The observers sign once the payment is 10 confirmations deep.")
            color: Theme.palette.textSecondary
            font.pixelSize: Theme.typography.secondaryText
            wrapMode: Text.Wrap
        }

        LogosTextField {
            id: amountField
            objectName: "xmrAlpha.amount"
            Layout.fillWidth: true
            Layout.maximumWidth: Theme.layouts.form.maximumWidth
            placeholderText: qsTr("Amount in XMR, for example 0.25")
        }
        LogosText {
            objectName: "xmrAlpha.amountHint"
            Layout.fillWidth: true
            text: card.amount.ok
                  ? qsTr("= %1 atomic units (1 XMR = 10^12)").arg(card.amount.atomic)
                  : card.amount.error
            color: card.amount.ok || card.amount.empty ? Theme.palette.textSecondary : Theme.palette.error
            font.pixelSize: Theme.typography.secondaryText
            wrapMode: Text.Wrap
        }

        LogosButton {
            objectName: "xmrAlpha.create"
            text: cooldown.running ? qsTr("Creating…") : qsTr("Create agreement")
            variant: LogosButton.Variant.Primary
            // A moment's pause after a press, so a double click makes one.
            enabled: card.reason.length === 0 && card.amount.ok && !cooldown.running
            onClicked: {
                if (!enabled)
                    return
                cooldown.restart()
                card.createRequested(card.amount.atomic)
            }
        }
        LogosText {
            objectName: "xmrAlpha.createReason"
            Layout.fillWidth: true
            visible: card.reason.length > 0
            text: card.reason.length === 0 ? "" : card.running || card.starting ? qsTr("Create is off: %1.").arg(card.reason) : card.reason
            color: card.lezReason ? Theme.palette.warning : Theme.palette.textSecondary
            font.pixelSize: Theme.typography.secondaryText
            wrapMode: Text.Wrap
        }

        Timer {
            id: cooldown
            interval: 1500
        }
    }
}
