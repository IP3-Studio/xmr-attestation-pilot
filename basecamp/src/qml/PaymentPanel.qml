pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Layouts

import Logos.Theme
import Logos.Controls

// "Pay from another wallet" (spec section 6): the agreement's stagenet
// address, the exact amount, a monero: link and its QR code, each with a copy
// button. The address exists in the view only here, only while the panel is
// open: it is not in the state, not in a notice and not in a log, and the copy
// buttons' accessible names do not repeat it.
//
// Copied addresses (spec section 6): when the panel closes, or goes away with
// its card, it clears the clipboard if the clipboard still holds the address,
// or the payment link that carries it, that this panel copied. Whatever the
// person copied since is left alone.
ColumnLayout {
    id: panel
    objectName: prefix + ".payment"

    // The agreement card's objectName.
    property string prefix: ""
    // Alpha.parsePayment() of the pilot's answer; null while it is asked for.
    property var payment: null
    // Whether the panel is open; closing it clears what it copied.
    property bool open: visible

    signal hideRequested()

    // The texts holding the address that this panel put on the clipboard.
    property var copiedTexts: []

    function noteCopied(value) {
        if (value.length > 0 && panel.copiedTexts.indexOf(value) < 0)
            panel.copiedTexts = panel.copiedTexts.concat([value])
    }

    // Reads the clipboard through a hidden editor and, if it still holds one of
    // the copied texts, overwrites it with a single space (QML has no
    // clipboard clear). Answers whether it overwrote anything.
    function clearCopied() {
        if (panel.copiedTexts.length === 0 || !clipboard)
            return false
        var texts = panel.copiedTexts
        panel.copiedTexts = []
        clipboard.text = ""
        clipboard.paste()
        var held = clipboard.text
        var cleared = false
        if (texts.indexOf(held) >= 0) {
            clipboard.text = " "
            clipboard.selectAll()
            clipboard.copy()
            cleared = true
        }
        clipboard.text = ""
        return cleared
    }

    onOpenChanged: if (!open) clearCopied()
    onPaymentChanged: if (payment === null || payment.ok !== true) clearCopied()
    Component.onDestruction: clearCopied()

    TextEdit {
        id: clipboard
        objectName: panel.prefix + ".payment.clipboard"
        visible: false
        width: 0
        height: 0
        textFormat: TextEdit.PlainText
        Layout.preferredWidth: 0
        Layout.preferredHeight: 0
    }

    readonly property bool asking: payment === null
    readonly property bool ok: payment !== null && payment.ok === true
    // Beside the details when there is room, under them on a phone.
    readonly property bool sideBySide: width >= 620

    spacing: Theme.spacing.medium

    Rectangle {
        Layout.fillWidth: true
        Layout.preferredHeight: Theme.size.borderWidth
        color: Theme.palette.border
    }

    LogosText {
        Layout.fillWidth: true
        text: qsTr("Pay from another wallet")
        font.weight: Theme.typography.weightBold
        wrapMode: Text.Wrap
    }

    LogosNotice {
        objectName: panel.prefix + ".payment.stagenetOnly"
        Layout.fillWidth: true
        severity: LogosNotice.Warning
        message: qsTr("Stagenet coins only, from a stagenet wallet. Send exactly this amount, in one payment, to this address: the observers refuse anything else. Hide the address once you have paid.")
        shown: true
        closable: false
    }

    RowLayout {
        objectName: panel.prefix + ".payment.waiting"
        Layout.fillWidth: true
        visible: panel.asking
        spacing: Theme.spacing.small

        LogosSpinner {
            Layout.preferredWidth: Theme.spacing.large
            Layout.preferredHeight: Theme.spacing.large
            running: panel.visible && panel.asking
        }
        LogosText {
            Layout.fillWidth: true
            text: qsTr("Asking xmr-pilot for the payment details…")
            color: Theme.palette.textSecondary
            wrapMode: Text.Wrap
        }
    }

    LogosNotice {
        objectName: panel.prefix + ".payment.error"
        Layout.fillWidth: true
        visible: panel.payment !== null && !panel.ok
        severity: LogosNotice.Error
        title: qsTr("No payment details")
        message: panel.payment !== null && !panel.ok ? panel.payment.error : ""
        shown: true
        closable: false
    }

    GridLayout {
        Layout.fillWidth: true
        visible: panel.ok
        columns: panel.sideBySide ? 2 : 1
        columnSpacing: Theme.spacing.large
        rowSpacing: Theme.spacing.medium

        ColumnLayout {
            Layout.fillWidth: true
            Layout.alignment: Qt.AlignTop
            spacing: Theme.spacing.small

            LogosText {
                text: qsTr("Address (stagenet)")
                color: Theme.palette.textSecondary
                font.pixelSize: Theme.typography.secondaryText
            }
            RowLayout {
                Layout.fillWidth: true
                spacing: Theme.spacing.small

                LogosSelectableText {
                    objectName: panel.prefix + ".payment.address"
                    Layout.fillWidth: true
                    text: panel.ok ? panel.payment.address : ""
                    wrapMode: TextEdit.WrapAnywhere
                    font.family: Theme.typography.mono
                }
                LogosCopyButton {
                    objectName: panel.prefix + ".payment.copyAddress"
                    Layout.alignment: Qt.AlignTop
                    value: panel.ok ? panel.payment.address : ""
                    feedbackText: qsTr("Address copied")
                    onCopied: (value) => panel.noteCopied(value)
                    Accessible.name: qsTr("Copy the address")
                }
            }

            LogosText {
                text: qsTr("Amount")
                color: Theme.palette.textSecondary
                font.pixelSize: Theme.typography.secondaryText
            }
            RowLayout {
                Layout.fillWidth: true
                spacing: Theme.spacing.small

                LogosSelectableText {
                    objectName: panel.prefix + ".payment.amountXmr"
                    Layout.fillWidth: true
                    text: panel.ok ? qsTr("%1 XMR").arg(panel.payment.amount_xmr) : ""
                    wrapMode: TextEdit.WrapAnywhere
                    font.family: Theme.typography.mono
                }
                LogosCopyButton {
                    objectName: panel.prefix + ".payment.copyAmount"
                    value: panel.ok ? panel.payment.amount_xmr : ""
                    feedbackText: qsTr("Amount copied")
                    Accessible.name: qsTr("Copy the amount")
                }
            }
            LogosText {
                objectName: panel.prefix + ".payment.amountAtomic"
                Layout.fillWidth: true
                text: panel.ok ? qsTr("= %1 atomic units").arg(panel.payment.amount_atomic) : ""
                color: Theme.palette.textSecondary
                font.pixelSize: Theme.typography.secondaryText
                wrapMode: Text.WrapAnywhere
            }

            LogosText {
                text: qsTr("Payment link")
                color: Theme.palette.textSecondary
                font.pixelSize: Theme.typography.secondaryText
            }
            RowLayout {
                Layout.fillWidth: true
                spacing: Theme.spacing.small

                LogosSelectableText {
                    objectName: panel.prefix + ".payment.uri"
                    Layout.fillWidth: true
                    text: panel.ok ? panel.payment.uri : ""
                    wrapMode: TextEdit.WrapAnywhere
                    font.family: Theme.typography.mono
                    font.pixelSize: Theme.typography.secondaryText
                }
                LogosCopyButton {
                    objectName: panel.prefix + ".payment.copyUri"
                    Layout.alignment: Qt.AlignTop
                    value: panel.ok ? panel.payment.uri : ""
                    feedbackText: qsTr("Payment link copied")
                    onCopied: (value) => panel.noteCopied(value)
                    Accessible.name: qsTr("Copy the payment link")
                }
            }
        }

        ColumnLayout {
            Layout.alignment: panel.sideBySide ? Qt.AlignTop : Qt.AlignHCenter
            spacing: Theme.spacing.small

            QrCode {
                objectName: panel.prefix + ".payment.qr"
                Layout.alignment: Qt.AlignHCenter
                code: panel.ok ? panel.payment.qr : null
                maximumSide: Math.min(240, panel.width)
            }
            LogosText {
                objectName: panel.prefix + ".payment.noQr"
                Layout.preferredWidth: Math.min(240, panel.width)
                visible: panel.ok && panel.payment.qr === null
                text: qsTr("No QR code for this payment: copy the address and the amount instead.")
                color: Theme.palette.textSecondary
                font.pixelSize: Theme.typography.secondaryText
                wrapMode: Text.Wrap
            }
        }
    }

    LogosButton {
        objectName: panel.prefix + ".payment.hide"
        text: qsTr("Hide the address")
        onClicked: panel.hideRequested()
    }
}
