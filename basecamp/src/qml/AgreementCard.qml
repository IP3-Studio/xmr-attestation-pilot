pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Layouts

import Logos.Theme
import Logos.Controls

import "alpha.js" as Alpha

// One agreement (spec section 6, draft 3): the stage lane from Agreement to
// Consume, what each observer said in plain words, the package once three have
// signed ("Pre-checked here"), each LEZ step with its readback ("Accepted by
// LEZ", a separate line), the "Workflow completed on LEZ" panel, alerts and
// marks, and what can be done: Pay (with a confirmation on stagenet), Pay from
// another wallet (the payment panel), Publish on LEZ, Consume, Read LEZ again,
// Close.
//
// Everything goes out through the card's signals: Main.qml turns
// publishRequested, consumeRequested and readLezRequested into the backend's
// lezPublish, lezConsume and lezStatus slots (spec section 5).
LogosFrame {
    id: card
    objectName: "xmrAlpha.agreement." + a.agreement_id

    property var agreement: null
    property var st: Alpha.emptyState()
    property bool live: false
    property bool payLocked: false
    property bool paymentOpen: false
    property var payment: null

    signal payRequested()
    signal revealRequested()
    signal revealClosed()
    signal closeRequested()
    signal publishRequested()
    signal consumeRequested()
    signal readLezRequested()

    // Never null: the row can outlive its agreement for one update.
    readonly property var a: agreement || Alpha.parseAgreement(null)
    readonly property string prefix: objectName
    readonly property var lane: Alpha.laneFor(a, st)
    readonly property string tone: Alpha.stageTone(a)
    readonly property bool dev: st.mode === "dev"
    // Long stage names fit only on a desktop-wide card.
    readonly property bool wideLane: width >= 900
    property bool confirmingClose: false
    property bool confirmingPay: false

    readonly property var agreementStep: Alpha.lezStep(a, st, "agreement")
    readonly property var publishStep: Alpha.lezStep(a, st, "publish")
    readonly property var consumeStep: Alpha.lezStep(a, st, "consume")
    readonly property var consumed: Alpha.consumedPanel(a, st)
    readonly property bool payShown: Alpha.payVisible(a, st)
    readonly property bool uncertain: Alpha.paymentUncertain(a)
    readonly property bool hasMark: !!(a.marks && (a.marks.suspect_reorg || a.marks.equivocation))
    readonly property var marks: Alpha.markLines(a)

    // ------------------------------------------------- LEZ commands

    // Which LEZ command was pressed, and what its step looked like then: the
    // button stays busy until that changes or 20 s pass, so a second click does
    // nothing (spec section 6).
    property var pressed: ({})
    property real now: Date.now()

    function signature(which) {
        if (which === "read")
            return card.a.lez ? card.a.lez.read_at_height : ""
        var s = Alpha.lezStep(card.a, card.st, which)
        return s.stage + "|" + s.running + "|" + s.can_send + "|" + s.resends
    }

    function busyFor(which) {
        var p = card.pressed[which]
        var limit = which === "read" ? 5000 : 20000
        return p !== undefined && p.sig === card.signature(which) && card.now - p.at < limit
    }

    function lezCommand(which) {
        if (!card.live || card.busyFor(which))
            return
        var p = Object.assign({}, card.pressed)
        p[which] = { sig: card.signature(which), at: Date.now() }
        card.pressed = p
        card.now = Date.now()
        if (which === "publish")
            card.publishRequested()
        else if (which === "consume")
            card.consumeRequested()
        else
            card.readLezRequested()
    }

    Timer {
        interval: 500
        repeat: true
        running: Object.keys(card.pressed).length > 0
        onTriggered: {
            card.now = Date.now()
            var kept = {}
            for (var k in card.pressed) {
                if (card.now - card.pressed[k].at < 20000)
                    kept[k] = card.pressed[k]
            }
            if (Object.keys(kept).length !== Object.keys(card.pressed).length)
                card.pressed = kept
        }
    }

    // A confirmation whose action no longer holds goes away.
    onPayShownChanged: if (!payShown) confirmingPay = false
    onPaymentOpenChanged: if (paymentOpen) confirmingPay = false

    // ------------------------------------------------- amounts for Pay

    readonly property real feeReserveAtomic: 10000000000 // 0.01 XMR, the pilot's FEE_RESERVE

    // "1.5" XMR -> 1500000000000 (a Number; NaN if unreadable or too large).
    function atomicOf(xmr) {
        var m = /^([0-9]+)(?:\.([0-9]{1,12}))?$/.exec(String(xmr || ""))
        if (!m)
            return NaN
        var frac = (m[2] || "") + "000000000000"
        var n = Number(m[1]) * 1e12 + Number(frac.slice(0, 12))
        return Number.isSafeInteger(n) ? n : NaN
    }

    function xmrOf(atomic) {
        return Alpha.shortXmr(Alpha.atomicToXmr(String(Math.max(0, atomic))))
    }

    readonly property real funderAtomic: st.stack.funder ? atomicOf(st.stack.funder.unlocked_xmr) : NaN
    readonly property real amountAtomic: atomicOf(a.amount_xmr)
    readonly property bool funderCovers: !isNaN(funderAtomic) && !isNaN(amountAtomic)
                                         && funderAtomic >= amountAtomic + feeReserveAtomic

    function toneColor(t) {
        return t === "ok" ? Theme.palette.success
             : t === "bad" ? Theme.palette.error
             : t === "busy" || t === "warn" ? Theme.palette.warning : Theme.palette.textSecondary
    }

    contentItem: ColumnLayout {
        spacing: Theme.spacing.medium

        Flow {
            Layout.fillWidth: true
            spacing: Theme.spacing.small

            LogosText {
                objectName: card.prefix + ".title"
                text: qsTr("Agreement %1").arg(Alpha.shortHex(card.a.agreement_id))
                font.pixelSize: Theme.typography.subtitleText
                font.weight: Theme.typography.weightBold
            }
            LogosCopyButton {
                objectName: card.prefix + ".copyId"
                value: card.a.agreement_id
                feedbackText: qsTr("Agreement id copied")
                Accessible.name: qsTr("Copy the agreement id")
            }
            LogosText {
                objectName: card.prefix + ".amount"
                text: qsTr("%1 XMR").arg(Alpha.shortXmr(card.a.amount_xmr))
                font.pixelSize: Theme.typography.subtitleText
            }
            LogosBadge {
                objectName: card.prefix + ".stage"
                text: Alpha.stageLabel(card.a.stage)
                color: card.tone === "ok" ? Theme.palette.success
                     : card.tone === "bad" ? Theme.palette.error
                     : card.tone === "busy" ? Theme.palette.warning : Theme.palette.textSecondary
                borderColor: color
            }
        }

        // Agreement → Payment → Observers → Package → Publish on LEZ → Consume.
        // LogosStageLane draws its current stage green unless busy or failed;
        // laneFor() keeps the index behind a LEZ step until it reads back.
        LogosStageLane {
            objectName: card.prefix + ".lane"
            Layout.fillWidth: true
            currentIndex: card.lane.index
            busy: card.lane.busy
            failed: card.lane.failed
            interactive: false
            stages: [
                LogosStage {
                    label: qsTr("Agreement")
                    busyLabel: card.lane.index === 0 && card.lane.busyLabel.length > 0 ? card.lane.busyLabel : qsTr("Setting up…")
                },
                LogosStage { label: qsTr("Payment"); busyLabel: qsTr("Waiting…") },
                LogosStage { label: qsTr("Observers"); busyLabel: qsTr("Checking…") },
                LogosStage { label: qsTr("Package") },
                LogosStage {
                    label: card.wideLane ? qsTr("Publish on LEZ") : qsTr("Publish")
                    busyLabel: card.lane.index === 4 && card.lane.busyLabel.length > 0 ? card.lane.busyLabel : ""
                },
                LogosStage {
                    label: qsTr("Consume")
                    busyLabel: card.lane.index === 5 && card.lane.busyLabel.length > 0 ? card.lane.busyLabel : ""
                }
            ]
        }

        LogosText {
            objectName: card.prefix + ".detail"
            Layout.fillWidth: true
            visible: text.length > 0
            text: card.a.detail
            color: card.tone === "bad" ? Theme.palette.error : Theme.palette.text
            wrapMode: Text.Wrap
        }
        LogosText {
            objectName: card.prefix + ".confirmations"
            Layout.fillWidth: true
            visible: card.a.txid.length > 0
            text: qsTr("Confirmations: %1 of %2 · payment %3")
                      .arg(Math.min(card.a.confirmations, card.a.k)).arg(card.a.k).arg(Alpha.shortHex(card.a.txid))
            color: Theme.palette.textSecondary
            font.pixelSize: Theme.typography.secondaryText
            wrapMode: Text.Wrap
        }

        // Section 4, Payments 3: an intent without an outcome.
        LogosNotice {
            objectName: card.prefix + ".payUncertain"
            Layout.fillWidth: true
            severity: LogosNotice.Warning
            title: qsTr("Payment uncertain")
            message: qsTr("checking the funder's wallet for this payment")
            shown: card.uncertain
            closable: false
        }

        LogosText {
            Layout.fillWidth: true
            visible: card.a.observers.length > 0
            text: qsTr("What the observers say")
            font.weight: Theme.typography.weightBold
        }
        Repeater {
            model: card.a.observers.length

            delegate: RowLayout {
                id: reply
                required property int index
                readonly property var r: index < card.a.observers.length ? card.a.observers[index]
                                                                          : ({ id: "", reply: "", friendly: "" })
                readonly property string replyTone: Alpha.replyTone(r.reply)
                objectName: card.prefix + ".observer." + (index + 1)
                Layout.fillWidth: true
                spacing: Theme.spacing.small

                LogosText {
                    Layout.preferredWidth: Math.min(implicitWidth, card.width / 3)
                    Layout.alignment: Qt.AlignTop
                    text: reply.r.id
                    color: Theme.palette.textSecondary
                    font.pixelSize: Theme.typography.secondaryText
                    elide: Text.ElideRight
                }
                LogosText {
                    objectName: card.prefix + ".observer." + (reply.index + 1) + ".words"
                    Layout.fillWidth: true
                    text: reply.r.friendly.length > 0 ? reply.r.friendly
                                                      : Alpha.friendlyReply(reply.r.reply, card.a.confirmations, card.a.k)
                    // Waiting and retrying are amber, never red.
                    color: reply.replyTone === "ok" ? Theme.palette.success
                         : reply.replyTone === "bad" || reply.replyTone === "alarm" ? Theme.palette.error
                         : Theme.palette.warning
                    font.pixelSize: Theme.typography.secondaryText
                    font.weight: reply.replyTone === "alarm" ? Theme.typography.weightBold : Theme.typography.weightRegular
                    wrapMode: Text.Wrap
                }
            }
        }

        // The package, once the coordinator wrote one and the pilot re-checked
        // it itself (spec section 4, "Pre-checked here"). This is not LEZ's
        // check: "Accepted by LEZ" is a separate line, from a readback.
        ColumnLayout {
            objectName: card.prefix + ".package"
            Layout.fillWidth: true
            visible: card.a.package !== null
            spacing: Theme.spacing.small

            Rectangle {
                Layout.fillWidth: true
                Layout.preferredHeight: Theme.size.borderWidth
                color: Theme.palette.border
            }
            Flow {
                Layout.fillWidth: true
                spacing: Theme.spacing.small

                LogosText {
                    text: qsTr("Attestation package")
                    font.weight: Theme.typography.weightBold
                }
                LogosBadge {
                    objectName: card.prefix + ".precheck"
                    text: card.a.package && card.a.package.verified ? qsTr("PRE-CHECKED HERE") : qsTr("NOT PRE-CHECKED")
                    color: card.a.package && card.a.package.verified ? Theme.palette.success : Theme.palette.error
                    borderColor: color
                }
            }
            LogosText {
                objectName: card.prefix + ".approvals"
                Layout.fillWidth: true
                text: card.a.package
                      ? qsTr("%1 approvals (3 of 5 needed): %2").arg(card.a.package.approvals)
                                                                .arg(card.a.package.observers.join(", "))
                      : ""
                wrapMode: Text.Wrap
            }
            RowLayout {
                Layout.fillWidth: true
                spacing: Theme.spacing.small

                LogosText {
                    objectName: card.prefix + ".statementHash"
                    Layout.fillWidth: true
                    text: card.a.package ? qsTr("Statement hash %1").arg(Alpha.shortId(card.a.package.statement_hash)) : ""
                    color: Theme.palette.textSecondary
                    font.pixelSize: Theme.typography.secondaryText
                    wrapMode: Text.Wrap
                }
                LogosCopyButton {
                    objectName: card.prefix + ".copyStatementHash"
                    value: card.a.package ? card.a.package.statement_hash : ""
                    feedbackText: qsTr("Statement hash copied")
                    Accessible.name: qsTr("Copy the statement hash")
                }
            }
            LogosText {
                Layout.fillWidth: true
                text: card.a.package && card.a.package.verified
                      ? qsTr("This computer decoded the statement, recomputed its hash and verified every approval against the observers' registry. That is this computer's check, not LEZ's: \"Accepted by LEZ\" comes only from reading LEZ back.")
                      : qsTr("This computer's re-check of the package did not pass: do not use it.")
                color: card.a.package && card.a.package.verified ? Theme.palette.textSecondary : Theme.palette.error
                font.pixelSize: Theme.typography.secondaryText
                wrapMode: Text.Wrap
            }
        }

        // Two separate lines, never merged (spec sections 4 and 6).
        LogosText {
            objectName: card.prefix + ".prechecked"
            Layout.fillWidth: true
            visible: text.length > 0
            text: Alpha.precheckedLine(card.a)
            color: Theme.palette.success
            wrapMode: Text.Wrap
        }
        LogosText {
            objectName: card.prefix + ".accepted"
            Layout.fillWidth: true
            visible: text.length > 0
            text: Alpha.acceptedLine(card.a, card.st)
            color: card.toneColor(card.publishStep.tone)
            wrapMode: Text.Wrap
        }

        // The LEZ steps: the consumer agreement, Publish on LEZ, Consume. Each
        // with its 7.5 text, the tx hash (short, copy), block, depth and fee,
        // and a refusal in plain words with its code name.
        ColumnLayout {
            objectName: card.prefix + ".lez"
            Layout.fillWidth: true
            visible: card.a.lez !== null
            spacing: Theme.spacing.small

            Rectangle {
                Layout.fillWidth: true
                Layout.preferredHeight: Theme.size.borderWidth
                color: Theme.palette.border
            }
            LogosText {
                Layout.fillWidth: true
                text: qsTr("On LEZ")
                font.weight: Theme.typography.weightBold
            }

            Repeater {
                model: ["agreement", "publish", "consume"]

                delegate: ColumnLayout {
                    id: stepItem
                    required property string modelData
                    readonly property var s: stepItem.modelData === "agreement" ? card.agreementStep
                                           : stepItem.modelData === "publish" ? card.publishStep : card.consumeStep
                    readonly property string p: card.prefix + ".lez." + stepItem.modelData
                    // The agreement's own line: "on LEZ since block N" once applied.
                    readonly property string agreementSince: {
                        if (stepItem.modelData !== "agreement" || !stepItem.s.done || stepItem.s.tone === "warn")
                            return ""
                        var agr = card.a.lez ? card.a.lez.agreement : null
                        var block = agr ? (agr.created_at_lez_height || agr.block) : ""
                        return block.length > 0 ? qsTr("on LEZ since block %1").arg(block) : ""
                    }
                    objectName: stepItem.p
                    Layout.fillWidth: true
                    visible: stepItem.s.reached
                    spacing: 2

                    RowLayout {
                        Layout.fillWidth: true
                        spacing: Theme.spacing.small

                        LogosText {
                            Layout.preferredWidth: Math.min(implicitWidth, card.width / 3)
                            Layout.alignment: Qt.AlignTop
                            text: stepItem.modelData === "agreement" ? qsTr("Consumer agreement")
                                : stepItem.modelData === "publish" ? qsTr("Publish on LEZ") : qsTr("Consume")
                            color: Theme.palette.textSecondary
                            font.pixelSize: Theme.typography.secondaryText
                        }
                        LogosText {
                            objectName: stepItem.p + ".text"
                            Layout.fillWidth: true
                            text: stepItem.agreementSince.length > 0
                                  ? stepItem.agreementSince + " · " + stepItem.s.text
                                  : stepItem.s.text
                            color: card.toneColor(stepItem.s.tone)
                            font.pixelSize: Theme.typography.secondaryText
                            font.weight: stepItem.s.tone === "ok" || stepItem.s.tone === "bad"
                                         ? Theme.typography.weightBold : Theme.typography.weightRegular
                            wrapMode: Text.Wrap
                        }
                    }
                    LogosText {
                        objectName: stepItem.p + ".refusal"
                        Layout.fillWidth: true
                        visible: stepItem.s.refusal.length > 0 && stepItem.s.text.indexOf(stepItem.s.refusal) < 0
                        text: stepItem.s.refusal
                        color: stepItem.s.can_send ? Theme.palette.warning : Theme.palette.error
                        font.pixelSize: Theme.typography.secondaryText
                        wrapMode: Text.Wrap
                    }
                    Flow {
                        objectName: stepItem.p + ".details"
                        Layout.fillWidth: true
                        visible: stepItem.s.tx_short.length > 0 || stepItem.s.block.length > 0
                                 || stepItem.s.depth_text.length > 0 || stepItem.s.fee_text.length > 0
                        spacing: Theme.spacing.small

                        LogosText {
                            objectName: stepItem.p + ".tx"
                            visible: stepItem.s.tx_short.length > 0
                            text: qsTr("tx %1").arg(stepItem.s.tx_short)
                            color: Theme.palette.textSecondary
                            font.pixelSize: Theme.typography.secondaryText
                            font.family: Theme.typography.mono
                        }
                        LogosCopyButton {
                            objectName: stepItem.p + ".copyTx"
                            visible: stepItem.s.tx.length > 0
                            value: stepItem.s.tx
                            feedbackText: qsTr("Transaction hash copied")
                            Accessible.name: qsTr("Copy the LEZ transaction hash")
                        }
                        LogosText {
                            objectName: stepItem.p + ".numbers"
                            text: [stepItem.s.block.length > 0 ? qsTr("block %1").arg(stepItem.s.block) : "",
                                   stepItem.s.depth_text, stepItem.s.fee_text]
                                  .filter(function (x) { return x.length > 0 }).join(" · ")
                            visible: text.length > 0
                            color: Theme.palette.textSecondary
                            font.pixelSize: Theme.typography.secondaryText
                        }
                    }
                }
            }
        }

        // Consumed: C's valueless "workflow completed" record (spec section 6).
        Rectangle {
            objectName: card.prefix + ".consumed"
            Layout.fillWidth: true
            visible: card.consumed !== null
            implicitHeight: consumedColumn.implicitHeight + 2 * Theme.spacing.medium
            radius: Theme.spacing.radiusLarge
            color: "transparent"
            border.width: Theme.size.borderWidth
            border.color: card.consumed && card.consumed.confirmed ? Theme.palette.success : Theme.palette.border

            ColumnLayout {
                id: consumedColumn
                anchors.left: parent.left
                anchors.right: parent.right
                anchors.top: parent.top
                anchors.margins: Theme.spacing.medium
                spacing: Theme.spacing.small

                LogosText {
                    objectName: card.prefix + ".consumed.title"
                    Layout.fillWidth: true
                    text: card.consumed ? card.consumed.title : ""
                    color: card.consumed && card.consumed.confirmed ? Theme.palette.success : Theme.palette.text
                    font.weight: Theme.typography.weightBold
                    wrapMode: Text.Wrap
                }
                LogosText {
                    objectName: card.prefix + ".consumed.text"
                    Layout.fillWidth: true
                    text: card.consumed ? card.consumed.text : ""
                    wrapMode: Text.Wrap
                }
                RowLayout {
                    Layout.fillWidth: true
                    spacing: Theme.spacing.small
                    LogosText {
                        objectName: card.prefix + ".consumed.actionReference"
                        Layout.fillWidth: true
                        text: qsTr("Action reference %1").arg(card.consumed ? card.consumed.action_reference_short : "")
                        color: Theme.palette.textSecondary
                        font.pixelSize: Theme.typography.secondaryText
                        wrapMode: Text.Wrap
                    }
                    LogosCopyButton {
                        objectName: card.prefix + ".consumed.copyActionReference"
                        visible: value.length > 0
                        value: card.consumed ? card.consumed.action_reference : ""
                        feedbackText: qsTr("Action reference copied")
                        Accessible.name: qsTr("Copy the action reference")
                    }
                }
                RowLayout {
                    Layout.fillWidth: true
                    spacing: Theme.spacing.small
                    LogosText {
                        objectName: card.prefix + ".consumed.beneficiary"
                        Layout.fillWidth: true
                        text: qsTr("Beneficiary: %1 (%2)").arg(card.consumed ? card.consumed.beneficiary : "")
                                                         .arg(card.consumed ? card.consumed.beneficiary_short : "")
                        color: Theme.palette.textSecondary
                        font.pixelSize: Theme.typography.secondaryText
                        wrapMode: Text.Wrap
                    }
                    LogosCopyButton {
                        objectName: card.prefix + ".consumed.copyBeneficiary"
                        visible: value.length > 0
                        value: card.consumed ? card.consumed.beneficiary_id : ""
                        feedbackText: qsTr("Account id copied")
                        Accessible.name: qsTr("Copy the admin account's id")
                    }
                }
                RowLayout {
                    Layout.fillWidth: true
                    spacing: Theme.spacing.small
                    LogosText {
                        objectName: card.prefix + ".consumed.statementHash"
                        Layout.fillWidth: true
                        text: qsTr("Statement hash %1").arg(card.consumed ? card.consumed.statement_hash_short : "")
                        color: Theme.palette.textSecondary
                        font.pixelSize: Theme.typography.secondaryText
                        wrapMode: Text.Wrap
                    }
                    LogosCopyButton {
                        objectName: card.prefix + ".consumed.copyStatementHash"
                        visible: value.length > 0
                        value: card.consumed ? card.consumed.statement_hash : ""
                        feedbackText: qsTr("Statement hash copied")
                        Accessible.name: qsTr("Copy the statement hash")
                    }
                }
                LogosText {
                    objectName: card.prefix + ".consumed.depth"
                    Layout.fillWidth: true
                    visible: text.length > 0
                    text: card.consumed ? card.consumed.depth_text : ""
                    color: Theme.palette.textSecondary
                    font.pixelSize: Theme.typography.secondaryText
                }
            }
        }

        Repeater {
            model: card.a.alerts.length

            delegate: LogosNotice {
                required property int index
                readonly property var alert: index < card.a.alerts.length ? card.a.alerts[index]
                                                                          : ({ level: "error", text: "" })
                objectName: card.prefix + ".alert." + index
                Layout.fillWidth: true
                severity: alert.level === "info" ? LogosNotice.Info
                        : alert.level === "warning" ? LogosNotice.Warning : LogosNotice.Error
                title: alert.level === "error" ? qsTr("Alert") : qsTr("Note")
                message: alert.text
                shown: true
                closable: false
            }
        }

        // SUSPECT_REORG or equivocation: the pilot's alert above names the
        // observer and its node; this says what it turned off.
        LogosNotice {
            objectName: card.prefix + ".marks"
            Layout.fillWidth: true
            severity: LogosNotice.Error
            title: card.a.marks.equivocation ? qsTr("Equivocation") : qsTr("SUSPECT_REORG")
            message: card.marks.length > 0 ? card.marks.join("; ") + "." : ""
            shown: card.hasMark
            closable: false
        }

        Flow {
            objectName: card.prefix + ".actions"
            Layout.fillWidth: true
            spacing: Theme.spacing.small
            visible: !card.confirmingClose && !card.confirmingPay

            LogosButton {
                objectName: card.prefix + ".pay"
                // Section 4's preconditions: never after Pay from another
                // wallet (hidden from the moment its panel opens, before
                // state says `external`), never while the payment is uncertain.
                visible: card.payShown && !card.paymentOpen
                text: card.payLocked ? qsTr("Paying…")
                    : card.dev ? qsTr("Pay from the dev payer") : qsTr("Pay from the funder")
                variant: LogosButton.Variant.Primary
                enabled: Alpha.canPay(card.a, card.st) && card.live && !card.payLocked
                onClicked: {
                    if (!enabled)
                        return
                    if (card.dev)
                        card.payRequested()
                    else
                        card.confirmingPay = true
                }
            }
            LogosButton {
                objectName: card.prefix + ".reveal"
                // Stagenet only: regtest addresses look like mainnet ones.
                visible: !card.dev && Alpha.canReveal(card.a, card.st) && !card.paymentOpen
                text: qsTr("Pay from another wallet")
                enabled: Alpha.canReveal(card.a, card.st) && card.live
                onClicked: card.revealRequested()
            }
            LogosButton {
                objectName: card.prefix + ".publish"
                visible: card.publishStep.reached && !card.publishStep.done
                text: card.publishStep.running || card.busyFor("publish") ? qsTr("Publishing on LEZ…") : qsTr("Publish on LEZ")
                variant: LogosButton.Variant.Primary
                enabled: Alpha.canPublish(card.a, card.st) && card.live && !card.busyFor("publish")
                onClicked: card.lezCommand("publish")
            }
            LogosButton {
                objectName: card.prefix + ".consume"
                visible: card.consumeStep.reached && !card.consumeStep.done
                text: card.consumeStep.running || card.busyFor("consume") ? qsTr("Consuming…") : qsTr("Consume")
                variant: LogosButton.Variant.Primary
                enabled: Alpha.canConsume(card.a, card.st) && card.live && !card.busyFor("consume")
                onClicked: card.lezCommand("consume")
            }
            LogosButton {
                objectName: card.prefix + ".readLez"
                visible: card.a.lez !== null && card.st.lez !== null
                text: card.busyFor("read") ? qsTr("Reading LEZ…") : qsTr("Read LEZ again")
                enabled: Alpha.canReadLez(card.st) && card.live && !card.busyFor("read")
                onClicked: card.lezCommand("read")
            }
            LogosButton {
                objectName: card.prefix + ".close"
                visible: card.a.stage !== "closed"
                text: qsTr("Close")
                enabled: Alpha.canClose(card.a, card.st) && card.live
                onClicked: card.confirmingClose = true
            }
        }

        // Stagenet: Pay spends the funder's coins, once (spec section 6).
        LogosNotice {
            objectName: card.prefix + ".payConfirmation"
            Layout.fillWidth: true
            shown: card.confirmingPay && !card.dev
            severity: LogosNotice.Warning
            title: qsTr("Pay %1 XMR from the funder?").arg(Alpha.shortXmr(card.a.amount_xmr))
            message: {
                var lines = [qsTr("The funder sends exactly %1 XMR to this agreement on stagenet, in one payment.")
                                 .arg(Alpha.shortXmr(card.a.amount_xmr)),
                             qsTr("Fee reserve: %1 XMR is held back for the network fee.").arg(card.xmrOf(card.feeReserveAtomic))]
                if (card.funderCovers)
                    lines.push(qsTr("The funder's unlocked balance afterwards: about %1 XMR (at least %2 XMR after the fee), from %3 XMR now.")
                                   .arg(card.xmrOf(card.funderAtomic - card.amountAtomic))
                                   .arg(card.xmrOf(card.funderAtomic - card.amountAtomic - card.feeReserveAtomic))
                                   .arg(card.xmrOf(card.funderAtomic)))
                else
                    lines.push(qsTr("The funder's unlocked balance does not cover the amount and the fee reserve."))
                lines.push(qsTr("A sent payment cannot be undone."))
                return lines.join(" ")
            }
            closable: false
            actions: [
                LogosButton {
                    objectName: card.prefix + ".payConfirm"
                    text: qsTr("Pay it")
                    variant: LogosButton.Variant.Primary
                    enabled: card.funderCovers && Alpha.canPay(card.a, card.st) && card.live && !card.payLocked
                    onClicked: {
                        if (!enabled)
                            return
                        card.confirmingPay = false
                        card.payRequested()
                    }
                },
                LogosButton {
                    objectName: card.prefix + ".payCancel"
                    text: qsTr("Don't pay")
                    onClicked: card.confirmingPay = false
                }
            ]
        }

        LogosNotice {
            objectName: card.prefix + ".closeConfirmation"
            Layout.fillWidth: true
            shown: card.confirmingClose
            severity: LogosNotice.Warning
            title: qsTr("Close this agreement?")
            message: qsTr("Every observer deletes its view key and wallet for it, and stops watching a payment. The agreement and its package stay on this computer. It changes nothing on LEZ. This cannot be undone.")
            closable: false
            actions: [
                LogosButton {
                    objectName: card.prefix + ".closeConfirm"
                    text: qsTr("Close it")
                    variant: LogosButton.Variant.Primary
                    enabled: card.live
                    onClicked: {
                        card.confirmingClose = false
                        card.closeRequested()
                    }
                },
                LogosButton {
                    objectName: card.prefix + ".closeCancel"
                    text: qsTr("Keep it")
                    onClicked: card.confirmingClose = false
                }
            ]
        }

        PaymentPanel {
            Layout.fillWidth: true
            visible: card.paymentOpen
            open: card.paymentOpen
            prefix: card.prefix
            payment: card.payment
            onHideRequested: card.revealClosed()
        }
    }
}
