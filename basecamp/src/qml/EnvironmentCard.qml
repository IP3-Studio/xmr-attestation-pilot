pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Layouts

import Logos.Theme
import Logos.Controls

import "alpha.js" as Alpha

// The stack this computer runs for the selected mode (spec section 6): the mode,
// Start and Stop, the chain and the five observers; in dev mode mining, in
// stagenet mode the funder wallet and a check of the observers' nodes. It
// asks through its signals; Main.qml sends the commands.
LogosFrame {
    id: card
    objectName: "xmrAlpha.environment"

    property var st: Alpha.emptyState()
    property bool live: false

    signal modeRequested(string mode)
    signal startRequested()
    signal stopRequested()
    signal autoMineRequested(bool on)
    signal mineRequested(int blocks)
    signal checkRequested()
    signal funderRequested()
    signal funderHidden()
    signal lezSetupRequested()
    signal resetDevRequested()
    signal lezStatusRequested()

    // Show funder address (stagenet): Main.qml holds the pilot's answer.
    property bool funderAsked: false
    property string funderAddress: ""
    // Alpha.qrRuns() of monero:<address> (no amount), or null.
    property var funderQr: null
    property string funderError: ""
    // The address this card put on the clipboard, if any (section 6: cleared
    // when the address closes, if the clipboard still holds it).
    property string copiedAddress: ""

    // Inline confirmation (section 6): Start dev over. 0.2.0: stagenet sets
    // up its own chain, so "Register on LEZ" and its confirmation are gone.
    property bool confirmingReset: false

    readonly property var lez: st.lez
    readonly property bool hasLez: lez !== null && lez !== undefined
    readonly property var setupSteps: Alpha.lezSetupSteps(st)
    readonly property bool setComplete: hasLez && lez.set.registered && lez.set.allowed && lez.set.in_consumer
    readonly property bool canRetrySetup: live && Alpha.canRetrySetup(st)
    readonly property bool canResetDev: live && Alpha.canResetDev(st)
    readonly property bool paused: hasLez && lez.consumer.paused
    // 0.2.1 (design 5.2 D17): a chain an earlier version of the app made.
    readonly property var olderChain: Alpha.olderChain(st)
    // The ids of the LEZ part, each shortened with a copy button.
    readonly property var lezIds: hasLez ? [
        { key: "zone", label: qsTr("Zone"), value: lez.zone_id },
        { key: "attest", label: qsTr("P, the attestation program"), value: lez.programs.attest },
        { key: "consumer", label: qsTr("C, the consumer program"), value: lez.programs.consumer },
        // 0.2.0 (RS H1, R3-D8): the mode's trusted image ids, compiled into
        // the pilot and shown once the program is deployed, to compare with
        // the release notes and LEZ-PROGRAMS 2.5.
        { key: "attestImage", label: qsTr("P's image id"), value: lez.programs.attest_image },
        { key: "consumerImage", label: qsTr("C's image id"), value: lez.programs.consumer_image },
        { key: "admin", label: qsTr("Admin account"), value: lez.accounts.admin },
        { key: "relayer", label: qsTr("Relayer account"), value: lez.accounts.relayer }
    ] : []
    // The agreement whose mark paused consumption, if this app paused it.
    readonly property var pauseCause: {
        for (var i = 0; i < st.agreements.length; ++i) {
            var a = st.agreements[i]
            if ((a.marks.suspect_reorg || a.marks.equivocation) && a.marks.pause !== "none")
                return a
        }
        return null
    }

    // The marked agreements whose pause failed: consumption is NOT paused
    // (review-app M7). Consume is held app-wide meanwhile (Alpha.canConsume).
    readonly property var pauseFailed: Alpha.pauseFailed(st)
    readonly property string pauseFailedCommands: {
        var lines = []
        for (var i = 0; i < pauseFailed.length; ++i) {
            var c = Alpha.pauseCommand(pauseFailed[i], st)
            if (c.length > 0)
                lines.push(c)
        }
        return lines.join("\n")
    }

    onFunderAddressChanged: if (funderAddress.length === 0) clearCopiedAddress()
    // A tab close destroys the card with the address possibly still on the
    // clipboard (spec section 6, "Copied addresses"; review-app L4).
    Component.onDestruction: clearCopiedAddress()
    onDevChanged: confirmingReset = false
    onCanResetDevChanged: if (!canResetDev) confirmingReset = false

    // Clears the clipboard only if it still holds the address copied here.
    function clearCopiedAddress() {
        // During destruction the helper may already be gone (QML leaves the
        // order undefined): then there is nothing to clear with.
        if (copiedAddress.length === 0 || !clipboard)
            return
        clipboard.text = ""
        clipboard.paste()
        if (clipboard.text === copiedAddress) {
            // TextEdit copies only a selection: a single space replaces it.
            clipboard.text = " "
            clipboard.selectAll()
            clipboard.copy()
        }
        clipboard.text = ""
        copiedAddress = ""
    }

    function stepWords(step) {
        switch (step) {
        case "init": return qsTr("start the sequencer and accounts")
        // R3-D7: step 2 is install-programs; the old name of 0.1.x data and
        // test runs gets the same label.
        case "install-programs":
        case "build-programs": return qsTr("install the prebuilt P and C, checked against the image ids built into the app")
        case "deploy": return qsTr("deploy P and C")
        case "register-set": return qsTr("register the observer set")
        case "allow-set": return qsTr("allow the set for the app")
        case "consumer-config": return qsTr("configure the consumer")
        case "consumer-unpause": return qsTr("open consumption")
        case "show": return qsTr("record the deployment")
        }
        return step
    }

    // Stagenet: the operator's commands after a pause (APP section 4's reorg
    // and equivocation rule, LEZ 8.3), in groups to choose between after
    // review. R3-D5: from the pilot's lez.admin, so each runs verbatim in a
    // terminal for the installed app (the install's absolute paths, shell-
    // quoted); none without lez.admin, and none in dev.
    readonly property var pauseGroups: card.paused && card.stagenet ? Alpha.operatorCommandGroups(card.st, card.pauseCause) : []

    // Unix seconds now, for the observer rows' "(as of …)" (design 3.6): a
    // clock that ticks while the card shows observers.
    property real now: Date.now() / 1000
    Timer {
        interval: 15000
        repeat: true
        running: card.visible && card.st.stack.observers.length > 0
        triggeredOnStart: true
        onTriggered: card.now = Date.now() / 1000
    }

    // Reads and writes the clipboard for clearCopiedAddress().
    TextEdit {
        id: clipboard
        visible: false
        width: 0
        height: 0
    }

    readonly property string phase: st.stack.phase
    readonly property bool running: live && phase === "running"
    readonly property bool dev: st.mode === "dev"
    readonly property bool stagenet: st.mode === "stagenet"
    // set_mode is accepted only while the stack is stopped (spec section 4).
    readonly property bool canSwitch: live && phase === "stopped"
    readonly property var funder: st.stack.funder
    readonly property int observersOk: {
        var n = 0
        for (var i = 0; i < st.stack.observers.length; ++i) {
            if (Alpha.healthTone(st.stack.observers[i].health) === "ok")
                ++n
        }
        return n
    }

    contentItem: ColumnLayout {
        spacing: Theme.spacing.medium

        RowLayout {
            Layout.fillWidth: true
            spacing: Theme.spacing.medium

            LogosText {
                Layout.fillWidth: true
                text: qsTr("Environment")
                font.pixelSize: Theme.typography.panelTitleText
                font.weight: Theme.typography.weightBold
                wrapMode: Text.Wrap
            }
            LogosBadge {
                objectName: "xmrAlpha.stackBadge"
                text: {
                    switch (card.phase) {
                    case "running": return qsTr("RUNNING")
                    case "starting": return qsTr("STARTING…")
                    case "stopping": return qsTr("STOPPING…")
                    case "stopped": return qsTr("STOPPED")
                    case "error": return qsTr("ERROR")
                    }
                    return qsTr("NOT KNOWN")
                }
                // Starting and stopping are on their way: amber, not red.
                color: card.phase === "running" ? Theme.palette.success
                     : card.phase === "error" ? Theme.palette.error
                     : card.phase === "starting" || card.phase === "stopping" ? Theme.palette.warning
                     : Theme.palette.textSecondary
                borderColor: color
            }
        }

        LogosText {
            objectName: "xmrAlpha.stackDetail"
            Layout.fillWidth: true
            visible: text.length > 0
            text: card.st.stack.detail
            color: card.phase === "error" ? Theme.palette.error : Theme.palette.textSecondary
            font.pixelSize: Theme.typography.secondaryText
            wrapMode: Text.Wrap
        }

        LogosText {
            text: qsTr("Mode")
            font.weight: Theme.typography.weightBold
        }
        Flow {
            Layout.fillWidth: true
            spacing: Theme.spacing.small

            LogosButton {
                objectName: "xmrAlpha.modeDev"
                text: qsTr("Dev · regtest")
                variant: card.dev ? LogosButton.Variant.Primary : LogosButton.Variant.Secondary
                enabled: card.canSwitch
                onClicked: if (!card.dev) card.modeRequested("dev")
            }
            LogosButton {
                objectName: "xmrAlpha.modeStagenet"
                text: qsTr("Stagenet")
                variant: card.stagenet ? LogosButton.Variant.Primary : LogosButton.Variant.Secondary
                enabled: card.canSwitch
                onClicked: if (!card.stagenet) card.modeRequested("stagenet")
            }
        }
        LogosText {
            objectName: "xmrAlpha.modeHint"
            Layout.fillWidth: true
            text: card.live && card.phase !== "stopped"
                  ? qsTr("Stop the stack to switch modes.")
                  : qsTr("Dev runs a private regtest chain on this computer. Stagenet uses public stagenet nodes, this install's own funder wallet and its own local LEZ chain; its first start sets that chain up, which takes about 4-5 minutes. Each mode keeps its own observers and agreements.")
            color: Theme.palette.textSecondary
            font.pixelSize: Theme.typography.secondaryText
            wrapMode: Text.Wrap
        }

        Flow {
            Layout.fillWidth: true
            spacing: Theme.spacing.small

            LogosButton {
                objectName: "xmrAlpha.start"
                text: qsTr("Start the stack")
                variant: LogosButton.Variant.Primary
                enabled: card.live && (card.phase === "stopped" || card.phase === "error")
                onClicked: card.startRequested()
            }
            LogosButton {
                objectName: "xmrAlpha.stop"
                text: qsTr("Stop")
                enabled: card.live && (card.phase === "running" || card.phase === "starting" || card.phase === "error")
                onClicked: card.stopRequested()
            }
        }

        LogosText {
            objectName: "xmrAlpha.chain"
            Layout.fillWidth: true
            text: card.st.stack.chain
                  ? qsTr("Chain: %1, height %2").arg(card.st.stack.chain.network)
                                               .arg(card.st.stack.chain.height.length > 0 ? card.st.stack.chain.height : "?")
                  : qsTr("Chain: not running")
            wrapMode: Text.Wrap
        }

        // Dev mode: the local chain makes blocks only when asked.
        ColumnLayout {
            Layout.fillWidth: true
            visible: card.dev
            spacing: Theme.spacing.small

            LogosSwitch {
                objectName: "xmrAlpha.autoMine"
                Layout.fillWidth: true
                text: qsTr("Auto-mine while a payment waits")
                checked: card.st.stack.auto_mine
                enabled: card.live
                // The switch shows the pilot's value; a refused change snaps back.
                onToggled: {
                    const wanted = checked
                    checked = Qt.binding(function () { return card.st.stack.auto_mine })
                    card.autoMineRequested(wanted)
                }
            }
            Flow {
                Layout.fillWidth: true
                spacing: Theme.spacing.small

                LogosButton {
                    objectName: "xmrAlpha.mine1"
                    text: qsTr("Mine 1 block")
                    enabled: card.running
                    onClicked: card.mineRequested(1)
                }
                LogosButton {
                    objectName: "xmrAlpha.mine10"
                    text: qsTr("Mine 10 blocks")
                    enabled: card.running
                    onClicked: card.mineRequested(10)
                }
            }
            LogosText {
                Layout.fillWidth: true
                text: qsTr("Blocks go to the dev payer. With auto-mine on, the pilot mines a block every 2 seconds while an agreement waits for its payment or its confirmations.")
                color: Theme.palette.textSecondary
                font.pixelSize: Theme.typography.secondaryText
                wrapMode: Text.Wrap
            }
        }

        // Stagenet mode only (design D2, RS L4): the funder card. The funder
        // pays agreements; it is this install's own stagenet wallet, so its
        // address and QR are shown for funding it. Never in dev.
        ColumnLayout {
            objectName: "xmrAlpha.funderCard"
            Layout.fillWidth: true
            visible: card.stagenet
            spacing: Theme.spacing.small

            LogosText {
                text: qsTr("Funder wallet")
                font.weight: Theme.typography.weightBold
            }
            LogosText {
                objectName: "xmrAlpha.funderNoValue"
                Layout.fillWidth: true
                text: Alpha.FUNDER_NO_VALUE
                color: Theme.palette.warning
                font.weight: Theme.typography.weightBold
                wrapMode: Text.Wrap
            }
            LogosText {
                objectName: "xmrAlpha.funderBalance"
                Layout.fillWidth: true
                text: card.funder
                      ? qsTr("Unlocked: %1 sXMR").arg(Alpha.shortXmr(card.funder.unlocked_xmr))
                        + (card.funder.ok_to_pay ? "" : qsTr(" · not enough to pay an agreement"))
                      : qsTr("Its balance shows while the stack runs.")
                color: card.funder && !card.funder.ok_to_pay ? Theme.palette.warning : Theme.palette.text
                wrapMode: Text.Wrap
            }
            // Show funder address (revealFunder): the address with a copy
            // button, only while shown; it never enters state.
            Flow {
                Layout.fillWidth: true
                spacing: Theme.spacing.small

                LogosButton {
                    objectName: "xmrAlpha.showFunder"
                    text: qsTr("Show funder address")
                    visible: !card.funderAsked
                    enabled: card.live
                    onClicked: card.funderRequested()
                }
                LogosButton {
                    objectName: "xmrAlpha.hideFunder"
                    text: qsTr("Hide the address")
                    visible: card.funderAsked
                    onClicked: card.funderHidden()
                }
            }
            LogosText {
                objectName: "xmrAlpha.funderWaiting"
                Layout.fillWidth: true
                visible: card.funderAsked && card.funderAddress.length === 0 && card.funderError.length === 0
                text: qsTr("Asking the pilot for the funder's address…")
                color: Theme.palette.textSecondary
                font.pixelSize: Theme.typography.secondaryText
                wrapMode: Text.Wrap
            }
            LogosText {
                objectName: "xmrAlpha.funderError"
                Layout.fillWidth: true
                visible: card.funderAsked && card.funderError.length > 0
                text: card.funderError
                color: Theme.palette.error
                font.pixelSize: Theme.typography.secondaryText
                wrapMode: Text.Wrap
            }
            RowLayout {
                Layout.fillWidth: true
                visible: card.funderAsked && card.funderAddress.length > 0
                spacing: Theme.spacing.small

                LogosSelectableText {
                    objectName: "xmrAlpha.funderAddress"
                    Layout.fillWidth: true
                    textFormat: TextEdit.PlainText
                    text: card.funderAddress
                    font.family: Theme.typography.mono
                    font.pixelSize: Theme.typography.secondaryText
                    wrapMode: TextEdit.WrapAnywhere
                }
                LogosCopyButton {
                    objectName: "xmrAlpha.copyFunderAddress"
                    Layout.alignment: Qt.AlignTop
                    value: card.funderAddress
                    feedbackText: qsTr("Address copied")
                    // The default name would read the whole address aloud.
                    Accessible.name: qsTr("Copy the funder's address")
                    onCopied: (value) => card.copiedAddress = value
                }
            }
            QrCode {
                objectName: "xmrAlpha.funderQr"
                Layout.alignment: Qt.AlignHCenter
                visible: card.stagenet && card.funderAsked && card.funderAddress.length > 0 && size > 0
                code: card.stagenet && card.funderAsked && card.funderAddress.length > 0 ? card.funderQr : null
                label: qsTr("QR code of the funder's stagenet address")
                maximumSide: Math.min(200, card.width)
            }
            LogosText {
                Layout.fillWidth: true
                text: qsTr("This install's own stagenet wallet, made at the first stagenet start. Fund it from a stagenet faucet or another stagenet wallet: it pays an agreement when its unlocked balance covers the amount and the fee.")
                color: Theme.palette.textSecondary
                font.pixelSize: Theme.typography.secondaryText
                wrapMode: Text.Wrap
            }
            LogosButton {
                objectName: "xmrAlpha.checkObservers"
                text: qsTr("Check observers")
                enabled: card.running
                onClicked: card.checkRequested()
            }
        }

        RowLayout {
            Layout.fillWidth: true
            spacing: Theme.spacing.medium

            LogosText {
                Layout.fillWidth: true
                text: qsTr("Observers")
                font.weight: Theme.typography.weightBold
            }
            LogosBadge {
                objectName: "xmrAlpha.observerCount"
                visible: card.st.stack.observers.length > 0
                text: qsTr("%1 OF %2 READY").arg(card.observersOk).arg(card.st.stack.observers.length)
                color: card.observersOk === card.st.stack.observers.length ? Theme.palette.success : Theme.palette.warning
                borderColor: color
            }
        }
        // 0.2.1 (design 1.7): how many observers run and which node
        // certificates the others wait for; and (stagenet, design 1.3 D2)
        // the nodes the coordinator and the funder use at this start.
        LogosText {
            objectName: "xmrAlpha.observerSummary"
            Layout.fillWidth: true
            visible: text.length > 0
            text: Alpha.observerSummary(card.st)
            font.pixelSize: Theme.typography.secondaryText
            wrapMode: Text.Wrap
        }
        LogosText {
            objectName: "xmrAlpha.nodesLine"
            Layout.fillWidth: true
            visible: text.length > 0
            text: Alpha.nodesLine(card.st)
            color: Theme.palette.textSecondary
            font.pixelSize: Theme.typography.secondaryText
            wrapMode: Text.Wrap
        }
        LogosText {
            objectName: "xmrAlpha.noObservers"
            Layout.fillWidth: true
            visible: card.st.stack.observers.length === 0
            text: qsTr("The five observers run while the stack runs.")
            color: Theme.palette.textSecondary
            font.pixelSize: Theme.typography.secondaryText
            wrapMode: Text.Wrap
        }
        // A count, not the list: the rows stay put while the state updates.
        Repeater {
            model: card.st.stack.observers.length

            delegate: ObserverRow {
                required property int index
                Layout.fillWidth: true
                number: index + 1
                observer: index < card.st.stack.observers.length ? card.st.stack.observers[index] : null
                showCrossCheck: card.stagenet
                now: card.now
            }
        }

        // ------------------------------------------------ the LEZ part
        Rectangle {
            Layout.fillWidth: true
            Layout.preferredHeight: Theme.size.borderWidth
            color: Theme.palette.border
        }
        RowLayout {
            Layout.fillWidth: true
            spacing: Theme.spacing.medium

            LogosText {
                Layout.fillWidth: true
                text: qsTr("LEZ")
                font.weight: Theme.typography.weightBold
            }
            LogosButton {
                objectName: "xmrAlpha.lez.read"
                text: qsTr("Read LEZ again")
                enabled: card.running && Alpha.canReadLez(card.st)
                onClicked: card.lezStatusRequested()
            }
        }
        LogosText {
            objectName: "xmrAlpha.lez.none"
            Layout.fillWidth: true
            visible: !card.hasLez
            text: qsTr("LEZ shows here once the pilot reports it.")
            color: Theme.palette.textSecondary
            font.pixelSize: Theme.typography.secondaryText
            wrapMode: Text.Wrap
        }
        LogosText {
            objectName: "xmrAlpha.lez.sequencer"
            Layout.fillWidth: true
            visible: card.hasLez
            // 0.2.1 (design 5.3 D18): the sequencer's reason in words;
            // "failed its identity check" only for the identity reasons.
            readonly property var line: Alpha.sequencerLine(card.hasLez ? card.lez : null)
            text: line.text
            color: line.tone === "ok" ? Theme.palette.text
                 : line.tone === "bad" ? Theme.palette.error
                 : line.tone === "warn" ? Theme.palette.warning : Theme.palette.textSecondary
            wrapMode: Text.Wrap
        }
        LogosText {
            objectName: "xmrAlpha.lez.deployment"
            Layout.fillWidth: true
            visible: card.hasLez
            text: !card.hasLez ? ""
                : card.lez.deployment === "dev" ? qsTr("Deployment: dev, the app's own on this computer")
                : card.lez.deployment === "stagenet" ? qsTr("Deployment: stagenet, the app's own local chain on this computer")
                : qsTr("Deployment: not known yet")
            color: Theme.palette.textSecondary
            font.pixelSize: Theme.typography.secondaryText
            wrapMode: Text.Wrap
        }
        Repeater {
            model: card.lezIds.length

            delegate: RowLayout {
                id: idRow
                required property int index
                readonly property var entry: index < card.lezIds.length ? card.lezIds[index] : ({ key: "", label: "", value: "" })
                objectName: "xmrAlpha.lez." + entry.key
                Layout.fillWidth: true
                visible: entry.value.length > 0
                spacing: Theme.spacing.small

                LogosText {
                    Layout.fillWidth: true
                    text: idRow.entry.label + ": " + Alpha.shortId(idRow.entry.value)
                    font.pixelSize: Theme.typography.secondaryText
                    wrapMode: Text.Wrap
                }
                LogosCopyButton {
                    objectName: "xmrAlpha.lez." + idRow.entry.key + ".copy"
                    value: idRow.entry.value
                    Accessible.name: qsTr("Copy: %1").arg(idRow.entry.label)
                }
            }
        }
        LogosText {
            objectName: "xmrAlpha.lez.relayerBalance"
            Layout.fillWidth: true
            visible: card.hasLez && card.lez.accounts.relayer_balance.length > 0
            text: card.hasLez ? qsTr("Relayer balance: %1").arg(card.lez.accounts.relayer_balance) : ""
            font.pixelSize: Theme.typography.secondaryText
            wrapMode: Text.Wrap
        }

        // The setup steps of section 4: dev, and 0.2.0 stagenet (its own
        // chain, about 4-5 minutes on 15 s blocks).
        ColumnLayout {
            objectName: "xmrAlpha.lez.setup"
            Layout.fillWidth: true
            visible: (card.dev || card.stagenet) && card.hasLez
            spacing: Theme.spacing.tiny

            LogosText {
                Layout.fillWidth: true
                text: (card.stagenet ? qsTr("Stagenet LEZ setup: %1") : qsTr("Dev LEZ setup: %1"))
                      .arg(card.hasLez && card.lez.setup.phase === "done" ? qsTr("done")
                         : card.hasLez && card.lez.setup.phase === "running" ? qsTr("running")
                         : card.hasLez && card.lez.setup.phase === "failed" ? qsTr("failed")
                         : card.hasLez && card.lez.setup.phase === "older_version" ? qsTr("not run (a chain from an earlier version)")
                         : qsTr("runs at the first start"))
                font.weight: Theme.typography.weightBold
                wrapMode: Text.Wrap
            }
            LogosText {
                objectName: "xmrAlpha.lez.setupTime"
                Layout.fillWidth: true
                visible: text.length > 0
                text: Alpha.stagenetSetupLine(card.st)
                color: Theme.palette.textSecondary
                font.pixelSize: Theme.typography.secondaryText
                wrapMode: Text.Wrap
            }
            // 0.2.1 (design 5.2 D17): a chain an earlier version made. The
            // pilot sets nothing up and starts no sequencer on it; the Monero
            // side runs. Dev offers Start dev over beside the message (the
            // same confirmation as below); stagenet chains are never deleted.
            LogosNotice {
                objectName: "xmrAlpha.lez.olderChain"
                Layout.fillWidth: true
                visible: card.olderChain.visible
                severity: LogosNotice.Warning
                title: card.stagenet ? qsTr("A stagenet chain from an earlier version")
                                     : qsTr("A Dev chain from an earlier version")
                message: card.olderChain.text
                shown: true
                closable: false
            }
            Flow {
                Layout.fillWidth: true
                visible: card.olderChain.visible && card.olderChain.offerReset && card.dev
                spacing: Theme.spacing.small

                LogosButton {
                    objectName: "xmrAlpha.lez.olderChain.resetDev"
                    text: qsTr("Start dev over")
                    variant: LogosButton.Variant.Primary
                    visible: !card.confirmingReset
                    enabled: card.canResetDev
                    onClicked: card.confirmingReset = true
                }
            }
            Repeater {
                model: card.olderChain.visible ? 0 : card.setupSteps.length

                delegate: RowLayout {
                    id: stepRow
                    required property int index
                    readonly property var s: index < card.setupSteps.length ? card.setupSteps[index]
                                                                           : ({ step: "", status: "pending", code_name: "" })
                    objectName: "xmrAlpha.lez.step." + s.step
                    Layout.fillWidth: true
                    spacing: Theme.spacing.small

                    LogosBadge {
                        objectName: "xmrAlpha.lez.step." + stepRow.s.step + ".status"
                        text: stepRow.s.status === "done" ? qsTr("DONE")
                            : stepRow.s.status === "busy" ? qsTr("RUNNING")
                            : stepRow.s.status === "failed" ? qsTr("FAILED") : qsTr("TO DO")
                        color: stepRow.s.status === "done" ? Theme.palette.success
                             : stepRow.s.status === "busy" ? Theme.palette.info
                             : stepRow.s.status === "failed" ? Theme.palette.error : Theme.palette.textSecondary
                        borderColor: color
                    }
                    LogosText {
                        Layout.fillWidth: true
                        text: (stepRow.index + 1) + ". " + stepRow.s.step + ": " + card.stepWords(stepRow.s.step)
                              + (stepRow.s.code_name.length > 0 ? " · " + stepRow.s.code_name : "")
                        color: stepRow.s.status === "failed" ? Theme.palette.error
                             : stepRow.s.status === "pending" ? Theme.palette.textSecondary : Theme.palette.text
                        font.pixelSize: Theme.typography.secondaryText
                        wrapMode: Text.Wrap
                    }
                }
            }
            LogosText {
                objectName: "xmrAlpha.lez.setupDetail"
                Layout.fillWidth: true
                visible: text.length > 0
                text: card.hasLez && card.lez.setup.phase === "failed" ? card.lez.setup.detail : ""
                color: Theme.palette.error
                font.pixelSize: Theme.typography.secondaryText
                wrapMode: Text.Wrap
            }
            Flow {
                Layout.fillWidth: true
                spacing: Theme.spacing.small

                LogosButton {
                    objectName: "xmrAlpha.lez.retrySetup"
                    text: qsTr("Try again")
                    visible: card.hasLez && card.lez.setup.phase === "failed"
                    enabled: card.canRetrySetup
                    onClicked: card.lezSetupRequested()
                }
                // Dev only: stagenet has no reset in 0.2.0 (Q5).
                LogosButton {
                    objectName: "xmrAlpha.lez.resetDev"
                    text: qsTr("Start dev over")
                    // The older-chain card above offers it instead (design 5.2).
                    visible: card.dev && !card.confirmingReset && !card.olderChain.offerReset
                    enabled: card.canResetDev
                    onClicked: card.confirmingReset = true
                }
            }
            LogosText {
                Layout.fillWidth: true
                visible: card.dev && !card.canResetDev && !card.confirmingReset
                text: qsTr("Start dev over works while the stack is stopped.")
                color: Theme.palette.textSecondary
                font.pixelSize: Theme.typography.secondaryText
                wrapMode: Text.Wrap
            }
            LogosNotice {
                objectName: "xmrAlpha.lez.resetConfirmation"
                Layout.fillWidth: true
                visible: card.dev && card.confirmingReset
                severity: LogosNotice.Warning
                title: qsTr("Start dev over?")
                message: qsTr("This deletes the app's whole dev folder: the regtest chain, the dev payer's wallet, the five dev observers with their keys and wallets, the coordinator with every dev agreement and package, and the dev LEZ deployment with its sequencer, accounts, programs and set ledger. The next start sets dev up again with new keys. Stagenet is not touched. This cannot be undone.")
                shown: true
                closable: false
                actions: [
                    LogosButton {
                        objectName: "xmrAlpha.lez.resetConfirm"
                        text: qsTr("Delete dev and start over")
                        variant: LogosButton.Variant.Primary
                        enabled: card.canResetDev
                        onClicked: {
                            card.confirmingReset = false
                            card.resetDevRequested()
                        }
                    },
                    LogosButton {
                        objectName: "xmrAlpha.lez.resetCancel"
                        text: qsTr("Keep dev")
                        onClicked: card.confirmingReset = false
                    }
                ]
            }
        }

        // Stagenet: this mode's set on the install's own stagenet chain (its
        // setup above registers it; no "Register on LEZ" in 0.2.0).
        ColumnLayout {
            objectName: "xmrAlpha.lez.set"
            Layout.fillWidth: true
            visible: card.stagenet && card.hasLez
            spacing: Theme.spacing.tiny

            LogosText {
                objectName: "xmrAlpha.lez.setStatus"
                Layout.fillWidth: true
                text: !card.hasLez ? ""
                    : qsTr("Observer set %1: %2 · %3 · %4")
                        .arg(card.lez.set.observer_set_id.length > 0 ? Alpha.shortId(card.lez.set.observer_set_id) : qsTr("(not known yet)"))
                        .arg(card.lez.set.registered ? qsTr("registered") : qsTr("not registered"))
                        .arg(card.lez.set.allowed ? qsTr("allowed for the app") : qsTr("not allowed for the app"))
                        .arg(card.lez.set.in_consumer ? qsTr("in the consumer") : qsTr("not in the consumer"))
                color: card.setComplete ? Theme.palette.success : Theme.palette.warning
                font.pixelSize: Theme.typography.secondaryText
                wrapMode: Text.Wrap
            }
            LogosText {
                objectName: "xmrAlpha.lez.setFailed"
                Layout.fillWidth: true
                visible: card.hasLez && card.lez.setup.phase === "failed"
                text: card.hasLez && card.lez.setup.phase === "failed"
                      ? qsTr("Setup stopped at %1: %2").arg(card.lez.setup.step.length > 0 ? card.lez.setup.step : "?")
                          .arg(card.lez.setup.code_name === "SetRegisteredElsewhere"
                               ? qsTr("this set is registered on another zone (SetRegisteredElsewhere); only new stagenet observers get past it")
                               : card.lez.setup.code_name === "AllowListFull"
                               ? qsTr("the app already has four sets (AllowListFull)")
                               : (card.lez.setup.code_name.length > 0 ? card.lez.setup.code_name : card.lez.setup.detail))
                      : ""
                color: Theme.palette.error
                font.pixelSize: Theme.typography.secondaryText
                wrapMode: Text.Wrap
            }
        }

        // A mark is open and its pause failed: consumption is NOT paused. The
        // exact command, as text to copy (stagenet); dev says how to reset.
        LogosNotice {
            objectName: "xmrAlpha.lez.pauseFailed"
            Layout.fillWidth: true
            visible: card.pauseFailed.length > 0
            severity: LogosNotice.Error
            title: qsTr("A mark is open and consumption is NOT paused")
            message: card.dev
                     ? qsTr("The app's pause of consumption failed. Consume is held for every agreement. Stop, then Start dev over, to reset dev.")
                     : qsTr("The app's pause of consumption failed, and the app does not send it again. Consume is held for every agreement.")
                       + (card.pauseFailedCommands.length > 0 ? " " + qsTr("Run this in a terminal:") : "")
            shown: true
            closable: false
        }
        RowLayout {
            Layout.fillWidth: true
            visible: card.pauseFailed.length > 0 && card.stagenet && card.pauseFailedCommands.length > 0
            spacing: Theme.spacing.small

            LogosSelectableText {
                objectName: "xmrAlpha.lez.pauseFailedCommands"
                Layout.fillWidth: true
                textFormat: TextEdit.PlainText
                text: card.stagenet ? card.pauseFailedCommands : ""
                font.family: Theme.typography.mono
                font.pixelSize: Theme.typography.secondaryText
                wrapMode: TextEdit.WrapAnywhere
            }
            LogosCopyButton {
                objectName: "xmrAlpha.lez.copyPauseFailedCommands"
                Layout.alignment: Qt.AlignTop
                value: card.stagenet ? card.pauseFailedCommands : ""
                feedbackText: qsTr("Command copied")
                Accessible.name: qsTr("Copy the command")
            }
        }

        // Consumption paused: a red notice with the reason.
        LogosNotice {
            objectName: "xmrAlpha.lez.paused"
            Layout.fillWidth: true
            visible: card.paused
            severity: LogosNotice.Error
            title: qsTr("Consumption is paused on LEZ")
            message: {
                var a = card.pauseCause
                var why = a === null
                        ? qsTr("Paused on LEZ, not by a mark in this app: an operator paused it.")
                        : a.marks.equivocation
                        ? qsTr("Reason: an observer equivocated on agreement %1.").arg(Alpha.shortId(a.agreement_id))
                        : qsTr("Reason: SUSPECT_REORG on agreement %1.").arg(Alpha.shortId(a.agreement_id))
                if (card.dev)
                    return why + " " + qsTr("The app never unpauses. Start dev over clears it.")
                return why + " " + qsTr("The app never unpauses.")
                     + (card.pauseGroups.length > 0 ? " " + qsTr("After review, run one of these in a terminal:") : "")
            }
            shown: true
            closable: false
        }
        // One group per choice, each with its own copy button: a group's
        // text is only commands, one per line, so it can be pasted as it is.
        ColumnLayout {
            objectName: "xmrAlpha.lez.pauseCommands"
            Layout.fillWidth: true
            visible: card.pauseGroups.length > 0
            spacing: Theme.spacing.small

            Repeater {
                model: card.pauseGroups.length

                delegate: ColumnLayout {
                    id: groupItem
                    required property int index
                    readonly property var group: index < card.pauseGroups.length ? card.pauseGroups[index]
                                                                               : ({ key: "", title: "", commands: [] })
                    objectName: "xmrAlpha.lez.pauseCommands." + group.key
                    Layout.fillWidth: true
                    spacing: Theme.spacing.tiny

                    LogosText {
                        objectName: "xmrAlpha.lez.pauseCommands." + groupItem.group.key + ".title"
                        Layout.fillWidth: true
                        text: groupItem.group.title
                        font.pixelSize: Theme.typography.secondaryText
                        font.weight: Theme.typography.weightBold
                        wrapMode: Text.Wrap
                    }
                    RowLayout {
                        Layout.fillWidth: true
                        spacing: Theme.spacing.small

                        LogosSelectableText {
                            objectName: "xmrAlpha.lez.pauseCommands." + groupItem.group.key + ".text"
                            Layout.fillWidth: true
                            textFormat: TextEdit.PlainText
                            text: groupItem.group.commands.join("\n")
                            font.family: Theme.typography.mono
                            font.pixelSize: Theme.typography.secondaryText
                            wrapMode: TextEdit.WrapAnywhere
                        }
                        LogosCopyButton {
                            objectName: "xmrAlpha.lez.pauseCommands." + groupItem.group.key + ".copy"
                            Layout.alignment: Qt.AlignTop
                            value: groupItem.group.commands.join("\n")
                            feedbackText: qsTr("Commands copied")
                            Accessible.name: qsTr("Copy: %1").arg(groupItem.group.title)
                        }
                    }
                }
            }
        }
    }
}
