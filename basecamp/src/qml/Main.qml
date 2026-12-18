pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Layouts

import Logos.Theme
import Logos.Controls
import Logos.Layouts

import "alpha.js" as Alpha

// The app's one page (spec/APP-v1-alpha.md section 6), built from the mock's
// layout and the design system Basecamp 0.4.0 ships. Everything shown comes
// from the backend: its three properties (the pilot's state, whether the pilot
// runs, why not) and its two signals (notices, and the payment details of the
// one panel that asked for them). The view keeps no Monero logic.
Rectangle {
    id: root
    objectName: "xmrAlpha.root"

    readonly property string moduleName: "xmr_attestation_alpha"
    readonly property var backend: logos.module(moduleName)
    property bool ready: false

    readonly property string stateJson: backend ? backend.stateJson : ""
    readonly property bool pilotRunning: backend ? backend.pilotRunning === true : false
    readonly property string pilotError: backend ? backend.pilotError : ""
    readonly property var st: Alpha.parseState(stateJson)
    // Commands go out only when the backend's replica is up and the pilot runs.
    readonly property bool live: ready && pilotRunning
    readonly property string widthClass: Theme.windowClass(width)

    // The payment panel: which agreement it is open for, and the pilot's
    // answer (null while asked). Held only while the panel is open.
    property string paymentFor: ""
    property var payment: null
    // Agreement id -> { stage, at } when Pay was pressed: Pay stays off until the
    // stage moves or 20 s pass, so one press pays once.
    property var payPressed: ({})
    // The last notices, newest first, for after the toast has gone.
    property var notices: []

    // Show funder address (stagenet): asked for, and the pilot's answer. The
    // address, its link and QR are held only while shown, never stored (spec
    // sections 5 and 6; the funder card, design D2 and RS L4).
    property bool funderAsked: false
    property string funderAddress: ""
    property var funderQr: null
    property string funderError: ""

    // R3-D3, 0.2.1 (design 1.7): the certificate questions (state's
    // node_pins, from the backend), every one of the mode, one card per node.
    // Trusting a new certificate takes a second, explicit confirmation; then
    // the view sends acceptNodePin for exactly the certificate shown. Nothing
    // is ever accepted automatically.
    readonly property var nodePins: Alpha.nodePinQuestions(root.st)
    // The confirmation key is per node: { node: "node:fingerprint" } of the
    // confirmations open and of the answers sent. A mark goes when its node's
    // question goes or shows another certificate.
    property var nodePinConfirming: ({})
    property var nodePinSent: ({})
    onNodePinsChanged: {
        root.nodePinConfirming = Alpha.keepNodePinMarks(root.nodePinConfirming, root.nodePins)
        root.nodePinSent = Alpha.keepNodePinMarks(root.nodePinSent, root.nodePins)
    }

    function nodePinMark(marks, node, key) {
        var m = Object.assign({}, marks)
        if (key.length > 0)
            m[node] = key
        else
            delete m[node]
        return m
    }

    function confirmNodePin(pin, open) {
        root.nodePinConfirming = root.nodePinMark(root.nodePinConfirming, pin.node, open ? Alpha.nodePinKey(pin) : "")
    }

    // Answers only the question whose confirmation is open, and only while it
    // still shows the certificate confirmed.
    function trustNodePin(node) {
        var pins = root.nodePins.filter(function (q) { return q.node === node })
        if (pins.length !== 1 || !root.live)
            return
        var pin = pins[0]
        var key = Alpha.nodePinKey(pin)
        if (root.nodePinConfirming[node] !== key)
            return
        root.nodePinConfirming = root.nodePinMark(root.nodePinConfirming, node, "")
        root.nodePinSent = root.nodePinMark(root.nodePinSent, node, key)
        command(function (b) { b.acceptNodePin(pin.node, pin.got) })
    }

    // Spec section 7: the approved app disclaimer, word for word. It heads the
    // limits notice and metadata.json's description.
    readonly property string disclaimer: qsTr("Not an official Logos app. Demo and research only, test coins only, no guarantees: use at your own risk.")

    // Spec section 7, LEZ part: LEZ-PROGRAMS 10.1, word for word, but for
    // "this computer" in place of "this Mac" (R3-D4: the app ships for Linux too).
    readonly property var lezLimits: [
        qsTr("LEZ here is one standalone sequencer on this computer. It runs the programs for real, but nobody else re-executes or proves them, and its operator could rewrite its database or, with the sequencer's own key, change the clock its height checks read. 'Accepted by LEZ' means accepted by this sequencer."),
        qsTr("LEZ checks that three registered observers signed this statement. It does not check Monero. Three colluding observers could attest a false payment."),
        qsTr("The approval count LEZ records is what the first publisher submitted, never less than the set's threshold; anyone can publish."),
        qsTr("One admin wallet on this computer registers observer sets, allows them, pauses publication and consumption, creates agreements and can block one agreement for good. The admin of each program is the program's own header account, whose key is in that wallet: replacing it means a new deployment."),
        qsTr("The statement's fields (agreement, amount, transaction id, deposit block) are public on LEZ."),
        qsTr("LEZ enforces that the consumer agreement existed before publication. That it existed before the payment address was handed out is enforced by these tools, which release the address only after the agreement reads back from LEZ, not by LEZ."),
        qsTr("The consumer's action is a valueless 'workflow completed' record. No token is minted and nothing can be redeemed."),
        qsTr("A reorg warning pauses consumption. After review the operator either resumes it or blocks that one agreement for good; nothing on LEZ is reversed."),
        qsTr("Nothing on this computer is private or proven.")
    ]

    color: Theme.palette.background

    // alpha.js tones (ok, busy, warn, bad, neutral) in the theme's colours.
    function toneColor(tone) {
        switch (tone) {
        case "ok": return Theme.palette.success
        case "bad": return Theme.palette.error
        case "warn": return Theme.palette.warning
        case "busy": return Theme.palette.info
        }
        return Theme.palette.textSecondary
    }

    function showFunder() {
        root.funderAsked = true
        root.funderAddress = ""
        root.funderQr = null
        root.funderError = ""
        command(function (b) { b.revealFunder() })
    }

    function hideFunder() {
        root.funderAsked = false
        root.funderAddress = ""
        root.funderQr = null
        root.funderError = ""
    }

    // The funder_details reply, through Alpha.parseFunder: only a standard
    // stagenet address, and only in stagenet mode (RS L4); anything else is an
    // error, never shown raw.
    function takeFunder(json) {
        var f = Alpha.parseFunder(json, root.st.mode)
        if (f.ok) {
            root.funderAddress = f.address
            root.funderQr = f.qr
        } else {
            root.funderError = f.error
        }
    }

    function command(fn) {
        if (root.live && root.backend)
            fn(root.backend)
    }

    function openPayment(agreementId) {
        root.paymentFor = agreementId
        root.payment = null
        command(function (b) { b.revealPayment(agreementId) })
    }

    function closePayment() {
        root.paymentFor = ""
        root.payment = null
    }

    function pay(agreement) {
        var pressed = Object.assign({}, root.payPressed)
        pressed[agreement.agreement_id] = { stage: agreement.stage, at: Date.now() }
        root.payPressed = pressed
        command(function (b) { b.pay(agreement.agreement_id) })
    }

    function payLocked(agreement) {
        var p = root.payPressed[agreement.agreement_id]
        return p !== undefined && p.stage === agreement.stage
    }

    function addNotice(level, text) {
        var list = [{ level: level, text: text, at: new Date().toLocaleTimeString(Qt.locale(), "HH:mm:ss") }]
        root.notices = list.concat(root.notices).slice(0, 6)
        toast.severity = level === "error" ? LogosNotice.Error
                       : level === "warning" ? LogosNotice.Warning : LogosNotice.Info
        toast.show(level === "error" ? qsTr("Not done") : level === "warning" ? qsTr("Warning") : qsTr("Update"), text)
    }

    // Agreement id -> agreement, for the cards.
    readonly property var byId: {
        var m = {}
        for (var i = 0; i < root.st.agreements.length; ++i)
            m[root.st.agreements[i].agreement_id] = root.st.agreements[i]
        return m
    }

    // The cards' model holds only ids, kept in the state's order by inserts,
    // moves and removes: a state update (up to four a second) then changes a
    // card's properties instead of rebuilding it, so a half-done Close or an
    // open payment panel survives it.
    ListModel { id: agreementModel }

    function syncAgreements() {
        var ids = root.st.agreements.map(function (a) { return a.agreement_id })
        for (var i = agreementModel.count - 1; i >= 0; --i) {
            if (ids.indexOf(agreementModel.get(i).agreementId) < 0)
                agreementModel.remove(i)
        }
        for (var j = 0; j < ids.length; ++j) {
            var at = -1
            for (var k = j; k < agreementModel.count; ++k) {
                if (agreementModel.get(k).agreementId === ids[j]) {
                    at = k
                    break
                }
            }
            if (at < 0)
                agreementModel.insert(j, { agreementId: ids[j] })
            else if (at !== j)
                agreementModel.move(at, j, 1)
        }
    }

    // A panel stays open only while the payment is still welcome: once the
    // pilot has seen a payment, or the mode changed, the address goes.
    function checkPayment() {
        if (root.paymentFor.length === 0)
            return
        var a = root.byId[root.paymentFor]
        if (a === undefined || !Alpha.canReveal(a, root.st))
            closePayment()
    }

    onStChanged: {
        syncAgreements()
        checkPayment()
        // The funder's address is for stagenet only: it goes with the mode.
        if (root.funderAsked && root.st.known && root.st.mode !== "stagenet")
            hideFunder()
    }
    onLiveChanged: if (!root.live) {
        hideFunder()
        root.nodePinConfirming = ({})
        root.nodePinSent = ({})
    }

    Connections {
        target: logos
        function onViewModuleReadyChanged(moduleName, isReady) {
            if (moduleName === root.moduleName)
                root.ready = isReady && root.backend !== null
        }
    }
    Component.onCompleted: root.ready = root.backend !== null && logos.isViewModuleReady(root.moduleName)

    Connections {
        target: root.backend
        ignoreUnknownSignals: true
        function onNotice(level, text) { root.addNotice(level, text) }
        function onPaymentDetails(agreementId, json) {
            // revealFunder answers with the id "funder" (spec section 5); a
            // hidden address does not come back.
            if (agreementId === "funder") {
                if (root.funderAsked)
                    root.takeFunder(json)
                return
            }
            // A panel closed in the meantime does not get it back.
            if (agreementId === root.paymentFor)
                root.payment = Alpha.parsePayment(json)
        }
    }

    Timer {
        // Expires Pay presses the pilot never acted on (it said why in a notice).
        interval: 1000
        repeat: true
        running: Object.keys(root.payPressed).length > 0
        onTriggered: {
            var now = Date.now()
            var kept = {}
            for (var id in root.payPressed) {
                if (now - root.payPressed[id].at < 20000)
                    kept[id] = root.payPressed[id]
            }
            root.payPressed = kept
        }
    }

    LogosScrollView {
        id: scroll
        anchors.fill: parent

        ColumnLayout {
            // Theme.pageMargin is the page's side margin for its width class.
            x: Theme.pageMargin(root.width)
            width: scroll.availableWidth - 2 * Theme.pageMargin(root.width)
            spacing: Theme.spacing.large

            Item { Layout.preferredHeight: Theme.pageMargin(root.width) - Theme.spacing.large }

            LogosPageHeader {
                objectName: "xmrAlpha.header"
                Layout.fillWidth: true
                title: qsTr("XMR Attestation (Alpha)")
                shortTitle: qsTr("XMR Attestation")
                subtitle: qsTr("Run the Monero side of an agreement on this computer and watch five observers check it: a 3-of-5 attestation package, pre-checked here.")
            }

            // A Flow, so the badges wrap on phone-wide pages (spec section 6:
            // mode, alpha, LEZ, fake pilot, LEZ state, consumption paused).
            Flow {
                objectName: "xmrAlpha.badges"
                Layout.fillWidth: true
                spacing: Theme.spacing.small

                LogosBadge {
                    objectName: "xmrAlpha.modeBadge"
                    text: Alpha.modeBadge(root.st).text
                    color: root.st.mode === "dev" ? Theme.palette.warning
                         : root.st.mode === "stagenet" ? Theme.palette.info : Theme.palette.textSecondary
                    borderColor: color
                }
                LogosBadge {
                    objectName: "xmrAlpha.alphaBadge"
                    text: Alpha.ALPHA_BADGE
                    color: Theme.palette.textSecondary
                    borderColor: Theme.palette.border
                }
                LogosBadge {
                    objectName: "xmrAlpha.lezBadge"
                    text: Alpha.LEZ_BADGE
                    color: Theme.palette.textSecondary
                    borderColor: Theme.palette.border
                }
                LogosBadge {
                    objectName: "xmrAlpha.fakeBadge"
                    readonly property var badge: Alpha.fakeBadge(root.st)
                    visible: badge.visible
                    text: badge.text
                    color: root.toneColor(badge.tone)
                    borderColor: color
                }
                // 0.2.0: a developer override (XMR_*) chose the programs, so
                // this is not the package's own build (D5, RS M5).
                LogosBadge {
                    objectName: "xmrAlpha.overrideBadge"
                    readonly property var badge: Alpha.overrideBadge(root.st)
                    visible: badge.visible
                    text: badge.text
                    color: root.toneColor(badge.tone)
                    borderColor: color
                    Accessible.name: root.st.overrides.length > 0
                                     ? qsTr("Developer override: %1").arg(root.st.overrides.join(", "))
                                     : qsTr("Developer override")
                }
                LogosBadge {
                    objectName: "xmrAlpha.lezStateBadge"
                    readonly property var badge: Alpha.lezStateBadge(root.st)
                    // Before the pilot's first state there is nothing to say.
                    visible: root.st.known
                    text: badge.text
                    color: root.toneColor(badge.tone)
                    borderColor: color
                }
                LogosBadge {
                    objectName: "xmrAlpha.lezPausedBadge"
                    readonly property var badge: Alpha.lezPausedBadge(root.st)
                    visible: badge.visible
                    text: badge.text
                    color: root.toneColor(badge.tone)
                    borderColor: color
                }
                // lez.app_paused: the admin paused publication for the app, so
                // Publish is held (review-app L6).
                LogosBadge {
                    objectName: "xmrAlpha.appPausedBadge"
                    readonly property var badge: Alpha.appPausedBadge(root.st)
                    visible: badge.visible
                    text: badge.text
                    color: root.toneColor(badge.tone)
                    borderColor: color
                }
            }

            // Spec section 7, on every screen, and it cannot be dismissed.
            LogosNotice {
                objectName: "xmrAlpha.limits"
                Layout.fillWidth: true
                severity: LogosNotice.Warning
                title: qsTr("Alpha limits")
                // The approved app disclaimer first, word for word (PUBLISH-RULES), on its own line.
                message: root.disclaimer + "\n" + qsTr("All five observers and the coordinator run on this computer as one user: this shows the 3-of-5 mechanics, not independent observation. Secrets are files with owner-only permissions, not encrypted; that includes the LEZ admin, relayer and sequencer keys. On stagenet, observers trust their nodes' operators, and two cooperating operators cover three observers. In dev mode one local chain serves all observers, and the dev LEZ deployment is the app's own. Ten stagenet confirmations are not reorg-safe. Not a trustless bridge; test coins only. Reorg checks run only while the app runs.")
                         + "\n" + qsTr("The local LEZ chains and the regtest chain grow on disk while the app runs. Start dev over deletes dev; stagenet has no reset in this version. Stagenet connects out to the five public stagenet nodes and to nothing else; dev uses no network. Uninstalling leaves the app's data folder, with every key and any stagenet coins, in place.")
                shown: true
                closable: false
            }

            // Section 7's LEZ limits, word for word from LEZ-PROGRAMS 10.1.
            LogosNotice {
                objectName: "xmrAlpha.lezLimits"
                Layout.fillWidth: true
                severity: LogosNotice.Warning
                title: qsTr("LEZ limits")
                message: root.lezLimits.map(function (line) { return "• " + line }).join("\n")
                shown: true
                closable: false
            }

            LogosNotice {
                objectName: "xmrAlpha.pilotStatus"
                Layout.fillWidth: true
                visible: !root.live
                severity: root.pilotError.length > 0 ? LogosNotice.Error : LogosNotice.Info
                title: !root.ready ? qsTr("Connecting to the app's backend…")
                     : root.pilotError.length > 0 ? qsTr("xmr-pilot is not running")
                     : qsTr("Starting xmr-pilot…")
                message: !root.ready ? qsTr("Basecamp is starting the backend that runs xmr-pilot.")
                       : root.pilotError.length > 0 ? root.pilotError
                       : qsTr("The supervisor of the observers, the coordinator and the wallets is starting.")
                shown: true
                closable: false
            }

            LogosNotice {
                objectName: "xmrAlpha.alphaDir"
                Layout.fillWidth: true
                visible: root.live && root.st.known && !root.st.alpha_dir_ok
                severity: LogosNotice.Error
                // 0.2.0: the error card names the package, or the override
                // (spec section 3); missing names files, never a path.
                title: root.st.override ? qsTr("The programs a developer override names are incomplete")
                                        : qsTr("The app's package is incomplete")
                message: (root.st.override
                          ? qsTr("xmr-pilot cannot use every program it needs from the folder a developer override names (%1). Fix that folder, or unset the override to use the app's own programs, then start the stack.")
                              .arg(root.st.overrides.length > 0 ? root.st.overrides.join(", ") : "XMR_*")
                          : qsTr("xmr-pilot cannot use every program it needs from the app's package, xmr_attestation_alpha: a file is missing or can be changed by other users. Reinstall XMR Attestation (Alpha) from the catalogue in Basecamp, then start the stack."))
                         + (root.st.missing.length > 0 ? "\n" + qsTr("Not usable: %1").arg(root.st.missing.join(", ")) : "")
                shown: true
                closable: false
            }

            // R3-D3, 0.2.1 (design 1.7, 1.9): each stagenet node that showed a
            // certificate other than the one pinned for it (or, kernal and
            // boldsuck, one its certificate authority does not vouch for). The
            // pilot pinned nothing; the observers that use the node wait, and
            // the stack runs while at least three can. The user may trust the
            // new one, after a confirmation; the observers that waited for it
            // then start. One card per node, in the pilot's node order.
            ColumnLayout {
                objectName: "xmrAlpha.nodePins"
                Layout.fillWidth: true
                visible: root.live && root.nodePins.length > 0
                spacing: Theme.spacing.large

                // A count, not the list: the cards stay put while the state
                // updates; each reads its question by index, and its marks by
                // node.
                Repeater {
                    model: root.nodePins.length

                    delegate: ColumnLayout {
                        id: pinCard
                        required property int index
                        readonly property var pin: index < root.nodePins.length ? root.nodePins[index] : null
                        readonly property string node: pin !== null ? pin.node : ""
                        readonly property string key: Alpha.nodePinKey(pin)
                        readonly property bool confirming: pin !== null && root.nodePinConfirming[node] === key
                        readonly property bool sent: pin !== null && root.nodePinSent[node] === key
                        objectName: "xmrAlpha.nodePin." + node
                        Layout.fillWidth: true
                        visible: pin !== null
                        spacing: Theme.spacing.small

                        LogosNotice {
                            objectName: "xmrAlpha.nodePin." + pinCard.node + ".question"
                            Layout.fillWidth: true
                            severity: LogosNotice.Warning
                            title: qsTr("A stagenet node's certificate changed")
                            message: pinCard.pin !== null ? Alpha.nodePinText(pinCard.pin, root.st) : ""
                            shown: true
                            closable: false
                        }
                        LogosText {
                            objectName: "xmrAlpha.nodePin." + pinCard.node + ".node"
                            Layout.fillWidth: true
                            text: pinCard.pin !== null ? qsTr("Node: %1 · %2").arg(pinCard.pin.node).arg(pinCard.pin.host) : ""
                            font.weight: Theme.typography.weightBold
                            wrapMode: Text.Wrap
                        }
                        // The pinned value is the shipped one or, after the
                        // first stagenet setup, the recorded pin, which may be
                        // one the user accepted earlier (pins.rs recheck; I03 B1).
                        LogosText {
                            objectName: "xmrAlpha.nodePin." + pinCard.node + ".pinnedLabel"
                            Layout.fillWidth: true
                            text: qsTr("Pinned, SHA-256:")
                            font.pixelSize: Theme.typography.secondaryText
                            wrapMode: Text.Wrap
                        }
                        LogosSelectableText {
                            objectName: "xmrAlpha.nodePin." + pinCard.node + ".pinned"
                            Layout.fillWidth: true
                            textFormat: TextEdit.PlainText
                            text: pinCard.pin === null ? ""
                                : pinCard.pin.expected.length > 0 ? Alpha.fingerprintGroups(pinCard.pin.expected) : qsTr("none")
                            font.family: Theme.typography.mono
                            font.pixelSize: Theme.typography.secondaryText
                            wrapMode: TextEdit.Wrap
                        }
                        LogosText {
                            Layout.fillWidth: true
                            text: qsTr("New, shown by the node now, SHA-256:")
                            font.pixelSize: Theme.typography.secondaryText
                            wrapMode: Text.Wrap
                        }
                        LogosSelectableText {
                            objectName: "xmrAlpha.nodePin." + pinCard.node + ".got"
                            Layout.fillWidth: true
                            textFormat: TextEdit.PlainText
                            text: pinCard.pin !== null ? Alpha.fingerprintGroups(pinCard.pin.got) : ""
                            font.family: Theme.typography.mono
                            font.pixelSize: Theme.typography.secondaryText
                            color: Theme.palette.warning
                            wrapMode: TextEdit.Wrap
                        }
                        Flow {
                            Layout.fillWidth: true
                            spacing: Theme.spacing.small

                            LogosButton {
                                objectName: "xmrAlpha.nodePin." + pinCard.node + ".trust"
                                text: qsTr("Trust the new certificate…")
                                visible: !pinCard.confirming && !pinCard.sent
                                enabled: root.live
                                onClicked: root.confirmNodePin(pinCard.pin, true)
                            }
                        }
                        LogosNotice {
                            objectName: "xmrAlpha.nodePin." + pinCard.node + ".confirmation"
                            Layout.fillWidth: true
                            visible: pinCard.confirming
                            severity: LogosNotice.Warning
                            title: qsTr("Trust this certificate?")
                            message: pinCard.pin !== null ? Alpha.nodePinConfirmText(pinCard.pin) : ""
                            shown: true
                            closable: false
                            actions: [
                                LogosButton {
                                    objectName: "xmrAlpha.nodePin." + pinCard.node + ".confirm"
                                    text: qsTr("Trust it")
                                    variant: LogosButton.Variant.Primary
                                    enabled: root.live
                                    onClicked: root.trustNodePin(pinCard.node)
                                },
                                LogosButton {
                                    objectName: "xmrAlpha.nodePin." + pinCard.node + ".cancel"
                                    text: qsTr("Keep it refused")
                                    onClicked: root.confirmNodePin(pinCard.pin, false)
                                }
                            ]
                        }
                        LogosText {
                            objectName: "xmrAlpha.nodePin." + pinCard.node + ".waiting"
                            Layout.fillWidth: true
                            visible: pinCard.sent
                            text: Alpha.nodePinSentText(root.st)
                            color: Theme.palette.textSecondary
                            font.pixelSize: Theme.typography.secondaryText
                            wrapMode: Text.Wrap
                        }
                    }
                }
            }

            GridLayout {
                Layout.fillWidth: true
                columns: root.widthClass === "desktop" ? 2 : 1
                columnSpacing: Theme.spacing.large
                rowSpacing: Theme.spacing.large

                // Equal preferred widths split the row evenly; top alignment
                // keeps the shorter card from centring beside the taller one.
                EnvironmentCard {
                    Layout.fillWidth: true
                    Layout.preferredWidth: 1
                    Layout.alignment: Qt.AlignTop
                    st: root.st
                    live: root.live
                    onModeRequested: (mode) => root.command(function (b) { b.setMode(mode) })
                    onStartRequested: root.command(function (b) { b.startStack() })
                    onStopRequested: root.command(function (b) { b.stopStack() })
                    onAutoMineRequested: (on) => root.command(function (b) { b.setAutoMine(on) })
                    onMineRequested: (blocks) => root.command(function (b) { b.mine(blocks) })
                    onCheckRequested: root.command(function (b) { b.checkObservers() })
                    funderAsked: root.funderAsked
                    funderAddress: root.funderAddress
                    funderQr: root.funderQr
                    funderError: root.funderError
                    onFunderRequested: root.showFunder()
                    onFunderHidden: root.hideFunder()
                    onLezSetupRequested: root.command(function (b) { b.lezSetup() })
                    onResetDevRequested: root.command(function (b) { b.resetDev() })
                    onLezStatusRequested: root.command(function (b) { b.lezStatus("") })
                }

                NewAgreementCard {
                    Layout.fillWidth: true
                    Layout.preferredWidth: 1
                    Layout.alignment: Qt.AlignTop
                    // Create only while lez.ready and the stack runs (section 6).
                    canCreate: root.live && Alpha.createGate(root.st).enabled
                    onCreateRequested: (atomic) => root.command(function (b) { b.createAgreement(atomic) })
                }
            }

            RowLayout {
                Layout.fillWidth: true
                spacing: Theme.spacing.medium

                LogosText {
                    objectName: "xmrAlpha.agreements"
                    Layout.fillWidth: true
                    text: qsTr("Agreements")
                    font.pixelSize: Theme.typography.panelTitleText
                    font.weight: Theme.typography.weightBold
                    wrapMode: Text.Wrap
                }
                LogosBadge {
                    objectName: "xmrAlpha.agreementCount"
                    text: root.st.mode.length > 0
                          ? qsTr("%1 IN %2").arg(root.st.agreements.length).arg(root.st.mode === "dev" ? qsTr("DEV") : qsTr("STAGENET"))
                          : String(root.st.agreements.length)
                    color: Theme.palette.textSecondary
                    borderColor: Theme.palette.border
                }
            }

            LogosText {
                objectName: "xmrAlpha.noAgreements"
                Layout.fillWidth: true
                visible: root.st.agreements.length === 0
                text: root.st.mode === "stagenet"
                      ? qsTr("No stagenet agreements yet. Start the stack, then create one above.")
                      : qsTr("No agreements yet. Start the stack, then create one above.")
                color: Theme.palette.textSecondary
                font.pixelSize: Theme.typography.secondaryText
                wrapMode: Text.Wrap
            }

            Repeater {
                objectName: "xmrAlpha.agreementList"
                model: agreementModel

                delegate: AgreementCard {
                    id: agreementCard
                    required property string agreementId
                    // From the id, so the name holds while the agreement is replaced.
                    objectName: "xmrAlpha.agreement." + agreementId
                    Layout.fillWidth: true
                    agreement: root.byId[agreementId] || null
                    st: root.st
                    live: root.live
                    payLocked: agreement !== null && root.payLocked(agreement)
                    paymentOpen: root.paymentFor === agreementId
                    payment: root.paymentFor === agreementId ? root.payment : null
                    onPayRequested: if (agreementCard.agreement !== null) root.pay(agreementCard.agreement)
                    onRevealRequested: root.openPayment(agreementCard.agreementId)
                    onRevealClosed: root.closePayment()
                    onCloseRequested: root.command(function (b) { b.closeAgreement(agreementCard.agreementId) })

                    // The LEZ actions of section 6. AgreementCard (B06) names
                    // them; a Connections that ignores unknown signals keeps
                    // this file compiling whichever of them the card declares.
                    Connections {
                        target: agreementCard
                        ignoreUnknownSignals: true
                        function onPublishRequested() {
                            root.command(function (b) { b.lezPublish(agreementCard.agreementId) })
                        }
                        function onConsumeRequested() {
                            root.command(function (b) { b.lezConsume(agreementCard.agreementId) })
                        }
                        function onReadLezRequested() {
                            root.command(function (b) { b.lezStatus(agreementCard.agreementId) })
                        }
                    }
                }
            }

            LogosFrame {
                objectName: "xmrAlpha.messages"
                Layout.fillWidth: true
                visible: root.notices.length > 0

                contentItem: ColumnLayout {
                    spacing: Theme.spacing.small

                    LogosText {
                        Layout.fillWidth: true
                        text: qsTr("Messages")
                        font.pixelSize: Theme.typography.subtitleText
                        font.weight: Theme.typography.weightBold
                    }
                    Repeater {
                        model: root.notices
                        delegate: LogosText {
                            required property var modelData
                            required property int index
                            objectName: "xmrAlpha.message." + index
                            Layout.fillWidth: true
                            text: modelData.at + "  " + modelData.text
                            color: modelData.level === "error" ? Theme.palette.error
                                 : modelData.level === "warning" ? Theme.palette.warning : Theme.palette.textSecondary
                            font.pixelSize: Theme.typography.secondaryText
                            wrapMode: Text.Wrap
                        }
                    }
                }
            }

            Item { Layout.preferredHeight: Theme.pageMargin(root.width) - Theme.spacing.large }
        }
    }

    LogosToast {
        id: toast
        objectName: "xmrAlpha.toast"
        anchors.horizontalCenter: parent.horizontalCenter
        anchors.bottom: parent.bottom
        anchors.bottomMargin: Theme.spacing.large
        width: Math.min(parent.width - 2 * Theme.spacing.large, 520)
        duration: 6000
    }
}
