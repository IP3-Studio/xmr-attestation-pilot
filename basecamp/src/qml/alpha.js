.pragma library

// Pure helpers for the view (spec/APP-v1-alpha.md draft 3, sections 4 and 6):
// the pilot's state with every field checked (LEZ parts included), exact XMR
// amounts, the stage lane with Publish on LEZ and Consume, the header badges,
// what can be done (Create, Pay, Publish, Consume), observer replies and LEZ
// refusals in plain words, short ids and the QR's runs. Every text that comes
// from state passes noPath() before it is shown. No Qt types, so
// node-tests/alpha-tests.mjs runs this same file in Node.

var DECIMALS = 12
// 10 XMR: the most an observer accepts (max_amount_atomic in observer.json).
var MAX_ATOMIC = "10000000000000"
var STAGES = ["created", "bootstrapped", "waiting_payment", "in_pool", "confirming",
              "attesting", "attested", "failed", "closed"]
// Stages in which the agreement waits for something that is on its way. They
// are drawn as busy, never as failed (spec section 6).
var WAITING = ["created", "waiting_payment", "in_pool", "confirming", "attesting"]
// The stages in which a payment is still welcome (Pay from another wallet).
var PAYABLE = ["bootstrapped", "waiting_payment"]
// The only stage in which the pilot accepts `pay` (spec section 4, Payments).
var PAY_STAGES = ["bootstrapped"]
// pay.state values after which `pay` may be sent (again): nothing yet, or an
// attempt the pilot proved absent.
var PAY_OPEN = ["none", "failed"]
var PAY_STATES = ["none", "intent", "sent", "uncertain", "failed", "external"]
// LEZ (LEZ-PROGRAMS 7.5): the stages that come from reading the record back.
// Only these are ever green.
var LEZ_READBACK = ["published", "already_published", "consumed", "already_consumed",
                    "applied", "already_applied"]
// LEZ stages drawn as busy: on their way, never failed.
var LEZ_BUSY = ["submitted", "included", "dropped", "transitional"]
// 0.2.0: step 2 is install-programs (the prebuilt guests). R3-D7: a pilot
// (0.1.x data, test runs) that still says build-programs is read as
// install-programs and shown in the same place, with the same label.
var LEZ_SETUP_STEPS = ["init", "install-programs", "deploy", "register-set", "allow-set",
                       "consumer-config", "consumer-unpause", "show"]
var LEZ_STEP_ALIASES = { "build-programs": "install-programs" }

// Header badge texts (spec section 6). R3-D4: "this computer", not "this
// Mac": the app ships for Linux too.
var ALPHA_BADGE = "ALPHA · ONE OPERATOR · ONE COMPUTER"
var LEZ_BADGE = "LEZ: STANDALONE · ONE SEQUENCER · THIS COMPUTER"
var FAKE_BADGE = "FAKE PILOT · NOTHING IS ON LEZ"
var PAUSED_BADGE = "CONSUMPTION PAUSED"
var APP_PAUSED_BADGE = "PUBLICATION PAUSED"
// 0.2.0 (design D5, RS M5): a developer override chose the programs.
var OVERRIDE_BADGE = "DEVELOPER OVERRIDE"
// The funder card's line (design 1.2, RS L4), word for word.
var FUNDER_NO_VALUE = "stagenet coins only; they have no value"
// The first stagenet start sets up the install's own LEZ chain on 15 s blocks
// (design D3, RF L3).
var STAGENET_SETUP_TIME = "about 4-5 minutes"
// The LEZ app id every operator command names (xmr-pilot lez.rs APP_ID).
var APP_ID = "xmr-attestation-pilot-alpha"
// R3-D5: the longest lez.admin prefix or args the view takes (the install's
// absolute paths, shell-quoted).
var MAX_ADMIN_TEXT = 4096

// 0.2.1 (design 1.2-1.3): the stagenet nodes in xmr-pilot's NODES order, each
// observer's (main, cross-check) node as layout.rs ASSIGN has them, and the
// coordinator's and funder's preference orders (COORD_ORDER, FUNDER_ORDER).
// node-tests/v021-view-tests.mjs checks them against layout.rs.
var NODE_ORDER = ["monerodevs-1", "monerodevs-2", "monerodevs-3", "boldsuck", "kernal"]
var NODE_ASSIGN = [["monerodevs-1", "boldsuck"], ["monerodevs-2", "kernal"], ["monerodevs-3", "boldsuck"],
                   ["boldsuck", "monerodevs-1"], ["kernal", "monerodevs-2"]]
var COORD_ORDER = ["kernal", "boldsuck", "monerodevs-1", "monerodevs-3", "monerodevs-2"]
var FUNDER_ORDER = ["monerodevs-3", "boldsuck", "monerodevs-1", "kernal", "monerodevs-2"]
// The stack starts when at least this many observers can run (layout.rs THRESHOLD).
var THRESHOLD = 3
// Why a CA node's certificate failed its check (shared_inputs TLS_VERIFY_CLI).
var CA_REASONS = ["unknown_issuer", "not_valid_for_name", "expired"]
// What a busy observer is doing (shared_inputs STATE).
var BUSY_WHAT = ["attest", "candidate", "bootstrap", "close", "prescan"]
// The sequencer's reason (design 5.3 D18; shared_inputs STATE, and draft 2's
// binaries_changed).
var SEQUENCER_REASONS = ["never_started", "older_version", "binaries_changed", "port_held", "not_ours",
                         "other_chain", "unreadable"]
// A health answered from the observer's cache older than this shows "(as of …)".
var AS_OF_STALE_SECONDS = 120

// ------------------------------------------------------------------ values

function str(value) {
    return typeof value === "string" ? value : ""
}

function num(value) {
    return typeof value === "number" && isFinite(value) ? value : 0
}

function list(value) {
    return Array.isArray(value) ? value : []
}

function obj(value) {
    return value !== null && typeof value === "object" && !Array.isArray(value) ? value : null
}

// A decimal string of digits, or "" (heights and amounts are strings: they
// may exceed what a double holds exactly).
function digits(value) {
    var s = typeof value === "number" && isFinite(value) && value >= 0 ? String(Math.floor(value)) : str(value)
    return /^[0-9]+$/.test(s) ? s : ""
}

function bool(value) {
    return value === true
}

// Absolute paths (and home-relative ones) in a text, each replaced by
// "[path]". The pilot never puts a path in state (spec section 4); this is
// the view's own guard, so no text item can show one (spec section 6).
var PATH_RE = /(?:~|\$HOME|\$TMPDIR)\/[^\s"'`,;:)\]]*|(?:^|[\s"'`(=:\[,;|>&<{])(\/+(?:(?:Users|private|tmp|var|home|nix|opt|etc|Volumes|Library|System|root|usr|run|mnt|srv|dev)(?:\/[^\s"'`,;:)\]]*)?|[A-Za-z0-9._-]+\/[^\s"'`,;:)\]]*))|[A-Za-z]:\\[^\s"'`,;:)\]]*/g
// A Monero address (standard 95 or integrated 106 base58 characters): never on
// a LEZ surface (spec section 6). Any base58 run of 95 or more characters
// counts, so an address glued to another base58 character is caught too.
var ADDRESS_RE = /[1-9A-HJ-NP-Za-km-z]{95,}/g

function noPath(value) {
    var s = str(value)
    if (s.length === 0)
        return s
    s = s.replace(PATH_RE, function (match, abs) {
        if (abs === undefined)
            return "[path]"
        return match.slice(0, match.length - abs.length) + "[path]"
    })
    return s
}

// noPath() and no Monero address: for every text on a LEZ surface.
function lezText(value) {
    return noPath(value).replace(ADDRESS_RE, "[address]")
}

// A lowercase or uppercase hex string, or "".
function hex(value) {
    var s = str(value)
    return /^[0-9a-fA-F]+$/.test(s) ? s : ""
}

// A RISC Zero image id: 64 hex characters, lowercased, or "".
function imageId(value) {
    var s = str(value)
    return /^[0-9a-fA-F]{64}$/.test(s) ? s.toLowerCase() : ""
}

// A base58 id (LEZ program and account ids), or "".
function base58(value) {
    var s = str(value)
    return /^[1-9A-HJ-NP-Za-km-z]+$/.test(s) ? s : ""
}

// A hex or base58 id, as shown: never a path, never free text.
function idText(value) {
    return hex(value) || base58(value)
}

// ------------------------------------------------------------------- state

function emptyState() {
    return {
        known: false,
        fake: false,
        mode: "",
        alpha_dir_ok: true,
        missing: [],
        override: false,
        overrides: [],
        node_pins: [],
        nodes: null,
        port_base: 0,
        stack: { phase: "", detail: "", chain: null, auto_mine: false, funder: null, observers: [] },
        lez: null,
        agreements: []
    }
}

// One LEZ step of an agreement (spec section 4's `lez.publish` and
// `lez.consume`, and `lez.agreement`), or null.
function parseLezStep(raw) {
    var o = obj(raw)
    if (!o)
        return null
    var code = typeof o.code === "number" && isFinite(o.code) ? String(o.code) : str(o.code)
    var step = {
        stage: str(o.stage),
        shown_as: lezText(o.shown_as),
        code: /^[0-9A-Za-z_-]+$/.test(code) ? code : "",
        code_name: /^[A-Za-z0-9_]+$/.test(str(o.code_name)) ? str(o.code_name) : "",
        tx: hex(o.tx),
        block: digits(o.block),
        depth: digits(o.depth),
        fee: digits(o.fee),
        refund: digits(o.refund),
        resends: num(o.resends),
        can_send: bool(o.can_send),
        running: bool(o.running),
        created_at_lez_height: digits(o.created_at_lez_height),
        act: null
    }
    var act = obj(o.act)
    if (act)
        step.act = {
            action_reference: hex(act.action_reference),
            beneficiary: base58(act.beneficiary),
            statement_hash: hex(act.statement_hash),
            completed_at_lez_height: digits(act.completed_at_lez_height)
        }
    return step
}

function parseAgreementLez(raw) {
    var o = obj(raw)
    if (!o)
        return null
    return {
        read_at_height: digits(o.read_at_height),
        agreement: parseLezStep(o.agreement),
        publish: parseLezStep(o.publish),
        consume: parseLezStep(o.consume)
    }
}

// The deployment's LEZ state (spec section 4's top-level `lez`), or null.
function parseLez(raw) {
    var o = obj(raw)
    if (!o)
        return null
    var programs = obj(o.programs) || {}
    var accounts = obj(o.accounts) || {}
    var setup = obj(o.setup) || {}
    var set = obj(o.set) || {}
    var consumer = obj(o.consumer) || {}
    var sequencer = str(o.sequencer)
    var phase = str(setup.phase)
    var step = str(setup.step)
    if (LEZ_STEP_ALIASES.hasOwnProperty(step))
        step = LEZ_STEP_ALIASES[step]
    var deployment = str(o.deployment)
    var ledger = str(set.ledger)
    var reasonOf = str(o.sequencer_reason)
    // Anything the view does not know is treated as unknown: never as ok.
    if (sequencer !== "ok" && sequencer !== "down")
        sequencer = "unknown"
    return {
        deployment: deployment === "dev" || deployment === "stagenet" ? deployment : "",
        sequencer: sequencer,
        // 0.2.1 (design 5.3 D18): why the sequencer is not ok; "" when the
        // pilot says none or a reason the view does not know.
        sequencer_reason: SEQUENCER_REASONS.indexOf(reasonOf) >= 0 ? reasonOf : "",
        started_here: bool(o.started_here),
        height: digits(o.height),
        block_interval: /^[0-9]+(?:\.[0-9]+)?(?:ms|s|m)$/.test(str(o.block_interval)) ? str(o.block_interval) : "",
        zone_id: idText(o.zone_id),
        // 0.2.0 (RS H1, R3-D8): the mode's trusted image ids, compiled into
        // the pilot and shown once the program is deployed: 64 hex only,
        // anything else is not shown.
        programs: { attest: idText(programs.attest), consumer: idText(programs.consumer),
                    attest_image: imageId(programs.attest_image), consumer_image: imageId(programs.consumer_image) },
        accounts: {
            admin: idText(accounts.admin),
            relayer: idText(accounts.relayer),
            relayer_balance: digits(accounts.relayer_balance)
        },
        setup: {
            // 0.2.1 (design 5.2 D17): older_version, a chain an earlier
            // version made, which this one does not set up or start.
            phase: ["not_started", "running", "done", "failed", "older_version"].indexOf(phase) >= 0 ? phase : "not_started",
            step: LEZ_SETUP_STEPS.indexOf(step) >= 0 ? step : "",
            code_name: /^[A-Za-z0-9_]+$/.test(str(setup.code_name)) ? str(setup.code_name) : "",
            detail: lezText(setup.detail)
        },
        set: {
            observer_set_id: hex(set.observer_set_id),
            registered: bool(set.registered),
            allowed: bool(set.allowed),
            in_consumer: bool(set.in_consumer),
            ledger: ledger === "before_send" || ledger === "already_listed" ? ledger : ""
        },
        app_paused: bool(o.app_paused),
        consumer: {
            configured: bool(consumer.configured),
            paused: bool(consumer.paused),
            min_threshold: num(consumer.min_threshold),
            max_amount_atomic: digits(consumer.max_amount_atomic)
        },
        // R3-D5: the installed admin tool's command head (stagenet only).
        admin: parseAdmin(o.admin),
        // Ready needs an ok sequencer, whatever else the flag says.
        ready: bool(o.ready) && sequencer === "ok"
    }
}

// One line of lez.admin (R3-D5): printable text the pilot shell-quoted, at
// most MAX_ADMIN_TEXT characters, else "". It names the install's absolute
// paths: that is what lets the commands run verbatim in a terminal. No
// control character (a newline would run a second command when pasted) and
// no Monero address.
function adminText(value) {
    var s = str(value)
    if (s.length === 0 || s.length > MAX_ADMIN_TEXT)
        return ""
    if (/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/.test(s) || /[1-9A-HJ-NP-Za-km-z]{95,}/.test(s))
        return ""
    return s
}

// lez.admin = {"prefix": P, "args": A} (R3-D5): P is the shell-quoted
// environment and absolute path of the installed xmr-lez-admin, A the
// shell-quoted options that select the install's own stagenet deployment and
// the app id. Answers { prefix, args }, or null when either is missing or
// malformed (P must end with the tool, A must start with an option): then
// the view shows no command.
function parseAdmin(raw) {
    var o = obj(raw)
    if (!o)
        return null
    var prefix = adminText(o.prefix)
    var args = adminText(o.args)
    if (!/xmr-lez-admin['"]?$/.test(prefix) || !/^--[a-z]/.test(args))
        return null
    return { prefix: prefix, args: args }
}

// A stagenet node's name as the pilot writes it ("monerodevs-2"), or "".
function nodeName(value) {
    var s = str(value)
    return /^[a-z0-9][a-z0-9-]{0,31}$/.test(s) ? s : ""
}

// A list of node names: each valid one once, at most five.
function nodeNames(value) {
    var out = []
    list(value).forEach(function (v) {
        var n = nodeName(v)
        if (n.length > 0 && out.indexOf(n) < 0)
            out.push(n)
    })
    return out.slice(0, 5)
}

// The node certificates the pilot showed and refused (R3-D3), as the backend
// adds them to state ("node_pins"): [{ mode, node, host, expected, got,
// reason }]. A node name, its "host:port", and two certificate fingerprints
// (SHA-256 of the DER, 64 lowercase hex; expected "" when the pilot had
// none). 0.2.1 (design 1.9): reason is why a CA node's certificate failed its
// certificate authority's check, one of CA_REASONS, "other" for any other
// text, or "" when the question carries none (a pinned node). Anything
// malformed is dropped.
function parseNodePins(raw) {
    return list(raw).map(function (r) {
        var o = obj(r) || {}
        var mode = str(o.mode)
        var node = str(o.node)
        var host = str(o.host)
        var expected = o.expected === null ? "" : str(o.expected)
        var got = str(o.got)
        var why = str(o.reason)
        if ((mode !== "dev" && mode !== "stagenet") || !/^[a-z0-9][a-z0-9-]{0,31}$/.test(node)
                || !/^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?:[0-9]{1,5}$/.test(host)
                || !/^[0-9a-f]{64}$/.test(got) || (expected.length > 0 && !/^[0-9a-f]{64}$/.test(expected)))
            return null
        return { mode: mode, node: node, host: host, expected: expected, got: got,
                 reason: CA_REASONS.indexOf(why) >= 0 ? why : (why.length > 0 ? "other" : "") }
    }).filter(function (p) { return p !== null }).slice(0, 16)
}

// 0.2.1 (shared_inputs STATE): what a busy observer does and since when, or
// null. `since` is unix seconds, a number or a string of digits.
function parseBusy(raw) {
    var o = obj(raw)
    if (!o || BUSY_WHAT.indexOf(str(o.what)) < 0)
        return null
    return { what: str(o.what), since: digits(o.since) }
}

function parseObserver(raw) {
    var o = obj(raw) || {}
    var suspect = list(o.suspect).filter(function (s) { return typeof s === "string" })
    return {
        id: str(o.id),
        health: noPath(o.health),
        friendly: noPath(o.friendly),
        daemon_height: digits(o.daemon_height),
        cross_check: str(o.cross_check),
        open: num(o.open),
        signed: num(o.signed),
        suspect: suspect,
        // 0.2.1 (design 1.2, 3.4): the nodes whose certificate this observer
        // waits for; what it is busy with; when its health was computed (unix
        // seconds as a string, "" when not known).
        waiting_for: nodeNames(o.waiting_for),
        busy: parseBusy(o.busy),
        as_of: digits(o.as_of)
    }
}

// 0.2.1 (design 1.3 D2): the nodes the coordinator and the funder use at this
// start, and the nodes that wait, or null. funder is "" when no node could
// take it.
function parseNodes(raw) {
    var o = obj(raw)
    if (!o)
        return null
    return { coordinator: nodeName(o.coordinator), funder: nodeName(o.funder), waiting: nodeNames(o.waiting) }
}

function parseAgreement(raw) {
    var a = obj(raw) || {}
    var pkg = obj(a.package)
    var pay = obj(a.pay) || {}
    var marks = obj(a.marks) || {}
    var payState = str(pay.state)
    var pause = str(marks.pause)
    return {
        agreement_id: str(a.agreement_id),
        amount_atomic: digits(a.amount_atomic),
        amount_xmr: str(a.amount_xmr) || atomicToXmr(digits(a.amount_atomic)),
        created_at: num(a.created_at),
        stage: STAGES.indexOf(str(a.stage)) >= 0 ? str(a.stage) : "created",
        detail: noPath(a.detail),
        txid: str(a.txid),
        confirmations: num(a.confirmations),
        k: num(a.k) || 10,
        // An unrecognised pay state is not trusted as "none": it blocks Pay.
        pay: {
            state: PAY_STATES.indexOf(payState) >= 0 ? payState : (obj(a.pay) ? "uncertain" : "none"),
            txid: hex(pay.txid)
        },
        marks: {
            suspect_reorg: bool(marks.suspect_reorg),
            equivocation: bool(marks.equivocation),
            pause: ["requested", "applied", "failed"].indexOf(pause) >= 0 ? pause : "none"
        },
        lez: parseAgreementLez(a.lez),
        observers: list(a.observers).map(function (r) {
            var o = obj(r) || {}
            return { id: str(o.id), reply: noPath(o.reply), friendly: noPath(o.friendly) }
        }),
        package: pkg ? {
            statement_hash: str(pkg.statement_hash),
            approvals: num(pkg.approvals),
            verified: pkg.verified === true,
            observers: list(pkg.observers).filter(function (s) { return typeof s === "string" })
        } : null,
        alerts: list(a.alerts).map(function (r) {
            var al = obj(r) || {}
            var level = str(al.level)
            return { level: level === "info" || level === "warning" ? level : "error", text: noPath(al.text) }
        }).filter(function (al) { return al.text.length > 0 })
    }
}

// The supervisor's state as the view uses it: every field present and of the
// right type, agreements newest first. Unparsable input gives emptyState().
function parseState(json) {
    if (typeof json !== "string" || json.length === 0)
        return emptyState()
    var raw
    try {
        raw = JSON.parse(json)
    } catch (e) {
        return emptyState()
    }
    raw = obj(raw)
    if (!raw)
        return emptyState()
    var stack = obj(raw.stack) || {}
    var chain = obj(stack.chain)
    var funder = obj(stack.funder)
    var agreements = list(raw.agreements).map(parseAgreement).filter(function (a) {
        return a.agreement_id.length > 0
    })
    agreements.sort(function (x, y) {
        if (x.created_at !== y.created_at)
            return y.created_at - x.created_at
        return x.agreement_id < y.agreement_id ? -1 : 1
    })
    var mode = str(raw.mode)
    return {
        known: true,
        fake: raw.fake === true,
        mode: mode === "dev" || mode === "stagenet" ? mode : "",
        alpha_dir_ok: raw.alpha_dir_ok !== false,
        // What the pilot did not find (names relative to the plugin folder,
        // with a reason for a file with an unsafe mode); never a path.
        missing: list(raw.missing).filter(function (m) { return typeof m === "string" && m.length > 0 })
                                  .slice(0, 20).map(noPath),
        // Added by the backend when any XMR_* override is set (spec section 5):
        // the names only, never the values.
        override: raw.override === true,
        overrides: list(raw.overrides).filter(function (n) {
            return typeof n === "string" && /^XMR_[A-Z0-9_]{1,40}$/.test(n)
        }).slice(0, 12),
        // Added by the backend (R3-D3): certificates waiting for the user.
        node_pins: parseNodePins(raw.node_pins),
        // 0.2.1 (design 1.3 D2): the coordinator's and funder's nodes, as
        // stack.nodes (the fake pilot, F1) or a top-level nodes (shared_inputs
        // STATE names no parent); the stack's wins.
        nodes: parseNodes(obj(stack.nodes) ? stack.nodes : raw.nodes),
        port_base: num(raw.port_base),
        lez: parseLez(raw.lez),
        stack: {
            phase: str(stack.phase),
            detail: noPath(stack.detail),
            chain: chain ? { network: str(chain.network), height: digits(chain.height) } : null,
            auto_mine: stack.auto_mine === true,
            // Never the funder's address: it comes only through revealFunder
            // (spec section 5), never through state.
            funder: funder ? {
                unlocked_xmr: str(funder.unlocked_xmr),
                ok_to_pay: funder.ok_to_pay === true
            } : null,
            observers: list(stack.observers).map(parseObserver)
        },
        agreements: agreements
    }
}

// ------------------------------------------------------------------ amounts

// Compares two canonical decimal strings.
function compareDecimal(a, b) {
    if (a.length !== b.length)
        return a.length < b.length ? -1 : 1
    return a === b ? 0 : (a < b ? -1 : 1)
}

// An amount typed in XMR, as atomic units (1 XMR = 10^12), computed on the
// digits so nothing is lost to floating point. Answers { ok, atomic, error,
// empty }; `empty` is no input yet rather than a wrong one.
function xmrToAtomic(text) {
    var s = str(text).trim()
    if (s.length === 0)
        return { ok: false, empty: true, atomic: "", error: "Enter an amount in XMR, for example 0.25." }
    var m = /^([0-9]*)(?:\.([0-9]*))?$/.exec(s)
    if (!m || (m[1].length === 0 && (m[2] || "").length === 0))
        return { ok: false, empty: false, atomic: "", error: "Use digits and one decimal point, for example 0.25." }
    var whole = m[1]
    var frac = m[2] || ""
    if (frac.length > DECIMALS)
        return { ok: false, empty: false, atomic: "", error: "At most 12 decimal places: 1 XMR is 10^12 atomic units." }
    while (frac.length < DECIMALS)
        frac += "0"
    var atomic = (whole + frac).replace(/^0+/, "")
    if (atomic.length === 0)
        return { ok: false, empty: false, atomic: "", error: "Enter an amount above 0." }
    if (compareDecimal(atomic, MAX_ATOMIC) > 0)
        return { ok: false, empty: false, atomic: "", error: "At most 10 XMR: that is the observers' limit." }
    return { ok: true, empty: false, atomic: atomic, error: "" }
}

// Atomic units as XMR with all 12 decimals, as the pilot writes them.
function atomicToXmr(atomic) {
    var s = digits(atomic).replace(/^0+/, "")
    while (s.length <= DECIMALS)
        s = "0" + s
    return s.slice(0, s.length - DECIMALS) + "." + s.slice(s.length - DECIMALS)
}

// "0.500000000000" as "0.5", for headings; payments show the exact string.
function shortXmr(xmr) {
    var s = str(xmr)
    if (s.indexOf(".") < 0)
        return s
    s = s.replace(/0+$/, "")
    return s.charAt(s.length - 1) === "." ? s.slice(0, -1) : s
}

// ----------------------------------------------------------------- the lane

// How far the agreement got before it failed or was closed.
function reached(a) {
    if (a.package)
        return 3
    if (a.txid.length > 0)
        return a.confirmations > 0 ? 2 : 1
    return 0
}

// Where a closed agreement's record shows a failure, or -1: a consumer
// agreement refused on LEZ (0), a package that failed this computer's re-check (3),
// a LEZ step that ended red (4 or 5: blocked, lez_error, a permanent refusal),
// else an error alert where the agreement got to. Closing never turns such a
// stage green (review-app M2).
function closedFailureAt(a) {
    var lez = a.lez
    var agr = lez && lez.agreement ? lez.agreement.stage : ""
    if (agr.length > 0 && agr !== "not_submitted" && agr !== "unknown" && LEZ_BUSY.indexOf(agr) < 0
            && READBACK_OF.agreement.indexOf(agr) < 0)
        return 0
    if (a.package && !a.package.verified)
        return 3
    if (a.package && lez) {
        var sides = ["publish", "consume"]
        for (var i = 0; i < sides.length; ++i) {
            var st = lez[sides[i]]
            if (!st)
                continue
            var stage = st.stage
            if (stage === "blocked" || stage === "lez_error")
                return 4 + i
            if (stage.length > 0 && stage !== "not_submitted" && stage !== "unknown" && LEZ_BUSY.indexOf(stage) < 0
                    && READBACK_OF[sides[i]].indexOf(stage) < 0 && !st.can_send)
                return 4 + i
        }
    }
    for (var j = 0; j < a.alerts.length; ++j)
        if (a.alerts[j].level === "error")
            return reached(a)
    return -1
}

function closedFailure(a) {
    return closedFailureAt(a) >= 0
}

// How far a closed agreement got: the furthest step it completed, LEZ
// included (6 once consumed: every stage done, none current).
function closedIndex(a) {
    var lez = a.lez
    if (a.package && a.package.verified && lez) {
        if (lez.consume && READBACK_OF.consume.indexOf(lez.consume.stage) >= 0)
            return 6
        if (lez.publish && READBACK_OF.publish.indexOf(lez.publish.stage) >= 0)
            return 4
    }
    return reached(a)
}

// The Monero side of the lane: Agreement, Payment, Observers, Package.
function moneroLane(a) {
    switch (a.stage) {
    case "created": return { index: 0, busy: true, failed: false }
    case "bootstrapped": return { index: 1, busy: false, failed: false }
    case "waiting_payment": return { index: 1, busy: true, failed: false }
    case "in_pool": return { index: 1, busy: true, failed: false }
    case "confirming": return { index: 2, busy: true, failed: false }
    case "attesting": return { index: 2, busy: true, failed: false }
    case "attested": return { index: 3, busy: false, failed: !(a.package && a.package.verified) }
    case "failed": return { index: reached(a), busy: false, failed: true }
    case "closed":
        // A failure on record stays red where it happened. Otherwise the last
        // completed stage stays current (LogosStageLane has no "no current
        // stage": drawing the next one would make a stage never reached
        // current), and the card's CLOSED badge says the rest.
        var at = closedFailureAt(a)
        if (at >= 0)
            return { index: at, busy: false, failed: true }
        return { index: closedIndex(a), busy: false, failed: false }
    }
    return { index: 0, busy: false, failed: false }
}

// The stage lane: Agreement, Payment, Observers, Package, Publish on LEZ,
// Consume (LogosStageLane: stages before `index` are done and neutral; the one
// at `index` is green when neither busy nor failed, amber when busy, red when
// failed; `index` 6 means every stage done). `busyLabel` is the current
// stage's busy text ("" for the lane's own).
//
// Green on a LEZ step only for a readback stage with the sequencer `ok`. A
// step not sent yet leaves the previous stage current. Under `unknown` the
// first LEZ step reached is current and busy, "sequencer: unknown", whatever
// was read before. Under `down` the steps read back are done (neutral, never
// green) and the next one waits, "sequencer stopped".
//
// `state` is optional: without it (or without LEZ in the agreement) the lane
// never passes Package, as in draft 1.
function laneFor(a, state) {
    var lane = moneroLane(a)
    lane.busyLabel = ""
    var sequencer = state ? sequencerOf(state) : ""
    if (a.stage === "created") {
        var agr = a.lez ? a.lez.agreement : null
        if (sequencer === "unknown" && !(agr && LEZ_READBACK.indexOf(agr.stage) >= 0))
            lane.busyLabel = "sequencer: unknown"
        else
            lane.busyLabel = agr && LEZ_READBACK.indexOf(agr.stage) >= 0 ? "Setting up…" : "Creating on LEZ…"
        return lane
    }
    if (!state || !a.lez || !(a.package && a.package.verified) || lane.index !== 3 || a.stage === "failed"
        || a.stage === "closed")
        return lane
    var pub = lezStep(a, state, "publish")
    var con = lezStep(a, state, "consume")
    if (sequencer === "unknown")
        return { index: 4, busy: true, failed: false, busyLabel: "sequencer: unknown" }
    if (sequencer === "down") {
        if (!pub.done)
            return pub.tone === "bad" ? { index: 4, busy: false, failed: true, busyLabel: "" }
                                      : { index: 4, busy: true, failed: false, busyLabel: "sequencer stopped" }
        if (!con.done)
            return con.tone === "bad" ? { index: 5, busy: false, failed: true, busyLabel: "" }
                                      : { index: 5, busy: true, failed: false, busyLabel: "sequencer stopped" }
        return { index: 6, busy: false, failed: false, busyLabel: "" }
    }
    var steps = [pub, con]
    for (var i = 0; i < steps.length; ++i) {
        var s = steps[i]
        var index = 4 + i
        if (s.tone === "bad")
            return { index: index, busy: false, failed: true, busyLabel: "" }
        if (s.tone === "busy" || (s.tone === "warn" && s.stage === "unknown"))
            return { index: index, busy: true, failed: false,
                     busyLabel: s.stage === "unknown" ? "sequencer: unknown" : "" }
        if (s.tone === "warn")
            // A refusal that ended the request (exit 2: refused_locally,
            // refused_in_simulation, reverted, error) while another request
            // may pass: nothing runs, so it is not drawn busy. The stage
            // before stays current; the step's row shows the refusal in the
            // warning colour, and the button is offered again (review-app M5).
            return { index: index - 1, busy: false, failed: false, busyLabel: "" }
        if (!s.done)
            // Not sent yet: the stage before stays current (green only if
            // that one is a readback or the verified package).
            return { index: index - 1, busy: false, failed: false, busyLabel: "" }
        if (i === 1 || !steps[1].reached || steps[1].stage === "" || steps[1].stage === "not_submitted")
            // Done and green: the last readback is the current stage.
            return { index: index, busy: false, failed: false, busyLabel: "" }
    }
    return { index: 5, busy: false, failed: false, busyLabel: "" }
}

function isWaiting(stage) {
    return WAITING.indexOf(stage) >= 0
}

function stageLabel(stage) {
    switch (stage) {
    case "created": return "SETTING UP"
    case "bootstrapped": return "READY FOR PAYMENT"
    case "waiting_payment": return "WAITING FOR PAYMENT"
    case "in_pool": return "PAYMENT IN POOL"
    case "confirming": return "CONFIRMING"
    case "attesting": return "SIGNING"
    case "attested": return "ATTESTED"
    case "failed": return "FAILED"
    case "closed": return "CLOSED"
    }
    return stage.toUpperCase()
}

// "ok" (green), "busy" (amber), "bad" (red) or "neutral".
function stageTone(a) {
    if (a.stage === "failed")
        return "bad"
    if (a.stage === "attested")
        return a.package && a.package.verified ? "ok" : "bad"
    if (isWaiting(a.stage))
        return "busy"
    return "neutral"
}

// -------------------------------------------------------------- LEZ steps

// The sequencer as the view treats it: "ok", "down" or "unknown" (no LEZ
// state yet counts as unknown, never as ok).
function sequencerOf(state) {
    return state && state.lez ? state.lez.sequencer : "unknown"
}

var READBACK_OF = {
    agreement: ["applied", "already_applied"],
    publish: ["published", "already_published"],
    consume: ["consumed", "already_consumed"]
}

// Spec section 4's friendly wording for LEZ refusals, without the code name.
function refusalWords(codeName) {
    switch (str(codeName)) {
    case "SetNotAllowed": return "this observer set is not allowed for the app on LEZ"
    case "Paused": return "paused on LEZ"
    case "NotConfigured": return "the consumer is not configured on LEZ"
    case "NoAgreement": return "LEZ has no consumer agreement for this payment"
    case "AgreementMismatch": return "the statement differs from the consumer agreement"
    case "AlreadyPublished": return "another statement was published for this agreement; the evidence is kept"
    case "OutputAlreadyAttested": return "this Monero output was already attested for another agreement"
    case "AlreadyConsumed": return "another statement was consumed for this agreement"
    case "Expired": return "expired on LEZ"
    case "PayerUnderfunded": return "the relayer's account cannot pay the fee"
    case "AgreementBlocked": return "blocked by the operator after review; will not be consumed"
    case "AddressNotWithheld": return "this coordinator handed out the address before LEZ"
    }
    return str(codeName)
}

// "paused on LEZ (Paused)"; "" without a code name.
function refusalText(codeName) {
    var name = str(codeName)
    if (name.length === 0)
        return ""
    var words = refusalWords(name)
    return words === name ? name : words + " (" + name + ")"
}

// LEZ-PROGRAMS 7.5's "shown as", for a step whose `shown_as` is missing.
function lezShownAs(which, step) {
    var block = step.block
    var name = step.code_name
    switch (step.stage) {
    case "":
    case "not_submitted":
        return which === "consume" ? "not consumed yet" : (which === "agreement" ? "not created on LEZ yet" : "not published yet")
    case "refused_locally": return "refused before sending: " + name
    case "blocked": return "blocked by the operator after review; will not be consumed"
    case "refused_in_simulation": return "LEZ would refuse: " + name
    case "submitted": return "sent, not confirmed"
    case "included": return "in block " + block + ", checking"
    case "reverted": return "LEZ refused it in block " + block + "; fee paid"
    case "dropped": return "not picked up; will retry"
    case "published":
    case "consumed":
    case "applied":
        return "accepted by LEZ (one sequencer on this computer), block " + block
    case "already_published":
    case "already_consumed":
    case "already_applied":
        return "already accepted by LEZ (one sequencer on this computer)"
    case "transitional": return "blocks are landing; reading again"
    case "lez_error": return "LEZ answered something impossible"
    case "unknown": return "sequencer: unknown"
    case "error": return "error"
    }
    return name.length > 0 ? name : step.stage
}

// One LEZ step of an agreement as the view draws it. `which` is "agreement",
// "publish" or "consume". Answers { which, reached, stage, done, tone, text,
// refusal, code_name, tx, tx_short, block, depth, depth_text, fee, fee_text,
// can_send, running, act }:
// - done: the record read back (the step is complete), whatever the sequencer;
// - tone: "ok" (green) only for a readback with the sequencer ok; "busy" while
//   on its way; "warn" for "sequencer: unknown" and refusals that may pass
//   later; "bad" (red) for a permanent refusal, `blocked` and `lez_error`;
//   "neutral" otherwise, and for a readback while the sequencer is down.
function lezStep(a, state, which) {
    var st = a && a.lez ? a.lez[which] : null
    var empty = parseLezStep({})
    var step = st || empty
    var sequencer = sequencerOf(state)
    var readback = READBACK_OF[which] || []
    var reached
    if (which === "agreement")
        reached = true
    else if (which === "publish")
        reached = !!(a && a.package && a.package.verified)
    else
        reached = !!(a && a.package && a.package.verified && a.lez && a.lez.publish
                     && READBACK_OF.publish.indexOf(a.lez.publish.stage) >= 0)
    var out = {
        which: which,
        reached: reached,
        stage: step.stage,
        done: reached && readback.indexOf(step.stage) >= 0,
        tone: "neutral",
        text: "",
        refusal: refusalText(step.code_name),
        code_name: step.code_name,
        tx: step.tx,
        tx_short: shortId(step.tx),
        block: step.block,
        depth: step.depth,
        depth_text: step.depth.length > 0 ? step.depth + (step.depth === "1" ? " block deep" : " blocks deep") : "",
        fee: step.fee,
        fee_text: step.fee.length > 0 ? "fee " + step.fee + (step.refund.length > 0 ? ", refund " + step.refund : "") : "",
        can_send: step.can_send,
        running: step.running,
        act: step.act
    }
    if (!reached)
        return out
    var shown = step.shown_as.length > 0 ? step.shown_as : lezShownAs(which, step)
    if (sequencer === "unknown" || step.stage === "unknown") {
        out.tone = "warn"
        out.text = "sequencer: unknown"
    } else if (out.done && which === "agreement" && agreementRejected(a)) {
        // LEZ holds the record, but this app failed the agreement before any
        // payment (APP 4 create step 4, or the observers): never green.
        out.tone = "neutral"
        out.text = "read back from LEZ, but rejected by this app"
    } else if (out.done) {
        if (sequencer === "down") {
            out.tone = "neutral"
            out.text = "accepted by LEZ" + (step.block.length > 0 ? " at block " + step.block : "")
                     + "; last read at height " + (a.lez.read_at_height || "?") + "; sequencer stopped"
        } else {
            out.tone = "ok"
            out.text = shown
        }
    } else if (step.running || LEZ_BUSY.indexOf(step.stage) >= 0) {
        out.tone = "busy"
        out.text = step.running && step.stage === "not_submitted" ? "sending" : shown
    } else if (step.stage === "blocked" || step.stage === "lez_error") {
        out.tone = "bad"
        out.text = shown
    } else if (step.stage === "" || step.stage === "not_submitted") {
        out.tone = "neutral"
        out.text = shown
    } else {
        // refused_locally, refused_in_simulation, reverted, error and any
        // stage the view does not know: red unless another request may help.
        out.tone = step.can_send ? "warn" : "bad"
        out.text = shown
    }
    return out
}

// The agreement failed (or was closed after failing) before any payment while
// its consumer agreement reads back from LEZ: this app rejected the record
// (APP 4 create step 4) or the observers refused it. Its LEZ row is not green
// (review-app M3).
function agreementRejected(a) {
    if (!a || reached(a) !== 0)
        return false
    return a.stage === "failed" || (a.stage === "closed" && closedFailure(a))
}

// ----------------------------------------------------------- header badges

// { text, tone } for the mode badge.
function modeBadge(state) {
    if (state.mode === "dev")
        return { text: "DEV · REGTEST", tone: "neutral" }
    if (state.mode === "stagenet")
        return { text: "STAGENET", tone: "neutral" }
    return { text: "MODE UNKNOWN", tone: "neutral" }
}

// { visible, text, tone }: shown, in the error colour, whenever state says
// "fake": true.
function fakeBadge(state) {
    return { visible: state.fake === true, text: FAKE_BADGE, tone: "bad" }
}

// { visible, text, tone }: shown, in the warning colour, whenever the backend
// says "override": true (a developer override chose the programs; D5).
function overrideBadge(state) {
    return { visible: state.override === true, text: OVERRIDE_BADGE, tone: "warn" }
}

// { visible, text, tone }: shown, in the error colour, whenever lez.app_paused
// (the admin paused publication for the app; every Publish would end Paused).
function appPausedBadge(state) {
    return { visible: !!(state.lez && state.lez.app_paused), text: APP_PAUSED_BADGE, tone: "bad" }
}

// { visible, text, tone }: shown, in the error colour, whenever
// lez.consumer.paused.
function lezPausedBadge(state) {
    return { visible: !!(state.lez && state.lez.consumer.paused), text: PAUSED_BADGE, tone: "bad" }
}

function setComplete(lez) {
    return lez.set.registered && lez.set.allowed && lez.set.in_consumer
}

// The LEZ state badge: exactly one of, in this order (spec section 6):
// LEZ SETTING UP, SEQUENCER UNKNOWN, SEQUENCER STOPPED, LEZ SETUP FAILED,
// SET NOT REGISTERED, SEQUENCER OK. Answers { key, text, tone }.
// Cases the spec's list does not name: no LEZ state yet reads as unknown; not
// ready with the sequencer ok reads as LEZ SETTING UP (setup still to run).
// 0.2.0: stagenet's own setup registers the set by itself, as dev's does, so
// SET NOT REGISTERED shows only for a stagenet setup that says done without a
// complete set.
function lezStateBadge(state) {
    var lez = state.lez
    if (lez && lez.setup.phase === "running")
        return { key: "setting_up", text: "LEZ SETTING UP", tone: "busy" }
    if (!lez || lez.sequencer === "unknown")
        return { key: "unknown", text: "SEQUENCER UNKNOWN", tone: "bad" }
    if (lez.sequencer === "down")
        return { key: "stopped", text: "SEQUENCER STOPPED", tone: "neutral" }
    if (lez.setup.phase === "failed")
        return { key: "setup_failed", text: "LEZ SETUP FAILED", tone: "bad" }
    var stagenet = lez.deployment === "stagenet" || (lez.deployment === "" && state.mode === "stagenet")
    if (stagenet && lez.setup.phase === "done" && !setComplete(lez))
        return { key: "not_registered", text: "SET NOT REGISTERED", tone: "warn" }
    if (lez.ready)
        return { key: "ok", text: "SEQUENCER OK", tone: "ok" }
    return { key: "setting_up", text: "LEZ SETTING UP", tone: "busy" }
}

// ------------------------------------------------------- Create and actions

// { enabled, reason }: Create only while lez.ready (and the stack runs);
// otherwise the reason, in the badge's order of precedence.
function createGate(state) {
    var badge = lezStateBadge(state)
    var reason = ""
    switch (badge.key) {
    case "setting_up": reason = "LEZ is setting up"; break
    case "unknown": reason = "sequencer: unknown"; break
    case "stopped": reason = "the sequencer is stopped"; break
    case "setup_failed": reason = "LEZ setup failed: try it again"; break
    case "not_registered": reason = "register the observer set on LEZ first"; break
    }
    if (reason.length === 0 && !stackRunning(state))
        reason = "start the stack first"
    if (reason.length === 0 && !(state.lez && state.lez.ready))
        reason = "LEZ is setting up"
    return { enabled: reason.length === 0, reason: reason }
}

// xmrToAtomic(), also capped by the consumer's max_amount_atomic when LEZ
// reports one below 10 XMR.
function createAmount(text, state) {
    var r = xmrToAtomic(text)
    var cap = state && state.lez ? state.lez.consumer.max_amount_atomic : ""
    if (r.ok && cap.length > 0 && compareDecimal(r.atomic, cap) > 0)
        return { ok: false, empty: false, atomic: "",
                 error: "At most " + shortXmr(atomicToXmr(cap)) + " XMR: that is the consumer's cap on LEZ." }
    return r
}

function lezAgreementApplied(a) {
    return !!(a.lez && a.lez.agreement && READBACK_OF.agreement.indexOf(a.lez.agreement.stage) >= 0)
}

function marked(a) {
    return !!(a.marks && (a.marks.suspect_reorg || a.marks.equivocation))
}

// "Payment uncertain": an intent without an outcome. Shown in the warning
// colour, "checking the funder's wallet for this payment", without Pay.
function paymentUncertain(a) {
    return !!(a.pay && a.pay.state === "uncertain")
}

// Whether Pay is offered at all (spec section 4, Payments): the stack runs,
// the stage is bootstrapped, the agreement read back from LEZ, and no payment
// was revealed, intended, sent or left uncertain. Never for failed or closed.
function payVisible(a, state) {
    if (!stackRunning(state) || PAY_STAGES.indexOf(a.stage) < 0)
        return false
    if (!lezAgreementApplied(a))
        return false
    var pay = a.pay ? a.pay.state : "none"
    return PAY_OPEN.indexOf(pay) >= 0
}

function canPay(a, state) {
    if (!payVisible(a, state))
        return false
    if (state.mode === "dev")
        return true
    return state.mode === "stagenet" && state.stack.funder !== null && state.stack.funder.ok_to_pay
}

// Stagenet only: regtest addresses use mainnet prefixes, so dev mode never
// shows one (spec section 4). Again after a reveal; never while a payment
// from the funder is intended, sent or uncertain.
function canReveal(a, state) {
    if (state.mode !== "stagenet" || !stackRunning(state) || PAYABLE.indexOf(a.stage) < 0)
        return false
    if (!lezAgreementApplied(a))
        return false
    var pay = a.pay ? a.pay.state : "none"
    return pay === "none" || pay === "failed" || pay === "external"
}

// "Publish on LEZ": while the publish stage's can_send, the package verified,
// LEZ ready, no mark and nothing running.
function canPublish(a, state) {
    var p = lezStep(a, state, "publish")
    return stackRunning(state) && p.reached && !p.done && p.can_send && !p.running
        && !!(state.lez && state.lez.ready) && !(state.lez && state.lez.app_paused) && !marked(a)
}

// "Consume": while the consume stage's can_send, Publish done, the sequencer
// ok, consumption not paused, no mark and nothing running.
function canConsume(a, state) {
    var c = lezStep(a, state, "consume")
    return stackRunning(state) && c.reached && !c.done && c.can_send && !c.running
        && sequencerOf(state) === "ok" && !(state.lez && state.lez.consumer.paused) && !marked(a)
        && pauseOpen(state).length === 0
}

// The marked agreements, not closed, whose pause is not applied yet:
// `requested` or `failed`. While any is open, Consume is held for every
// agreement, because consumption may not be paused on LEZ (review-app M7).
// The app never sends a failed pause again; the operator runs it from a
// terminal, and closing the marked agreement releases the hold.
function pauseOpen(state) {
    return list(state.agreements).filter(function (a) {
        return marked(a) && a.stage !== "closed" && (a.marks.pause === "requested" || a.marks.pause === "failed")
    })
}

// The marked agreements whose pause failed (`marks.pause` `failed`).
function pauseFailed(state) {
    return pauseOpen(state).filter(function (a) { return a.marks.pause === "failed" })
}

// R3-D5: one operator command for the install's own stagenet deployment, as
// the pilot's lez.admin gives its head: P, the subcommand, A (the deployment
// and the app id), then the command's own options. It runs verbatim in a
// terminal, from any folder. "" without lez.admin, and always in dev: dev
// sends none (Stop and Start dev over reset dev).
function adminCommand(state, subcommand, options) {
    if (!state || state.mode !== "stagenet" || !state.lez || state.lez.deployment === "dev")
        return ""
    var admin = state.lez.admin
    if (!admin)
        return ""
    return admin.prefix + " " + subcommand + " " + admin.args + (str(options).length > 0 ? " " + options : "")
}

// The exact command that pauses consumption for one marked agreement, as text
// to copy (section 4's reorg and equivocation rule). Stagenet only, from
// lez.admin (R3-D5); "" without it.
function pauseCommand(a, state) {
    if (!a)
        return ""
    var reason = (a.marks.equivocation ? "EQUIVOCATION " : "SUSPECT_REORG ") + a.agreement_id.slice(0, 16)
    return adminCommand(state, "consumer-pause", "--reason \"" + reason + "\"")
}

// The operator's commands after consumption was paused on stagenet (APP
// section 4's reorg and equivocation rule, LEZ 8.3), as groups the operator
// chooses between after review: [{ key, title, commands: [line, …] }]. Each
// line runs verbatim (R3-D5): no placeholder and no comment line, so a
// group's text can be pasted into a terminal as it is. [] without lez.admin.
// `cause` is the marked agreement whose mark paused consumption, or null
// (someone else paused it).
function operatorCommandGroups(state, cause) {
    if (adminCommand(state, "show", "").length === 0)
        return []
    var groups = []
    if (cause && cause.marks.equivocation) {
        // The install's own stagenet chain has one observer set, this one:
        // C's config needs at least one set, so it cannot drop it, and
        // consumption stays paused (LEZ 8.3). P stops taking its statements.
        var set = state.lez.set.observer_set_id
        if (/^[0-9a-f]{64}$/.test(set))
            groups.push({ key: "disallow",
                          title: "Equivocation: stop this observer set from publishing. Consumption stays paused: "
                               + "it is this install's only set, and the consumer needs at least one (LEZ 8.3).",
                          commands: [adminCommand(state, "disallow-set", "--set-id " + set + " --emergency")] })
        return groups
    }
    if (cause) {
        groups.push({ key: "falseAlarm", title: "A false alarm, after review: resume consumption.",
                      commands: [adminCommand(state, "consumer-unpause", "--reason \"false alarm\"")] })
        groups.push({ key: "confirmed", title: "A confirmed reorg: block that one agreement for good, then resume.",
                      commands: [adminCommand(state, "block-agreement", "--agreement " + cause.agreement_id
                                              + " --reason \"confirmed reorg\""),
                                 adminCommand(state, "consumer-unpause", "--reason \"agreement blocked\"")] })
        return groups
    }
    groups.push({ key: "resume", title: "After review: resume consumption.",
                  commands: [adminCommand(state, "consumer-unpause", "--reason \"after review\"")] })
    return groups
}

// "Read LEZ again": whenever the stack runs.
function canReadLez(state) {
    return stackRunning(state)
}

// ------------------------------------------------- node certificates (R3-D3)

// The certificate questions to show (0.2.1, design 1.7): every question of
// the current mode, one per node (the bridge keeps one per mode and node; if
// it held two for a node, the newer, later one counts), in NODE_ORDER, any
// other node after them. Each is a card with its own Trust button and
// confirmation.
function nodePinQuestions(state) {
    var pins = list(state ? state.node_pins : null)
    var byNode = {}
    var extra = []
    pins.forEach(function (p) {
        if (p.mode !== state.mode)
            return
        if (!byNode.hasOwnProperty(p.node) && NODE_ORDER.indexOf(p.node) < 0)
            extra.push(p.node)
        byNode[p.node] = p
    })
    return NODE_ORDER.concat(extra).filter(function (n) { return byNode.hasOwnProperty(n) })
                     .map(function (n) { return byNode[n] })
}

// The key of a question (design 1.7: the confirmation key is per node): its
// node and the certificate shown. A new certificate of the same node is a
// new question, so a confirmation or an answer of the old one does not carry
// over to it.
function nodePinKey(pin) {
    return pin ? pin.node + ":" + pin.got : ""
}

// The marks the view keeps per node ({ node: key }: a confirmation open, an
// answer sent), without those whose question went or changed.
function keepNodePinMarks(marks, questions) {
    var keys = {}
    list(questions).forEach(function (q) { keys[q.node] = nodePinKey(q) })
    var kept = {}
    var m = obj(marks) || {}
    for (var node in m) {
        if (m.hasOwnProperty(node) && keys.hasOwnProperty(node) && keys[node] === m[node])
            kept[node] = m[node]
    }
    return kept
}

// A fingerprint in groups of four hex digits ("1490 7145 00eb …"), to read
// and compare; "" for anything else.
function fingerprintGroups(hex) {
    var s = str(hex)
    return /^[0-9a-f]{64}$/.test(s) ? s.match(/.{4}/g).join(" ") : ""
}

// The observers (1-5) whose main or cross-check node is `node` (layout.rs
// ASSIGN).
function nodeObservers(node) {
    var out = []
    for (var i = 0; i < NODE_ASSIGN.length; ++i) {
        if (NODE_ASSIGN[i][0] === node || NODE_ASSIGN[i][1] === node)
            out.push(i + 1)
    }
    return out
}

// The nodes that wait in the current mode, in NODE_ORDER: the pilot's
// nodes.waiting, the nodes of the mode's questions and those its observers
// wait for.
function waitingNodes(state) {
    var set = []
    var add = function (n) { if (n.length > 0 && set.indexOf(n) < 0) set.push(n) }
    if (state && state.nodes)
        state.nodes.waiting.forEach(add)
    nodePinQuestions(state).forEach(function (q) { add(q.node) })
    list(state ? state.stack.observers : null).forEach(function (o) { list(o.waiting_for).forEach(add) })
    return NODE_ORDER.filter(function (n) { return set.indexOf(n) >= 0 })
        .concat(set.filter(function (n) { return NODE_ORDER.indexOf(n) < 0 }))
}

// The observers (1-5) that can run with `waiting` nodes waiting: both of
// their nodes pass (design 1.2 D1).
function runnableObservers(waiting) {
    var w = list(waiting)
    var out = []
    for (var i = 0; i < NODE_ASSIGN.length; ++i) {
        if (w.indexOf(NODE_ASSIGN[i][0]) < 0 && w.indexOf(NODE_ASSIGN[i][1]) < 0)
            out.push(i + 1)
    }
    return out
}

// "a", "a and b", "a, b and c".
function andList(items) {
    var l = list(items)
    if (l.length <= 1)
        return l.join("")
    return l.slice(0, -1).join(", ") + " and " + l[l.length - 1]
}

var NUMBER_WORDS = ["no", "one", "two", "three", "four", "five"]

function numberWord(n) {
    return n >= 0 && n < NUMBER_WORDS.length ? NUMBER_WORDS[n] : String(n)
}

// The host name of "host:port".
function hostName(host) {
    var s = str(host)
    var i = s.lastIndexOf(":")
    return i > 0 ? s.slice(0, i) : s
}

// The question's text (design 1.9, word for word): the node, its host, what
// was wrong with its certificate, that nothing was pinned, the observers that
// wait for it, whether the stack runs without them, and that this may be a
// routine renewal or an attack. The stack-running form when at least
// THRESHOLD observers can run with the mode's waiting nodes, else the
// stack-stopped form. A CA node's question (one with a reason) says what its
// certificate authority found.
function nodePinText(pin, state) {
    var first = "The stagenet node " + pin.node + " (" + pin.host + ") showed a certificate that "
    if (pin.reason === "not_valid_for_name")
        first += "its certificate authority does not vouch for (reason: not valid for " + hostName(pin.host) + ")."
    else if (pin.reason === "expired")
        first += "its certificate authority does not vouch for (reason: expired)."
    else if (pin.reason === "unknown_issuer")
        first += "its certificate authority does not vouch for (reason: unknown issuer)."
    else if (pin.reason === "other")
        first += "its certificate authority does not vouch for."
    else
        first += "is not the one pinned for it."
    var users = nodeObservers(pin.node).map(function (i) { return "observer-" + i })
    var second = users.length === 1
        ? "Nothing was pinned, and the observer that uses this node (" + users[0] + ") waits."
        : "Nothing was pinned, and the observers that use this node (" + andList(users) + ") wait."
    var waiting = waitingNodes(state)
    if (waiting.indexOf(pin.node) < 0)
        waiting.push(pin.node)
    var runnable = runnableObservers(waiting).length
    var third
    if (runnable < THRESHOLD)
        third = "Fewer than three observers could run, so the stack did not start."
    else if (state && (state.stack.phase === "running" || state.stack.phase === "starting"))
        third = "The stack runs with the other " + numberWord(runnable) + ", which is enough to attest."
    else
        // Stopped since (not in design 1.9's two forms): what a start does.
        third = "The stack can run with the other " + numberWord(runnable) + ", which is enough to attest."
    return first + " " + second + " " + third + " This may be a routine renewal of the node's certificate, or an "
        + "attack: someone between this computer and the node showing their own certificate. Trust the new one "
        + "only if you are sure of the network you are on."
}

// The confirmation's text (design 1.9): what trusting it does.
function nodePinConfirmText(pin) {
    return "Trust the new certificate of " + pin.node + " (" + pin.host + ")? The app records it, and the observers "
        + "that use this node start with it now (or at the next start). If it is an attacker's, whoever holds it "
        + "can see and change what the observers that use this node read from it. Nothing is trusted until you "
        + "confirm."
}

// The line under a question once its answer is sent.
function nodePinSentText(state) {
    return stackRunning(state)
        ? "Sent. Waiting for the pilot to record it; the observers that wait for it then start."
        : "Sent. Waiting for the pilot to record it; then start the stack again."
}

// ----------------------------------------------- coordinator, funder, observers

// The nodes earlier in `order` than `chosen` that wait: why the pilot fell
// back (design 1.3 D2).
function passedOver(order, chosen, waiting) {
    var i = order.indexOf(chosen)
    if (i <= 0)
        return []
    return order.slice(0, i).filter(function (n) { return waiting.indexOf(n) >= 0 })
}

function isAre(nodes) {
    return nodes.length === 1 ? " is waiting" : " are waiting"
}

// Stagenet (design 1.3 D2): "Coordinator on boldsuck (kernal is waiting) ·
// funder on monerodevs-3"; "" without the pilot's nodes.
function nodesLine(state) {
    if (!state || state.mode !== "stagenet" || !state.nodes || state.nodes.coordinator.length === 0)
        return ""
    var waiting = waitingNodes(state)
    var c = state.nodes.coordinator
    var cOver = passedOver(COORD_ORDER, c, waiting)
    var line = "Coordinator on " + c + (cOver.length > 0 ? " (" + andList(cOver) + isAre(cOver) + ")" : "")
    var f = state.nodes.funder
    if (f.length === 0)
        return line + " · funder unavailable (no node can take it)"
    var fOver = passedOver(FUNDER_ORDER, f, waiting)
    return line + " · funder on " + f + (fOver.length > 0 ? " (" + andList(fOver) + isAre(fOver) + ")" : "")
}

// "waiting" (its nodes' certificates wait for an answer), "busy" (it answers
// health from its cache while a request runs) or "".
function observerState(o) {
    var h = str(o ? o.health : "").trim()
    if (list(o ? o.waiting_for : null).length > 0 || h === "waiting" || h.indexOf("waiting ") === 0
            || h.indexOf("waiting:") === 0)
        return "waiting"
    if ((o && o.busy) || h === "busy" || h.indexOf("busy ") === 0)
        return "busy"
    return ""
}

// "Observers: 3 of 5 running · 2 waiting for an answer about monerodevs-2's
// certificate" (design 1.7), while the stack runs; "" otherwise.
function observerSummary(state) {
    var obs = list(state ? state.stack.observers : null)
    if (!state || !stackRunning(state) || obs.length === 0)
        return ""
    var waiting = []
    var nodes = []
    var running = 0
    obs.forEach(function (o, i) {
        if (observerState(o) === "waiting") {
            waiting.push(i)
            o.waiting_for.forEach(function (n) { if (nodes.indexOf(n) < 0) nodes.push(n) })
        } else if (str(o.health).trim() !== "stopped") {
            ++running
        }
    })
    var line = "Observers: " + running + " of " + obs.length + " running"
    if (waiting.length === 0)
        return line
    if (nodes.length === 0)
        nodes = waitingNodes(state)
    nodes = NODE_ORDER.filter(function (n) { return nodes.indexOf(n) >= 0 })
        .concat(nodes.filter(function (n) { return NODE_ORDER.indexOf(n) < 0 }))
    if (nodes.length === 0)
        return line + " · " + waiting.length + " waiting"
    return line + " · " + waiting.length + " waiting for an answer about "
        + andList(nodes.map(function (n) { return n + "'s" })) + (nodes.length === 1 ? " certificate" : " certificates")
}

// "18:58": a unix time (seconds, digits) in this computer's local time; "".
function clockTime(unix) {
    var s = digits(unix)
    if (s.length === 0 || s.length > 12)
        return ""
    var d = new Date(Number(s) * 1000)
    var two = function (n) { return (n < 10 ? "0" : "") + n }
    return two(d.getHours()) + ":" + two(d.getMinutes())
}

// Design 3.6: "busy checking the payment (since 18:58)".
function busyWords(busy) {
    var what = "busy"
    switch (busy ? busy.what : "") {
    case "attest":
    case "candidate": what = "busy checking the payment"; break
    case "bootstrap": what = "busy setting up an agreement"; break
    case "close": what = "busy closing an agreement"; break
    case "prescan": what = "busy pre-scanning a payment's wallet"; break
    }
    var since = clockTime(busy ? busy.since : "")
    return since.length > 0 ? what + " (since " + since + ")" : what
}

// The observer's row in words: waiting (the pilot's words, design 1.6:
// "waiting: the certificate of N changed"), busy (design 3.6) or the pilot's
// friendly words; then "(as of 18:57)" when its health came from a cache
// older than two minutes. `now` is unix seconds (0: not known).
function observerWords(o, now) {
    var words
    var s = observerState(o)
    if (s === "waiting") {
        var f = str(o.friendly)
        if (f.indexOf("waiting") === 0)
            words = f
        else if (o.waiting_for.length === 1)
            words = "waiting: the certificate of " + o.waiting_for[0] + " changed"
        else if (o.waiting_for.length > 1)
            words = "waiting: the certificates of " + andList(o.waiting_for) + " changed"
        else
            words = "waiting"
    } else if (s === "busy") {
        words = o.busy ? busyWords(o.busy) : (str(o.friendly).length > 0 ? o.friendly : "busy")
    } else {
        words = str(o ? o.friendly : "").length > 0 ? o.friendly : friendlyReply(o ? o.health : "", 0, 10)
    }
    var asOf = digits(o ? o.as_of : "")
    if (asOf.length > 0 && num(now) > 0 && num(now) - Number(asOf) > AS_OF_STALE_SECONDS)
        words += " (as of " + clockTime(asOf) + ")"
    return words
}

// The observer row's badge tone: "ok", "bad", "busy", "waiting" (neutral: it
// waits for the user's answer, design 1.7) or "wait" (retrying).
function observerTone(o) {
    var s = observerState(o)
    if (s === "waiting")
        return "waiting"
    if (s === "busy")
        return "busy"
    var t = healthTone(o ? o.health : "")
    return t === "neutral" ? "wait" : t
}

// ------------------------------------------------------- the sequencer

// The LEZ sequencer's line (design 5.3 D18): { text, tone }. Height and block
// interval follow when known. "failed its identity check" only for the four
// identity reasons.
function sequencerLine(lez) {
    if (!lez)
        return { text: "", tone: "neutral" }
    var words
    var tone = "neutral"
    if (lez.sequencer === "ok") {
        words = "ok"
        tone = "ok"
    } else {
        switch (lez.sequencer_reason) {
        case "never_started": words = "not started yet"; break
        case "older_version": words = "not started: this chain was made by an earlier version of the app"; tone = "warn"; break
        case "binaries_changed": words = "not started: its programs are not the ones this chain was set up with"; tone = "warn"; break
        case "port_held": words = "failed its identity check: another program holds its port"; tone = "bad"; break
        case "not_ours": words = "failed its identity check: the process is not this app's sequencer"; tone = "bad"; break
        case "other_chain": words = "failed its identity check: it serves a different chain"; tone = "bad"; break
        case "unreadable": words = "failed its identity check: it could not be checked"; tone = "bad"; break
        default:
            // A pilot that gives no reason (0.2.0): stopped, or unknown.
            if (lez.sequencer === "down") {
                words = "stopped"
            } else {
                words = "unknown"
                tone = "bad"
            }
        }
    }
    var parts = ["Sequencer: " + words]
    if (lez.height.length > 0)
        parts.push("height " + lez.height)
    if (lez.block_interval.length > 0)
        parts.push("a block every " + lez.block_interval)
    return { text: parts.join(" · "), tone: tone }
}

// Design 5.2 D17: a chain an earlier version of the app made. { visible,
// text, offerReset }: dev offers Start dev over beside the message; stagenet
// has no button (the app does not delete stagenet chains).
function olderChain(state) {
    var lez = state ? state.lez : null
    if (!lez || (lez.setup.phase !== "older_version" && lez.sequencer_reason !== "older_version"))
        return { visible: false, text: "", offerReset: false }
    var stagenet = lez.deployment === "stagenet" || (lez.deployment === "" && state.mode === "stagenet")
    if (stagenet)
        return { visible: true, offerReset: false,
                 text: "This stagenet chain was made by an earlier version of the app. The app does not delete "
                     + "stagenet chains, which hold keys and may hold coins; see the README, 'A stagenet chain from "
                     + "an earlier version'." }
    return { visible: true, offerReset: true,
             text: "This Dev chain was made by an earlier version of the app. Press Start dev over to make a new "
                 + "one (Dev holds test data only)." }
}

// "Pre-checked here" (the package) and "Accepted by LEZ" (the readback) are
// two separate lines; "" when there is nothing to say.
function precheckedLine(a) {
    return a.package && a.package.verified
        ? "Pre-checked here: " + a.package.approvals + " observer approvals verified on this computer" : ""
}

// Only a readback under an ok sequencer says "Accepted by LEZ". Under
// `unknown` the identity check failed, so the record may not be LEZ's: no
// success is claimed. Under `down` it is what was last read (review-app M4).
function acceptedLine(a, state) {
    var p = lezStep(a, state, "publish")
    if (!p.done)
        return ""
    var seq = sequencerOf(state)
    var block = p.block.length > 0 ? " at block " + p.block : ""
    if (seq === "unknown" || p.stage === "unknown")
        return "Last read: the publish record" + block + "; sequencer: unknown (not confirmed)"
    if (seq === "down")
        return "Last read: published" + block + "; last read at height " + (a.lez.read_at_height || "?")
            + "; sequencer stopped"
    if (p.tone !== "ok")
        return ""
    return "Accepted by LEZ" + (p.block.length > 0 ? " in block " + p.block : "")
        + (p.depth_text.length > 0 ? ", " + p.depth_text : "")
}

// The "Workflow completed on LEZ" panel, or null before the consume readback.
function consumedPanel(a, state) {
    var c = lezStep(a, state, "consume")
    if (!c.done)
        return null
    var act = c.act || parseLezStep({ act: {} }).act
    var block = c.block || act.completed_at_lez_height || "?"
    var seq = sequencerOf(state)
    var title = "Workflow completed on LEZ"
    var text = "C wrote its valueless 'workflow completed' record for this agreement in block "
             + block + ". No token was minted, and nothing can be redeemed."
    if (seq === "unknown" || c.stage === "unknown") {
        // No success under unknown (APP 4): only what was last read.
        title = "Not confirmed: sequencer unknown"
        text = "Last read: C's record at block " + block + "; sequencer: unknown (not confirmed)."
    } else if (seq === "down") {
        title = "Workflow completed on LEZ, as last read"
        text = "Last read at height " + (a.lez.read_at_height || "?") + ": C's valueless 'workflow completed' "
             + "record for this agreement in block " + block + "; sequencer stopped. "
             + "No token was minted, and nothing can be redeemed."
    }
    return {
        title: title,
        text: text,
        action_reference: act.action_reference,
        action_reference_short: shortId(act.action_reference),
        beneficiary: "the admin account",
        beneficiary_id: act.beneficiary,
        beneficiary_short: shortId(act.beneficiary),
        statement_hash: act.statement_hash,
        statement_hash_short: shortId(act.statement_hash),
        depth_text: c.depth_text,
        confirmed: c.tone === "ok"
    }
}

// The lines under a SUSPECT_REORG or equivocation alert, [] without a mark.
function markLines(a) {
    if (!marked(a))
        return []
    var lines = ["Publish and Consume are off for this agreement"]
    if (a.marks.pause === "applied")
        lines.push("consumption is paused for the app")
    else if (a.marks.pause === "failed") {
        // Section 6's words, then what they mean: the app never sends it
        // again, and the exact command is on the environment card (M7).
        lines.push("the pause failed: run it from a terminal")
        lines.push("consumption is NOT paused")
    }
    else if (a.marks.pause === "requested")
        lines.push("pausing consumption for the app")
    return lines
}

// ------------------------------------------------------ environment: LEZ

// Dev setup steps: [{ step, status: "done"|"busy"|"failed"|"pending",
// code_name }].
function lezSetupSteps(state) {
    var lez = state.lez
    var phase = lez ? lez.setup.phase : "not_started"
    var current = lez ? LEZ_SETUP_STEPS.indexOf(lez.setup.step) : -1
    return LEZ_SETUP_STEPS.map(function (name, i) {
        var status = "pending"
        if (phase === "done")
            status = "done"
        else if ((phase === "running" || phase === "failed") && current >= 0)
            status = i < current ? "done" : (i === current ? (phase === "running" ? "busy" : "failed") : "pending")
        return { step: name, status: status, code_name: status === "failed" ? lez.setup.code_name : "" }
    })
}

// "Try again" after a failed setup (lez_setup); 0.2.0: stagenet too, since
// stagenet sets up its own chain as dev does.
function canRetrySetup(state) {
    return (state.mode === "dev" || state.mode === "stagenet") && stackRunning(state) && !!state.lez
        && state.lez.setup.phase === "failed"
}

// The stagenet setup's time, while it is still to run or runs (spec section 6:
// "about 4-5 minutes"); "" once done, in dev, or without LEZ state.
function stagenetSetupLine(state) {
    if (state.mode !== "stagenet")
        return ""
    var phase = state.lez ? state.lez.setup.phase : "not_started"
    if (phase === "running")
        return "Setting up this computer's own stagenet LEZ chain: " + STAGENET_SETUP_TIME + " on 15 s blocks."
    if (phase === "not_started")
        return "The first stagenet start sets up this computer's own stagenet LEZ chain: "
            + STAGENET_SETUP_TIME + " on 15 s blocks. It is local and costs no coins."
    return ""
}

// Stagenet: "Register on LEZ" while the set is not registered, allowed and in
// the consumer; needs the stack running and the sequencer ok.
function canRegister(state) {
    return state.mode === "stagenet" && stackRunning(state) && !!state.lez
        && state.lez.sequencer === "ok" && state.lez.setup.phase !== "running" && !setComplete(state.lez)
}

// Dev: "Start dev over" only while the stack is stopped.
function canResetDev(state) {
    return state.mode === "dev" && state.stack.phase === "stopped"
}

// ---------------------------------------------------------- observer words

var WAIT_PAYMENT = ["TxNotFound", "TxInPool"]
var CANT_CHECK = ["DaemonUnreachable", "DaemonError", "DaemonUntrusted", "DaemonNotSynced", "StaleTip",
                  "DaemonBehind", "OutputLocked", "DepositBlockMismatch", "DepositViewMismatch",
                  "WalletSyncing", "WalletDaemonMismatch", "WalletUnavailable", "DaemonDisagreement",
                  "AmountDisagreement", "CrossCheckUnavailable", "StorageError", "SigningFailed",
                  "RandomnessUnavailable"]
var MISMATCH = ["NotPaidToAgreement", "WrongAmount", "AmbiguousOutputs", "Coinbase", "NonZeroUnlockTime",
                "OutputIndexOutOfRange", "RestoreHeightAboveDeposit", "DoubleSpendSeen"]
var MISCONFIGURED = ["WrongNetwork", "WrongChain", "UnsupportedHardFork"]
var ALARM = ["Equivocation", "CandidateLocked", "SuspectReorg", "SUSPECT_REORG"]

// "retryable Shallow" -> "Shallow"; "signed" -> "".
function reason(reply) {
    var parts = str(reply).trim().split(/\s+/)
    return parts.length > 1 ? parts[1] : ""
}

// The contract's plain words for a reply (spec section 4). The pilot sends
// them as `friendly`; this is what the view says when it does not.
function friendlyReply(reply, confirmations, k) {
    var r = str(reply).trim()
    var why = reason(r)
    if (r.length === 0)
        return "no answer yet"
    if (r === "signed")
        return "signed"
    if (r === "accepted")
        return "accepted the agreement"
    if (WAIT_PAYMENT.indexOf(why) >= 0)
        return "waiting for the payment to be mined"
    if (why === "Shallow")
        return Math.max(0, confirmations) + " of " + k + " confirmations"
    if (CANT_CHECK.indexOf(why) >= 0 || r.indexOf("unreachable") === 0)
        return "can't check right now (retrying)"
    if (MISMATCH.indexOf(why) >= 0)
        return "this payment doesn't match the agreement"
    if (MISCONFIGURED.indexOf(why) >= 0)
        return "observer misconfigured"
    if (ALARM.indexOf(why) >= 0 || r.indexOf("SUSPECT_REORG") >= 0)
        return "conflict: the operator must look at this observer"
    return r
}

// "ok", "wait" (amber: retrying or not answered yet), "bad" (a refusal) or
// "alarm" (equivocation, a locked candidate, a suspected reorg: red alert).
function replyTone(reply) {
    var r = str(reply).trim()
    var why = reason(r)
    if (ALARM.indexOf(why) >= 0 || r.indexOf("SUSPECT_REORG") >= 0)
        return "alarm"
    if (r === "signed" || r === "accepted")
        return "ok"
    if (r.indexOf("rejected") === 0 || r.indexOf("signed, but") === 0)
        return "bad"
    return "wait"
}

function healthTone(health) {
    var h = str(health).trim()
    if (h === "ok")
        return "ok"
    if (h.indexOf("rejected") === 0)
        return "bad"
    if (h.length === 0)
        return "neutral"
    return "wait"
}

// -------------------------------------------------------------- what can be done

function stackRunning(state) {
    return state.stack.phase === "running"
}

function canClose(a, state) {
    return stackRunning(state) && a.stage !== "closed"
}

// ---------------------------------------------------------------- display

// "1a2b3c4d…5e6f7a" for a long hex string; short ones unchanged.
function shortHex(hex) {
    var s = str(hex)
    return s.length > 16 ? s.slice(0, 8) + "…" + s.slice(-6) : s
}

// An id shortened as "abcd…wxyz" (spec section 6: the zone id, program and
// account ids, tx hashes, action references, statement hashes). Only hex or
// base58 ids are shortened; anything else (a path, free text) gives "".
function shortId(id) {
    var s = idText(id)
    return s.length > 10 ? s.slice(0, 4) + "…" + s.slice(-4) : s
}

// --------------------------------------------------------------------- QR

// The dark runs of a QR matrix {size, rows: ["0101…", …]}, so the view draws
// a rectangle per run rather than per module (no Canvas, no image: Basecamp's
// QML sandbox has neither for a plugin). null when the matrix is malformed.
function qrRuns(qr) {
    var q = obj(qr)
    if (!q)
        return null
    var size = num(q.size)
    var rows = list(q.rows)
    if (size < 21 || size > 177 || rows.length !== size)
        return null
    var runs = []
    for (var r = 0; r < size; ++r) {
        var row = rows[r]
        if (typeof row !== "string" || row.length !== size || !/^[01]+$/.test(row))
            return null
        var c = 0
        while (c < size) {
            if (row.charAt(c) === "1") {
                var start = c
                while (c < size && row.charAt(c) === "1")
                    ++c
                runs.push({ r: r, c: start, n: c - start })
            } else {
                ++c
            }
        }
    }
    return { size: size, runs: runs }
}

// The funder_details reply (stagenet only; X03): { ok, error, address, uri,
// qr, balance_xmr }. Only a standard stagenet address (95 base58 characters
// starting with 5) is shown: a mainnet-format (regtest) address never is (RS
// L4). The URI must be exactly monero:<address>, with no amount; a QR that
// does not match it is dropped. The note shown is the view's own text,
// FUNDER_NO_VALUE, never the pilot's.
function parseFunder(json, mode) {
    var raw
    try {
        raw = obj(JSON.parse(str(json)))
    } catch (e) {
        raw = null
    }
    if (!raw)
        return { ok: false, error: "The pilot's answer could not be read." }
    if (str(raw.error).length > 0)
        return { ok: false, error: noPath(raw.error) }
    if (mode !== "stagenet")
        return { ok: false, error: "The funder exists only in stagenet mode." }
    var address = str(raw.address)
    if (!/^5[1-9A-HJ-NP-Za-km-z]{94}$/.test(address))
        return { ok: false, error: "The pilot's answer is not a stagenet address: it is not shown." }
    if (raw.network !== undefined && raw.network !== "stagenet")
        return { ok: false, error: "The pilot's answer is not for stagenet: it is not shown." }
    var uri = str(raw.uri)
    var balance = str(raw.balance)
    return {
        ok: true,
        error: "",
        address: address,
        uri: uri === "monero:" + address ? uri : "",
        qr: uri === "monero:" + address ? qrRuns(raw.qr) : null,
        balance_xmr: /^[0-9]+\.[0-9]{1,12}$/.test(balance) ? balance : ""
    }
}

// The reveal_payment reply, checked: { ok, error, address, amount_xmr,
// amount_atomic, uri, qr }. Kept only by the open panel.
function parsePayment(json) {
    var raw
    try {
        raw = obj(JSON.parse(str(json)))
    } catch (e) {
        raw = null
    }
    if (!raw)
        return { ok: false, error: "The pilot's answer could not be read." }
    if (str(raw.error).length > 0)
        return { ok: false, error: str(raw.error) }
    var p = {
        ok: true,
        error: "",
        address: str(raw.address),
        amount_xmr: str(raw.amount_xmr),
        amount_atomic: digits(raw.amount_atomic),
        uri: str(raw.uri),
        qr: qrRuns(raw.qr)
    }
    if (p.address.length === 0 || p.amount_xmr.length === 0 || p.uri.indexOf("monero:") !== 0)
        return { ok: false, error: "The pilot's payment details are incomplete." }
    return p
}
