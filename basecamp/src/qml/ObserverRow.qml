pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Layouts

import Logos.Theme
import Logos.Controls

import "alpha.js" as Alpha

// One observer of the stack: its health in plain words, the heights it sees,
// how many agreements it holds and has signed, and any agreement it marked
// SUSPECT_REORG (spec section 6). 0.2.1: an observer that waits for the
// user's answer about a node's certificate (design 1.7, a neutral tone, never
// an error) and one that is busy with a request (design 3.6: what and since
// when, never "not answering"); "(as of …)" when its health is an old cache.
ColumnLayout {
    id: row
    objectName: "xmrAlpha.observer." + number

    property int number: 0
    property var observer: null
    property bool showCrossCheck: false
    // Unix seconds now, from the card's clock (0: not known), for "(as of …)".
    property real now: 0

    readonly property var o: observer || ({ id: "", health: "", friendly: "", daemon_height: "",
                                            cross_check: "", open: 0, signed: 0, suspect: [],
                                            waiting_for: [], busy: null, as_of: "" })
    readonly property string tone: Alpha.observerTone(o)

    spacing: Theme.spacing.tiny

    Rectangle {
        Layout.fillWidth: true
        Layout.preferredHeight: Theme.size.borderWidth
        color: Theme.palette.border
    }

    RowLayout {
        Layout.fillWidth: true
        spacing: Theme.spacing.small

        LogosText {
            text: row.o.id.length > 0 ? row.o.id : qsTr("observer %1").arg(row.number)
            font.weight: Theme.typography.weightBold
        }
        LogosBadge {
            objectName: "xmrAlpha.observer." + row.number + ".health"
            text: row.tone === "ok" ? qsTr("READY") : row.tone === "bad" ? qsTr("REFUSING")
                : row.tone === "waiting" ? qsTr("WAITING") : row.tone === "busy" ? qsTr("BUSY") : qsTr("RETRYING")
            // Retrying is amber: an observer that cannot check yet is waiting,
            // not failing. Waiting for the user's answer is neutral; busy is
            // at work (the theme's info colour).
            color: row.tone === "ok" ? Theme.palette.success
                 : row.tone === "bad" ? Theme.palette.error
                 : row.tone === "waiting" ? Theme.palette.textSecondary
                 : row.tone === "busy" ? Theme.palette.info : Theme.palette.warning
            borderColor: color
        }
        Item { Layout.fillWidth: true }
    }

    LogosText {
        objectName: "xmrAlpha.observer." + row.number + ".friendly"
        Layout.fillWidth: true
        text: Alpha.observerWords(row.o, row.now)
        color: Theme.palette.textSecondary
        font.pixelSize: Theme.typography.secondaryText
        wrapMode: Text.Wrap
    }

    LogosText {
        objectName: "xmrAlpha.observer." + row.number + ".details"
        Layout.fillWidth: true
        text: {
            var parts = [qsTr("height %1").arg(row.o.daemon_height.length > 0 ? row.o.daemon_height : "?")]
            if (row.showCrossCheck)
                parts.push(row.o.cross_check.length > 0 ? qsTr("cross-check %1").arg(Alpha.noPath(row.o.cross_check))
                                                        : qsTr("no cross-check node"))
            parts.push(qsTr("%1 open · %2 signed").arg(row.o.open).arg(row.o.signed))
            return parts.join(" · ")
        }
        color: Theme.palette.textTertiary
        font.pixelSize: Theme.typography.secondaryText
        wrapMode: Text.Wrap
    }

    LogosText {
        objectName: "xmrAlpha.observer." + row.number + ".suspect"
        Layout.fillWidth: true
        visible: row.o.suspect.length > 0
        text: qsTr("SUSPECT_REORG on %1: the operator must review it.")
                  .arg(row.o.suspect.map(Alpha.shortId).filter(function (x) { return x.length > 0 }).join(", "))
        color: Theme.palette.error
        font.pixelSize: Theme.typography.secondaryText
        font.weight: Theme.typography.weightBold
        wrapMode: Text.Wrap
    }
}
