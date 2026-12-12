pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Layouts

import Logos.Theme
import Logos.Controls

import "alpha.js" as Alpha

// One observer of the stack: its health in plain words, the heights it sees,
// how many agreements it holds and has signed, and any agreement it marked
// SUSPECT_REORG (spec section 6).
ColumnLayout {
    id: row
    objectName: "xmrAlpha.observer." + number

    property int number: 0
    property var observer: null
    property bool showCrossCheck: false

    readonly property var o: observer || ({ id: "", health: "", friendly: "", daemon_height: "",
                                            cross_check: "", open: 0, signed: 0, suspect: [] })
    readonly property string tone: Alpha.healthTone(o.health)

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
            text: row.tone === "ok" ? qsTr("READY") : row.tone === "bad" ? qsTr("REFUSING") : qsTr("RETRYING")
            // Retrying is amber: an observer that cannot check yet is waiting,
            // not failing.
            color: row.tone === "ok" ? Theme.palette.success
                 : row.tone === "bad" ? Theme.palette.error : Theme.palette.warning
            borderColor: color
        }
        Item { Layout.fillWidth: true }
    }

    LogosText {
        objectName: "xmrAlpha.observer." + row.number + ".friendly"
        Layout.fillWidth: true
        text: row.o.friendly.length > 0 ? row.o.friendly : Alpha.friendlyReply(row.o.health, 0, 10)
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
