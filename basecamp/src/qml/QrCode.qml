pragma ComponentBehavior: Bound

import QtQuick

// A monero: link as a QR code (the payment link, or the funder's address), drawn from the pilot's matrix (reveal_payment's
// qr.rows) with one Rectangle per dark run: no Canvas, no image provider and
// no network, which a plugin view in Basecamp does not get.
//
// Black on white with a four-module quiet zone, whatever the theme: scanners
// need the contrast and the margin, so these two colours are deliberately not
// Theme colours.
Rectangle {
    id: qr

    // Alpha.qrRuns() of the matrix: { size, runs: [{ r, c, n }] }.
    property var code: null
    // The most the code may take; it shrinks with the page.
    property real maximumSide: 240
    // What a screen reader says: the payment link by default; the funder card
    // names its address.
    property string label: qsTr("QR code of the payment link")

    readonly property int size: code ? code.size : 0
    readonly property int quiet: 4
    readonly property int moduleSize: size > 0 ? Math.max(2, Math.floor(maximumSide / (size + 2 * quiet))) : 0
    readonly property int runCount: code ? code.runs.length : 0

    implicitWidth: (size + 2 * quiet) * moduleSize
    implicitHeight: implicitWidth
    width: implicitWidth
    height: implicitHeight
    color: "white"
    visible: size > 0

    Accessible.role: Accessible.Graphic
    Accessible.name: qr.label

    Repeater {
        model: qr.code ? qr.code.runs : []

        delegate: Rectangle {
            required property var modelData
            x: (qr.quiet + modelData.c) * qr.moduleSize
            y: (qr.quiet + modelData.r) * qr.moduleSize
            width: modelData.n * qr.moduleSize
            height: qr.moduleSize
            color: "black"
            antialiasing: false
        }
    }
}
