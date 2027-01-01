import QtQuick 2.15

Rectangle {
    property string nickname
    readonly property string initial: (Array.from(nickname)[0] || "").toUpperCase()
    implicitWidth: 54
    implicitHeight: implicitWidth
    radius: width / 2
    color: "#e8edf3"
    PlainLabel {
        anchors.centerIn: parent
        visible: parent.nickname.length > 0
        text: parent.initial
        font.bold: true
        font.pixelSize: parent.width * 0.38
        color: "#44566c"
    }
    Glyph { anchors.centerIn: parent; visible: !parent.nickname; symbol: "message"; ink: "#44566c" }
}
