import QtQuick 2.15
import QtQuick.Controls 2.15
import QtQuick.Layouts 1.15

Button {
    id: action
    property string symbol
    property string hint
    property bool secondary: false
    property bool link: false
    property bool round: false
    property bool compact: false
    property bool active: false
    readonly property color ink: link ? (round && !active ? "#576575" : "#295e9e") : secondary ? "#295e9e" : "white"
    implicitHeight: round && link ? 42 : link ? 44 : compact ? 49 : 54
    implicitWidth: round ? (compact ? 34 : implicitHeight) : 1
    Layout.fillWidth: !round
    padding: 0
    opacity: enabled ? 1 : 0.48
    hoverEnabled: true
    Accessible.name: text
    ToolTip.visible: round && hovered
    ToolTip.text: text
    background: Rectangle {
        radius: action.round ? height / 2 : 12
        color: action.link ? (action.hovered || action.active ? "#edf3fa" : "transparent")
                           : action.secondary ? (action.down || action.hovered ? "#dfeafa" : "#edf3fa")
                                              : (action.down || action.hovered ? "#204f86" : "#295e9e")
        border.width: action.visualFocus ? 2 : 0
        border.color: "#4994cf"
    }
    contentItem: Item {
        Row {
            anchors.centerIn: parent
            spacing: action.compact ? 6 : 10
            Glyph {
                visible: action.symbol !== "" && (action.round || action.width > 150)
                symbol: action.symbol
                ink: action.ink
                anchors.verticalCenter: parent.verticalCenter
            }
            PlainLabel {
                visible: !action.round
                text: action.text
                color: action.ink
                font.bold: true
                font.pixelSize: action.width < 165 ? 13 : action.link ? 15 : action.compact ? 16 : 17
                anchors.verticalCenter: parent.verticalCenter
            }
            PlainLabel {
                visible: action.hint !== "" && action.width >= 280
                text: action.hint
                color: action.ink
                font.pixelSize: 13
                anchors.verticalCenter: parent.verticalCenter
            }
        }
    }
}
