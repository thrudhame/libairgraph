import QtQuick 2.15
import QtQuick.Controls 2.15
import QtQuick.Layouts 1.15

TextField {
    id: field
    property bool rounded: false
    implicitWidth: 1
    implicitHeight: 50
    Layout.fillWidth: true
    selectByMouse: true
    leftPadding: 16
    rightPadding: 16
    font.pixelSize: 17
    color: "#1c2837"
    background: Rectangle {
        border.color: field.activeFocus ? "#295e9e" : "#cbd4de"
        radius: field.rounded ? height / 2 : 11
    }
}
