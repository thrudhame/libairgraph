import QtQuick 2.15
import QtQuick.Controls 2.15
import QtQuick.Layouts 1.15

ItemDelegate {
    id: row
    property string subtitle
    property string symbol
    property string nickname
    property string badge
    implicitHeight: 86
    implicitWidth: 1
    Layout.fillWidth: true
    hoverEnabled: true
    padding: 0
    Accessible.name: text + ". " + subtitle
    background: Rectangle {
        radius: 18
        color: row.hovered || row.down ? "#f1f3f6" : "transparent"
        border.color: "#295e9e"
        border.width: row.visualFocus ? 2 : 0
    }
    contentItem: RowLayout {
        spacing: 14
        Avatar { visible: !row.symbol; nickname: row.nickname }
        Glyph { visible: !!row.symbol; symbol: row.symbol; ink: "#576575" }
        ColumnLayout {
            spacing: 3
            RowLayout {
                PlainLabel {
                    text: row.text
                    font.pixelSize: 18
                    font.bold: true
                    Layout.fillWidth: true
                    maximumLineCount: 1
                    elide: Text.ElideRight
                }
                PlainLabel { visible: !!row.badge; text: row.badge; color: "#295e9e"; font.pixelSize: 13 }
            }
            PlainLabel {
                text: row.subtitle
                visible: !!text
                color: "#576575"
                Layout.fillWidth: true
                maximumLineCount: 2
                elide: Text.ElideRight
            }
        }
    }
}
