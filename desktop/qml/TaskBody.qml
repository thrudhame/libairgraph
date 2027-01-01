import QtQuick 2.15
import QtQuick.Controls 2.15
import QtQuick.Layouts 1.15

ScrollView {
    id: body
    default property alias items: stack.data
    property string symbol
    property string heading
    property string description
    property string error
    property int inset: width < 400 ? 16 : 32
    property bool centered: true
    property int gap: 12
    clip: true
    implicitHeight: 0
    bottomPadding: 28
    contentWidth: availableWidth
    contentHeight: Math.max(availableHeight, stack.height)
    onVisibleChanged: if (visible) contentItem.contentY = 0
    // The content can grow beyond the window for long introductions or errors.
    Item {
        width: body.availableWidth
        height: body.contentHeight
        // Center the group, not the layout itself: wrapping text changes the
        // implicit height while Qt is still arranging the column.
        Item {
            anchors.horizontalCenter: parent.horizontalCenter
            anchors.verticalCenter: body.centered ? parent.verticalCenter : undefined
            width: Math.min(480, parent.width - 2 * body.inset)
            height: stack.height
            ColumnLayout {
                id: stack
                width: parent.width
                spacing: body.gap
                Glyph {
                    visible: !!body.symbol
                    symbol: body.symbol
                    implicitWidth: 52
                    Layout.alignment: Qt.AlignHCenter
                    Layout.bottomMargin: 10
                }
                PlainLabel {
                    visible: !!text
                    text: body.heading
                    font.bold: true
                    font.pixelSize: 26
                    horizontalAlignment: Text.AlignHCenter
                    Layout.fillWidth: true
                }
                PlainLabel {
                    visible: !!text
                    text: body.description
                    horizontalAlignment: Text.AlignHCenter
                    font.pixelSize: 16
                    lineHeight: 1.2
                    color: "#576575"
                    Layout.fillWidth: true
                    Layout.bottomMargin: 16
                }
                PlainLabel {
                    visible: !!text
                    text: body.error
                    horizontalAlignment: Text.AlignHCenter
                    color: "#982c2c"
                    Layout.fillWidth: true
                }
            }
        }
    }
}
