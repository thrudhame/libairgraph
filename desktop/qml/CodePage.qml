import QtQuick 2.15
import QtQuick.Layouts 1.15
import QtQuick.Dialogs 1.3 as Native

TaskBody {
    id: code
    property var tools
    property string card
    property string confirmation
    signal invitations()
    inset: width < 400 ? 12 : 24
    gap: 8
    function updateCode() {
        confirmation = ""
        if (visible && card)
            tools.setCard(card)
    }
    onVisibleChanged: updateCode()
    onCardChanged: updateCode()
    Native.FileDialog {
        id: exportImage
        title: "Save public card QR"
        selectExisting: false
        nameFilters: ["PNG image (*.png)"]
        onAccepted: if (code.visible && code.tools.saveImage(fileUrl)) code.confirmation = "Image saved."
    }
    Connections {
        target: code
        function onVisibleChanged() { if (!code.visible) exportImage.close() }
    }
    PlainLabel {
        Layout.fillWidth: true
        Layout.minimumHeight: 56
        verticalAlignment: Text.AlignVCenter
        horizontalAlignment: Text.AlignHCenter
        font.pixelSize: 16
        color: code.tools.error ? "#982c2c" : "#576575"
        text: code.tools.error || code.confirmation || (code.card
              ? "Show this code in person or copy it to share in another app." : "Preparing your code...")
    }
    Image {
        objectName: "cardQr"
        readonly property int side: code.tools.imageSize ? code.tools.displaySize(Math.floor(parent.width)) : 0
        source: code.tools.imageSize ? "image://card/public-" + code.tools.revision : ""
        cache: false
        smooth: false
        Layout.alignment: Qt.AlignHCenter
        Layout.preferredWidth: side
        Layout.preferredHeight: side
    }
    RowLayout {
        spacing: 10
        enabled: code.tools.imageSize > 0
        ActionButton {
            objectName: "copyQr"
            text: "Copy QR image"
            symbol: "copy"
            compact: true
            onClicked: if (code.tools.copyImage()) code.confirmation = "QR image copied. Paste it into a message to your friend."
        }
        ActionButton {
            objectName: "saveQr"
            text: "Save image"
            symbol: "photo"
            compact: true
            secondary: true
            onClicked: exportImage.open()
        }
    }
    RowLayout {
        spacing: 10
        ActionButton {
            objectName: "copyCard"
            text: "Copy card text"
            link: true
            enabled: !!code.card
            onClicked: {
                code.tools.copy(code.card)
                code.confirmation = "Card text copied. Paste it into a message to your friend."
            }
        }
        ActionButton { objectName: "viewInvitations"; text: "View invitations"; link: true; onClicked: code.invitations() }
    }
}
