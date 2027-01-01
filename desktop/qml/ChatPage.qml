import QtQuick 2.15
import QtQuick.Controls 2.15
import QtQuick.Layouts 1.15

ColumnLayout {
    id: chat
    property var backend
    property string nickname
    property string failure
    spacing: 8
    function sendDraft() {
        if (backend.canSend && composer.text.trim()) {
            failure = ""
            backend.send(backend.activeId, composer.text)
        }
    }
    onVisibleChanged: if (!visible) failure = ""
    Rectangle { color: "#dfe5eb"; implicitHeight: 1; Layout.fillWidth: true }
    PlainLabel {
        visible: !!text
        text: chat.failure || (!chat.backend.canSend ? chat.backend.capability : "")
        color: chat.failure ? "#982c2c" : "#576575"
        Layout.fillWidth: true
        Layout.leftMargin: 22
        Layout.rightMargin: 22
    }
    ListView {
        id: transcript
        objectName: "transcript"
        Layout.fillWidth: true
        Layout.fillHeight: true
        Layout.leftMargin: 22
        Layout.rightMargin: 22
        model: chat.backend.messages
        onCountChanged: if (count) Qt.callLater(positionViewAtEnd)
        clip: true
        spacing: 10
        ScrollBar.vertical: ScrollBar {}
        delegate: ColumnLayout {
            width: transcript.width
            spacing: 4
            readonly property bool mine: modelData.direction === "out"
            PlainLabel {
                visible: index === 0 || chat.backend.messages[index - 1].time !== modelData.time
                text: modelData.time
                color: "#576575"
                font.pixelSize: 13
                Layout.alignment: Qt.AlignHCenter
            }
            TextArea {
                objectName: "bubble-" + index
                Layout.alignment: parent.mine ? Qt.AlignRight : Qt.AlignLeft
                Layout.maximumWidth: transcript.width * 0.86
                leftPadding: 17
                rightPadding: 17
                topPadding: 12
                bottomPadding: 12
                font.pixelSize: 17
                text: modelData.text
                textFormat: TextEdit.PlainText
                readOnly: true
                selectByMouse: true
                wrapMode: TextEdit.Wrap
                color: "#1c2837"
                background: Rectangle { color: modelData.direction === "out" ? "#dcebf9" : "#f1f3f6"; radius: 15 }
            }
        }
    }
    PlainLabel {
        visible: !transcript.count
        text: chat.backend.canSend ? "Send the first message." : "No messages yet."
        Layout.alignment: Qt.AlignHCenter
        color: "#576575"
    }
    RowLayout {
        Layout.leftMargin: 18
        Layout.rightMargin: 18
        Layout.topMargin: 6
        Layout.bottomMargin: 20
        spacing: 10
        Entry {
            id: composer
            objectName: "composer"
            rounded: true
            text: chat.backend.draft
            placeholderText: chat.nickname ? "Message " + chat.nickname : "Message"
            enabled: !chat.backend.serveOnly && chat.backend.activeId !== "" && chat.backend.activeId === chat.backend.requestedId
            onTextEdited: chat.backend.draft = text
            onAccepted: chat.sendDraft()
        }
        ActionButton {
            objectName: "send"
            text: "Send"
            symbol: "plane"
            round: true
            enabled: chat.backend.canSend && composer.text.trim().length > 0
            onClicked: chat.sendDraft()
        }
    }
}
