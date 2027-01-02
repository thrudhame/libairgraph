import QtQuick 2.15
import QtQuick.Controls 2.15
import QtQuick.Layouts 1.15

ColumnLayout {
    id: chat
    property var backend
    property string nickname
    spacing: 8
    function sendDraft() {
        if (backend.canSend && !backend.draftPending && composer.text.trim()) {
            backend.send(backend.activeId, composer.text)
        }
    }
    Rectangle { color: "#dfe5eb"; implicitHeight: 1; Layout.fillWidth: true }
    PlainLabel {
        visible: !!text
        text: chat.backend.chatError || (!chat.backend.canSend ? chat.backend.capability : "")
        color: chat.backend.chatError ? "#982c2c" : "#576575"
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
        property var presented: []
        property string conversation
        property var pendingPosition: null
        model: presented

        function identity(row) {
            if (row.action) return "action:" + row.action
            if (row.entry) return "entry:" + row.entry
            return row.key ? "key:" + row.key : ""
        }
        function readingPosition() {
            if (atYEnd) return { end: true }
            // Keep offsets for visible rows only, including a partial first
            // row. If it disappears we can still anchor a surviving sibling.
            const offsets = {}
            const items = contentItem.children
            for (let i = 0; i < items.length; ++i) {
                const item = items[i]
                if (!item.rowIdentity) continue
                const top = item.mapToItem(transcript, 0, 0).y
                if (top < height && top + item.height > 0)
                    offsets[item.rowIdentity] = top
            }
            return { offsets: offsets }
        }
        function presentMessages() {
            const rows = chat.backend.messages
            const id = chat.backend.requestedId
            // A replacement can add a timestamp without changing the count.
            // Until layout, retain the intent from before the first reset.
            const follow = conversation !== id || rows.length !== presented.length
            const intent = follow ? { end: true } : pendingPosition || readingPosition()
            pendingPosition = null
            conversation = id
            presented = rows
            forceLayout()
            if (rows.length && !moving && !scroll.pressed) {
                pendingPosition = intent
                Qt.callLater(restorePosition)
            }
        }
        function restorePosition() {
            const intent = pendingPosition
            pendingPosition = null
            if (!intent || conversation !== chat.backend.requestedId) return
            forceLayout()
            if (intent.end) {
                // A virtualized tail has only an estimated extent until its
                // delegate exists. Lay it out before aligning the real end.
                if (!itemAtIndex(count - 1)) {
                    positionViewAtIndex(count - 1, ListView.End)
                    forceLayout()
                }
                positionViewAtEnd()
                return
            }
            for (let i = 0; i < presented.length; ++i) {
                const offset = intent.offsets[identity(presented[i])]
                if (offset === undefined) continue
                positionViewAtIndex(i, ListView.Beginning)
                forceLayout()
                const item = itemAtIndex(i)
                if (item)
                    contentY += item.mapToItem(transcript, 0, 0).y - offset
                return
            }
        }
        Component.onCompleted: presentMessages()
        Connections {
            target: chat.backend
            function onMessagesChanged() { transcript.presentMessages() }
        }
        // Any navigation after the handoff supersedes the deferred request.
        onContentYChanged: pendingPosition = null
        onMovementStarted: pendingPosition = null
        onVisibleChanged: if (!visible) pendingPosition = null
        clip: true
        spacing: 10
        ScrollBar.vertical: ScrollBar {
            id: scroll
            onPressedChanged: if (pressed) transcript.pendingPosition = null
        }
        delegate: ColumnLayout {
            objectName: "message-" + index
            readonly property string rowIdentity: transcript.identity(modelData)
            width: transcript.width
            spacing: 4
            readonly property bool mine: modelData.direction === "out"
            PlainLabel {
                visible: !!modelData.time && (index === 0 || (index > 0 && index < transcript.presented.length
                         && transcript.presented[index - 1].time !== modelData.time))
                text: modelData.time
                color: "#576575"
                font.pixelSize: 13
                Layout.alignment: Qt.AlignHCenter
            }
            TextArea {
                id: bubble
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
            PlainLabel {
                id: caption
                objectName: "sendStatus-" + index
                readonly property bool copyable: modelData.state === "rejected" || modelData.state === "unsent"
                function copyText() {
                    if (!copyable) return
                    bubble.selectAll()
                    bubble.copy()
                    bubble.deselect()
                    chat.backend.editRejected(modelData.action || "")
                }
                visible: parent.mine && !!text
                text: modelData.status || ""
                Layout.fillWidth: true
                horizontalAlignment: Text.AlignRight
                color: copyable ? "#982c2c" : "#576575"
                font.pixelSize: 13
                activeFocusOnTab: copyable
                Accessible.role: copyable ? Accessible.Button : Accessible.StaticText
                Accessible.onPressAction: copyText()
                Keys.onReturnPressed: copyText()
                Keys.onSpacePressed: copyText()
                TapHandler { enabled: caption.copyable; onTapped: caption.copyText() }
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
            enabled: chat.backend.canSend && !chat.backend.draftPending && composer.text.trim().length > 0
            onClicked: chat.sendDraft()
        }
    }
}
