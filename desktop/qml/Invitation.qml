import QtQuick 2.15
import QtQuick.Controls 2.15
import QtQuick.Layouts 1.15

TaskBody {
    id: detail
    property var invitation: ({})
    property bool accepted
    property bool busy
    property bool serveOnly
    property string failure
    property string acceptedId
    property string namingResult
    readonly property string stateName: accepted ? "accepted" : invitation.state || ""
    readonly property bool inbound: invitation.direction === "Inbound" && stateName === "unverified"
    readonly property string nickname: invitation.nickname || ""
    readonly property string conversation: accepted ? acceptedId : invitation.conversation || ""
    signal accept(string thread)
    signal cancel(string request)
    signal rename(string id, string nickname)
    signal openChat(string id)
    signal chats()
    signal later()

    function explain() {
        switch (stateName) {
        case "checking": return "Your invitation is saved here. Airgraph is checking for a current key before sending it."
        case "pq-key-unavailable": return "Ask your friend to open Airgraph. We'll keep checking for their key."
        case "conflict": return "The contact information conflicts. Check with your friend before trying again."
        case "expired": return "The time to accept this invitation has passed."
        case "outbound": return "This can take a few minutes. Once your friend accepts, you can send the first message."
        case "unverified": return "Only accept if you were expecting this invitation."
        case "accepted": return "Your friend sends the first message. It will show up in Chats."
        case "reply-received":
            if (invitation.status === "ready-for-first-send") return "Your friend accepted. You can send the first message."
            if (invitation.status === "ready") return "You can open your chat now."
            return "Check Chats for the current conversation status."
        default: return "Checking the latest invitation status..."
        }
    }
    function clear() {
        failure = ""
        namingResult = ""
        edit.clear()
        details.checked = false
    }
    onVisibleChanged: if (!visible) clear()
    onAcceptedChanged: clear()
    onStateNameChanged: failure = ""
    symbol: inbound ? "message" : stateName === "accepted" || stateName === "reply-received" ? "check" : "clock"
    heading: accepted ? "Invitation accepted" : invitation.title || "Invitations"
    PlainLabel {
        visible: detail.nickname && detail.stateName !== "outbound"
        text: detail.nickname
        Layout.fillWidth: true
        horizontalAlignment: Text.AlignHCenter
        font.bold: true
    }
    PlainLabel {
        visible: detail.inbound && !!text
        text: detail.invitation.intro || ""
        font.pixelSize: 18
        padding: 14
        Layout.maximumWidth: parent.width
        Layout.alignment: Qt.AlignHCenter
        background: Rectangle { radius: 14; color: "#f1f3f6" }
    }
    PlainLabel {
        text: detail.explain()
        horizontalAlignment: Text.AlignHCenter
        font.pixelSize: 16
        color: "#576575"
        lineHeight: 1.2
        Layout.fillWidth: true
        Layout.bottomMargin: 12
    }
    PlainLabel { visible: !!text; text: detail.failure; color: "#982c2c"; Layout.fillWidth: true }
    ActionButton {
        objectName: "acceptInvitation"
        visible: detail.inbound && !detail.serveOnly
        enabled: visible && !detail.busy
        text: "Accept invitation"
        onClicked: detail.accept(detail.invitation.thread)
    }
    ActionButton {
        objectName: "maybeLater"
        visible: detail.inbound
        link: true
        enabled: !detail.busy
        text: "Maybe later"
        onClicked: detail.later()
    }
    ActionButton {
        objectName: "cancelRequest"
        visible: detail.invitation.direction === "Pending" && !detail.serveOnly
        enabled: visible && !detail.busy
        text: "Cancel request"
        secondary: true
        onClicked: detail.cancel(detail.invitation.request)
    }
    ColumnLayout {
        visible: (detail.accepted || !!detail.invitation.nameIssue) && !!detail.conversation && !detail.serveOnly
        Layout.fillWidth: true
        PlainLabel {
            text: detail.namingResult || (detail.invitation.nameIssue
                  ? "Nickname not applied. Choose another or edit the chat's current name."
                  : "Nickname only you can see (optional)")
            Layout.fillWidth: true
        }
        RowLayout {
            Entry { id: edit; objectName: "acceptedName"; placeholderText: detail.nickname || "Local name" }
            ActionButton {
                objectName: "applyName"
                text: "Save name"
                compact: true
                secondary: true
                Layout.preferredWidth: 108
                Layout.fillWidth: false
                enabled: !!edit.text.trim()
                onClicked: detail.rename(detail.conversation, edit.text)
            }
        }
    }
    ActionButton {
        objectName: "openReady"
        visible: detail.stateName === "reply-received" && !!detail.conversation && !!detail.invitation.status && !detail.serveOnly
        text: "Open chat"
        onClicked: detail.openChat(detail.conversation)
    }
    ActionButton {
        objectName: "toChats"
        visible: !detail.inbound
        text: detail.stateName === "accepted" ? "Go to chats" : "Back to chats"
        secondary: true
        onClicked: detail.chats()
    }
    ActionButton {
        id: details
        visible: !!detail.invitation.thread && !detail.accepted
        link: true
        checkable: true
        text: checked ? "Hide details" : "Invitation details"
    }
    TextArea {
        visible: details.visible && details.checked
        text: (detail.invitation.request ? "Request: " + detail.invitation.request + "\n" : "")
              + (detail.invitation.direction !== "Pending" ? "Thread: " + (detail.invitation.thread || "") + "\n" : "")
              + (detail.invitation.fingerprint ? "Fingerprint (unverified): " + detail.invitation.fingerprint + "\n" : "")
              + "Introduction: " + (detail.invitation.intro || "")
        readOnly: true
        selectByMouse: true
        textFormat: TextEdit.PlainText
        wrapMode: TextEdit.WrapAnywhere
        implicitWidth: 0
        Layout.fillWidth: true
    }
}
