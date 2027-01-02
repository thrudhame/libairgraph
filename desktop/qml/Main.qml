import QtQuick 2.15
import QtQuick.Controls 2.15
import QtQuick.Layouts 1.15
import QtQuick.Window 2.15

ApplicationWindow {
    id: window
    objectName: "mainWindow"
    width: 420
    height: 600
    minimumWidth: 300
    minimumHeight: 440
    visible: true
    title: "Airgraph"
    color: "white"
    font.pixelSize: 15
    property string page: "welcome"
    property string destination: "chats"
    property string moreOrigin: "welcome"
    property string listOrigin: "chats"
    property string selectedKey
    property string invitationOrigin: "invitations"
    property string acceptedId
    property bool closeRequested: false
    readonly property bool scanning: add.scanning
    readonly property bool launching: session.running && !session.ready
    readonly property bool locked: session.stopping || launching
    readonly property bool home: page === "welcome" || page === "chats"
    readonly property var selectedChat: session.conversations.find(row => row.id === session.requestedId) || ({})
    readonly property var selectedInvite: session.knocks.find(row => row.key === selectedKey) || ({})
    readonly property var titles: ({
        welcome: "Airgraph", chats: "Airgraph", setup: "Setup", more: "More", tools: "Tools and settings",
        code: "My code", add: add.step === "camera" ? "Scan a friend's code" : "Add a friend",
        invitation: "Invitations", invitations: "Invitations", accepted: "Invitations",
        talk: selectedChat.display || "Chat"
    })
    property bool dockOpen: false
    property bool restoreCompact: false
    property Item previousFocus
    readonly property bool stacked: width < minimumWidth + 304
    readonly property bool compactHeader: pages.width < 370
    // A later resize belongs to the compositor or the user. Never resize
    // a tiled window in response to a layout binding.
    onWidthChanged: if (width !== 784) restoreCompact = false
    onHeightChanged: restoreCompact = false
    function activityRequested() {
        if (dockOpen || !session.ready || locked) return
        previousFocus = activeFocusItem
        if (visibility === Window.Windowed && width === 420 && height === 600
                && Screen.desktopAvailableWidth >= 784) {
            width = 784
            restoreCompact = width === 784
        }
        dockOpen = true
    }
    function closeActivity() {
        const restoreFocus = activity.activeFocus
        dockOpen = false
        if (restoreCompact && visibility === Window.Windowed) width = 420
        restoreCompact = false
        if (restoreFocus && previousFocus && previousFocus.visible && previousFocus.enabled)
            previousFocus.forceActiveFocus()
        previousFocus = null
    }

    function begin(task) {
        destination = task
        if (session.ready)
            page = task
        else
            session.start(session.defaultKit)
    }
    function openMore() {
        moreOrigin = page
        page = "more"
    }
    function openInvitations() {
        listOrigin = page
        page = "invitations"
        session.refresh()
    }
    function openChat(id) {
        session.selectConversation(id)
        page = "talk"
    }
    function back() {
        if (locked || session.acting) return
        switch (page) {
        case "add": add.back(); break
        case "setup": page = "welcome"; break
        case "more": page = moreOrigin; break
        case "tools": page = "more"; break
        case "invitations": page = listOrigin; break
        case "invitation": page = invitationOrigin; break
        default: page = "chats"
        }
    }
    Component.onCompleted: {
        if (session.ready)
            page = "chats"
        else
            session.resume()
    }
    onClosing: {
        if (session.running) {
            close.accepted = false
            closeRequested = true
            session.close()
        }
    }
    Shortcut {
        sequence: "Escape"
        enabled: window.active && (!window.home || activity.visible)
        onActivated: activity.visible ? window.closeActivity() : window.back()
    }
    ActivityDock {
        id: activity
        visible: window.dockOpen && session.ready && !window.locked
        anchors.right: parent.right
        anchors.bottom: parent.bottom
        stacked: window.stacked
        width: stacked ? window.width : Math.max(304, Math.min(364, window.width - 420))
        height: stacked ? Math.floor(window.height * 0.46) : window.height
        snapshot: session.activity
        failed: session.activityFailed
        onVisibleChanged: session.watchActivity(visible)
        onDismiss: window.closeActivity()
        onRefresh: session.refreshActivity()
    }
    Connections {
        target: session
        function onOpened() {
            setup.remember(session.lastKit)
            window.page = session.serveOnly ? "chats" : window.destination
            window.destination = "chats"
        }
        function onStopped() {
            window.closeActivity()
            window.destination = "chats"
            window.page = "setup"
            window.selectedKey = ""
            window.acceptedId = ""
            tools.reset()
            cards.reset()
            if (window.closeRequested) window.close()
        }
        function onInvitationSaved(request) {
            window.selectedKey = request
            window.invitationOrigin = "chats"
            window.listOrigin = "chats"
            window.page = "invitation"
        }
        function onInvitationAccepted(id) {
            window.acceptedId = id
            window.page = "accepted"
        }
        function onNamingFinished(id, message) {
            if (detail.visible && detail.conversation === id) detail.namingResult = message
        }
        function onOperationFinished(kind, ok) {
            if (kind === "connect" && !ok) add.failure = session.diagnostic
            if (kind === "cancel" && ok) window.page = "chats"
            if ((kind === "accept" || kind === "cancel") && !ok) detail.failure = session.diagnostic
        }
    }
    TaskBody {
        anchors.fill: parent
        visible: window.locked
        heading: session.stopping ? "Closing kit..." : "Opening kit..."
        description: session.stopping ? "Waiting for the participant to release the kit." : session.diagnostic || "Preparing your local participant."
        ActionButton { visible: !session.stopping; text: "Close kit"; secondary: true; onClicked: session.close() }
    }
    ColumnLayout {
        id: pages
        objectName: "pagePane"
        anchors.left: parent.left
        anchors.top: parent.top
        anchors.right: activity.visible && !window.stacked ? activity.left : parent.right
        anchors.bottom: activity.visible && window.stacked ? activity.top : parent.bottom
        visible: !window.locked
        spacing: 0
        RowLayout {
            objectName: "pageHeader"
            Layout.fillWidth: true
            Layout.preferredHeight: 72
            Layout.leftMargin: window.compactHeader ? 8 : window.home ? 24 : 20
            Layout.rightMargin: window.compactHeader ? 8 : 20
            spacing: window.compactHeader ? 6 : 10
            ActionButton {
                objectName: "back"
                compact: window.compactHeader
                visible: !window.home
                enabled: !session.acting
                symbol: "back"
                text: "Back"
                round: true
                link: true
                onClicked: window.back()
            }
            Avatar {
                visible: window.page === "talk"
                implicitWidth: 42
                nickname: window.selectedChat.named ? window.selectedChat.label : ""
            }
            ColumnLayout {
                Layout.fillWidth: true
                spacing: 2
                PlainLabel {
                    text: window.titles[window.page]
                    font.bold: true
                    font.pixelSize: window.compactHeader ? 18 : window.home ? 22 : 20
                    Layout.fillWidth: true
                    maximumLineCount: 1
                    elide: Text.ElideRight
                }
                PlainLabel {
                    objectName: "connectionStatus"
                    visible: session.ready
                    text: session.networkLabel
                    color: "#576575"
                    font.pixelSize: 13
                    Layout.fillWidth: true
                    maximumLineCount: 1
                    elide: Text.ElideRight
                }
            }
            ActionButton {
                objectName: "pulse"
                compact: window.compactHeader
                active: activity.visible
                focusPolicy: Qt.TabFocus
                visible: window.page === "chats" || window.page === "talk"
                text: "Network activity"
                round: true
                link: true
                symbol: "pulse"
                onClicked: activity.visible ? window.closeActivity() : window.activityRequested()
            }
            ActionButton {
                objectName: "more"
                compact: window.compactHeader
                visible: window.home || window.page === "talk"
                text: "More"
                round: true
                link: true
                symbol: "dots"
                onClicked: window.openMore()
            }
        }
        Flickable {
            Layout.fillWidth: true
            Layout.fillHeight: true
            contentWidth: width
            contentHeight: window.page === "chats" ? Math.max(height, 280) : height
            interactive: contentHeight > height
            clip: true
            ScrollBar.vertical: ScrollBar {}
            TaskBody {
                anchors.fill: parent
                visible: window.page === "welcome"
                heading: "Start a chat"
                description: "Share your QR code or use one a friend sent you."
                symbol: "message"
                ActionButton { objectName: "showCode"; text: "Show my code"; symbol: "code"; onClicked: window.begin("code") }
                ActionButton { objectName: "useCode"; text: "Use a friend's code"; symbol: "scan"; secondary: true; onClicked: window.begin("add") }
            }
            TaskBody {
                anchors.fill: parent
                visible: window.page === "more"
                inset: 24
                centered: false
                gap: 2
                ContactRow {
                    objectName: "invitations"
                    visible: session.ready
                    text: "Invitations"
                    subtitle: "See who wants to chat."
                    symbol: "plane"
                    onClicked: window.openInvitations()
                }
                ContactRow {
                    objectName: "moreCode"
                    visible: session.ready
                    text: "My code"
                    subtitle: "Show or save your contact card."
                    symbol: "code"
                    onClicked: window.begin("code")
                }
                ContactRow {
                    objectName: "activity"
                    visible: session.ready
                    text: "Network activity"
                    subtitle: "See the boxes on this device."
                    symbol: "pulse"
                    onClicked: window.activityRequested()
                }
                ContactRow {
                    objectName: "existingKit"
                    text: "Use existing chats"
                    subtitle: session.ready ? "Close this kit in Tools to choose another." : "Choose a folder from this build."
                    symbol: "copy"
                    onClicked: window.page = session.ready ? "tools" : "setup"
                }
                ContactRow {
                    objectName: "tools"
                    text: "Advanced"
                    subtitle: "Connection settings and tools."
                    symbol: "dots"
                    onClicked: {
                        if (!session.ready) setup.showOptions()
                        window.page = session.ready ? "tools" : "setup"
                    }
                }
            }
            Startup {
                id: setup
                visible: window.page === "setup"
                anchors.fill: parent
                anchors.margins: 16
                backend: session
            }
            Tools {
                id: tools
                visible: window.page === "tools"
                anchors.fill: parent
                anchors.margins: 16
                backend: session
            }
            CodePage {
                anchors.fill: parent
                visible: window.page === "code"
                tools: cards
                card: session.card
                onInvitations: window.openInvitations()
            }
            AddFriend {
                id: add
                objectName: "addPage"
                anchors.fill: parent
                visible: window.page === "add"
                tools: cards
                busy: session.acting || session.serveOnly
                onLeave: window.page = "chats"
                onSubmit: session.invite(card, intro, nickname)
            }
            ListView {
                id: invitationList
                objectName: "invitationList"
                anchors.fill: parent
                anchors.leftMargin: 24
                anchors.rightMargin: 24
                visible: window.page === "invitations"
                clip: true
                model: session.knocks
                ScrollBar.vertical: ScrollBar {}
                PlainLabel {
                    anchors.centerIn: parent
                    visible: !invitationList.count
                    text: "No invitations yet."
                    color: "#576575"
                }
                delegate: ContactRow {
                    objectName: "invitation-" + index
                    width: invitationList.width
                    text: modelData.title
                    symbol: modelData.state === "unverified" ? "message" : modelData.state === "accepted" || modelData.state === "reply-received" ? "check" : "clock"
                    subtitle: modelData.nameIssue ? "Check local nickname" : modelData.nickname || modelData.intro || modelData.direction
                    onClicked: {
                        window.selectedKey = modelData.key
                        window.invitationOrigin = "invitations"
                        window.page = "invitation"
                    }
                }
            }
            Invitation {
                id: detail
                objectName: "invitationPage"
                anchors.fill: parent
                visible: window.page === "invitation" || window.page === "accepted"
                invitation: window.selectedInvite
                accepted: window.page === "accepted"
                acceptedId: window.acceptedId
                busy: session.acting
                serveOnly: session.serveOnly
                onAccept: session.accept(thread)
                onCancel: session.cancel(request)
                onRename: session.rename(id, nickname)
                onOpenChat: window.openChat(id)
                onChats: window.page = "chats"
                onLater: window.back()
            }
            ColumnLayout {
                anchors.fill: parent
                anchors.leftMargin: 24
                anchors.rightMargin: 24
                anchors.bottomMargin: 24
                visible: window.page === "chats"
                spacing: 8
                PlainLabel { text: "Chats"; font.bold: true; font.pixelSize: 26; Layout.topMargin: 12 }
                PlainLabel { visible: session.serveOnly; text: "Serve only / " + session.network; color: "#576575" }
                ContactRow {
                    objectName: "pendingInvitations"
                    readonly property var shortcut: session.invitationShortcut
                    visible: !!shortcut.title
                    text: shortcut.title || ""
                    symbol: shortcut.symbol || ""
                    subtitle: shortcut.key ? "Invitation details" : ""
                    onClicked: {
                        if (!shortcut.key) {
                            window.openInvitations()
                            return
                        }
                        window.invitationOrigin = "chats"
                        window.selectedKey = shortcut.key
                        window.page = "invitation"
                        session.refresh()
                    }
                }
                ListView {
                    id: conversationList
                    objectName: "conversationList"
                    Layout.fillHeight: true
                    Layout.fillWidth: true
                    clip: true
                    model: session.conversations
                    ScrollBar.vertical: ScrollBar {}
                    PlainLabel {
                        anchors.centerIn: parent
                        visible: !conversationList.count && !session.invitationShortcut.title
                        text: "No chats yet."
                        color: "#576575"
                    }
                    delegate: ContactRow {
                        width: conversationList.width
                        objectName: "conversation-" + index
                        enabled: !session.serveOnly
                        highlighted: modelData.id === session.requestedId
                        text: modelData.display
                        nickname: modelData.named ? modelData.label : ""
                        badge: Number(modelData.unread) ? modelData.unread + " new" : ""
                        subtitle: modelData.preview !== "-" ? modelData.preview
                                  : modelData.status === "ready-for-first-send" ? "Send the first message" : modelData.status
                        onClicked: window.openChat(modelData.id)
                    }
                }
                RowLayout {
                    spacing: 10
                    ActionButton { objectName: "myCard"; text: "My code"; symbol: "code"; compact: true; secondary: true; onClicked: window.begin("code") }
                    ActionButton { objectName: "addContact"; text: "Add a friend"; symbol: "scan"; compact: true; enabled: !session.serveOnly; onClicked: window.begin("add") }
                }
            }
            ChatPage {
                id: chat
                anchors.fill: parent
                visible: window.page === "talk"
                backend: session
                nickname: window.selectedChat.named ? window.selectedChat.label : ""
            }
        }
    }
}
