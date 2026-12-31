import QtQuick 2.15
import QtQuick.Controls 2.15
import QtQuick.Layouts 1.15
import QtQuick.Dialogs 1.3 as Native
import QtMultimedia 5.15
import Airgraph 1.0

ApplicationWindow {
    id: window
    objectName: "mainWindow"
    width: 960
    height: 620
    minimumWidth: 640
    minimumHeight: 440
    visible: true
    title: "Airgraph"
    color: "#ffffff"
    font.pixelSize: 15
    property int page: 0
    property bool closeRequested: false
    property bool scanning: false
    function showPage(index) {
        scanning = false
        page = index
    }
    function showCard() {
        cards.setCard(session.card)
        showPage(2)
        cardPage.contentItem.contentY = 0
        cardPage.contentItem.contentX = 0
    }
    function sendDraft() {
        if (session.canSend)
            session.send(session.activeId, composer.text)
    }
    function reviewCard(text) {
        scanning = false
        cards.reviewText(text)
    }
    function stopOnCameraError(message) {
        scanError.text = message || "Camera unavailable. Open a QR image or paste a card."
        window.scanning = false
    }
    onClosing: {
        if (session.running) {
            close.accepted = false
            closeRequested = true
            scanning = false
            session.close()
        }
    }
    Connections {
        target: session
        function onStopped() {
            window.showPage(0)
            if (window.closeRequested) window.close()
        }
        function onOperationFinished(kind, ok) {
            if (kind === "connect" && ok)
                window.showPage(3)
        }
    }
    Connections {
        target: scanner
        function onFound(text) { window.reviewCard(text) }
        function onError(message) { window.stopOnCameraError(message) }
    }
    Native.FileDialog {
        id: importImage
        title: "Open a contact QR image"
        nameFilters: ["QR images (*.png *.jpg *.jpeg)"]
        onAccepted: { window.scanning = false; cards.openImage(fileUrl) }
    }
    Native.FileDialog {
        id: exportImage
        title: "Save public card QR"
        selectExisting: false
        nameFilters: ["PNG image (*.png)"]
        onAccepted: cards.saveImage(fileUrl)
    }
    Camera {
        id: camera
        captureMode: Camera.CaptureViewfinder
        cameraState: window.scanning ? Camera.ActiveState : Camera.UnloadedState
        onError: if (window.scanning) Qt.callLater(window.stopOnCameraError, errorString)
    }
    CardScanner { id: scanner; active: window.scanning }
    RowLayout {
        anchors.fill: parent
        spacing: 0
        Rectangle {
            color: "#f4f7fb"
            Layout.preferredWidth: window.width < 800 ? 194 : 242
            Layout.fillHeight: true
            ColumnLayout {
                anchors.fill: parent
                anchors.margins: 18
                spacing: 10
                PlainLabel { text: "Airgraph"; font.pixelSize: 25; font.bold: true }
                PlainLabel {
                    text: (session.ready ? "Local participant ready" : session.running ? "Opening local kit..." : "Local participant stopped") + "\nNetwork: " + session.network
                    color: session.network === "connected" ? "#16634d" : "#536680"
                    Layout.fillWidth: true
                }
                Button { objectName: "myCard"; text: "My card"; Layout.fillWidth: true; enabled: session.ready && session.card.length > 0; onClicked: window.showCard() }
                Button { objectName: "addContact"; text: "Add contact"; highlighted: true; Layout.fillWidth: true; enabled: session.ready && !session.serveOnly; onClicked: window.showPage(1) }
                Button { objectName: "invitations"; text: "Invitations (" + session.knocks.length + ")"; Layout.fillWidth: true; enabled: session.ready; onClicked: { session.refresh(); window.showPage(3) } }
                PlainLabel { text: "CONVERSATIONS"; color: "#536680"; font.pixelSize: 12 }
                ListView {
                    id: conversationList
                    objectName: "conversationList"
                    Layout.fillHeight: true
                    Layout.fillWidth: true
                    clip: true
                    spacing: 6
                    model: session.conversations
                    ScrollBar.vertical: ScrollBar {}
                    delegate: ItemDelegate {
                        width: conversationList.width
                        height: 84
                        highlighted: modelData.id === session.requestedId
                        palette.highlight: "#d5e6fb"
                        objectName: "conversation-" + index
                        contentItem: Column {
                            spacing: 3
                            PlainLabel { text: modelData.label + (Number(modelData.unread) ? " (" + modelData.unread + ")" : ""); width: parent.width; font.bold: true; elide: Text.ElideRight; maximumLineCount: 1 }
                            PlainLabel { text: modelData.preview || modelData.status; width: parent.width; font.pixelSize: 12; maximumLineCount: 2; elide: Text.ElideRight; color: "#536680" }
                        }
                        onClicked: { session.selectConversation(modelData.id); window.showPage(0) }
                    }
                }
                Button { objectName: "tools"; text: "Tools and settings"; enabled: session.ready; Layout.fillWidth: true; onClicked: window.showPage(4) }
            }
        }
        ColumnLayout {
            Layout.fillWidth: true
            Layout.fillHeight: true
            Layout.margins: 20
            spacing: 10
            PlainLabel { visible: session.stopping; text: "Closing participant and releasing the kit. Please wait..."; Layout.fillWidth: true }
            Startup { visible: !session.ready; Layout.fillWidth: true; Layout.fillHeight: true; backend: session }
            StackLayout {
                visible: session.ready
                currentIndex: window.page
                Layout.fillWidth: true
                Layout.fillHeight: true
                ColumnLayout {
                    spacing: 10
                    PlainLabel { text: session.activeLabel; font.pixelSize: 25; font.bold: true; Layout.fillWidth: true }
                    PlainLabel { text: session.capability + (session.peerStatus ? "\nPeer: " + session.peerStatus : ""); color: "#536680"; Layout.fillWidth: true }
                    TextField { text: session.requestedId; visible: text.length > 0; readOnly: true; selectByMouse: true; Layout.fillWidth: true }
                    PlainLabel { visible: !session.requestedId; text: "Your conversations will appear here. Share My card, or choose Add contact to send an invitation."; Layout.fillWidth: true }
                    ListView {
                        id: transcript
                        objectName: "transcript"
                        Layout.fillWidth: true
                        Layout.fillHeight: true
                        model: session.messages
                        onCountChanged: if (count) Qt.callLater(positionViewAtEnd)
                        clip: true
                        spacing: 10
                        ScrollBar.vertical: ScrollBar {}
                        delegate: RowLayout {
                            width: transcript.width
                            Item { visible: modelData.direction === "out"; Layout.fillWidth: true }
                            Rectangle {
                                Layout.preferredWidth: transcript.width * 0.82
                                implicitHeight: bubble.implicitHeight + 20
                                color: modelData.direction === "out" ? "#e5f0ff" : "#f4f7fb"
                                radius: 8
                                TextEdit {
                                    id: bubble
                                    anchors.fill: parent
                                    anchors.margins: 10
                                    text: modelData.time + "  " + (modelData.direction === "out" ? "You" : "Peer") + "\n" + modelData.text
                                    textFormat: TextEdit.PlainText
                                    readOnly: true
                                    selectByMouse: true
                                    wrapMode: TextEdit.Wrap
                                    color: "#172942"
                                }
                            }
                            Item { visible: modelData.direction !== "out"; Layout.fillWidth: true }
                        }
                    }
                    PlainLabel { text: "Saved local history only. Older arrivals may be inserted in order. Submissions and recovery text are in Tools."; color: "#536680"; font.pixelSize: 12; Layout.fillWidth: true }
                    RowLayout {
                        TextField {
                            id: composer
                            objectName: "composer"
                            Layout.fillWidth: true
                            text: session.draft
                            placeholderText: "Message this conversation"
                            selectByMouse: true
                            enabled: !session.serveOnly && session.activeId !== "" && session.activeId === session.requestedId
                            onTextEdited: session.draft = text
                            onAccepted: window.sendDraft()
                        }
                        Button { objectName: "send"; text: "Send"; highlighted: true; enabled: session.canSend && composer.text.trim().length > 0; onClicked: window.sendDraft() }
                    }
                }
                ScrollView {
                    id: addPage
                    clip: true
                    contentWidth: availableWidth
                    ColumnLayout {
                        width: addPage.availableWidth
                        spacing: 12
                        PlainLabel { text: "Add contact"; font.pixelSize: 25; font.bold: true }
                        PlainLabel { text: "Scan their public card or paste the exact text they shared. Nothing is sent until you choose Send invitation."; Layout.fillWidth: true }
                        RowLayout {
                            Button { objectName: "scanCamera"; text: window.scanning ? "Stop camera" : "Scan with camera"; onClicked: { scanError.text = ""; window.scanning = !window.scanning } }
                            Button { objectName: "openQr"; text: "Open QR image..."; onClicked: importImage.open() }
                        }
                        VideoOutput { source: camera; filters: [scanner]; visible: window.scanning; Layout.fillWidth: true; Layout.preferredHeight: visible ? 240 : 0; fillMode: VideoOutput.PreserveAspectFit }
                        PlainLabel { id: scanError; visible: text.length > 0; color: "#8b2525"; Layout.fillWidth: true }
                        ScrollView {
                            contentWidth: availableWidth
                            Layout.fillWidth: true
                            Layout.preferredHeight: 90
                            clip: true
                            TextArea {
                                id: pasted
                                objectName: "cardInput"
                                placeholderText: "airgraph1:..."
                                textFormat: TextEdit.PlainText
                                selectByMouse: true
                                wrapMode: TextEdit.WrapAnywhere
                                implicitWidth: 0
                                onTextChanged: if (cards.review && cards.review !== text) cards.clearReview()
                            }
                        }
                        Button { objectName: "reviewCard"; text: "Review pasted card"; onClicked: window.reviewCard(pasted.text) }
                        PlainLabel { text: cards.error; visible: text.length > 0; color: "#8b2525"; Layout.fillWidth: true }
                        PlainLabel { text: cards.review ? "Public card ready for review. Format checked only; the participant validates it when sending. Confirm this card with your contact through a trusted channel." : ""; Layout.fillWidth: true }
                        ScrollView {
                            visible: cards.review.length > 0
                            contentWidth: availableWidth
                            Layout.fillWidth: true
                            Layout.preferredHeight: 90
                            clip: true
                            TextArea { objectName: "reviewText"; implicitWidth: 0; text: cards.review; textFormat: TextEdit.PlainText; readOnly: true; selectByMouse: true; wrapMode: TextEdit.WrapAnywhere }
                        }
                        TextField { id: intro; objectName: "intro"; placeholderText: "Introduction (optional, one line)"; Layout.fillWidth: true }
                        Button { objectName: "sendInvitation"; text: "Send invitation"; highlighted: true; enabled: cards.review.length > 0 && !session.serveOnly; onClicked: session.invite(cards.review, intro.text) }
                    }
                }
                ScrollView {
                    id: cardPage
                    clip: true
                    implicitWidth: 0
                    contentWidth: Math.max(availableWidth, cards.imageSize)
                    ColumnLayout {
                        width: cardPage.contentWidth
                        spacing: 10
                        PlainLabel { text: "My public contact card"; font.pixelSize: 25; font.bold: true }
                        PlainLabel { text: "Short fingerprint: " + session.fingerprint }
                        Image { objectName: "cardQr"; source: cards.imageSize ? "image://card/public-" + cards.revision : ""; cache: false; smooth: false; width: cards.imageSize; height: cards.imageSize; Layout.preferredWidth: cards.imageSize; Layout.preferredHeight: cards.imageSize }
                        RowLayout {
                            Button { objectName: "copyCard"; text: "Copy card text"; onClicked: cards.copy(session.card) }
                            Button { objectName: "saveQr"; text: "Save QR PNG..."; onClicked: exportImage.open() }
                        }
                        TextArea { text: session.card; textFormat: TextEdit.PlainText; readOnly: true; selectByMouse: true; wrapMode: TextEdit.WrapAnywhere; Layout.preferredWidth: cardPage.availableWidth }
                        PlainLabel { text: cards.error; Layout.preferredWidth: cardPage.availableWidth }
                    }
                }
                ColumnLayout {
                    PlainLabel { text: "Invitations"; font.pixelSize: 25; font.bold: true }
                    PlainLabel { text: "Inbound fingerprints are unverified. Accept only the expected invitation. A thread ID is not a conversation ID."; Layout.fillWidth: true }
                    ListView {
                        id: invitationList
                        objectName: "invitationList"
                        Layout.fillWidth: true
                        Layout.fillHeight: true
                        clip: true
                        spacing: 12
                        model: session.knocks
                        ScrollBar.vertical: ScrollBar {}
                        delegate: Frame {
                            width: invitationList.width
                            ColumnLayout {
                                anchors.fill: parent
                                PlainLabel { text: modelData.direction + " - " + modelData.state; font.bold: true }
                                TextArea { text: "Thread: " + modelData.thread + "\nFingerprint" + (modelData.direction === "Inbound" ? " (unverified)" : "") + ": " + modelData.fingerprint + "\nIntroduction: " + modelData.intro; readOnly: true; selectByMouse: true; textFormat: TextEdit.PlainText; wrapMode: TextEdit.WrapAnywhere; Layout.fillWidth: true }
                                Button { objectName: "accept-" + index; text: modelData.state === "accepted" ? "Open accepted conversation" : "Accept invitation"; visible: modelData.direction === "Inbound"; enabled: !session.serveOnly; onClicked: { session.accept(modelData.thread); window.showPage(0) } }
                            }
                        }
                    }
                }
                ScrollView {
                    id: toolsPage
                    clip: true
                    contentWidth: availableWidth
                    ColumnLayout {
                        width: toolsPage.availableWidth
                        spacing: 10
                        PlainLabel { text: "Tools and settings"; font.pixelSize: 25; font.bold: true }
                        RowLayout {
                            Button { text: "Refresh"; onClicked: session.refresh() }
                            Button { objectName: "help"; text: "Command help"; onClicked: session.showHelp() }
                            Button { objectName: "closeKit"; text: "Close kit / reopen"; onClicked: session.close() }
                        }
                        PlainLabel { text: "Rename selected conversation"; font.bold: true }
                        RowLayout {
                            TextField { id: nickname; objectName: "nickname"; placeholderText: "Local name"; Layout.fillWidth: true }
                            Button { objectName: "rename"; text: "Rename"; onClicked: session.rename(session.requestedId, nickname.text) }
                        }
                        RowLayout {
                            PlainLabel { text: "History count" }
                            SpinBox { id: historyCount; from: 0; to: 2147483647; value: 20; editable: true }
                            Button { text: "Load history"; onClicked: session.historyCount(historyCount.value) }
                        }
                        RowLayout {
                            PlainLabel { text: "Probe count" }
                            SpinBox { id: probeCount; from: 1; to: 2147483647; value: 10; editable: true }
                            Button { objectName: "probe"; text: "Run probe"; onClicked: session.probe(probeCount.value) }
                        }
                        PlainLabel { text: "Send without switching"; font.bold: true }
                        TextField { id: otherId; objectName: "otherId"; placeholderText: "Full conversation ID"; selectByMouse: true; Layout.fillWidth: true }
                        TextField { id: otherText; objectName: "otherText"; placeholderText: "One-line message"; selectByMouse: true; Layout.fillWidth: true }
                        Button { objectName: "sendToId"; text: "Send to this ID"; onClicked: session.sendToId(otherId.text, otherText.text) }
                        PlainLabel { text: "DNS dial information (separate process; no kit opened)"; font.bold: true; Layout.fillWidth: true }
                        TextField { id: dialDomain; placeholderText: "Optional domain"; Layout.fillWidth: true }
                        TextField { id: dialNamespace; placeholderText: "Optional additional namespace"; Layout.fillWidth: true }
                        Button { text: "Show dial information"; onClicked: session.dialInfo(dialDomain.text, dialNamespace.text) }
                        TextArea { text: session.dialOutput; textFormat: TextEdit.PlainText; readOnly: true; selectByMouse: true; wrapMode: TextEdit.WrapAnywhere; Layout.fillWidth: true }
                        PlainLabel { text: "Recoverable submissions (not delivery receipts)"; font.bold: true }
                        Repeater {
                            model: session.submissions
                            TextArea { text: modelData.id + "\n" + modelData.status + "\n" + modelData.text; textFormat: TextEdit.PlainText; readOnly: true; selectByMouse: true; wrapMode: TextEdit.WrapAnywhere; Layout.fillWidth: true }
                        }
                    }
                }
            }
            ScrollView {
                visible: session.diagnostic.length > 0 && (!session.ready || window.page !== 2)
                contentWidth: availableWidth
                clip: true
                Layout.fillWidth: true
                Layout.preferredHeight: 76
                TextArea { objectName: "diagnostics"; implicitWidth: 0; text: session.diagnostic; readOnly: true; selectByMouse: true; textFormat: TextEdit.PlainText; wrapMode: TextEdit.WrapAnywhere }
            }
        }
    }
}
