import QtQuick 2.15
import QtQuick.Controls 2.15
import QtQuick.Layouts 1.15
import QtQuick.Dialogs 1.3 as Native
import QtMultimedia 5.15
import Airgraph 1.0

Item {
    id: add
    property var tools
    property bool busy
    property string step: "add"
    property string failure
    property bool cameraFailed: false
    readonly property bool scanning: visible && step === "camera" && !cameraFailed
    signal submit(string card, string intro, string nickname)
    signal leave()

    function back() {
        if (step === "add") {
            leave()
            return
        }
        step = "add"
        reset()
    }
    function reset() {
        importImage.close()
        tools.clearReview()
        pasted.clear()
        localName.clear()
        intro.clear()
        failure = ""
        cameraFailed = false
        details.checked = false
    }
    function paste() {
        step = "add"
        failure = ""
        if (tools.pasteImage())
            step = "review"
    }
    function cameraError(message) {
        if (scanning) {
            cameraFailed = true
            failure = message || "Camera unavailable. Open an image or paste a card."
        }
    }
    onVisibleChanged: if (!visible && tools) {
        step = "add"
        reset()
    }
    Shortcut {
        sequences: [StandardKey.Paste]
        enabled: add.visible && add.step === "add" && !importImage.visible
        onActivated: add.paste()
    }
    Native.FileDialog {
        id: importImage
        title: "Open a contact QR image"
        nameFilters: ["QR images (*.png *.jpg *.jpeg)"]
        onAccepted: if (add.visible && add.step === "add" && add.tools.openImage(fileUrl)) add.step = "review"
    }
    TaskBody {
        anchors.fill: parent
        visible: add.step === "add"
        symbol: "code"
        heading: "Use a friend's code"
        description: "Copy the QR image from their message, then paste it here."
        error: add.tools.error
        gap: 10
        ActionButton {
            objectName: "pasteQr"
            text: "Paste QR image"
            hint: Qt.platform.os === "osx" ? "Cmd+V" : "Ctrl+V"
            symbol: "paste"
            onClicked: add.paste()
        }
        ActionButton {
            objectName: "scanCamera"
            text: "Scan with camera"
            symbol: "scan"
            secondary: true
            onClicked: { add.reset(); add.step = "camera" }
        }
        ActionButton {
            objectName: "openQr"
            text: "Open an image"
            symbol: "photo"
            secondary: true
            onClicked: { add.reset(); importImage.open() }
        }
        ActionButton {
            objectName: "pasteText"
            text: "Paste card text"
            link: true
            onClicked: { add.reset(); add.step = "text"; pasted.forceActiveFocus() }
        }
    }
    TaskBody {
        anchors.fill: parent
        visible: add.step === "text"
        heading: "Paste card text"
        description: "Paste the complete airgraph1: code your friend shared."
        error: add.tools.error
        ScrollView {
            contentWidth: availableWidth
            Layout.fillWidth: true
            Layout.preferredHeight: 150
            clip: true
            TextArea {
                id: pasted
                objectName: "cardInput"
                placeholderText: "airgraph1:..."
                textFormat: TextEdit.PlainText
                selectByMouse: true
                wrapMode: TextEdit.WrapAnywhere
                implicitWidth: 0
                onTextChanged: if (add.tools && add.tools.review && add.tools.review !== text)
                                   add.tools.clearReview()
            }
        }
        ActionButton {
            objectName: "reviewCard"
            text: "Review pasted card"
            onClicked: if (add.tools.reviewText(pasted.text)) add.step = "review"
        }
    }
    Camera {
        id: camera
        captureMode: Camera.CaptureViewfinder
        cameraState: add.scanning ? Camera.ActiveState : Camera.UnloadedState
        onError: if (add.scanning) Qt.callLater(add.cameraError, errorString)
    }
    CardScanner {
        id: scanner
        active: add.scanning
        onFound: if (add.scanning && add.tools.reviewText(text)) add.step = "review"
        onError: add.cameraError(message)
    }
    TaskBody {
        anchors.fill: parent
        visible: add.step === "camera"
        description: add.cameraFailed ? "" : "Point your camera at their QR code."
        error: add.failure
        Rectangle {
            implicitWidth: 238
            implicitHeight: 238
            Layout.alignment: Qt.AlignHCenter
            color: "#f1f3f6"
            radius: 22
            Glyph { visible: add.cameraFailed; anchors.centerIn: parent; symbol: "scan"; implicitWidth: 52 }
            VideoOutput { anchors.fill: parent; source: camera; filters: [scanner]; visible: add.scanning; fillMode: VideoOutput.PreserveAspectFit }
        }
        PlainLabel { text: "Got their code in a message?"; Layout.alignment: Qt.AlignHCenter; color: "#576575" }
        ActionButton { objectName: "cameraPaste"; text: "Paste QR image"; symbol: "paste"; secondary: true; onClicked: add.paste() }
        ActionButton { text: "Other ways to add a friend"; link: true; onClicked: add.back() }
    }
    TaskBody {
        anchors.fill: parent
        visible: add.step === "review"
        gap: 9
        Avatar { implicitWidth: 64; nickname: localName.text.trim(); Layout.alignment: Qt.AlignHCenter }
        PlainLabel { text: "Send an invitation?"; font.bold: true; font.pixelSize: 26; Layout.fillWidth: true; horizontalAlignment: Text.AlignHCenter }
        PlainLabel {
            text: "Make sure the code came from your friend."
            color: "#576575"
            font.pixelSize: 16
            Layout.fillWidth: true
            horizontalAlignment: Text.AlignHCenter
        }
        ActionButton {
            id: details
            text: checked ? "Hide card text" : "Check card text"
            link: true
            checkable: true
        }
        TextArea {
            objectName: "reviewText"
            visible: details.checked
            implicitWidth: 0
            text: add.tools.review
            textFormat: TextEdit.PlainText
            readOnly: true
            selectByMouse: true
            wrapMode: TextEdit.WrapAnywhere
            Layout.fillWidth: true
        }
        PlainLabel { text: "Nickname only you can see"; color: "#576575"; font.pixelSize: 14; font.bold: true }
        Entry { id: localName; objectName: "invitationName"; enabled: !add.busy; placeholderText: "Optional" }
        PlainLabel { text: "Say who you are (optional)"; color: "#576575"; font.pixelSize: 14; font.bold: true; Layout.topMargin: 8 }
        Entry { id: intro; objectName: "intro"; enabled: !add.busy }
        PlainLabel { visible: !!text; text: add.failure; color: "#982c2c"; Layout.fillWidth: true }
        ActionButton {
            objectName: "sendInvitation"
            text: add.busy ? "Saving..." : "Send invitation"
            symbol: "plane"
            Layout.topMargin: 12
            enabled: !!add.tools.review && !add.busy
            onClicked: { add.failure = ""; add.submit(add.tools.review, intro.text, localName.text) }
        }
    }
}
