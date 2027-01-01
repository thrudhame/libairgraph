import QtQuick 2.15
import QtQuick.Controls 2.15
import QtQuick.Layouts 1.15

ScrollView {
    id: tools
    property var backend
    clip: true
    contentWidth: availableWidth
    onVisibleChanged: if (visible) contentItem.contentY = 0
    function reset() {
        nickname.clear()
        otherId.clear()
        otherText.clear()
    }
    ColumnLayout {
        width: tools.availableWidth
        spacing: 10
        PlainLabel {
            text: (tools.backend.serveOnly ? "Serve only" : "Local participant") + " / Network: " + tools.backend.network
            Layout.fillWidth: true
            font.bold: true
        }
        Flow {
            Layout.fillWidth: true
            spacing: 6
            Button { objectName: "refresh"; text: "Refresh"; onClicked: tools.backend.refresh() }
            Button { objectName: "help"; text: "Command help"; enabled: !tools.backend.serveOnly; onClicked: tools.backend.showHelp() }
            Button { objectName: "closeKit"; text: "Close kit"; onClicked: tools.backend.close() }
        }
        PlainLabel { text: "Close the kit to change folders or network settings."; Layout.fillWidth: true }
        ScrollView {
            visible: !!tools.backend.diagnostic
            contentWidth: availableWidth
            clip: true
            Layout.fillWidth: true
            Layout.preferredHeight: 76
            TextArea { objectName: "diagnostics"; implicitWidth: 0; text: tools.backend.diagnostic; readOnly: true; selectByMouse: true; textFormat: TextEdit.PlainText; wrapMode: TextEdit.WrapAnywhere }
        }
        PlainLabel { text: "Selected chat: " + tools.backend.activeLabel; font.bold: true; Layout.fillWidth: true }
        TextField { text: tools.backend.requestedId; visible: !!text; readOnly: true; selectByMouse: true; Layout.fillWidth: true }
        PlainLabel { text: tools.backend.capability + "\nPeer: " + tools.backend.peerStatus; visible: !!tools.backend.requestedId; Layout.fillWidth: true }
        RowLayout {
            enabled: !!tools.backend.requestedId && !tools.backend.serveOnly
            TextField { id: nickname; objectName: "nickname"; placeholderText: "Local name"; Layout.fillWidth: true }
            Button { objectName: "rename"; text: "Rename"; onClicked: tools.backend.rename(tools.backend.requestedId, nickname.text) }
        }
        RowLayout {
            PlainLabel { text: "History count"; Layout.fillWidth: true }
            SpinBox { id: historyCount; from: 0; to: 2147483647; value: 20; editable: true }
            Button { text: "Load history"; onClicked: tools.backend.historyCount(historyCount.value) }
        }
        RowLayout {
            enabled: !!tools.backend.requestedId && !tools.backend.serveOnly
            PlainLabel { text: "Probe count"; Layout.fillWidth: true }
            SpinBox { id: probeCount; from: 1; to: 2147483647; value: 10; editable: true }
            Button { objectName: "probe"; text: "Run probe"; onClicked: tools.backend.probe(probeCount.value) }
        }
        PlainLabel { text: "Send without switching"; font.bold: true }
        TextField { id: otherId; objectName: "otherId"; placeholderText: "Full conversation ID"; selectByMouse: true; Layout.fillWidth: true }
        TextField { id: otherText; objectName: "otherText"; placeholderText: "One-line message"; selectByMouse: true; Layout.fillWidth: true }
        Button { objectName: "sendToId"; text: "Send to this ID"; enabled: !tools.backend.serveOnly; onClicked: tools.backend.sendToId(otherId.text, otherText.text) }
        PlainLabel { text: "DNS dial information (separate process; no kit opened)"; font.bold: true; Layout.fillWidth: true }
        TextField { id: dialDomain; placeholderText: "Optional domain"; Layout.fillWidth: true }
        TextField { id: dialNamespace; placeholderText: "Optional additional namespace"; Layout.fillWidth: true }
        Button { text: "Show dial information"; onClicked: tools.backend.dialInfo(dialDomain.text, dialNamespace.text) }
        TextArea { text: tools.backend.dialOutput; implicitWidth: 0; textFormat: TextEdit.PlainText; readOnly: true; selectByMouse: true; wrapMode: TextEdit.WrapAnywhere; Layout.fillWidth: true }
        PlainLabel { text: "My card / short fingerprint: " + tools.backend.fingerprint; font.bold: true; Layout.fillWidth: true }
        TextArea { text: tools.backend.card; implicitWidth: 0; textFormat: TextEdit.PlainText; readOnly: true; selectByMouse: true; wrapMode: TextEdit.WrapAnywhere; Layout.fillWidth: true }
        PlainLabel { text: "Recoverable submissions (not delivery receipts)"; font.bold: true; Layout.fillWidth: true }
        Repeater {
            model: tools.backend.submissions
            TextArea { text: modelData.id + "\n" + modelData.status + "\n" + modelData.text; implicitWidth: 0; textFormat: TextEdit.PlainText; readOnly: true; selectByMouse: true; wrapMode: TextEdit.WrapAnywhere; Layout.fillWidth: true }
        }
    }
}
