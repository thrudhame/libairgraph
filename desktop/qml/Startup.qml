import QtQuick 2.15
import QtQuick.Controls 2.15
import QtQuick.Layouts 1.15
import QtQuick.Dialogs 1.3 as Native

ScrollView {
    id: setup
    property var backend
    Component.onCompleted: kit.text = backend.lastKit
    clip: true
    contentWidth: availableWidth
    function openKit() {
        backend.start(kit.text, {
            "seed": seeds.text.length ? seeds.text.split("\n") : [],
            "domain": domains.text.length ? domains.text.split("\n") : [],
            "dns": dns.text, "ip": ip.text, "port": port.text,
            "profile": profile.currentText, "trace": trace.checked,
            "distribution-centre": hub.checked, "shelf-limit": shelf.text,
            "serve-only": serve.checked
        })
    }
    Native.FileDialog {
        id: folder
        title: "Choose an existing CLI kit folder"
        selectFolder: true
        onAccepted: kit.text = backend.folderPath(fileUrl)
    }
    ColumnLayout {
        width: setup.availableWidth
        spacing: 12
        PlainLabel { text: "Open your Airgraph identity"; font.pixelSize: 25; font.bold: true; Layout.fillWidth: true }
        PlainLabel {
            text: "Use a new private app folder, or the kit you already use with the terminal. Close any other participant using that kit first. No second owner is started."
            Layout.fillWidth: true
        }
        Flow {
            Layout.fillWidth: true
            spacing: 8
            Button { text: "Default private folder"; onClicked: kit.text = backend.defaultKit }
            Button { text: "Existing CLI folder..."; onClicked: folder.open() }
        }
        TextField { id: kit; objectName: "kitPath"; placeholderText: "Data folder"; Layout.fillWidth: true; selectByMouse: true }
        Button { objectName: "openKit"; text: backend.running ? "Starting..." : "Open kit"; enabled: !backend.running; highlighted: true; onClicked: setup.openKit() }
        CheckBox { id: advanced; objectName: "advanced"; text: "Network and serving options" }
        GridLayout {
            visible: advanced.checked
            columns: setup.availableWidth > 530 ? 2 : 1
            Layout.fillWidth: true
            PlainLabel { text: "Seeds, one HOST:PORT per line" }
            TextArea { id: seeds; objectName: "seeds"; textFormat: TextEdit.PlainText; Layout.fillWidth: true; selectByMouse: true; placeholderText: "Automatic discovery when blank" }
            PlainLabel { text: "Sticker domains, one per line" }
            TextArea { id: domains; textFormat: TextEdit.PlainText; Layout.fillWidth: true; selectByMouse: true }
            PlainLabel { text: "DNS server IP:PORT" }
            TextField { id: dns; Layout.fillWidth: true; selectByMouse: true }
            PlainLabel { text: "Bind IP / UDP port" }
            RowLayout {
                TextField { id: ip; objectName: "bindIp"; placeholderText: "Automatic"; Layout.fillWidth: true }
                TextField { id: port; objectName: "bindPort"; placeholderText: "Saved or automatic"; Layout.preferredWidth: 160 }
            }
            PlainLabel { text: "Reader profile" }
            ComboBox { id: profile; model: ["relaxed", "paranoid"]; Layout.fillWidth: true }
            PlainLabel { text: "Shelf limit" }
            TextField { id: shelf; placeholderText: "Default, positive bytes, or disk"; Layout.fillWidth: true }
        }
        CheckBox { id: trace; visible: advanced.checked; text: "Trace diagnostics" }
        CheckBox { id: hub; visible: advanced.checked; text: "Distribution centre (extra storage)" }
        CheckBox { id: serve; visible: advanced.checked; text: "Serve only (disable chat commands)" }
    }
}
