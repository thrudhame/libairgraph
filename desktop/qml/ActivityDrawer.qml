import QtQuick 2.15
import QtQuick.Controls 2.15
import QtQuick.Layouts 1.15

Drawer {
    id: drawer
    property var snapshot: ({})
    property bool failed
    property string selectedBox
    readonly property var shelves: snapshot.shelves || []
    readonly property var recent: snapshot.recent || []
    readonly property bool loaded: snapshot.held !== undefined
    readonly property int inset: width < 340 ? 12 : 20
    readonly property color soft: "#576575"
    readonly property var events: selectedBox ? recent.filter(row => row.box === selectedBox) : recent
    readonly property var locations: selectedBox
        ? shelves.filter(row => row.boxes.some(box => box.box === selectedBox)).map(row => row.shelf) : []
    signal refresh()

    function inspect(box) {
        selectedBox = selectedBox === box ? "" : box
        history.positionViewAtBeginning()
    }
    function describe() {
        if (failed) return loaded ? "Refresh failed. Showing the last snapshot." : "Could not load activity. Try Refresh."
        if (!loaded) return "Loading activity..."
        if (!selectedBox) return "Grey boxes are unclassified. A box is not necessarily one message."
        return "Box " + selectedBox + " / " + (locations.length ? "Held on "
               + (locations.length === 1 ? "shelf " : "shelves ") + locations.join(", ") : "Not currently held")
    }
    function action(kind) {
        return kind === "sent" ? "Sent a copy" : kind === "received" ? "Received a box" : "Created here"
    }

    edge: Qt.RightEdge
    dragMargin: 0
    modal: true
    focus: true
    closePolicy: Popup.CloseOnEscape | Popup.CloseOnPressOutside
    background: Rectangle { color: "white" }
    Overlay.modal: Rectangle { color: "#401c2837" }
    onClosed: selectedBox = ""
    contentItem: ColumnLayout {
        objectName: "activityPanel"
        spacing: 8
        RowLayout {
            Layout.leftMargin: drawer.inset
            Layout.rightMargin: 12
            Layout.preferredHeight: 64
            ColumnLayout {
                spacing: 2
                PlainLabel { text: "Network activity"; font.bold: true; font.pixelSize: 19 }
                PlainLabel { text: "This device"; font.pixelSize: 13; color: drawer.soft }
            }
            Item { Layout.fillWidth: true }
            ActionButton {
                objectName: "closeActivity"
                text: "Close network activity"
                round: true
                link: true
                symbol: "close"
                onClicked: drawer.close()
            }
        }
        Rectangle { Layout.fillWidth: true; implicitHeight: 1; color: "#dfe5eb" }
        RowLayout {
            Layout.leftMargin: drawer.inset
            Layout.rightMargin: drawer.inset
            PlainLabel { text: "On my shelves"; font.bold: true; font.pixelSize: 17; Layout.fillWidth: true }
            PlainLabel {
                objectName: "activityTotal"
                color: drawer.soft
                font.pixelSize: 14
                text: drawer.loaded ? drawer.snapshot.held + (drawer.snapshot.held === 1 ? " box" : " boxes") : ""
            }
        }
        RowLayout {
            Layout.leftMargin: drawer.inset
            Layout.rightMargin: drawer.inset
            Layout.fillWidth: true
            Repeater {
                model: ["incoming", "local", "unknown"]
                Item {
                    Layout.fillWidth: true
                    implicitWidth: legend.implicitWidth
                    implicitHeight: legend.implicitHeight
                    RowLayout {
                        id: legend
                        anchors.centerIn: parent
                        spacing: 5
                        BoxMark { id: key; owner: modelData; implicitWidth: 17 }
                        PlainLabel {
                            text: modelData === "unknown" ? "Other" : key.description
                            color: "#435365"
                            font.pixelSize: drawer.width < 340 ? 13 : 14
                        }
                    }
                }
            }
        }
        ListView {
            id: inventory
            objectName: "shelves"
            Layout.leftMargin: drawer.inset
            Layout.rightMargin: drawer.inset
            Layout.fillWidth: true
            Layout.preferredHeight: count ? Math.min(contentHeight, drawer.height * 0.24) : 40
            clip: true
            model: drawer.shelves
            ScrollBar.vertical: ScrollBar {}
            PlainLabel {
                objectName: "emptyShelves"
                visible: drawer.loaded && !inventory.count
                anchors.centerIn: parent
                text: "No boxes held here."
                color: drawer.soft
            }
            delegate: Column {
                id: shelf
                readonly property var group: modelData
                width: inventory.width
                RowLayout {
                    width: parent.width
                    spacing: 8
                    PlainLabel {
                        text: "Shelf " + shelf.group.shelf
                        font.bold: true
                        color: "#475769"
                        font.pixelSize: 14
                        Layout.maximumWidth: shelf.width * 0.35
                    }
                    Flow {
                        Layout.fillWidth: true
                        Layout.minimumWidth: 0
                        Layout.topMargin: 8
                        Layout.bottomMargin: 8
                        spacing: 5
                        Repeater {
                            model: shelf.group.boxes
                            AbstractButton {
                                id: tile
                                objectName: "tile-" + modelData.shelf + "-" + modelData.box
                                hoverEnabled: true
                                implicitWidth: 22
                                implicitHeight: 22
                                Accessible.name: "Shelf " + modelData.shelf + ", box " + modelData.box + ", " + mark.description
                                ToolTip.visible: hovered && !drawer.selectedBox
                                ToolTip.text: Accessible.name
                                contentItem: BoxMark {
                                    id: mark
                                    owner: modelData.owner
                                    highlighted: tile.hovered || tile.visualFocus || drawer.selectedBox === modelData.box
                                }
                                onClicked: drawer.inspect(modelData.box)
                            }
                        }
                    }
                    PlainLabel { text: shelf.group.boxes.length; font.pixelSize: 13; color: drawer.soft }
                }
                Rectangle { width: parent.width; height: 2; color: "#dce3eb" }
            }
        }
        PlainLabel {
            objectName: "boxInfo"
            Layout.leftMargin: drawer.inset
            Layout.rightMargin: drawer.inset
            Layout.fillWidth: true
            Layout.minimumHeight: 34
            text: drawer.describe()
            font.pixelSize: 13
            color: drawer.failed ? "#982c2c" : drawer.soft
        }
        Rectangle { Layout.fillWidth: true; implicitHeight: 1; color: "#dfe5eb" }
        RowLayout {
            Layout.leftMargin: drawer.inset
            Layout.rightMargin: drawer.inset
            PlainLabel {
                text: drawer.selectedBox ? "Box history" : "Recent activity"
                font.bold: true
                font.pixelSize: 17
                Layout.fillWidth: true
            }
            ActionButton {
                objectName: "allEvents"
                visible: !!drawer.selectedBox
                text: "Show all"
                link: true
                Layout.fillWidth: false
                Layout.preferredWidth: 66
                onClicked: drawer.inspect("")
            }
            ActionButton {
                objectName: "refreshActivity"
                text: "Refresh"
                link: true
                Layout.fillWidth: false
                Layout.preferredWidth: 62
                onClicked: drawer.refresh()
            }
        }
        ListView {
            id: history
            objectName: "activityLog"
            Layout.leftMargin: drawer.inset
            Layout.rightMargin: drawer.inset
            Layout.fillWidth: true
            Layout.fillHeight: true
            clip: true
            model: drawer.events
            ScrollBar.vertical: ScrollBar {}
            PlainLabel {
                objectName: "emptyEvents"
                visible: drawer.loaded && !history.count
                anchors.horizontalCenter: parent.horizontalCenter
                text: "No recent activity."
                color: drawer.soft
            }
            delegate: AbstractButton {
                id: entry
                objectName: "event-" + modelData.sequence
                text: drawer.action(modelData.kind) + " / Shelf " + modelData.shelf
                Accessible.name: text + ", box " + modelData.box
                hoverEnabled: true
                width: history.width
                implicitHeight: Math.max(43, contentItem.implicitHeight)
                background: Rectangle { color: entry.hovered || entry.visualFocus ? "#edf3fa" : "white"; radius: 8 }
                contentItem: RowLayout {
                    spacing: 8
                    BoxMark { owner: modelData.owner; event: true }
                    PlainLabel { text: entry.text; Layout.fillWidth: true; font.pixelSize: drawer.width < 340 ? 14 : 15 }
                    PlainLabel { text: "Box " + modelData.box; font.pixelSize: 13; color: drawer.soft; Layout.maximumWidth: entry.width * 0.31 }
                }
                onClicked: drawer.inspect(modelData.box)
            }
        }
        Rectangle { Layout.fillWidth: true; implicitHeight: 1; color: "#dfe5eb" }
        PlainLabel {
            objectName: "deliveryNote"
            Layout.fillWidth: true
            Layout.leftMargin: drawer.inset
            Layout.rightMargin: drawer.inset
            Layout.bottomMargin: 14
            font.pixelSize: 13
            color: drawer.soft
            text: "Sending a copy does not confirm delivery to your friend."
        }
    }
}
