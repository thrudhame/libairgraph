import QtQuick 2.15
import QtQuick.Controls 2.15
import QtQuick.Layouts 1.15

FocusScope {
    id: dock
    objectName: "activityPanel"
    property var snapshot: ({})
    property bool failed
    property bool stacked
    property bool showEvents: false
    property string selectedBox
    readonly property var shelves: snapshot.shelves || []
    readonly property var recent: snapshot.recent || []
    readonly property bool loaded: snapshot.held !== undefined
    readonly property int inset: width < 340 || stacked ? 12 : 20
    readonly property color soft: "#576575"
    readonly property var events: selectedBox ? recent.filter(row => row.box === selectedBox)
                                              : showEvents ? recent : recent.slice(0, 1)
    signal refresh()
    signal dismiss()

    function selectView(feed, box) {
        selectedBox = box
        showEvents = feed
        history.positionViewAtBeginning()
    }
    function describe() {
        if (failed) return loaded ? "Refresh failed. Showing the last snapshot." : "Could not load activity. Try Refresh."
        if (!loaded) return "Loading activity..."
        if (!selectedBox) return showEvents ? "" : stacked ? "Grey: unclassified. A box need not be a message."
                                                         : "Grey boxes are unclassified. A box is not necessarily one message."
        const locations = shelves.filter(row => row.boxes.some(box => box.box === selectedBox)).map(row => row.shelf)
        return "Box " + selectedBox + " / " + (locations.length ? "Held on "
               + (locations.length === 1 ? "shelf " : "shelves ") + locations.join(", ") : "Not currently held")
    }
    function action(kind) {
        return kind === "sent" ? "Sent a copy" : kind === "received" ? "Received a box" : "Created here"
    }
    onVisibleChanged: if (!visible) selectView(false, "")

    Rectangle { anchors.fill: parent; color: "white" }
    Rectangle {
        width: dock.stacked ? parent.width : 1
        height: dock.stacked ? 1 : parent.height
        color: "#dfe5eb"
    }
    ColumnLayout {
        anchors.fill: parent
        anchors.leftMargin: dock.stacked ? 0 : 1
        anchors.topMargin: dock.stacked ? 1 : 0
        spacing: 0
        RowLayout {
            id: heading
            objectName: "activityHeader"
            visible: !dock.stacked
            Layout.leftMargin: dock.inset
            Layout.rightMargin: 12
            Layout.preferredHeight: 72
            Layout.fillWidth: true
            ColumnLayout {
                spacing: 2
                PlainLabel { text: "Network activity"; font.bold: true; font.pixelSize: dock.width < 340 ? 18 : 19 }
                PlainLabel { text: "This device"; font.pixelSize: 13; color: dock.soft }
            }
            Item { Layout.fillWidth: true }
            Item { id: closeSlot; implicitWidth: 42; implicitHeight: 42 }
        }
        Rectangle { visible: !dock.stacked; Layout.fillWidth: true; implicitHeight: 1; color: "#dfe5eb" }
        RowLayout {
            Layout.leftMargin: dock.inset
            Layout.rightMargin: dock.inset
            Layout.preferredHeight: 36
            spacing: dock.stacked ? 8 : 18
            Repeater {
                model: ["Shelves", "Events"]
                AbstractButton {
                    id: tab
                    objectName: index ? "eventsTab" : "shelvesTab"
                    text: modelData
                    focusPolicy: Qt.TabFocus
                    implicitWidth: tabLabel.implicitWidth
                    implicitHeight: 36
                    readonly property bool current: dock.showEvents === (index === 1)
                    Accessible.role: Accessible.PageTab
                    Accessible.selected: current
                    contentItem: PlainLabel {
                        id: tabLabel
                        text: tab.text
                        font.pixelSize: 14
                        font.bold: tab.current
                        color: tab.current ? "#295e9e" : dock.soft
                        verticalAlignment: Text.AlignVCenter
                    }
                    background: Rectangle {
                        color: tab.visualFocus ? "#edf3fa" : "white"
                        Rectangle {
                            anchors.bottom: parent.bottom
                            width: parent.width
                            height: 2
                            color: tab.current ? "#295e9e" : "transparent"
                        }
                    }
                    onClicked: dock.selectView(index === 1, "")
                }
            }
            Item { Layout.fillWidth: true }
            Item { id: compactRefresh; visible: dock.stacked; implicitWidth: 60; implicitHeight: 34 }
            Item { id: compactClose; visible: dock.stacked; implicitWidth: 34; implicitHeight: 34 }
        }
        Rectangle { Layout.fillWidth: true; implicitHeight: 1; color: "#dfe5eb" }
        ShelfInventory {
            visible: !dock.showEvents
            Layout.leftMargin: dock.inset
            Layout.rightMargin: dock.inset
            Layout.fillWidth: true
            Layout.fillHeight: true
            compact: dock.stacked
            loaded: dock.loaded
            held: dock.snapshot.held || 0
            shelves: dock.shelves
            onInspect: dock.selectView(true, box)
        }
        Flickable {
            id: detailScroller
            visible: !!info.text
            Layout.leftMargin: dock.inset
            Layout.rightMargin: dock.inset
            Layout.fillWidth: true
            Layout.preferredHeight: Math.min(info.implicitHeight + (dock.stacked ? 2 : 8), dock.height * 0.23)
            contentHeight: info.implicitHeight
            contentWidth: width
            clip: true
            ScrollBar.vertical: ScrollBar {}
            PlainLabel {
                id: info
                objectName: "boxInfo"
                width: parent.width
                text: dock.describe()
                font.pixelSize: dock.stacked ? 11 : 12
                color: dock.failed ? "#982c2c" : dock.soft
                onTextChanged: detailScroller.contentY = 0
            }
        }
        Rectangle { visible: !dock.showEvents; Layout.fillWidth: true; implicitHeight: 1; color: "#dfe5eb" }
        RowLayout {
            visible: !dock.stacked || dock.showEvents
            Layout.leftMargin: dock.inset
            Layout.rightMargin: dock.inset
            Layout.preferredHeight: 32
            PlainLabel {
                text: dock.selectedBox ? "Box history" : dock.showEvents ? "Recent activity" : "Latest activity"
                font.bold: true
                font.pixelSize: 16
                Layout.fillWidth: true
            }
            ActionButton {
                objectName: "allEvents"
                visible: !!dock.selectedBox
                text: "Show all"
                link: true
                focusPolicy: Qt.TabFocus
                Layout.fillWidth: false
                Layout.preferredWidth: 66
                implicitHeight: 32
                onClicked: dock.selectView(true, "")
            }
            Item { id: refreshSlot; visible: !dock.stacked; implicitWidth: 62; implicitHeight: 32 }
        }
        ListView {
            id: history
            objectName: "activityLog"
            Layout.leftMargin: dock.inset
            Layout.rightMargin: dock.inset
            Layout.fillWidth: true
            Layout.fillHeight: dock.showEvents
            Layout.preferredHeight: dock.stacked ? 34 : 44
            clip: true
            model: dock.events
            ScrollBar.vertical: ScrollBar {}
            PlainLabel {
                objectName: "emptyEvents"
                visible: dock.loaded && !history.count
                anchors.horizontalCenter: parent.horizontalCenter
                text: "No recent activity."
                color: dock.soft
            }
            delegate: AbstractButton {
                id: entry
                objectName: "event-" + modelData.sequence
                text: dock.action(modelData.kind) + " / Shelf " + modelData.shelf
                Accessible.name: text + ", box " + modelData.box
                hoverEnabled: true
                focusPolicy: Qt.TabFocus
                width: history.width
                implicitHeight: Math.max(dock.stacked ? 34 : 44, contentItem.implicitHeight)
                background: Rectangle { color: entry.hovered || entry.visualFocus ? "#edf3fa" : "white"; radius: 8 }
                contentItem: RowLayout {
                    spacing: 8
                    BoxMark { owner: modelData.owner; event: true }
                    PlainLabel { text: entry.text; Layout.fillWidth: true; font.pixelSize: 14 }
                    PlainLabel {
                        text: "Box " + modelData.box
                        font.pixelSize: 12
                        color: dock.soft
                        Layout.maximumWidth: entry.width * 0.31
                    }
                }
                onClicked: dock.selectView(true, modelData.box)
            }
        }
        Rectangle { Layout.fillWidth: true; implicitHeight: 1; color: "#dfe5eb" }
        PlainLabel {
            objectName: "deliveryNote"
            Layout.fillWidth: true
            Layout.leftMargin: dock.inset
            Layout.rightMargin: dock.inset
            Layout.preferredHeight: dock.stacked ? 34 : 54
            verticalAlignment: Text.AlignVCenter
            font.pixelSize: dock.stacked ? 12 : 13
            color: dock.soft
            text: "Sending a copy does not confirm delivery to your friend."
        }
    }
    ActionButton {
        objectName: "closeActivity"
        parent: dock.stacked ? compactClose : closeSlot
        anchors.fill: parent
        text: "Close network activity"
        round: true
        link: true
        symbol: "close"
        focusPolicy: Qt.TabFocus
        onClicked: dock.dismiss()
    }
    ActionButton {
        objectName: "refreshActivity"
        parent: dock.stacked ? compactRefresh : refreshSlot
        anchors.fill: parent
        text: "Refresh"
        link: true
        focusPolicy: Qt.TabFocus
        onClicked: dock.refresh()
    }
}
