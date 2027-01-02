import QtQuick 2.15
import QtQuick.Controls 2.15
import QtQuick.Layouts 1.15
import "ShelfLayout.js" as ShelfLayout

ColumnLayout {
    id: inventory
    property var shelves: []
    property int held
    property bool loaded
    property bool compact
    signal inspect(string box)
    spacing: 0

    property var selection: null
    property string anchorBox
    readonly property var rows: ShelfLayout.within(shelves, selection)
    readonly property bool enlarged: !!selection && selection.first === selection.last && rows.length > 0
    readonly property var detail: ShelfLayout.detail(enlarged ? rows[0].boxes : [], grid.width, grid.height, anchorBox)
    TextMetrics {
        id: label
        text: "Shelf " + (inventory.rows.length ? inventory.rows[inventory.rows.length - 1].shelf : "")
        font.pixelSize: 12
        font.bold: true
    }
    function showGroup(group) {
        anchorBox = ""
        selection = group ? {first: group.first, last: group.last} : null
    }
    onShelvesChanged: if (selection && !ShelfLayout.within(shelves, selection).length) showGroup(null)
    onVisibleChanged: if (!visible) showGroup(null)

    RowLayout {
        Layout.fillWidth: true
        Layout.preferredHeight: 28
        spacing: 5
        ActionButton {
            visible: !!inventory.selection
            objectName: "inventoryBack"
            text: "All shelves"
            symbol: "back"
            round: true
            compact: true
            link: true
            implicitHeight: 28
            focusPolicy: Qt.TabFocus
            onClicked: inventory.showGroup(null)
        }
        PlainLabel {
            Layout.fillWidth: true
            text: inventory.enlarged ? "Shelf " + inventory.selection.first
                                    : inventory.selection ? "Shelves " + inventory.selection.first + "-" + inventory.selection.last
                                                          : "On my shelves"
            font.bold: true
            font.pixelSize: inventory.enlarged ? 13 : 15
            maximumLineCount: 1
            elide: Text.ElideMiddle
        }
        PlainLabel {
            objectName: "activityTotal"
            color: "#576575"
            font.pixelSize: 13
            text: !inventory.loaded ? "" : inventory.enlarged
                  ? (inventory.detail.start + 1) + "-" + inventory.detail.end + " / " + inventory.rows[0].boxes.length
                  : inventory.held + (inventory.held === 1 ? " box" : " boxes")
        }
        Repeater {
            model: inventory.enlarged ? ["Previous", "Next"] : []
            ActionButton {
                objectName: "detail" + modelData
                readonly property string target: index ? inventory.detail.next : inventory.detail.previous
                enabled: !!target
                text: modelData
                link: true
                implicitHeight: 28
                Layout.fillWidth: false
                Layout.preferredWidth: index ? 36 : 58
                focusPolicy: Qt.TabFocus
                onClicked: inventory.anchorBox = target
            }
        }
    }
    RowLayout {
        visible: !inventory.enlarged
        Layout.fillWidth: true
        Layout.preferredHeight: inventory.compact ? 21 : 26
        Repeater {
            model: ["incoming", "local", "unknown"]
            RowLayout {
                Layout.fillWidth: true
                spacing: 4
                BoxMark { id: key; owner: modelData; implicitWidth: 17 }
                PlainLabel {
                    text: modelData === "unknown" ? "Other" : key.description
                    color: "#435365"
                    font.pixelSize: 13
                }
                Item { Layout.fillWidth: true }
            }
        }
    }
    Item {
        id: grid
        objectName: "shelves"
        Layout.fillWidth: true
        Layout.fillHeight: true
        Layout.minimumHeight: 24
        readonly property int count: inventory.shelves.length
        PlainLabel {
            objectName: "emptyShelves"
            visible: inventory.loaded && !grid.count
            anchors.centerIn: parent
            text: "No boxes held here."
            color: "#576575"
        }
        Grid {
            id: groups
            anchors.fill: parent
            columns: grid.width >= 244 && inventory.rows.length > 1 ? 2 : 1
            columnSpacing: 10
            // Keep the delegates mounted when only the cell geometry changes.
            readonly property int capacity: Math.max(2, columns * Math.floor(height / 24))
            readonly property int span: Math.max(1, Math.ceil(inventory.rows.length / capacity))
            readonly property int labelWidth: span > 1 ? 62 : Math.min(62, Math.ceil(label.advanceWidth))
            Repeater {
                id: ranges
                model: inventory.enlarged ? [] : ShelfLayout.groupShelves(inventory.rows, groups.span)
                AbstractButton {
                    id: group
                    readonly property var dataRow: modelData
                    readonly property bool range: dataRow.first !== dataRow.last
                    readonly property var fit: ShelfLayout.fit(dataRow.boxes.length,
                        width - groups.labelWidth - contents.spacing, height - 2)
                    readonly property bool zoom: range || fit.size < 22
                    objectName: (range ? "range-" : "group-") + dataRow.first
                    width: Math.floor((groups.width - (groups.columns - 1) * groups.columnSpacing) / groups.columns)
                    height: Math.floor(groups.height / Math.max(1, Math.ceil(ranges.count / groups.columns)))
                    hoverEnabled: true
                    focusPolicy: zoom ? Qt.TabFocus : Qt.NoFocus
                    Accessible.name: (range ? "Shelves " : "") + dataRow.label + ", " + dataRow.boxes.length + " boxes"
                    ToolTip.visible: hovered && (zoom || groupLabel.truncated)
                    ToolTip.text: Accessible.name
                    onClicked: if (zoom) inventory.showGroup(dataRow)
                    background: Rectangle {
                        color: group.zoom && (group.hovered || group.visualFocus) ? "#edf3fa" : "white"
                        Rectangle { anchors.bottom: parent.bottom; width: parent.width; height: 1; color: "#e5eaf0" }
                    }
                    contentItem: Row {
                        id: contents
                        spacing: 4
                        Column {
                            width: groups.labelWidth
                            anchors.verticalCenter: parent.verticalCenter
                            PlainLabel {
                                id: groupLabel
                                width: parent.width
                                text: group.dataRow.label
                                color: group.zoom ? "#295e9e" : "#475769"
                                font.bold: true
                                font.pixelSize: group.zoom ? 11 : 12
                                wrapMode: Text.NoWrap
                                maximumLineCount: 1
                                elide: Text.ElideMiddle
                            }
                            PlainLabel {
                                visible: group.zoom && group.fit.size > 0
                                width: parent.width
                                text: group.dataRow.boxes.length + " boxes"
                                font.pixelSize: 10
                                wrapMode: Text.NoWrap
                                elide: Text.ElideRight
                                color: "#576575"
                            }
                        }
                        PlainLabel {
                            visible: !group.fit.size
                            anchors.verticalCenter: parent.verticalCenter
                            text: group.dataRow.boxes.length
                            font.bold: true
                            color: "#295e9e"
                        }
                        Grid {
                            anchors.verticalCenter: parent.verticalCenter
                            columns: group.fit.across
                            spacing: group.fit.gap
                            Repeater {
                                model: group.fit.size ? group.dataRow.boxes : []
                                Tile {
                                    box: modelData
                                    side: group.fit.size
                                    inspectable: !group.zoom
                                    onClicked: inventory.inspect(box.box)
                                }
                            }
                        }
                    }
                }
            }
        }
        Grid {
            columns: inventory.detail.across
            spacing: 3
            Repeater {
                model: inventory.detail.boxes
                Tile { box: modelData; onClicked: inventory.inspect(box.box) }
            }
        }
    }
    component Tile: AbstractButton {
        id: tile
        property var box
        property int side: 22
        property bool inspectable: true
        objectName: "tile-" + box.shelf + "-" + box.box
        hoverEnabled: inspectable
        width: side
        height: side
        enabled: inspectable
        focusPolicy: Qt.TabFocus
        Accessible.name: "Shelf " + box.shelf + ", box " + box.box + ", " + mark.description
        ToolTip.visible: hovered
        ToolTip.text: Accessible.name
        contentItem: BoxMark {
            id: mark
            owner: tile.box.owner
            highlighted: tile.hovered || tile.visualFocus
        }
    }
}
