import QtQuick 2.15

Rectangle {
    id: mark
    property string owner
    property bool highlighted: false
    property bool event: false
    readonly property bool incoming: owner === "incoming"
    readonly property bool local: owner === "local"
    readonly property string description: incoming ? "For me" : local ? "From me" : "Unclassified"
    implicitWidth: event ? 28 : 22
    implicitHeight: implicitWidth
    readonly property bool miniature: width < 10
    readonly property color ink: incoming ? "#11634f" : local ? "#225596" : "#78879a"
    radius: miniature ? 0 : event ? width / 2 : 5
    color: miniature ? ink : incoming ? "#ddf3ec" : local ? "#e0edfc" : "#e3e8ef"
    border.width: highlighted ? 2 : event || miniature ? 0 : 1
    border.color: highlighted ? "#295e9e" : incoming ? "#85bbad" : local ? "#90b6e4" : "#bbc7d4"
    Glyph {
        anchors.centerIn: parent
        implicitWidth: Math.round(mark.width * 0.74)
        visible: !mark.miniature && (mark.local || mark.incoming)
        ink: mark.ink
        symbol: mark.incoming ? "down" : "up"
    }
}
