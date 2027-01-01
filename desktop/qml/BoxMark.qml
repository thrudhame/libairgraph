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
    radius: event ? width / 2 : 5
    color: incoming ? "#ddf3ec" : local ? "#e0edfc" : "#e3e8ef"
    border.width: highlighted ? 2 : event ? 0 : 1
    border.color: highlighted ? "#295e9e" : incoming ? "#85bbad" : local ? "#90b6e4" : "#bbc7d4"
    Glyph {
        anchors.centerIn: parent
        implicitWidth: Math.round(mark.width * 0.74)
        visible: mark.local || mark.incoming
        ink: mark.incoming ? "#11634f" : "#225596"
        symbol: mark.incoming ? "down" : "up"
    }
}
