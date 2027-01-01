import QtQuick 2.15

Canvas {
    id: glyph
    property string symbol
    property color ink: "#295e9e"
    implicitWidth: 22
    implicitHeight: implicitWidth
    onSymbolChanged: requestPaint()
    onInkChanged: requestPaint()
    onWidthChanged: requestPaint()
    onHeightChanged: requestPaint()

    // Paths from the compact preview, in a 24 x 24 view box.
    readonly property var paths: ({
        message: "M6 3h12a4 4 0 0 1 4 4v7a4 4 0 0 1-4 4H9l-6 4V16a4 4 0 0 1-1-2V7a4 4 0 0 1 4-4Z M7 9h10M7 13h6",
        clock: "M12 6v6l4 2",
        check: "M7.5 12l3 3 6-6",
        back: "M20 12H4m7-7-7 7 7 7",
        close: "m6 6 12 12M6 18 18 6",
        down: "M12 4v16m-7-7 7 7 7-7",
        up: "M12 20V4m-7 7 7-7 7 7",
        dots: "M5 12h.01M12 12h.01M19 12h.01",
        code: "M3 3h6v6H3zM15 3h6v6h-6zM3 15h6v6H3zM14 14h3v3h4m-7 0v4h3m4-7v-1m0 8h-1",
        scan: "M3 8V5q0-2 2-2h3m8 0h3q2 0 2 2v3M3 16v3q0 2 2 2h3m8 0h3q2 0 2-2v-3M3 12h18",
        photo: "M3 4h18v16H3z M6 20l9-9 6 6 M8 10h2V8H8z",
        copy: "M8 8h13v13H8z M4 16q-1 0-1-3V6q0-3 3-3h7q3 0 3 1",
        paste: "M8 2h8v5H8z M8 4H6a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V6a2 2 0 0 0-2-2h-2M12 10v7m-3-3 3 3 3-3",
        plane: "M21 3l-8 18-3-7-7-3zM10 14 21 3",
        pulse: "M2 12h5l3-9 4 18 3-9h5"
    })
    onPaint: {
        const ctx = getContext("2d")
        ctx.reset()
        ctx.scale(width / 24, height / 24)
        ctx.strokeStyle = ink
        ctx.lineWidth = symbol === "dots" ? 3.8 : width > 32 ? 1.4 : 1.9
        ctx.lineCap = "round"
        ctx.lineJoin = "round"
        ctx.path = paths[symbol] || ""
        ctx.stroke()
        if (symbol === "clock" || symbol === "check") {
            ctx.beginPath()
            ctx.arc(12, 12, 9.5, 0, Math.PI * 2)
            ctx.stroke()
        }
    }
}
