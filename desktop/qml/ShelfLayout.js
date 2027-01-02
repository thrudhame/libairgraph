.pragma library

// Shelf and box labels are ordered decimal strings, including values beyond
// JS integer precision. Keep drill-down bounds stable across snapshot changes.
function before(a, b) {
    return a.length === b.length ? a < b : a.length < b.length
}

function within(shelves, selection) {
    if (!selection) return shelves
    return shelves.filter(row => !before(row.shelf, selection.first) && !before(selection.last, row.shelf))
}

// Adjacent shelves share a target only when even the labels cannot all fit.
// The target retains the complete range so it can be subdivided again.
function groupShelves(shelves, span) {
    const groups = []
    for (let i = 0; i < shelves.length; i += span) {
        const rows = shelves.slice(i, i + span)
        const first = rows[0].shelf
        const last = rows[rows.length - 1].shelf
        const boxes = []
        for (const row of rows)
            for (const box of row.boxes) boxes.push(box)
        groups.push({ first, last, boxes, label: first === last ? "Shelf " + first : first + "-" + last })
    }
    return groups
}

function cells(length, size, gap) {
    return Math.max(1, Math.floor((length + gap) / (size + gap)))
}

function fit(count, width, height) {
    for (const size of [22, 16, 12, 8, 5, 3, 2, 1]) {
        const gap = size === 22 ? 3 : size >= 8 ? 2 : 1
        const across = cells(width, size, gap)
        if (width >= size && height >= size && across * cells(height, size, gap) >= count)
            return {size, across, gap}
    }
    // Keep same-owner marks separate until the last one-pixel representation.
    if (count <= Math.floor(width) * Math.floor(height) && width > 0 && height > 0)
        return {size: 1, across: Math.floor(width), gap: 0}
    // No single pixel per mark left. Keep an explicit, inspectable count.
    return {size: 0, across: 1, gap: 0}
}

function detail(boxes, width, height, anchor) {
    const across = cells(width, 22, 3)
    const capacity = across * cells(height, 22, 3)
    const found = anchor ? boxes.findIndex(row => !before(row.box, anchor)) : 0
    const index = found < 0 ? Math.max(0, boxes.length - 1) : found
    const start = Math.floor(index / capacity) * capacity
    const end = Math.min(boxes.length, start + capacity)
    return { across, start, end, boxes: boxes.slice(start, end),
             previous: start ? boxes[start - capacity].box : "",
             next: end < boxes.length ? boxes[end].box : "" }
}
