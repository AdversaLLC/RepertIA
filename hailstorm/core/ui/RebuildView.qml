// Hailstorm: "Now vs Before" view of a rebuild case (read-only). AGPL-3.0-or-later.
// Colours are the review-UI tokens from the project handoff (light theme).
import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import jlqml

ApplicationWindow {
    id: win
    width: 1280; height: 800
    visible: true
    title: "Hailstorm: folder history"
    color: "#f7f7f5"

    readonly property color fg: "#1d1d1b"
    readonly property color mut: "#6b6b66"
    readonly property color line: "#deded8"
    readonly property color card: "#ffffff"
    function tierColor(t) {
        return t === "corroborated" ? "#1e7a46" : t === "seen" ? "#2f5fd0"
             : t === "linked" ? "#a35a00" : "#b3261e"
    }

    Rectangle {
    id: page
    anchors.fill: parent
    color: "#f7f7f5"
    Rectangle {
        id: bar
        anchors { top: parent.top; left: parent.left; right: parent.right }
        height: 64; color: win.card
        Rectangle { anchors.bottom: parent.bottom; width: parent.width; height: 1; color: win.line }
        RowLayout {
            anchors.fill: parent; anchors.margins: 16; spacing: 24
            Text { text: "Folder history"; font.pixelSize: 20; font.bold: true; color: win.fg }
            Text { text: props.source_line; color: win.mut; font.pixelSize: 13; Layout.fillWidth: true; elide: Text.ElideMiddle }
            Text { text: props.counts_line; color: win.fg; font.pixelSize: 13 }
        }
    }

    RowLayout {
        anchors { top: bar.bottom; left: parent.left; right: parent.right; bottom: parent.bottom; margins: 16 }
        spacing: 16

        // Sources swept: what ran, what found nothing, what failed
        Rectangle {
            Layout.preferredWidth: 260; Layout.fillHeight: true
            color: win.card; border.color: win.line; radius: 6
            ColumnLayout {
                anchors.fill: parent; anchors.margins: 12; spacing: 8
                Text { text: "Sources swept"; font.bold: true; color: win.fg; font.pixelSize: 14 }
                ListView {
                    Layout.fillWidth: true; Layout.fillHeight: true; clip: true
                    model: coverageModel
                    delegate: Item {
                        width: ListView.view.width; height: 40
                        Column {
                            Text { text: plugin; color: win.fg; font.pixelSize: 13 }
                            Text { text: status + " · " + observations + " observations"
                                   color: status === "failed" ? "#b3261e" : win.mut; font.pixelSize: 11 }
                        }
                    }
                }
            }
        }

        // Now and Before, one row per file
        Rectangle {
            Layout.fillWidth: true; Layout.fillHeight: true
            color: win.card; border.color: win.line; radius: 6
            ColumnLayout {
                anchors.fill: parent; anchors.margins: 12; spacing: 6
                RowLayout {
                    Layout.fillWidth: true
                    Text { text: "Now"; font.bold: true; color: win.fg; Layout.preferredWidth: rowsView.width * 0.42 }
                    Text { text: "Before (reconstructed)"; font.bold: true; color: win.fg; Layout.fillWidth: true }
                    Text { text: "Tier"; font.bold: true; color: win.fg; Layout.preferredWidth: 110 }
                }
                Rectangle { Layout.fillWidth: true; height: 1; color: win.line }
                Text {
                    text: "? = a letter the disk no longer holds (deleted short names lose their first letter). " +
                          "Tiers come from the rule file: seen / corroborated = filesystem records; linked = derived; unknown = contradicted or no record."
                    color: win.mut; font.pixelSize: 11; wrapMode: Text.WordWrap; Layout.fillWidth: true
                }
                ListView {
                    id: rowsView
                    Layout.fillWidth: true; Layout.fillHeight: true; clip: true
                    model: rowsModel
                    delegate: Rectangle {
                        width: rowsView.width; height: 30
                        color: index % 2 ? "#fbfbf9" : win.card
                        RowLayout {
                            anchors.fill: parent; anchors.leftMargin: 4; anchors.rightMargin: 4
                            Text { text: now_path === "" ? "(missing now)" : now_path
                                   color: now_path === "" ? "#a35a00" : win.fg; font.pixelSize: 12
                                   elide: Text.ElideMiddle; Layout.preferredWidth: rowsView.width * 0.42 }
                            Text { text: before_path === "" ? "earlier location unknown" : before_path
                                   color: before_path === "" ? win.mut : win.fg; font.pixelSize: 12
                                   font.italic: before_path === ""; elide: Text.ElideMiddle; Layout.fillWidth: true }
                            Rectangle {
                                Layout.preferredWidth: 104; height: 20; radius: 10
                                color: Qt.lighter(win.tierColor(tier), 1.9)
                                border.color: win.tierColor(tier)
                                Text { anchors.centerIn: parent; text: tier; color: win.tierColor(tier); font.pixelSize: 11 }
                            }
                        }
                    }
                }
            }
        }
    }

    }   // page

    // offscreen check (spec 008 AC14): save a picture of the page, then quit
    Timer {
        interval: 800; running: props.screenshot !== ""; repeat: false
        onTriggered: page.grabToImage(function(r) { r.saveToFile(props.screenshot); Qt.quit() })
    }
    Timer { interval: 20000; running: props.screenshot !== ""; onTriggered: Qt.quit() }
}
