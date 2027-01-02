#include "protocol.h"
#include "qr.h"
#include "session.h"

#include <QClipboard>
#include <QApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QGuiApplication>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QQmlApplicationEngine>
#include <QQmlComponent>
#include <QQmlContext>
#include <QPointer>
#include <QProcess>
#include <QQuickItem>
#include <QQuickStyle>
#include <QQuickWindow>
#include <QRegularExpression>
#include <QSignalSpy>
#include <QTemporaryDir>
#include <QTest>
#include <QUdpSocket>
#include <QVideoFilterRunnable>
#include <QVideoFrame>
#include <QVideoSurfaceFormat>
#include <ZXing/BitMatrix.h>
#include <ZXing/MultiFormatWriter.h>
#include <ZXing/ReadBarcode.h>
#include <cstring>

namespace {
const QString a(64, 'a');
const QString b(64, 'b');
const QString c(64, 'c');
const QString d(64, 'd');
const QString e(64, 'e');
const QString f(64, 'f');

QByteArray commands(const QString &kit)
{
    QFile log(kit + ".commands");
    return log.open(QIODevice::ReadOnly) ? log.readAll() : QByteArray();
}

bool setPhase(const QString &kit, const QByteArray &phase)
{
    QFile file(kit + ".phase");
    return file.open(QIODevice::WriteOnly) && file.write(phase) == phase.size();
}
const QByteArray cardData = QByteArray::fromHex(
    "83"
    "5820000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
    "5820808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"
    "5820e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
const QString card = QStringLiteral(
    "airgraph1:g1ggAAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh9YIICBgoOEhYaHiImKi4yNjo-"
    "QkZKTlJWWl5iZmpucnZ6fWCDg4eLj5OXm5-jp6uvs7e7v8PHy8_T19vf4-fr7_P3-_w");

ZXing::Barcode readQr(const QImage &image)
{
    const auto gray = image.convertToFormat(QImage::Format_Grayscale8);
    return ZXing::ReadBarcode({gray.constBits(), gray.width(), gray.height(),
                               ZXing::ImageFormat::Lum, gray.bytesPerLine()});
}

QByteArray payload(const ZXing::Barcode &symbol)
{
    const auto &bytes = symbol.bytes();
    return QByteArray(reinterpret_cast<const char *>(bytes.data()), int(bytes.size()));
}

QImage otherQr(const QByteArray &bytes, bool binary)
{
    ZXing::MultiFormatWriter writer(ZXing::BarcodeFormat::QRCode);
    writer.setMargin(4).setEccLevel(3);
    const auto *data = reinterpret_cast<const unsigned char *>(bytes.constData());
    const auto matrix = binary
        ? writer.setEncoding(ZXing::CharacterSet::BINARY).encode(std::wstring(data, data + bytes.size()), 0, 0)
        : writer.encode(bytes.toStdString(), 0, 0);
    QImage image(matrix.width(), matrix.height(), QImage::Format_Grayscale8);
    for (int y = 0; y < image.height(); ++y)
        for (int x = 0; x < image.width(); ++x)
            image.scanLine(y)[x] = matrix.get(x, y) ? 0 : 255;
    return image.scaled(image.size() * 4);
}

// Match crates/chat/tests/support/delivery_wait.rs: two pulls plus a read.
constexpr int deliveryWait = (2 * 300 + 75) * 1000;

QStringList texts(const Session &session)
{
    QStringList result;
    for (const auto &row : session.messages())
        result << row.toMap().value("text").toString();
    return result;
}

// Inspect the exact local stores, independently of the participant snapshot.
// This two-message exchange has one outgoing action per kit and no other work.
bool committedHistory(const QString &kit, const QString &conversation, const QVariantList &messages,
                      const QVariantList &submissions)
{
    if (!Plain::fullId(conversation) || messages.size() != 2 || submissions.size() != 1)
        return false;
    const auto root = kit + "/history/";
    QFile history(root + conversation + ".jsonl"), pending(root + "pending.json");
    if (!history.open(QIODevice::ReadOnly) || !pending.open(QIODevice::ReadOnly))
        return false;
    const auto sidecar = QJsonDocument::fromJson(pending.readAll()).object();
    if (!sidecar["items"].isObject() || !sidecar["items"].toObject().isEmpty()
        || (sidecar.contains("rejected")
            && (!sidecar["rejected"].isObject() || !sidecar["rejected"].toObject().isEmpty())))
        return false;
    const auto sent = submissions.first().toMap();
    QSet<QString> entries;
    int outgoing = 0;
    for (const auto &value : messages) {
        const auto line = history.readLine();
        if (!line.endsWith('\n'))
            return false;
        const auto record = QJsonDocument::fromJson(line).object();
        const auto row = value.toMap();
        const auto id = record["entry_id"].toString();
        if (!Plain::fullId(id) || entries.contains(id) || row["entry"] != id
            || record["dir"].toString() != row["direction"].toString()
            || !record["text"].isString() || record["text"].toString() != row["text"].toString())
            return false;
        entries.insert(id);
        if (record["dir"] == "in") {
            if (record.contains("publication") || !row["action"].toString().isEmpty())
                return false;
            continue;
        }
        const auto publication = record["publication"].toObject();
        // Qt 5 JSON numbers cannot represent adjacent u64 keys. Compare the
        // original decimal token, never a conversion through double.
        static const QRegularExpression key(R"((?:\{|,)\s*"key"\s*:\s*([0-9]+)\s*[,}])");
        const auto storedKey = key.match(QString::fromUtf8(line)).captured(1);
        if (record["dir"] != "out" || sent["id"] != conversation || sent["entry"] != id
            || row["state"] != "saved" || sent["state"] != "saved" || sent["text"] != row["text"]
            || sent["action"].toString().isEmpty() || sent["action"] != row["action"]
            || publication["action"].toString() != sent["action"].toString()
            || storedKey.isEmpty() || storedKey != row["key"].toString() || storedKey != sent["key"].toString())
            return false;
        ++outgoing;
    }
    return outgoing == 1 && history.atEnd() && history.error() == QFile::NoError
        && pending.error() == QFile::NoError;
}

QString status(const Session &session)
{
    for (const auto &row : session.conversations())
        if (row.toMap().value("id").toString() == session.activeId())
            return row.toMap().value("status").toString();
    return {};
}

QQuickItem *findItem(QQuickItem *item, const QString &name)
{
    if (item->objectName() == name)
        return item;
    for (auto *child : item->childItems())
        if (auto *found = findItem(child, name))
            return found;
    return nullptr;
}

QQuickItem *findTextItem(QQuickItem *item, const QString &text)
{
    if (!item->isVisible())
        return nullptr;
    if (item->property("text").toString() == text)
        return item;
    for (auto *child : item->childItems())
        if (auto *found = findTextItem(child, text))
            return found;
    return nullptr;
}

QVariantMap loopbackOptions(quint16 port, bool hub = false)
{
    return {{"ip", "127.0.0.1"}, {"seed", QStringList{"127.0.0.1:" + QString::number(port)}},
            {"distribution-centre", hub}, {"serve-only", hub},
            {"port", hub ? QString::number(port) : QString()}};
}

class Gui
{
public:
    explicit Gui(Session *session) {
        engine.rootContext()->setContextProperty("session", session);
        engine.rootContext()->setContextProperty("cards", &cards);
        engine.addImageProvider("card", new CardImageProvider(&cards));
        engine.load(QUrl("qrc:/Main.qml"));
        if (!engine.rootObjects().isEmpty())
            window = qobject_cast<QQuickWindow *>(engine.rootObjects().first());
    }
    QQuickItem *item(const QString &name) {
        return window ? findItem(window->contentItem(), name) : nullptr;
    }
    bool setText(const QString &name, const QString &text) {
        auto *control = item(name);
        return control && control->setProperty("text", text);
    }
    QString page() const { return window->property("page").toString(); }
    QString text(const QString &name) {
        auto *control = item(name);
        return control ? control->property("text").toString() : QString();
    }
    bool inBounds(const QString &name) {
        auto *control = item(name);
        if (!control || !control->isVisible() || control->width() <= 0 || control->height() <= 0)
            return false;
        // TextInput::boundingRect() describes the whole horizontally scrolled
        // string, not the control's on-screen hit area.
        const auto rect = control->mapRectToScene(QRectF(QPointF(), control->size()));
        if (!QRectF(QPointF(), window->size()).contains(rect))
            return false;
        for (auto *parent = control->parentItem(); parent; parent = parent->parentItem())
            if (parent->clip() && !parent->mapRectToScene(QRectF(QPointF(), parent->size())).contains(rect))
                return false;
        return true;
    }
    bool nextFrame() {
        QSignalSpy rendered(window, &QQuickWindow::frameSwapped);
        window->update();
        return !rendered.isEmpty() || rendered.wait();
    }
    QImage renderedQr() {
        // A resize can update the image size before its enclosing column
        // recenters. Grab first (polishing pending layouts), then measure
        // that frame, including on every retry and after page changes.
        if (!nextFrame())
            return {};
        const auto frame = window->grabWindow();
        if (!inBounds("cardQr"))
            return {};
        auto *qr = item("cardQr");
        const auto rect = qr->mapRectToScene(QRectF(QPointF(), qr->size()));
        if (rect.size() != qr->size() || !frame.rect().contains(rect.toRect()))
            return {};
        return frame.copy(rect.toRect()).convertToFormat(QImage::Format_RGB32);
    }
    bool capture(const QString &name) {
        if (!nextFrame())
            return false;
        const auto evidence = qEnvironmentVariable("AIRGRAPH_EVIDENCE");
        if (evidence.isEmpty())
            return true;
        return QDir().mkpath(evidence) && window->grabWindow().save(evidence + "/" + name + ".png");
    }
    QRectF sceneRect(const QString &name) {
        auto *control = item(name);
        return control ? control->mapRectToScene(QRectF(QPointF(), control->size())) : QRectF();
    }
    void collectTiles(QQuickItem *root, QStringList *names) {
        if (!root->isVisible())
            return;
        if (root->objectName().startsWith("tile-"))
            names->append(root->objectName());
        for (auto *child : root->childItems())
            collectTiles(child, names);
    }
    // Measure without reveal(): a click helper must never scroll a missing
    // holding into view or focus the composer on behalf of the dock.
    bool visibleHoldings(const QVariantMap &snapshot, bool fullSize) {
        const QRectF grid = sceneRect("shelves");
        QSet<QString> expected;
        QList<QRectF> cells;
        for (const auto &group : snapshot["shelves"].toList()) {
            const auto shelf = group.toMap();
            for (const auto &value : shelf["boxes"].toList()) {
                const QString name = "tile-" + shelf["shelf"].toString() + "-" + value.toMap()["box"].toString();
                const auto rect = sceneRect(name);
                if (!inBounds(name) || !grid.contains(rect) || expected.contains(name)
                    || (fullSize && rect.size() != QSizeF(22, 22)))
                    return false;
                for (const auto &cell : cells)
                    if (cell.intersects(rect))
                        return false;
                expected.insert(name);
                cells.append(rect);
            }
        }
        if (!inBounds("shelves"))
            return false;
        QStringList rendered;
        collectTiles(item("shelves"), &rendered);
        return expected.size() == snapshot["held"].toInt() && rendered.size() == expected.size()
            && QSet<QString>(rendered.begin(), rendered.end()) == expected;
    }
    bool showsActivity(const QVariantMap &snapshot) {
        const auto shelves = snapshot.value("shelves").toList();
        const auto events = snapshot.value("recent").toList();
        if (shelves.isEmpty() || events.isEmpty() || !inBounds("activityPanel"))
            return false;
        const auto newest = events.first().toMap();
        const auto entry = "event-" + newest["sequence"].toString();
        const auto count = snapshot.value("held").toInt();
        static const QMap<QString, QString> actions = {
            {"sent", "Sent a copy"}, {"received", "Received a box"}, {"created", "Created here"}
        };
        return visibleHoldings(snapshot, false) && inBounds(entry) && inBounds("deliveryNote")
            && text("activityTotal") == QString::number(count) + (count == 1 ? " box" : " boxes")
            && text(entry) == actions.value(newest["kind"].toString()) + " / Shelf " + newest["shelf"].toString()
            && item("activityLog")->property("count").toInt() == 1
            && item("shelves")->property("count").toInt() == shelves.size();
    }
    bool typeMessage(const QByteArray &text) {
        // Programmatic text assignment skips textEdited, so a refresh would
        // restore the previous draft instead of what the tester typed.
        auto *composer = item("composer");
        if (!composer || !composer->isVisible() || !composer->isEnabled())
            return false;
        composer->forceActiveFocus();
        for (const char key : text)
            QTest::keyClick(window, key);
        return composer->property("text").toString() == QString::fromLatin1(text);
    }
    void reveal(QQuickItem *control) {
        for (auto *parent = control->parentItem(); parent; parent = parent->parentItem()) {
            if (parent->property("contentY").isValid()) {
                const qreal y = control->mapToItem(parent, QPointF()).y()
                    + parent->property("contentY").toReal();
                parent->setProperty("contentY", qMax(0.0, qMin(y - 60,
                    parent->property("contentHeight").toReal() - parent->height())));
            }
        }
    }
    // Captions use TapHandler, not a button's clicked() signal. Exercise the
    // rendered right-hand text and check the clipboard at the consumer.
    void copyCaption(const QString &name) {
        QTRY_VERIFY(inBounds(name));
        auto *copy = item(name);
        QGuiApplication::clipboard()->clear();
        QTest::mouseClick(window, Qt::LeftButton, Qt::NoModifier,
                          copy->mapToScene(QPointF(copy->width() - 16, copy->height() / 2)).toPoint());
    }
    bool click(const QString &name) {
        // Visibility changes take effect before a newly expanded form has
        // been laid out. Measure and scroll only after its first frame.
        if (!nextFrame())
            return false;
        QPointer<QQuickItem> control = item(name);
        if (!control || !control->isVisible() || !control->isEnabled())
            return false;
        if (!QTest::qWaitFor([&] {
                if (!control || inBounds(name))
                    return true;
                reveal(control);
                return false;
            }))
            return false;
        if (!control || !control->isEnabled() || !inBounds(name))
            return false;
        const auto point = control->mapToScene(QPointF(control->width() / 2, control->height() / 2));
        if (!QRectF(0, 0, window->width(), window->height()).contains(point)) {
            qWarning() << "Control out of bounds" << name << point << control->size();
            return false;
        }
        QSignalSpy clicked(control, SIGNAL(clicked()));
        QTest::mouseClick(window, Qt::LeftButton, Qt::NoModifier, point.toPoint());
        if (clicked.count() != 1)
            qWarning() << "Mouse click missed" << name << point;
        return clicked.count() == 1;
    }
    CardTools cards;
    QQmlApplicationEngine engine;
    QQuickWindow *window = nullptr;
};
}

class DesktopTests : public QObject
{
    Q_OBJECT
private slots:
    void initTestCase();
    void init();
    void protocol();
    void invitationProtocol();
    void conversationProtocol();
    void activityProtocol();
    void activityLayout();
    void activityRequests();
    void activityDock();
    void transcriptPosition();
    void invalidList();
    void queuedRename();
    void contactNames_data();
    void contactNames();
    void nameConflict_data();
    void nameConflict();
    void qr();
    void qrClipboard();
    void qrReview();
    void packedCameraFrames();
    void lifecycle();
    void localOpening();
    void startupControls_data();
    void startupControls();
    void missingLocalMarker();
    void delayedLocalMarker();
    void coldLoad();
    void firstLaunch();
    void launchOptions();
    void pendingActions();
    void inboundActions();
    void desktopActions();
    void independentDrafts();
    void composeAcrossRefresh();
    void sendVisibility();
    void sendRecovery();
    void visibilityProtocol();
    void recoveryStorageFailure();
    void recoveryKitScope();
    void publicationOwnership();
    void recoveryPaths();
    void recoveryHandoff();
    void recoveryGrantFailure();
    void recoveryClosingReceipt();
    void hiddenOwnership_data();
    void hiddenOwnership();
    void rejectedRevision();
    void historyEvidence();
    void waitingInvitations();
    void failedSelection();
    void pendingComposer();
    void failedStartRetry();
    void scannerRestart();
    void unreadableImage();
    void probeOutput();
    void diagnosticTail();
    void requestedRename();
    void reopenKit();
    void realLoopbackGui();
private:
    QTemporaryDir m_root;
    QString m_fake;
};

void DesktopTests::initTestCase()
{
    QVERIFY(m_root.isValid());
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, m_root.path() + "/settings");
    qputenv("XDG_DATA_HOME", m_root.path().toUtf8() + "/data");
    QCoreApplication::setOrganizationName("AirgraphTests");
    QCoreApplication::setApplicationName("Desktop");
    QVERIFY(QSettings().fileName().startsWith(m_root.path() + "/"));
    m_fake = m_root.path() + "/fake-chat";
    QFile file(m_fake);
    QVERIFY(file.open(QIODevice::WriteOnly));
    QByteArray script = R"PY(#!/usr/bin/env python3
import json, os, select, sys, time
A, B = "a"*64, "b"*64
C, D, E, F = (v*64 for v in "cdef")
I = "1"*64
active = A
kit = sys.argv[sys.argv.index("--data")+1]
os.makedirs(os.path.dirname(kit) or ".", exist_ok=True)
if os.path.exists(kit + ".gate"):
    os.rename(kit + ".gate", kit + ".waiting")
    deadline = time.monotonic() + 30
    while os.path.exists(kit + ".waiting"):
        if time.monotonic() >= deadline: os._exit(6)
        time.sleep(0.01)
outgoing_only = kit.endswith("/waiting-only")
fixture = outgoing_only or kit.endswith(("/contacts", "/conflict", "/prefix", "/listed", "/overlap"))
def load(suffix, fallback):
    try:
        with open(kit + suffix) as stream: return stream.read()
    except FileNotFoundError: return fallback
def save(suffix, value):
    with open(kit + suffix, "w") as stream: stream.write(value)
requests = json.loads(load(".requests", "[]"))
publications = json.loads(load(".publications", "{}"))
names = json.loads(load(".names", "{}"))
accepted = False
opens = 0
def out(text):
    data = text.encode()
    while data:
        data = data[os.write(1, data):]
def tagged(tag, body):
    out(tag + "\t" + json.dumps(body, separators=(",", ":")) + "\n")
def result(action, target):
    item = publications.get(action)
    if not item or item["id"] != target:
        return dict(action=action, state="unknown", key="", entry="")
    return dict(action=action, state=item["state"], key=item["key"],
                entry=item["entry"] if item["state"] == "saved" else "")
def send_action(request, phase):
    action, target, text = request["action"], request["id"], request["text"]
    if text == "crash": os._exit(3)
    assert action not in publications
    deadline = time.monotonic() + 30
    while phase == "hold" and load(".phase", "") == "hold":
        if time.monotonic() >= deadline: os._exit(4)
        time.sleep(0.01)
    key = str(2**60 + len(publications))
    state = "rejected" if text == "reject" else "queued"
    publications[action] = dict(id=target, text=text, state=state,
                                key=key, entry="%064x" % (100 + len(publications)))
    save(".publications", json.dumps(publications))
    if phase == "lost": os._exit(5)
    if phase == "unanswered": return
    if phase == "silent": return
    if state == "rejected": out("error: cannot send\n")
    receipt = result(action, target)
    if phase == "alias-key": receipt["key"] = next(iter(publications.values()))["key"]
    tagged("desktop-send", dict(id=target, **receipt))
def snapshot(request, phase):
    target, count = request["id"], request["count"]
    if kit.endswith("/activity"):
        sample = ["Let's meet in front of the station after lunch.", "Sounds good.",
                  "Which entrance?", "The one on the east side.", "I'll bring the map."]
        # Entry ownership spans the kit. Keep both chats disjoint from each other and publications.
        prefix = {A: "e0", B: "e1"}[target]
        rows = [dict(direction="out" if n % 2 else "in", entry=prefix + "%062x" % n,
                     text=sample[n-8] if 8 <= n <= 12 else "Message %d" % n,
                     time="12:00", action="", key="") for n in range(30)]
    else:
        rows = [dict(direction="out" if i == 0 else "in", entry="%064x" % (i + (10 if target == B else 0)), text=text,
                     time="12:01" if i == 3 else "12:00", action="", key="")
                for i, text in enumerate([target, "repeat", "repeat", "network\\tconnected"])]
    if phase == "late": save(".late", target)
    if load(".late", "") == target:
        rows.insert(1, dict(direction="in", entry="9"*64 if target == A else "8"*64, time="11:59", text="late", action="", key=""))
    pending = []
    if kit.endswith("/transcript-position") and target == A:
        # Retire one earlier terminal send and append another at each step.
        # The two identical siblings differ only in their exact decimal keys.
        first = {"shift": 0, "grow": 1}.get(phase, -1)
        for n in range(first, first + 20):
            text = "same pending text" if n in (0, 1) else "Terminal %d" % n
            if n == 20: text = "A longer pending message that wraps across multiple lines at the end of the transcript."
            pending.append(dict(action="", text=text, key=str(2**60 + n), state="queued"))
    for action, item in publications.items():
        if item["id"] != target: continue
        if item["state"] not in ("saved", "rejected"):
            state = {"held":"held", "commit":"saved", "alias-entry":"saved", "late-reject":"rejected"}.get(phase)
            if state: item["state"] = state
        if item["state"] == "saved":
            rows.append(dict(direction="out", entry=item["entry"], time="12:02",
                             action=action, key=item["key"], text=item["text"]))
        elif item["state"] != "rejected":
            pending.append(dict(action=action, text=item["text"], key=item["key"], state=item["state"]))
    save(".publications", json.dumps(publications))
    if phase == "bad-json": return out("desktop-snapshot\t{\n")
    if phase == "missing": return
    outcomes = [result(action, target) for action in request["actions"]]
    if phase == "truncated": outcomes = outcomes[:-1]
    if phase == "stale": rows = rows[:-1]
    if phase == "rebound": rows[-1]["action"] = "d"*32
    if phase == "reordered": rows.reverse()
    if phase == "alias-key" and target == B and outcomes:
        pending[-1]["key"] = outcomes[-1]["key"] = next(iter(publications.values()))["key"]
    if phase == "alias-entry" and target == B and outcomes:
        rows[-1]["entry"] = outcomes[-1]["entry"] = next(iter(publications.values()))["entry"]
    total = len(rows)
    if outcomes and phase in ("unanswered", "steal-in", "steal-out", "undercount"):
        pending = []
        item = outcomes[-1]
        if phase == "unanswered":
            item.update(state="unknown", key="", entry="")
        else:
            entry = {"steal-in":1, "steal-out":0, "undercount":100}[phase]
            item.update(state="saved", entry="%064x" % entry)
            if phase != "undercount": total += 1
    if phase == "partial-history": rows = rows[:-1]
    tagged("desktop-snapshot", dict(id=B if phase == "wrong-id" else target, count=count,
                                  total=str(total), pendingCount=str(len(pending)),
                                  history=rows[-count:] if count else [], pending=pending, outcomes=outcomes))
local_opening = kit.endswith("/local-opening")
missing_marker = kit.endswith("/missing-marker")
delayed_marker = kit.endswith("/delayed-marker")
if delayed_marker:
    out("ready\nerror: local marker withheld\nkit-rea")
    while load(".phase", "") != "release":
        if select.select([sys.stdin], [], [], 0.01)[0]:
            if sys.stdin.readline().rstrip("\n") == "/quit": sys.exit(0)
    out("dy\r")
    save(".split", "")
    while load(".phase", "") != "complete":
        if select.select([sys.stdin], [], [], 0.01)[0]:
            if sys.stdin.readline().rstrip("\n") == "/quit": sys.exit(0)
    out("\n")
elif missing_marker:
    out("ready\nerror: waiting-for-local-marker\n")
else:
    out("kit-rea")
    out("dy\r")
    out("\n")
    if not local_opening: out("ready\nnetwork\tconnected\n")
reported_phase = ""
for raw in sys.stdin:
    line = raw.rstrip("\n")
    phase = load(".phase", "")
    with open(kit + ".commands", "a") as log: log.write(line + "\n")
    if line == "/quit":
        if missing_marker: out("kit-ready\nready\n")
        break
    if line == "/help":
        if local_opening and phase != reported_phase:
            reported_phase = phase
            if phase == "joined": out("ready\nready\nkit-ready\nnetwork\tconnected\n")
            elif phase in ("searching", "offline", "unreachable", "connected"): out("network\t" + phase + "\n")
            elif phase == "candidate": out("network\tunusable\texample.org\tIPv4\n")
        out("/list | /card | /connect <airgraph1:...> [intro...] | /knocks | /cancel <request ID or unique hex prefix> | /accept <knock ID or unique hex prefix> | /open <target> | /send <target> <text> | /history [n] | /name <conversation ID or unique hex prefix> <nickname> | /probe [n] | /activity | /help | /quit\n")
        out("Startup options: --distribution-centre (tenant every floor shelf) | --shelf-limit <BYTES|disk> | --no-input (plain output until interrupted) | --activity (local box activity)\n")
    elif line == "/activity":
        if phase == "loading":
            while load(".phase", "") != "partial":
                select.select([], [], [], 0.01)
            phase = "partial"
        if "--activity" not in sys.argv: out("error: observation disabled\n")
        elif phase == "sample":
            groups = [[1],[2,3],[4],[5,6],[7],[8],[10],[11,12],[13],[14],[15],[16,17],[18],[19],[20],[21],[22],[23],[24],[9,25]]
            rows = ["held\t%d\t%d\t%s\t0" % (s, b, ("unknown", "local", "incoming")[b%3])
                    for s, boxes in enumerate(groups, 1) for b in boxes]
            rows += ["sent\t20\t25\tlocal\t28"]
            rows += ["received\t2\t2\tincoming\t%d" % seq for seq in range(27, 0, -1)]
            out("activity\t%d\n" % len(rows) + "\n".join(rows) + "\n")
        elif phase in ("crowded", "many", "changed"):
            rows = ["held\t%d\t%d\tlocal\t0" % (1 if phase == "crowded" else b, b)
                    for b in range(2 if phase == "changed" else 1, 261)]
            rows += ["held\t18446744073709551615\t260\tlocal\t0", "sent\t1\t260\tlocal\t1"]
            out("activity\t%d\n" % len(rows) + "\n".join(rows) + "\n")
        elif phase == "partial": out("activity\t2\nheld\t7\t1\tincoming\t0\n")
        elif phase == "empty" or not phase: out("activity\t0\n")
        else:
            rows = ["held\t1\t2\tlocal\t0", "held\t1\t3\tunknown\t0",
                    "held\t1\t4\tincoming\t0", "held\t2\t2\tlocal\t0"]
            if phase == "recent" or (phase == "commit" and kit.endswith("/activity")):
                rows += ["sent\t2\t2\tlocal\t14", "received\t3\t9\tunknown\t13",
                         "received\t1\t4\tincoming\t12", "created\t1\t2\tlocal\t11"]
            out("activity\t%d\n" % len(rows) + "\n".join(rows) + "\n")
    elif line == "/card":
        out("Persona fingerprint: 1234abcd\n@CARD@\n")
        if local_opening:
            out("diagnostic\tnetwork-configuration selected network unavailable\n")
            out("diagnostic\tpublish-rejected resumed-send retained text\n")
    elif line == "/list" and fixture:
        labels = {}
        if phase in ("second", "both"): labels[B] = B[:8]
        if phase in ("both", "before"): labels[A] = "Existing" if kit.endswith("/conflict") else A[:8]
        if accepted: labels[I] = I[:8]
        out("conversations\t%d\n" % (len(labels) + (phase == "partial")))
        for id, label in labels.items():
            named = id in names or (id == A and kit.endswith(("/conflict", "/listed")))
            origin = "named" if named else "unnamed"
            out(names.get(id, label) + "\t" + id[:8] + "\t0\t-\tready-for-first-send\tpeer-ready\t" + id + "\t" + origin + "\n")
    elif line == "/list":
        out("conversations\t2\n")
        state = load(".capability", "ready") if local_opening else "ready"
        label = names.get(A, "diagnostic") if local_opening else "[danger]"
        if kit.endswith("/activity"): label = "Bob Local"
        preview = "<b>literal</b>"
        for item in publications.values():
            if item["id"] == A and item["state"] == "saved": preview = item["text"].replace("\t", " ")
        out(label + "\taaaaaaaa\t0\t" + preview + "\t" + state + "\tpeer-ready\t" + A + "\tnamed\n")
        out("Bob\tbbbbbbbb\t2\tpreview\tready\tpeer-ready\t" + B + "\tnamed\n")
    elif line == "/knocks":
        if kit.endswith("/prefix") and phase == "both" and A not in names:
            out("conversation-changed\t" + A + "\tready-for-first-send\tpeer-ready\t" + A[:8] + "\n")
        rows = ["Inbound\t" + I + "\t" + B + "\t" +
                ("accepted" if accepted else "expired" if phase == "expired" else "unverified") +
                "\tHi Mia, it's Sam!"]
        if outgoing_only: rows = []
        links = []
        for id in requests:
            if phase in ("promote", "second", "both", "partial", "expired", "terminal"):
                thread, conv = (E, A) if id == C else (F, B)
                installed = phase in ("both", "partial") or (phase == "second" and id == D)
                state = ("reply-received" if installed else "expired" if phase == "expired"
                         else "conflict" if phase == "terminal" else "outbound")
                rows.append("Outbound\t" + thread + "\t" + B + "\t" + state + "\tsame intro")
                links.insert(0, "contact-link\t" + id + "\t" + thread + "\t" + (conv if installed else "-"))
            else:
                state = phase if phase in ("pq-key-unavailable", "conflict") else "checking"
                rows.append("Pending\t" + id + "\t" + B + "\t" + state + "\tsame intro")
        link_count = len(links)
        if load(".drop-link", ""): links = links[:-1]
        out("knocks\t%d\n" % len(rows) + "".join(row + "\n" for row in rows + links))
        out("contact-links\t%d\n" % link_count)
    elif line.startswith("/connect "):
        if phase == "reject": out("error: cannot invite\n")
        else:
            id = D if C in requests else C
            requests.append(id)
            save(".requests", json.dumps(requests))
            out("Knock queued.\nrequest\t" + id + "\n")
    elif line.startswith("/cancel "):
        id = line[8:]
        if phase == "reject": out("error: cannot cancel\n")
        else:
            requests.remove(id)
            save(".requests", json.dumps(requests))
            out("cancelled\t" + id + "\n")
    elif line == "/accept " + I:
        if phase == "reject": out("error: cannot accept\n")
        else:
            accepted = True
            out("accepted\t" + I + "\t" + I + "\nconversation-changed\t" + I + "\topening\tawaiting-proof\n")
    elif line.startswith("/name "):
        _, id, name = line.split(" ", 2)
        if name in names.values(): out("error: nickname already in use: " + name + "\n")
        else:
            names[id] = name
            save(".names", json.dumps(names))
            out("Named " + name + ".\n")
    elif line.startswith("/probe "):
        out("[12:00] Bob: ] Probe peer message must stay out of diagnostics\n")
        out("[--:--] Bob: ] round trip peer message must stay out of diagnostics\n")
        out("[Bob] Probe summary: 1/1 replies.\n")
        out("[Bob] there (uncorrected) ms: min=1 median=1 p90=1 max=1\n")
    elif line.startswith("/open "):
        opens += 1
        if kit.endswith("/failed-selection") and opens == 3:
            out("error: selected open failed\n")
            continue
        active = line.split(" ", 1)[1]
        out("opened\t" + active + "\tready\tFriend\n")
    elif line.startswith("/desktop-send "):
        send_action(json.loads(line.split(" ", 1)[1]), phase)
    elif line.startswith("/desktop-snapshot "):
        snapshot(json.loads(line.split(" ", 1)[1]), phase)
    elif line.startswith("/history"):
        if line != "/history 0":
            out("history [12:00] out: " + active + "\nhistory [12:00] in: repeat\nhistory [12:00] in: repeat\nhistory [12:01] in: network\\tconnected\n")
    elif line.startswith("/send "):
        if line.endswith("crash"): os._exit(3)
        if line.endswith("reject"): out("error: cannot send\n")
        else: out("send-submitted\t" + active + "\n")
)PY";
    script.replace("@CARD@", card.toLatin1());
    QCOMPARE(file.write(script), qint64(script.size()));
    file.close();
    QVERIFY(file.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner));
}

void DesktopTests::init()
{
    QSettings().clear();
}

void DesktopTests::protocol()
{
    QCOMPARE(card.size(), 148);
    QCOMPARE(cardData.size(), 103);
    QCOMPARE(Plain::cardText(cardData), card);
    QCOMPARE(Plain::cardBytes(card), cardData);
    for (const auto offset : {0, 1, 2, 35, 36, 69, 70}) {
        auto wrong = cardData;
        wrong[offset] = char(wrong.at(offset) ^ 1);
        QVERIFY(Plain::cardText(wrong).isEmpty());
        QVERIFY(!Plain::cardShape("airgraph1:" + QString::fromLatin1(wrong.toBase64(
            QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals))));
    }
    QVERIFY(Plain::cardText(cardData.left(102)).isEmpty());
    QVERIFY(Plain::cardText(cardData + '\0').isEmpty());
    QVERIFY(!Plain::cardShape("airgraph1:" + QString(138, 'A')));
    QVERIFY(!Plain::cardShape(card.left(147) + "x")); // Same last byte, nonzero pad bits.
    QVERIFY(!Plain::cardShape(QString(card).replace('-', '+')));
    QVERIFY(!Plain::cardShape(QString(card).replace('_', '/')));
    QVERIFY(!Plain::cardShape(QString(card).replace(12, 1, " ")));
    QVERIFY(!Plain::cardShape(QString(card).replace(0, 1, "A")));
    QVERIFY(Plain::cardShape(card));
    QVERIFY(!Plain::cardShape(card + "\n"));
    QVERIFY(!Plain::cardShape("airgraph1:old"));
    QVERIFY(!Plain::cardShape("airgraph1:" + QString(1722, 'A')));
    QCOMPARE(Plain::command("cancel", {a}), "/cancel " + a);
    QVERIFY(!Plain::cardShape(card + "="));
    QVERIFY(!Plain::singleLine("hello\r/quit"));
    QVERIFY(!Plain::singleLine(QString("hello") + QChar(0)));
    QCOMPARE(Plain::command("send", {a, "/quit"}), "/send " + a + " /quit");
    QVERIFY(Plain::command("send", {a, "hello\n/quit"}).isEmpty());
    QVERIFY(Plain::command("quit").isEmpty());
    QString error;
    const auto args = Plain::arguments("/kit with space",
        {{"seed", QStringList{"127.0.0.1:1", "example.test:2"}}, {"domain", QStringList{"a.test", "b.test"}},
         {"dns", "127.0.0.1:53"}, {"ip", "127.0.0.1"}, {"port", "1234"},
         {"profile", "paranoid"}, {"trace", true}, {"shelf-limit", "disk"}, {"distribution-centre", true}},
        &error);
    QVERIFY(error.isEmpty());
    QCOMPARE(args.count("--seed"), 2);
    QCOMPARE(args.count("--domain"), 2);
    QVERIFY(args.contains("--plain"));
    QVERIFY(args.contains("--local-first"));
    QVERIFY(args.contains("--activity"));
    QCOMPARE(Plain::command("activity", {}), "/activity");
    QVERIFY(args.contains("--distribution-centre"));
    QVERIFY(!args.contains("--no-input"));
    QVERIFY(!args.contains("--interactive"));
    error.clear();
    const auto normalized = Plain::arguments("/kit",
        {{"seed", QStringList{" 127.0.0.1:1 ", "", " \t "}},
         {"domain", QStringList{" example.test ", ""}}}, &error);
    QVERIFY(error.isEmpty());
    QCOMPARE(normalized.count("--seed"), 1);
    QVERIFY(normalized.contains("127.0.0.1:1"));
    QVERIFY(normalized.contains("example.test"));
    QVERIFY(Plain::arguments("/kit", {{"seed", QStringList{"bad\n--trace"}}}, &error).isEmpty());
    QVariantList rows = {QVariantMap{{"unchanged", true}}};
    const QStringList keys = {"direction", "thread", "fingerprint", "state", "intro"};
    QVERIFY(Plain::countedRows({"knocks\t1", "Inbound\t" + a + "\t" + b + "\tunverified\t"},
                              "knocks", 5, keys, &rows));
    QCOMPARE(rows.size(), 1);
    QCOMPARE(rows[0].toMap().value("intro").toString(), QString());
    QVERIFY(!Plain::countedRows({"knocks\t2", "Inbound\t" + a + "\t" + b + "\tunverified\t"},
                               "knocks", 5, keys, &rows));
    QCOMPARE(rows.size(), 1); // Partial snapshots never paint.
    QVERIFY(Plain::countedRows({"knocks\t0"}, "knocks", 5, keys, &rows));
    QVERIFY(rows.isEmpty());
    QVERIFY(!Plain::countedRows({"knocks\t-1"}, "knocks", 5, keys, &rows));
    const auto messages = Plain::history({"history [12:00] in: repeat", "history [12:00] in: repeat",
                                         "history [12:00] out: error: user text", "network\tconnected"});
    QCOMPARE(messages.size(), 3);
    QVERIFY(Plain::error({"history [12:00] in: error: user text"}).isEmpty());
    QCOMPARE(Plain::openedId({"opened\t" + a + "\tready\tName"}), a);
    QCOMPARE(Plain::acceptedId({"accepted\t" + b + "\t" + a}, b), a);
    QVERIFY(Plain::isEvent("[12:00] Bob: network\tconnected"));
    QVERIFY(Plain::isEvent("Knock received 12345678 from abcdef12 (unverified): hello"));
    QCOMPARE(Plain::normalizedLines({" a ", "", " \t ", " b "}), QStringList({"a", "b"}));
    for (const auto &state : {"ready", "opening", "awaiting-witness", "ready-for-first-send", "listener", "opening-failed"})
        QVERIFY(Plain::capability(state) != Plain::capability(""));
}

void DesktopTests::invitationProtocol()
{
    const auto ack = "request\t" + c;
    QCOMPARE(Plain::requestId({"Knock queued.", ack}), c);
    QVERIFY(Plain::requestId({"Knock queued."}).isEmpty());
    QVERIFY(Plain::requestId({"Knock queued.", ack, ack}).isEmpty());
    QVERIFY(Plain::requestId({"Knock queued.", ack + "\n"}).isEmpty());
    QVERIFY(Plain::requestId({"Knock queued.", ack.left(12)}).isEmpty());
    QVERIFY(Plain::acceptedId({"accepted\t" + b + "\t" + a}, a).isEmpty());
    const auto row = "Outbound\t" + e + "\t" + b + "\treply-received\t";
    const auto link = "contact-link\t" + c + "\t" + e + "\t" + a;
    QVariantList rows;
    QVERIFY(Plain::invitations({"knocks\t1", row, link}, &rows));
    QCOMPARE(rows.first().toMap().value("request").toString(), c);
    QCOMPARE(rows.first().toMap().value("conversation").toString(), a);
    const auto before = rows;
    for (const auto &invalid : {link + "\textra", link.left(16), link + "x", link,
                                "contact-link\t" + d + "\t" + f + "\t" + a,
                                "contact-link\t" + d + "\t" + e + "\t-",
                                "contact-link\t" + c + "\t" + f + "\t-"}) {
        QVERIFY(!Plain::invitations({"knocks\t1", row, link, invalid}, &rows));
        QCOMPARE(rows, before);
    }
    QVERIFY(!Plain::invitations({"knocks\t1", "Inbound\t" + e + "\t" + b + "\tunverified\t", link}, &rows));
    QVERIFY(!Plain::invitations({"knocks\t1", "Pending\t" + c + "\t" + b + "\texpired\t"}, &rows));
    QVERIFY(Plain::invitations({"knocks\t0", link}, &rows));
    QCOMPARE(rows.first().toMap().value("conversation").toString(), a);
    const auto changed = "conversation-changed\t" + a + "\tready\tpeer-ready";
    QCOMPARE(Plain::namedConversation(changed + "\t" + a.left(8)), a);
    QVERIFY(Plain::namedConversation(changed).isEmpty());
    QVERIFY(Plain::namedConversation("[12:00] Friend: " + changed + "\tMia").isEmpty());
}

void DesktopTests::conversationProtocol()
{
    const auto row = a.left(8) + "\taaaaaaaa\t0\t-\tready\tpeer-ready\t" + a;
    const auto named = row + "\tnamed";
    const auto unnamed = b.left(8) + "\tbbbbbbbb\t2\t-\topening\tawaiting-proof\t" + b + "\tunnamed";
    QVariantList rows;
    QVERIFY(Plain::conversations({"conversations\t2", named, unnamed}, &rows));
    QCOMPARE(rows.first().toMap().value("display").toString(), a.left(8));
    QVERIFY(rows.first().toMap().value("named").toBool());
    QCOMPARE(rows.last().toMap().value("display").toString(), "Unnamed chat");
    QVERIFY(!rows.last().toMap().value("named").toBool());
    const auto before = rows;
    const QList<QStringList> invalid = {
        {"conversations\t1", row}, {"conversations\t1", named + " "},
        {"conversations\t1", row + "\t"}, {"conversations\t1", named + "\textra"},
        {"conversations\t2", named}, {"conversations\t2", named, row + "\tunnamed"},
        {"conversations\t2", unnamed, row + "\tother"}, {"conversations\t1", named, unnamed},
        {"conversations\t0", "conversations\t0"}, {"conversations\t01", named},
        {"conversations\t1", QString(named).replace(a, b)},
        {"conversations\t1", QString(named).replace("\t0\t", "\t-1\t")},
        {"conversations\t1", QString(named).replace("peer-ready", "unknown")},
        {"conversations\t1", QString(named).replace("ready", "unknown")}
    };
    for (const auto &lines : invalid) {
        QVERIFY(!Plain::conversations(lines, &rows));
        QCOMPARE(rows, before);
    }
    QVERIFY(Plain::conversations({"conversations\t0"}, &rows));
    QVERIFY(rows.isEmpty());
}

void DesktopTests::activityProtocol()
{
    QVariantMap snapshot;
    QVERIFY(Plain::activity({"activity\t0"}, &snapshot));
    QVERIFY(snapshot["shelves"].toList().isEmpty());
    QVERIFY(snapshot["recent"].toList().isEmpty());
    const QString first = "held\t1\t2\tlocal\t0";
    const QString second = "held\t2\t2\tlocal\t0";
    const QString event = "sent\t1\t2\tlocal\t14";
    const QString large = "18446744073709551615";
    QVERIFY(Plain::activity({"activity\t5", first, second, "held\t2\t" + large + "\tunknown\t0",
                             event, "created\t2\t2\tlocal\t13"}, &snapshot));
    QCOMPARE(snapshot["held"].toInt(), 3);
    const auto shelves = snapshot["shelves"].toList();
    QCOMPARE(shelves.size(), 2);
    QCOMPARE(shelves.last().toMap()["boxes"].toList().last().toMap()["box"].toString(), large);
    QCOMPARE(snapshot["recent"].toList().first().toMap()["sequence"].toString(), "14");
    const auto before = snapshot;
    const QList<QStringList> invalid = {
        {}, {"activity\t0", first}, {"activity\t2", first}, {"activity\t01", first},
        {"activity\t2", first, first}, {"activity\t2", second, first},
        {"activity\t2", event, second}, {"activity\t2", event, event},
        {"activity\t2", event, "received\t1\t3\tincoming\t15"},
        {"activity\t2", first, "sent\t2\t2\tunknown\t14"},
        {"activity\t1", "created\t1\t2\tunknown\t1"}, {"activity\t1", "sent\t1\t2\tlocal\t0"},
        {"activity\t1", "held\t1\t2\tincoming\t1"}, {"activity\t1", "held\t1\t2\tpeer\t0"},
        {"activity\t1", "other\t1\t2\tunknown\t1"}, {"activity\t1", event + "\textra"},
        {"activity\t1", "held\t1\t2\tlocal"}
    };
    for (const auto &lines : invalid) {
        QVERIFY(!Plain::activity(lines, &snapshot));
        QCOMPARE(snapshot, before);
    }
    for (const auto &number : QStringList{"", "0", "+1", "01", "-1", " 1", large + "0", a}) {
        QVERIFY(!Plain::activity({"activity\t1", "held\t" + number + "\t1\tlocal\t0"}, &snapshot));
        QVERIFY(!Plain::activity({"activity\t1", "held\t1\t" + number + "\tlocal\t0"}, &snapshot));
        QVERIFY(!Plain::activity({"activity\t1", "sent\t1\t2\tlocal\t" + number}, &snapshot));
        QCOMPARE(snapshot, before);
    }
}

void DesktopTests::activityLayout()
{
    QQmlEngine engine;
    QQmlComponent projection(&engine);
    projection.setData(R"QML(
        import QtQml 2.15
        import "ShelfLayout.js" as Shelves
        QtObject {
            readonly property var pairs: [{ shelf: "3", boxes: [{box: "1"}] },
                { shelf: "10", boxes: [{box: "1"}] },
                { shelf: "11", boxes: [{box: "1"}, {box: "2"}] }]
            readonly property var groups: Shelves.groupShelves(pairs, 2)
            readonly property var range: Shelves.within(pairs, groups[0])
            readonly property var boxes: [{box: "1"}, {box: "18446744073709551614"}, {box: "18446744073709551615"}]
            readonly property var page: Shelves.detail(boxes, 47, 22, boxes[2].box)
            readonly property int full: Shelves.fit(2, 47, 22).size
            readonly property int dotGap: Shelves.fit(260, 66, 24).gap
            readonly property int dense: Shelves.fit(400, 20, 20).size
            readonly property int countOnly: Shelves.fit(401, 20, 20).size
            readonly property string firstRange: range.map(row => row.shelf).join(",")
            readonly property int total: groups[0].boxes.length + groups[1].boxes.length
            readonly property string last: page.boxes[0].box
            readonly property string previous: page.previous
        }
    )QML", QUrl("qrc:/LayoutTest.qml"));
    QVERIFY2(projection.isReady(), qPrintable(projection.errorString()));
    QScopedPointer<QObject> layout(projection.create());
    QVERIFY(layout);
    QCOMPARE(layout->property("firstRange").toString(), "3,10");
    QCOMPARE(layout->property("total").toInt(), 4);
    QCOMPARE(layout->property("full").toInt(), 22);
    QCOMPARE(layout->property("dotGap").toInt(), 1);
    QCOMPARE(layout->property("dense").toInt(), 1);
    QCOMPARE(layout->property("countOnly").toInt(), 0);
    QCOMPARE(layout->property("last").toString(), "18446744073709551615");
    QCOMPARE(layout->property("previous").toString(), "1");
}

void DesktopTests::activityRequests()
{
    const auto kit = m_root.path() + "/watch";
    Session session;
    session.setProgram(m_fake);
    session.start(kit);
    QTRY_VERIFY(!session.knocks().isEmpty());
    QVERIFY(!commands(kit).contains("/activity"));
    session.showHelp();
    session.watchActivity(true);
    session.refreshActivity();
    session.watchActivity(false); // Hidden before the queued command was sent.
    session.refreshActivity();
    QTRY_VERIFY(session.diagnostic().contains("/send"));
    QVERIFY(!commands(kit).contains("/activity"));
    session.watchActivity(true);
    session.refreshActivity();
    session.refreshActivity();
    QTRY_VERIFY(!session.activity().isEmpty());
    session.watchActivity(false);
    QVERIFY(session.activity().isEmpty());
    QCOMPARE(commands(kit).count("/activity\n"), 1);
    // Reopen before the event loop has delivered the first reply. Only
    // the observation requested for this opening may reach the dock.
    int replies = 0;
    bool publishedOld = false;
    connect(&session, &Session::operationFinished, &session, [&](const QString &kind, bool) {
        if (kind == "activity" && ++replies == 1)
            publishedOld = !session.activity().isEmpty();
    });
    session.watchActivity(true);
    session.watchActivity(false);
    session.watchActivity(true);
    session.refreshActivity();
    QTRY_VERIFY(!session.activity().isEmpty());
    QVERIFY(!publishedOld);
    QCOMPARE(replies, 2);
    session.watchActivity(false);
    session.close();
    QTRY_VERIFY(!session.running());
    QCOMPARE(commands(kit).count("/activity\n"), 3);
}

void DesktopTests::activityDock()
{
    const auto kit = m_root.path() + "/activity";
    Session session;
    session.setProgram(m_fake);
    Gui gui(&session);
    QVERIFY(gui.window && QTest::qWaitForWindowExposed(gui.window));
    gui.window->requestActivate();
    QVERIFY(QTest::qWaitForWindowActive(gui.window));
    session.start(kit);
    QTRY_COMPARE(session.conversations().size(), 2);
    QVERIFY(setPhase(kit, "loading"));
    const bool opened = gui.click("pulse");
    const bool loading = QTest::qWaitFor([&] {
        return commands(kit).contains("/activity\n") && gui.text("boxInfo") == "Loading activity..."
            && !gui.inBounds("emptyShelves") && !gui.inBounds("emptyEvents");
    });
    // Release the scripted reply even if a GUI check failed, without consuming
    // the /help fence or introducing a delay into production observation.
    QVERIFY(setPhase(kit, "partial"));
    QVERIFY(opened && loading);
    QTRY_VERIFY(gui.inBounds("activityPanel") && gui.inBounds("closeActivity"));
    QTRY_VERIFY(gui.sceneRect("pulse").right() <= gui.sceneRect("activityPanel").left());
    QCOMPARE(gui.window->size(), QSize(784, 600));
    QTRY_VERIFY(session.activityFailed() && session.activity().isEmpty());
    QTRY_COMPARE(gui.text("boxInfo"), "Could not load activity. Try Refresh.");
    QVERIFY(setPhase(kit, "empty"));
    QVERIFY(gui.click("refreshActivity"));
    QTRY_VERIFY(gui.inBounds("emptyShelves") && gui.inBounds("emptyEvents"));
    QVERIFY(gui.capture("activity-empty"));
    const auto *close = gui.item("closeActivity");
    QTRY_COMPARE(close->mapToScene(QPointF(close->width(), 0)).x(), gui.window->width() - 12.0);
    QCOMPARE(gui.text("activityTotal"), "0 boxes");
    QVERIFY(gui.inBounds("deliveryNote"));

    QVERIFY(setPhase(kit, "held"));
    QVERIFY(gui.click("refreshActivity"));
    QTRY_VERIFY(gui.inBounds("tile-1-2") && gui.inBounds("tile-1-3")
                && gui.inBounds("tile-1-4") && gui.inBounds("tile-2-2"));
    QCOMPARE(gui.text("activityTotal"), "4 boxes");
    QVERIFY(gui.inBounds("emptyEvents"));
    QVERIFY(gui.click("tile-1-2"));
    QTRY_COMPARE(gui.text("boxInfo"), "Box 2 / Held on shelves 1, 2");
    QVERIFY(gui.capture("activity-held"));

    QVERIFY(setPhase(kit, "recent")); // Let the visible dock refresh itself.
    QTRY_VERIFY(gui.inBounds("event-14") && gui.inBounds("event-11"));
    QCOMPARE(gui.text("event-14"), "Sent a copy / Shelf 2");
    QCOMPARE(gui.text("event-11"), "Created here / Shelf 1");
    QVERIFY(!gui.item("event-12"));
    QCOMPARE(gui.text("boxInfo"), "Box 2 / Held on shelves 1, 2");
    QVERIFY(gui.capture("activity-selected"));
    QVERIFY(gui.click("allEvents"));
    QTRY_VERIFY(gui.inBounds("event-13") && gui.inBounds("event-12"));
    QCOMPARE(gui.text("event-12"), "Received a box / Shelf 1");
    QVERIFY(gui.capture("activity-recent"));
    QVERIFY(gui.click("event-13"));
    QTRY_COMPARE(gui.text("boxInfo"), "Box 9 / Not currently held");
    QVERIFY(!gui.item("event-14"));
    const auto before = session.activity();
    QVERIFY(setPhase(kit, "partial"));
    QVERIFY(gui.click("refreshActivity"));
    QTRY_VERIFY(session.activityFailed());
    QCOMPARE(session.activity(), before);
    QVERIFY(gui.text("boxInfo").contains("last snapshot"));
    QVERIFY(gui.capture("activity-error"));
    QVERIFY(gui.click("closeActivity"));
    QTRY_VERIFY(!gui.inBounds("activityPanel"));
    QTRY_COMPARE(gui.window->size(), QSize(420, 600));
    QCOMPARE(gui.page(), "chats");
    QVERIFY(session.activity().isEmpty() && !session.activityFailed());
    const int requests = commands(kit).count("/activity\n");
    QVERIFY(setPhase(kit, "recent"));
    session.historyCount(31); // All 30 samples plus the committed send.
    QVERIFY(gui.click("conversation-0"));
    QTRY_VERIFY(session.canSend());
    QVERIFY(gui.typeMessage("draft"));
    session.refresh();
    QTRY_COMPARE(session.messages().size(), 30);
    QCOMPARE(commands(kit).count("/activity\n"), requests);
    QVERIFY(setPhase(kit, "sample"));
    auto *composer = gui.item("composer");
    auto *transcript = gui.item("transcript");
    QVERIFY(gui.nextFrame());
    QTRY_VERIFY(gui.inBounds("bubble-29"));
    QVERIFY(QMetaObject::invokeMethod(transcript, "positionViewAtIndex", Q_ARG(int, 8), Q_ARG(int, 0)));
    QTRY_VERIFY(gui.inBounds("bubble-8"));
    const auto anchor = gui.sceneRect("bubble-8").top() - gui.sceneRect("transcript").top();
    QVERIFY(composer->hasActiveFocus());
    QTest::keyClick(gui.window, Qt::Key_Left, Qt::ShiftModifier);
    QCOMPARE(composer->property("selectedText").toString(), "t");
    QVERIFY(gui.capture("activity-closed"));
    QVERIFY(gui.click("pulse"));
    QTRY_COMPARE(session.activity()["held"].toInt(), 25);
    for (const QSize size : {QSize(784, 600), QSize(616, 768)}) {
        gui.window->resize(size);
        const int chatWidth = size.width() == 784 ? 420 : 312;
        QVERIFY(gui.nextFrame());
        QTRY_VERIFY(gui.visibleHoldings(session.activity(), true));
        QTRY_VERIFY(gui.inBounds("bubble-8"));
        QCOMPARE(gui.sceneRect("bubble-8").top() - gui.sceneRect("transcript").top(), anchor);
        QCOMPARE(session.activity()["shelves"].toList().size(), 20);
        QCOMPARE(gui.sceneRect("activityPanel"), QRectF(chatWidth, 0, size.width() - chatWidth, size.height()));
        QCOMPARE(gui.sceneRect("pageHeader").height(), 72.);
        QCOMPARE(gui.sceneRect("activityHeader").height(), 72.);
        QCOMPARE(gui.sceneRect("pagePane"), QRectF(0, 0, chatWidth, size.height()));
        QCOMPARE(gui.sceneRect("pagePane").right(), gui.sceneRect("activityPanel").left());
        QCOMPARE(gui.sceneRect("pageHeader").right(), chatWidth - (chatWidth == 420 ? 20. : 8.));
        QCOMPARE(gui.sceneRect("pageHeader").top(), gui.sceneRect("activityHeader").top());
        QVERIFY(gui.inBounds("deliveryNote") && gui.inBounds("event-28") && gui.inBounds("send"));
        QVERIFY(gui.sceneRect("event-28").bottom() <= gui.sceneRect("deliveryNote").top());
        QVERIFY(gui.sceneRect("send").right() <= chatWidth);
        QCOMPARE(gui.item("composer"), composer);
        QVERIFY(composer->hasActiveFocus());
        QCOMPARE(gui.item("transcript"), transcript);
        QCOMPARE(gui.text("composer"), "draft");
        QCOMPARE(composer->property("selectedText").toString(), "t");
        QTest::mouseMove(gui.window, gui.sceneRect("activityHeader").center().toPoint());
        QVERIFY(gui.capture(size.width() == 784 ? "activity-wide" : "activity-tiled"));
        // Click each pre-verified target at its actual center without reveal().
        for (const auto &value : session.activity()["shelves"].toList()) {
            const auto group = value.toMap();
            for (const auto &holding : group["boxes"].toList()) {
                const auto box = holding.toMap()["box"].toString();
                const auto name = "tile-" + group["shelf"].toString() + "-" + box;
                QVERIFY(gui.inBounds(name));
                QTest::mouseClick(gui.window, Qt::LeftButton, Qt::NoModifier, gui.sceneRect(name).center().toPoint());
                QTRY_COMPARE(gui.text("boxInfo"), "Box " + box + " / Held on shelf " + group["shelf"].toString());
                QVERIFY(gui.click("shelvesTab"));
                QVERIFY(gui.nextFrame());
            }
        }
    }
    QVERIFY(gui.click("tile-20-25"));
    QTRY_VERIFY(gui.inBounds("allEvents") && gui.inBounds("event-28"));
    QCOMPARE(gui.item("activityLog")->property("count").toInt(), 1);
    QVERIFY(gui.click("allEvents"));
    QTRY_COMPARE(gui.item("activityLog")->property("count").toInt(), 28);
    QVERIFY(gui.click("shelvesTab"));
    QTRY_VERIFY(gui.visibleHoldings(session.activity(), true));
    QVERIFY(gui.click("eventsTab"));
    QTRY_COMPARE(gui.item("activityLog")->property("count").toInt(), 28);
    QVERIFY(gui.click("shelvesTab"));
    QVERIFY(composer->hasActiveFocus());
    QCOMPARE(composer->property("selectedText").toString(), "t");
    QTest::keyClick(gui.window, Qt::Key_End);
    QTest::keyClick(gui.window, 'x');
    QCOMPARE(session.draft(), "draftx");
    QVERIFY(gui.inBounds("activityPanel"));
    QSet<QString> sampleEntries;
    for (const auto &row : session.messages())
        sampleEntries.insert(row.toMap()["entry"].toString());
    QCOMPARE(sampleEntries.size(), 30);
    QVERIFY(gui.click("back"));
    QVERIFY(gui.click("conversation-1"));
    QTRY_COMPARE(session.activeId(), b);
    QTRY_COMPARE(session.messages().size(), 30);
    for (const auto &row : session.messages())
        sampleEntries.insert(row.toMap()["entry"].toString());
    QCOMPARE(sampleEntries.size(), 60);
    QVERIFY(gui.inBounds("activityPanel"));
    QVERIFY(gui.typeMessage("another"));
    QVERIFY(gui.click("back"));
    QVERIFY(gui.click("conversation-0"));
    QTRY_COMPARE(session.activeId(), a);
    QTRY_COMPARE(gui.text("composer"), "draftx");
    QCOMPARE(gui.item("composer"), composer);
    QTest::mouseClick(gui.window, Qt::LeftButton, Qt::NoModifier, gui.sceneRect("composer").center().toPoint());
    QVERIFY(composer->hasActiveFocus());
    QVERIFY(gui.inBounds("activityPanel"));
    QVERIFY(gui.click("pulse"));
    QTRY_VERIFY(!gui.inBounds("activityPanel"));
    QCOMPARE(gui.window->size(), QSize(616, 768));
    QVERIFY(composer->hasActiveFocus());
    QVERIFY(gui.click("pulse"));
    QTRY_VERIFY(gui.visibleHoldings(session.activity(), true));
    QVERIFY(gui.click("back"));
    QVERIFY(gui.click("myCard"));
    QTRY_VERIFY(!gui.renderedQr().isNull());
    QVERIFY(gui.inBounds("activityPanel"));
    QVERIFY(gui.click("back"));
    QVERIFY(gui.click("conversation-0"));
    QTRY_COMPARE(session.activeId(), a);
    QTest::mouseClick(gui.window, Qt::LeftButton, Qt::NoModifier, gui.sceneRect("composer").center().toPoint());
    QVERIFY(composer->hasActiveFocus());
    QTest::keyClick(gui.window, Qt::Key_Escape);
    QTRY_VERIFY(!gui.inBounds("activityPanel"));
    QCOMPARE(gui.page(), "talk");
    QCOMPARE(gui.text("composer"), "draftx");
    QVERIFY(composer->hasActiveFocus());
    QVERIFY(setPhase(kit, "recent"));
    QVERIFY(gui.click("more"));
    QVERIFY(gui.click("activity"));
    QTRY_VERIFY(gui.inBounds("activityPanel") && gui.inBounds("tile-2-2"));
    QVERIFY(gui.click("tile-2-2"));
    gui.window->resize(300, 440);
    QTRY_VERIFY(gui.inBounds("activityPanel") && gui.inBounds("allEvents")
                && gui.inBounds("refreshActivity") && gui.inBounds("deliveryNote"));
    QVERIFY(gui.capture("activity-narrow"));
    QCOMPARE(gui.page(), "more");
    QVERIFY(gui.click("back"));
    QCOMPARE(gui.page(), "talk");
    QTRY_VERIFY(gui.inBounds("transcript") && gui.inBounds("composer") && gui.inBounds("send"));
    QVERIFY(gui.sceneRect("composer").bottom() <= gui.sceneRect("activityPanel").top());
    QVERIFY(gui.click("shelvesTab"));
    QTRY_VERIFY(gui.visibleHoldings(session.activity(), true));
    QVERIFY(gui.capture("activity-stacked"));
    QCOMPARE(gui.item("composer"), composer);
    QCOMPARE(gui.text("composer"), "draftx");
    const auto recent = session.activity();
    QSignalSpy operations(&session, &Session::operationFinished);
    QVERIFY(gui.click("send"));
    QTRY_COMPARE(session.submissions().size(), 1);
    QCOMPARE(session.submissions().first().toMap()["text"].toString(), "draftx");
    const auto action = session.submissions().first().toMap()["action"].toString();
    QVERIFY(!action.isEmpty());
    QTRY_VERIFY(operations.contains(QList<QVariant>({QString("send"), true})));
    const auto staged = session.submissions().first().toMap();
    QCOMPARE(staged["id"].toString(), a);
    QCOMPARE(staged["action"].toString(), action);
    QCOMPARE(staged["state"].toString(), "queued");
    QVERIFY(!staged["key"].toString().isEmpty() && staged["entry"].toString().isEmpty());
    QCOMPARE(commands(kit).count("/desktop-send "), 1);
    QVERIFY(commands(kit).split('\n').contains(Plain::sendCommand(a, action, "draftx").toUtf8()));
    QCOMPARE(session.messages().last().toMap()["action"], staged["action"]);
    QCOMPARE(session.messages().last().toMap()["key"], staged["key"]);
    QCOMPARE(texts(session).count("draftx"), 1);
    QTRY_COMPARE(gui.text("sendStatus-30"), "Queued on this device");
    QTRY_VERIFY(gui.text("composer").isEmpty());
    QVERIFY(gui.nextFrame());
    QTRY_VERIFY(gui.inBounds("bubble-30") && gui.inBounds("sendStatus-30"));
    QCOMPARE(gui.text("bubble-30"), "draftx");
    QVERIFY(gui.capture("activity-stacked-queued"));
    QVERIFY(gui.inBounds("activityPanel"));
    QVERIFY(setPhase(kit, "commit"));
    session.refresh();
    QTRY_COMPARE(gui.text("sendStatus-30"), "Saved locally");
    QCOMPARE(session.messages().size(), 31);
    const auto committed = session.messages().last().toMap();
    QCOMPARE(committed["action"], staged["action"]);
    QCOMPARE(committed["key"], staged["key"]);
    QCOMPARE(committed["direction"].toString(), "out");
    QVERIFY(Plain::fullId(committed["entry"].toString()));
    QVERIFY(!sampleEntries.contains(committed["entry"].toString()));
    QCOMPARE(session.submissions().size(), 1);
    QCOMPARE(session.submissions().first().toMap()["entry"], committed["entry"]);
    QCOMPARE(session.submissions().first().toMap()["state"].toString(), "saved");
    QCOMPARE(commands(kit).count("/desktop-send "), 1);
    QCOMPARE(texts(session).count("draftx"), 1);
    QCOMPARE(gui.text("bubble-30"), "draftx");
    QVERIFY(gui.nextFrame());
    QTRY_VERIFY(gui.inBounds("bubble-30") && gui.inBounds("sendStatus-30"));
    QCOMPARE(gui.item("composer"), composer);
    QCOMPARE(session.activity(), recent);
    QVERIFY(gui.inBounds("activityPanel"));
    QVERIFY(gui.capture("activity-stacked-saved"));
    QVERIFY(setPhase(kit, "crowded"));
    QVERIFY(gui.click("refreshActivity"));
    QTRY_COMPARE(session.activity()["held"].toInt(), 261);
    QCOMPARE(gui.text("activityTotal"), "261 boxes");
    QTRY_VERIFY(gui.visibleHoldings(session.activity(), false));
    QVERIFY(gui.capture("activity-crowded"));
    QVERIFY(gui.click("group-1"));
    QTRY_VERIFY(gui.inBounds("tile-1-1"));
    QCOMPARE(gui.sceneRect("tile-1-1").size(), QSizeF(22, 22));
    QSet<QString> inspected;
    while (true) {
        QVERIFY(gui.nextFrame());
        const auto previous = inspected.size();
        for (int box = 1; box <= 260; ++box) {
            const auto tile = "tile-1-" + QString::number(box);
            if (gui.inBounds(tile)) {
                QCOMPARE(gui.sceneRect(tile).size(), QSizeF(22, 22));
                inspected.insert(tile);
            }
        }
        QVERIFY(inspected.size() > previous);
        if (inspected.size() == 260)
            break;
        QVERIFY(gui.click("detailNext"));
    }
    QVERIFY(gui.click("tile-1-260"));
    QTRY_COMPARE(gui.text("boxInfo"), "Box 260 / Held on shelves 1, 18446744073709551615");
    QVERIFY(setPhase(kit, "many"));
    QVERIFY(gui.click("refreshActivity"));
    QTRY_COMPARE(gui.text("boxInfo"), "Box 260 / Held on shelves 260, 18446744073709551615");
    QVERIFY(gui.click("shelvesTab"));
    gui.window->resize(616, 768);
    QTRY_VERIFY(gui.visibleHoldings(session.activity(), false));
    QVERIFY(gui.capture("activity-many"));
    QVERIFY(gui.click("range-1"));
    QTRY_VERIFY(gui.inBounds("tile-2-2"));
    QVERIFY(gui.click("tile-2-2"));
    QVERIFY(setPhase(kit, "changed"));
    QVERIFY(gui.click("refreshActivity"));
    QTRY_COMPARE(session.activity()["held"].toInt(), 260);
    QCOMPARE(gui.text("boxInfo"), "Box 2 / Held on shelf 2");
    QVERIFY(setPhase(kit, "recent"));
    QVERIFY(gui.click("shelvesTab"));
    QVERIFY(gui.click("refreshActivity"));
    QTRY_VERIFY(gui.inBounds("activityPanel") && gui.inBounds("tile-1-3"));
    QVERIFY(gui.click("tile-1-3"));
    session.close();
    QTRY_VERIFY(!session.running() && !gui.inBounds("activityPanel"));
    QVERIFY(session.activity().isEmpty());
    session.start(m_root.path() + "/other-activity");
    QTRY_COMPARE(gui.page(), "chats");
    QVERIFY(gui.click("pulse"));
    QTRY_VERIFY(gui.inBounds("emptyShelves") && gui.inBounds("emptyEvents"));
    QCOMPARE(gui.text("activityTotal"), "0 boxes");
    QVERIFY(!gui.inBounds("allEvents") && !gui.item("tile-1-3"));
    gui.window->close();
    QTRY_VERIFY(!session.running());
}

void DesktopTests::transcriptPosition()
{
    const auto kit = m_root.path() + "/transcript-position";
    Session session;
    session.setProgram(m_fake);
    Gui gui(&session);
    QVERIFY(gui.window && QTest::qWaitForWindowExposed(gui.window));
    gui.window->resize(312, 440);
    session.start(kit);
    QTRY_COMPARE(session.conversations().size(), 2);
    QVERIFY(gui.click("conversation-0"));
    QTRY_COMPARE(session.messages().size(), 24);
    auto *view = gui.item("transcript");
    QVERIFY(view);
    const auto position = [view](int index) {
        return QMetaObject::invokeMethod(view, "positionViewAtIndex", Q_ARG(int, index), Q_ARG(int, 0));
    };
    const auto top = [&](int index) {
        return gui.sceneRect("message-" + QString::number(index)).top() - gui.sceneRect("transcript").top();
    };
    const auto identity = [&](int index) {
        auto *delegate = gui.item("message-" + QString::number(index));
        return delegate ? delegate->property("rowIdentity").toString() : QString();
    };
    const QString first = "1152921504606846976", second = "1152921504606846977";
    QTRY_VERIFY(view->property("atYEnd").toBool() && gui.inBounds("sendStatus-23"));
    QVERIFY(position(5));
    QVERIFY(gui.nextFrame());
    QCOMPARE(gui.text("bubble-5"), "same pending text");
    QCOMPARE(gui.text("bubble-6"), gui.text("bubble-5"));
    QCOMPARE(identity(5), "key:" + first);
    QCOMPARE(identity(6), "key:" + second);
    QVERIFY(position(6));
    QVERIFY(view->setProperty("contentY", view->property("contentY").toReal() + 7));
    QVERIFY(gui.nextFrame());
    const auto offset = top(6);
    QVERIFY(offset < 0 && gui.inBounds("sendStatus-6"));
    QVERIFY(!view->property("atYEnd").toBool());
    QVERIFY(setPhase(kit, "shift"));
    session.refresh();
    QTRY_COMPARE(session.messages().value(5).toMap()["key"].toString(), second);
    QCOMPARE(session.messages().size(), 24);
    QVERIFY(gui.nextFrame());
    QTRY_COMPARE(identity(5), "key:" + second);
    QCOMPARE(gui.text("bubble-5"), "same pending text");
    QCOMPARE(top(5), offset);
    QVERIFY(gui.inBounds("sendStatus-5"));

    // Two synchronous projections queue end positioning. Direct navigation
    // before the next layout must supersede both of them.
    session.historyCount(3);
    QCOMPARE(session.messages().size(), 23);
    session.historyCount(2);
    QCOMPARE(session.messages().size(), 22);
    QVERIFY(position(10));
    QVERIFY(gui.nextFrame());
    QVERIFY(gui.nextFrame());
    QCOMPARE(top(10), 0.);
    QVERIFY(gui.inBounds("bubble-10"));
    QVERIFY(!view->property("atYEnd").toBool());
    QVERIFY(QMetaObject::invokeMethod(view, "positionViewAtEnd"));
    QTRY_VERIFY(view->property("atYEnd").toBool() && gui.inBounds("sendStatus-21"));
    const auto previousHeight = gui.sceneRect("bubble-21").height();
    QVERIFY(setPhase(kit, "grow"));
    session.refresh();
    QTRY_VERIFY(texts(session).value(21).startsWith("A longer pending message"));
    QCOMPARE(session.messages().size(), 22);
    QVERIFY(gui.nextFrame());
    QTRY_VERIFY(gui.inBounds("bubble-21") && gui.inBounds("sendStatus-21"));
    QVERIFY(gui.sceneRect("bubble-21").height() > previousHeight);
    QVERIFY(view->property("atYEnd").toBool());
    gui.window->close();
    QTRY_VERIFY(!session.running());
}

void DesktopTests::invalidList()
{
    const auto kit = m_root.path() + "/invalid/contacts";
    Session session;
    session.setProgram(m_fake);
    session.start(kit);
    QTRY_COMPARE(session.knocks().size(), 1);
    session.invite(card, {}, "Local");
    QTRY_COMPARE(session.knocks().size(), 2);
    QVERIFY(setPhase(kit, "before"));
    session.refresh();
    QTRY_COMPARE(session.conversations().size(), 1);
    const auto before = session.conversations();
    QVERIFY(setPhase(kit, "partial"));
    session.refresh();
    QTRY_VERIFY(session.diagnostic().contains("response to list"));
    QTRY_COMPARE(session.knocks().last().toMap().value("conversation").toString(), a);
    QCOMPARE(session.conversations(), before);
    QVERIFY(!commands(kit).contains("/name "));
    QVERIFY(setPhase(kit, "both"));
    session.refresh();
    QTRY_COMPARE(session.conversations().size(), 2);
    QTRY_COMPARE(session.conversations().last().toMap().value("label").toString(), "Local");
    session.close();
    QTRY_VERIFY(!session.running());
    QCOMPARE(commands(kit).count("/name "), 1);
}

void DesktopTests::queuedRename()
{
    const auto kit = m_root.path() + "/manual/contacts";
    Session session;
    session.setProgram(m_fake);
    session.start(kit);
    QTRY_COMPARE(session.knocks().size(), 1);
    session.invite(card, {}, "Suggested");
    QTRY_COMPARE(session.knocks().size(), 2);
    connect(&session, &Session::conversationsChanged, &session, [&] {
        if (!session.conversations().isEmpty() && !session.conversations().last().toMap()["named"].toBool())
            session.rename(a, "Manual");
    });
    QVERIFY(setPhase(kit, "both"));
    session.refresh();
    QTRY_VERIFY(!session.conversations().isEmpty()
                && session.conversations().last().toMap()["label"] == "Manual");
    session.close();
    QTRY_VERIFY(!session.running());
    QCOMPARE(commands(kit).count("/name "), 1);
    QVERIFY(!commands(kit).contains("Suggested"));
}

void DesktopTests::contactNames_data()
{
    QTest::addColumn<QString>("firstName");
    QTest::newRow("reversed") << QString("Sam");
    QTest::newRow("duplicate") << QString("Mia");
}

void DesktopTests::contactNames()
{
    QFETCH(QString, firstName);
    const auto kit = m_root.path() + "/" + QTest::currentDataTag() + "/overlap";
    {
        Session first;
        first.setProgram(m_fake);
        first.start(kit);
        QTRY_VERIFY(first.ready());
        first.invite(card, "same intro", firstName);
        QTRY_COMPARE(first.knocks().size(), 2);
        first.invite(card, "same intro", "Mia");
        QTRY_COMPARE(first.knocks().size(), 3);
        QVERIFY(setPhase(kit, "promote"));
        first.refresh();
        QTRY_COMPARE(first.knocks().last().toMap().value("state").toString(), "outbound");
        first.close();
        QTRY_VERIFY(!first.running());
    }
    QVERIFY(!commands(kit).contains("Mia"));
    QVERIFY(!commands(kit).contains(firstName.toUtf8()));
    QVERIFY(setPhase(kit, "second"));
    Session second;
    second.setProgram(m_fake);
    second.resume();
    QTRY_VERIFY(commands(kit).contains(("/name " + b + " Mia\n").toUtf8()));
    QCOMPARE(second.knocks().at(1).toMap().value("nickname").toString(), firstName);
    QVERIFY(!commands(kit).contains(("/name " + a).toUtf8()));
    QVERIFY(setPhase(kit, "both"));
    second.refresh();
    QTRY_VERIFY(commands(kit).contains(("/name " + a + " " + firstName + "\n").toUtf8()));
    if (firstName == "Mia") {
        QTRY_VERIFY(second.knocks().at(1).toMap().value("nameIssue").toBool());
        QVERIFY(!second.diagnostic().contains("Mia"));
    } else {
        QTRY_COMPARE(second.conversations().last().toMap().value("label").toString(), firstName);
        QVERIFY(!second.knocks().at(1).toMap().value("nameIssue").toBool());
        QCOMPARE(second.knocks().at(1).toMap().value("title").toString(), "Ready to chat");
    }
    second.refresh();
    second.showHelp();
    QTRY_VERIFY(second.diagnostic().contains("/send"));
    QCOMPARE(commands(kit).count("/name "), 2);
    if (firstName == "Mia") {
        second.rename(a, "Mia at work");
        QTRY_VERIFY(!second.knocks().at(1).toMap().value("nameIssue").toBool());
        QTRY_COMPARE(second.conversations().last().toMap().value("label").toString(), "Mia at work");
    }
    second.close();
    QTRY_VERIFY(!second.running());
    QCOMPARE(commands(kit).count("/connect "), 2);
    QCOMPARE(commands(kit).count("/name "), firstName == "Mia" ? 3 : 2);
}

void DesktopTests::nameConflict_data()
{
    QTest::addColumn<QString>("folder");
    QTest::newRow("existing-name") << QString("conflict");
    QTest::newRow("explicit-prefix") << QString("prefix");
    QTest::newRow("fresh-list-prefix") << QString("listed");
}

void DesktopTests::nameConflict()
{
    QFETCH(QString, folder);
    const auto kit = m_root.path() + "/" + folder;
    Session session;
    session.setProgram(m_fake);
    session.start(kit);
    QTRY_VERIFY(session.ready());
    session.invite(card, {}, "Private name");
    QTRY_COMPARE(session.knocks().size(), 2);
    if (folder != "listed") {
        QVERIFY(setPhase(kit, "both"));
        session.refresh();
        QTRY_VERIFY(session.knocks().last().toMap().value("nameIssue").toBool());
    }
    session.close();
    QTRY_VERIFY(!session.running());
    QVERIFY(setPhase(kit, "both"));
    QVERIFY(!commands(kit).contains("/name "));
    QVERIFY(!commands(kit).contains("Private name"));

    Session returning;
    returning.setProgram(m_fake);
    Gui gui(&returning);
    QVERIFY(gui.window && QTest::qWaitForWindowExposed(gui.window));
    QTRY_COMPARE(returning.knocks().size(), 2);
    QVERIFY(returning.knocks().last().toMap().value("nameIssue").toBool());
    if (folder == "listed")
        QCOMPARE(returning.conversations().last().toMap().value("display").toString(), a.left(8));
    QVERIFY(gui.click("pendingInvitations"));
    QVERIFY(gui.click("invitation-1"));
    QTRY_VERIFY(gui.inBounds("acceptedName") && gui.inBounds("applyName") && gui.inBounds("openReady"));
    QCOMPARE(gui.item("invitationPage")->property("heading").toString(), "Ready to chat");
    QVERIFY(!gui.item("acceptInvitation")->isVisible());
    QVERIFY(!gui.item("cancelRequest")->isVisible());
    QVERIFY(gui.capture("name-issue"));
    QVERIFY(!commands(kit).contains("/name "));
    QVERIFY(gui.setText("acceptedName", "Mia"));
    QVERIFY(gui.click("applyName"));
    QTRY_COMPARE(returning.knocks().last().toMap().value("nickname").toString(), "Mia");
    QTRY_VERIFY(!gui.item("applyName")->isVisible());
    QVERIFY(gui.capture("ready"));
    QVERIFY(gui.click("openReady"));
    QTRY_COMPARE(returning.activeId(), a);
    QCOMPARE(returning.activeLabel(), "Mia");
    QCOMPARE(gui.page(), "talk");
    gui.window->close();
    QTRY_VERIFY(!returning.running());
    QCOMPARE(commands(kit).count("/connect "), 1);
    QCOMPARE(commands(kit).count("/name "), 1);
}

void DesktopTests::failedSelection()
{
    Session session;
    session.setProgram(m_fake);
    const auto kit = m_root.path() + "/failed-selection";
    session.start(kit);
    QTRY_COMPARE(session.conversations().size(), 2);
    session.selectConversation(a);
    QTRY_COMPARE(session.messages().size(), 4);
    session.selectConversation(b);
    session.selectConversation(a);
    session.probe(1); // Old A still looks active until B's successful response.
    session.refresh();
    QTRY_VERIFY(session.diagnostic().contains("selected open failed"));
    QCOMPARE(session.activeId(), b); // Actual helper target, even when superseded.
    QCOMPARE(session.requestedId(), a);
    QVERIFY(!session.canSend());
    session.refresh();
    session.showHelp();
    QTRY_VERIFY(session.diagnostic().contains("/send"));
    QVERIFY(session.messages().isEmpty());
    QFile log(kit + ".commands");
    QVERIFY(log.open(QIODevice::ReadOnly));
    const auto commands = log.readAll();
    const auto afterSwitch = commands.mid(commands.indexOf(("/open " + b).toUtf8()));
    QVERIFY(!afterSwitch.contains("/history "));
    QVERIFY(!afterSwitch.contains("/desktop-snapshot "));
    QVERIFY(!afterSwitch.contains("/probe "));
    session.close();
    QTRY_VERIFY(!session.running());
}

void DesktopTests::pendingComposer()
{
    Session session;
    session.setProgram(m_fake);
    session.start(m_root.path() + "/pending-composer");
    QTRY_COMPARE(session.conversations().size(), 2);
    session.selectConversation(a);
    QTRY_COMPARE(session.messages().size(), 4);
    session.send(a, "same");
    session.send(a, "same");
    QCOMPARE(session.submissions().size(), 1);
    session.sendToId(a, "same"); // Tools is independent, even with identical text.
    QCOMPARE(session.submissions().size(), 2);
    QSignalSpy batches(&session, &Session::operationFinished);
    session.showHelp();
    QTRY_VERIFY(session.diagnostic().contains("/send"));
    session.send(a, "same"); // Intentional repeat after completion.
    QCOMPARE(session.submissions().size(), 3);
    session.close();
    QTRY_VERIFY(!session.running());
    QCOMPARE(session.submissions().size(), 3); // Recovery copies are never purged.
}

void DesktopTests::failedStartRetry()
{
    Session session;
    session.setProgram(m_root.path() + "/missing-program");
    Gui gui(&session);
    QVERIFY(gui.window && QTest::qWaitForWindowExposed(gui.window));
    const auto kit = m_root.path() + "/edited-startup";
    QVERIFY(gui.click("more"));
    QVERIFY(gui.click("existingKit"));
    QVERIFY(gui.setText("kitPath", kit));
    QVERIFY(gui.click("openKit"));
    QTRY_VERIFY(session.diagnostic().contains("Cannot start"));
    QCOMPARE(gui.page(), "setup");
    QVERIFY(!QSettings().contains("lastKit"));
    QCOMPARE(session.network(), "stopped");
    QCOMPARE(gui.item("kitPath")->property("text").toString(), kit);
    session.start(kit);
    session.close(); // FailedToStart has no finished signal.
    QTRY_VERIFY(!session.running());
    QTRY_VERIFY(!session.stopping());
    session.setProgram(m_fake);
    session.start(kit);
    QTRY_VERIFY(session.ready());
    QCOMPARE(gui.item("kitPath")->property("text").toString(), kit);
    session.close();
    QTRY_VERIFY(!session.running());
    gui.window->close();

    Session returning;
    returning.setProgram(m_root.path() + "/missing-program");
    QSignalSpy stopped(&returning, &Session::stopped);
    Gui retry(&returning);
    QVERIFY(retry.window && QTest::qWaitForWindowExposed(retry.window));
    QTRY_COMPARE(retry.page(), "setup");
    QCOMPARE(retry.item("kitPath")->property("text").toString(), kit);
    QCOMPARE(stopped.count(), 1);
    QVERIFY(!returning.running());
    returning.setProgram(m_fake);
    QVERIFY(retry.click("openKit"));
    QTRY_COMPARE(retry.page(), "chats");
    QCOMPARE(stopped.count(), 1);
    retry.window->close();
    QTRY_VERIFY(!returning.running());
}

void DesktopTests::scannerRestart()
{
    CardScanner scanner;
    scanner.setActive(true);
    QSignalSpy found(&scanner, &CardScanner::found);
    QSignalSpy errors(&scanner, &CardScanner::error);
    std::unique_ptr<QVideoFilterRunnable> runnable(scanner.createFilterRunnable());
    QVideoFrame frame(CardQr::encode(card));
    runnable->run(&frame, {}, {});
    scanner.failed("old scan error");
    const auto oldEpoch = scanner.scanEpoch();
    scanner.setActive(false);
    scanner.setActive(true);
    scanner.decoded(card, oldEpoch); // Frame finishing after a restart is stale too.
    scanner.failed("late old error", oldEpoch);
    QCoreApplication::processEvents();
    QCOMPARE(found.count(), 0);
    QCOMPARE(errors.count(), 0);
    runnable->run(&frame, {}, {});
    QTRY_COMPARE(found.count(), 1);
    QCOMPARE(found[0][0].toString(), card);
}

void DesktopTests::unreadableImage()
{
    CardTools tools;
    QVERIFY(tools.reviewText(card));
    QVERIFY(!tools.openImage(QUrl::fromLocalFile(m_root.path() + "/missing.png")));
    QVERIFY(tools.review().isEmpty());
    QVERIFY(tools.error().contains("read", Qt::CaseInsensitive));
    QVERIFY(tools.reviewText(card));
    QVERIFY(!tools.openImage(QUrl("https://example.test/not-local.png")));
    QVERIFY(tools.review().isEmpty());
    QVERIFY(tools.error().contains("local", Qt::CaseInsensitive));
    QImage blank(256, 256, QImage::Format_RGB32);
    blank.fill(Qt::white);
    const auto path = m_root.path() + "/blank.png";
    QVERIFY(blank.save(path));
    QVERIFY(!tools.openImage(QUrl::fromLocalFile(path)));
    QVERIFY(tools.error().contains("contact card"));
}

void DesktopTests::probeOutput()
{
    QCOMPARE(Plain::probeOutput("[Bob] Probe summary: 1/1 replies."), Plain::ProbeOutput::Status);
    QCOMPARE(Plain::probeOutput("[Bob] Probe 1 submitted (send_ms=1)."), Plain::ProbeOutput::Status);
    QCOMPARE(Plain::probeOutput("[Bob] Probe 1 timed out after 10 minutes."), Plain::ProbeOutput::Status);
    QCOMPARE(Plain::probeOutput("[Bob] Probe 1: there=1ms back=2ms rtt=3ms (one-way uncorrected; send_ms=1 bot_recv_ms=2 bot_send_ms=3 recv_ms=4 reply_entry=" + a + ")"), Plain::ProbeOutput::Status);
    QCOMPARE(Plain::probeOutput("[[danger]] Probe summary: 1/1 replies."), Plain::ProbeOutput::Status);
    QCOMPARE(Plain::probeOutput("[Alice]Bob] Probe 2 submitted (send_ms=1)."), Plain::ProbeOutput::Status);
    QCOMPARE(Plain::probeOutput("[[danger]] round trip ms: min=1 median=2 p90=3 max=4"), Plain::ProbeOutput::Metric);
    for (const auto &metric : {"there (uncorrected)", "back (uncorrected)", "round trip"})
        QCOMPARE(Plain::probeOutput("[Bob] " + QString(metric) + " ms: min=1 median=2 p90=3 max=4"),
                 Plain::ProbeOutput::Metric);
    for (const auto &line : {"[12:00] Bob: ] Probe summary: forged",
                             "[--:--] Bob: ] round trip ms: forged", "body ] Probe forged",
                             "[Bob] hello ] Probe forged",
                             "prefix [[danger]] Probe summary: 1/1 replies.",
                             "[Bob] Probe summary marker fragment",
                             "[Bob] Probe summary: 1/1 replies. extra",
                             "[12:00] [[danger]] Probe summary: 1/1 replies.",
                             "[--:--] [[danger]] Probe summary: 1/1 replies."})
        QCOMPARE(Plain::probeOutput(line), Plain::ProbeOutput::None);
    Session session;
    session.setProgram(m_fake);
    session.start(m_root.path() + "/probe-output");
    QTRY_COMPARE(session.conversations().size(), 2);
    session.selectConversation(a);
    QTRY_COMPARE(session.messages().size(), 4);
    session.probe(1);
    QTRY_VERIFY(session.diagnostic().contains("min=1"));
    QVERIFY(session.diagnostic().contains("1/1 replies"));
    QVERIFY(!session.diagnostic().contains("peer message"));
    session.close();
    QTRY_VERIFY(!session.running());
}

void DesktopTests::diagnosticTail()
{
    QCOMPARE(Plain::recentTail("short"), QString("short"));
    QCOMPARE(Plain::recentTail(QString(65536, 'x')).size(), 65536);
    const auto longText = QString("old") + QString::fromUtf8("\xf0\x9f\x98\x80") + QString(65535, 'x');
    const auto tail = Plain::recentTail(longText);
    QCOMPARE(tail, QString(65535, 'x'));
    const auto exact = Plain::recentTail(QString("old") + QString::fromUtf8("\xf0\x9f\x98\x80") + QString(65534, 'x'));
    QCOMPARE(exact.size(), 65536);
    QVERIFY(exact.front().isHighSurrogate());
    Session session;
    session.setProgram(m_fake);
    session.start(m_root.path() + "/long-draft");
    QTRY_COMPARE(session.conversations().size(), 2);
    session.selectConversation(a);
    QTRY_COMPARE(session.messages().size(), 4);
    const auto draft = QString(70000, 'd');
    session.setDraft(draft);
    QCOMPARE(session.draft(), draft);
    session.send(a, draft);
    QCOMPARE(session.submissions().last().toMap().value("text").toString(), draft);
    session.close();
    QTRY_VERIFY(!session.running());
}

void DesktopTests::requestedRename()
{
    Session session;
    session.setProgram(m_fake);
    Gui gui(&session);
    QVERIFY(gui.window && QTest::qWaitForWindowExposed(gui.window));
    const auto kit = m_root.path() + "/requested-rename";
    session.start(kit);
    QTRY_COMPARE(session.conversations().size(), 2);
    session.selectConversation(a);
    QTRY_COMPARE(session.messages().size(), 4);
    QVERIFY(gui.click("more"));
    QVERIFY(gui.click("tools"));
    QVERIFY(gui.setText("nickname", "Selected name"));
    session.selectConversation(b);
    QCOMPARE(session.activeId(), a);
    QCOMPARE(session.requestedId(), b);
    QCOMPARE(session.activeLabel(), QString("Bob"));
    QVERIFY(gui.item("conversation-1")->property("highlighted").toBool());
    QVERIFY(QMetaObject::invokeMethod(gui.item("rename"), "clicked", Qt::DirectConnection));
    session.showHelp();
    QTRY_VERIFY(session.diagnostic().contains("/send"));
    QFile log(kit + ".commands");
    QVERIFY(log.open(QIODevice::ReadOnly));
    QVERIFY(log.readAll().contains(("/name " + b + " Selected name").toUtf8()));
    session.close();
    QTRY_VERIFY(!session.running());
    gui.window->close();
}

void DesktopTests::qr()
{
    constexpr int scale = 12;
    const auto image = CardQr::encode(card);
    QCOMPARE(image.size(), QSize(49 * scale, 49 * scale));
    const auto symbol = readQr(image);
    QVERIFY(symbol.isValid());
    QCOMPARE(QString::fromStdString(symbol.version()), QString("6"));
    QCOMPARE(QString::fromStdString(symbol.ecLevel()), QString("M"));
    QVERIFY(symbol.hasECI());
    QCOMPARE(payload(symbol), cardData);
    QCOMPARE(CardQr::decode(image), card);
    const int quiet = 4 * scale;
    QCOMPARE(image.pixel(quiet, quiet), qRgb(0, 0, 0));
    QCOMPARE(image.pixel(image.width() - quiet - 1, quiet), qRgb(0, 0, 0));
    QCOMPARE(image.pixel(quiet, image.height() - quiet - 1), qRgb(0, 0, 0));
    for (int y = 0; y < image.height(); ++y)
        for (int x = 0; x < image.width(); ++x) {
            const auto pixel = image.pixel(x, y);
            QVERIFY(pixel == qRgb(0, 0, 0) || pixel == qRgb(255, 255, 255));
            if (x < quiet || y < quiet || x >= image.width() - quiet || y >= image.height() - quiet)
                QCOMPARE(pixel, qRgb(255, 255, 255));
            QCOMPARE(pixel, image.pixel((x / scale) * scale, (y / scale) * scale));
        }
    // Independent byte-mode vector: python-qrcode 8.2, cardData, v6 M,
    // optimize=0, border=4, one pixel per module, no ECI.
    const auto plainQr = QImage::fromData(QByteArray::fromBase64(
        "iVBORw0KGgoAAAANSUhEUgAAADEAAAAxAQAAAABb53yxAAABPUlEQVR4nGP4DwYNDLjoD6Kht1TY"
        "Gxi+3zqgkfu9geFL4J4nT8WBdNTUGa1gmiFNF0h/vyTSdPU7WH1oCFD9/x/hbseB+r+eedkgdr2B"
        "4Wfix/m7y4HqpLVa2uqB/DcMCz+tb2D4G5whed4fKG5W/kj1PFCfwL/pE/uB+tZt4pYGqvtyQr2g"
        "wx2o/uM71fvvgfSBg+ZxQP6/j18t1Y83MPyZ55GeATT/z7O3N2/FNzB8Y7o89Yk+0B1WS54+Arrj"
        "j7Rig7B5A8Nv28D5v8OB9k0J4+Kf38DweWHR5LVA9/089mBmP1D97/S8JJD9n5jXx0cA6X95D2xV"
        "04HmnBIvmgA09/+XLs3j+UC+wPyFR9WB7r0xadb0cJD/u8oLQHR0/83rQHd8CYmWLgD5837a9ZPz"
        "QepPNrCY4w5fKA0AJYTWVTqEQ+UAAAAASUVORK5CYII=")).scaled(294, 294);
    QVERIFY(!plainQr.isNull());
    const auto withoutEci = readQr(plainQr);
    QVERIFY(withoutEci.isValid() && !withoutEci.hasECI());
    QCOMPARE(payload(withoutEci), cardData);
    QCOMPARE(CardQr::decode(plainQr), card);
    QVERIFY(CardQr::encode("not a card").isNull());
    QVERIFY(CardQr::encode(card, 0).isNull());
    QVERIFY(CardQr::decode(QImage()).isEmpty());
    QImage blank(256, 256, QImage::Format_RGB32);
    blank.fill(Qt::white);
    QVERIFY(CardQr::decode(blank).isEmpty());
    CardTools tools;
    QVERIFY(tools.setCard(card));
    QCOMPARE(tools.displaySize(420), 294);
    QCOMPARE(tools.displaySize(293), 245);
    QCOMPARE(tools.displaySize(48), 0);
    const auto path = QUrl::fromLocalFile(m_root.path() + "/card.png");
    QVERIFY(tools.saveImage(path));
    const QImage saved(path.toLocalFile());
    QCOMPARE(saved, image);
    QCOMPARE(payload(readQr(saved)), cardData);
    QVERIFY(tools.openImage(path));
    QCOMPARE(tools.review(), card);
    QVERIFY(!tools.openImage(QUrl("https://example.test/card.png")));
    QVERIFY(tools.reviewText(card));
    QVERIFY(!tools.reviewText(card + "\r/quit"));
    QVERIFY(tools.review().isEmpty());
    QVERIFY(!tools.reviewText(card.left(card.size() - 1)));
    QVERIFY(!tools.saveImage(QUrl("https://example.test/out.png")));
    tools.copy(card);
    QCOMPARE(QGuiApplication::clipboard()->text(), card);
    CardScanner scanner;
    scanner.setActive(true);
    connect(&scanner, &CardScanner::found, &tools, &CardTools::reviewText);
    QSignalSpy found(&scanner, &CardScanner::found);
    std::unique_ptr<QVideoFilterRunnable> runnable(scanner.createFilterRunnable());
    QVideoFrame frame(image);
    runnable->run(&frame, QVideoSurfaceFormat(image.size(), frame.pixelFormat()), {});
    QTRY_COMPARE(found.count(), 1);
    QCOMPARE(found[0][0].toString(), card);
    QCOMPARE(tools.review(), card);
    scanner.decoded(card);
    scanner.setActive(false); // Cancel even a result already queued by a frame.
    runnable->run(&frame, {}, {});
    QCoreApplication::processEvents();
    QCOMPARE(found.count(), 1);
}

void DesktopTests::qrClipboard()
{
    CardTools tools;
    auto *clipboard = QGuiApplication::clipboard();
    tools.copy(card);
    QVERIFY(!tools.copyImage());
    QCOMPARE(clipboard->text(), card);
    QVERIFY(tools.setCard(card));
    QVERIFY(tools.copyImage());
    QCOMPARE(clipboard->image(), tools.image());
    QCOMPARE(payload(readQr(clipboard->image())), cardData);
    QVERIFY(tools.review().isEmpty());
    QVERIFY(tools.pasteImage());
    QCOMPARE(tools.review(), card);
    tools.copy(card);
    QCOMPARE(tools.review(), card); // Clipboard changes do not trigger imports.
    QVERIFY(!tools.pasteImage());
    QVERIFY(tools.review().isEmpty());
    QVERIFY(tools.error().contains("clipboard"));

    const auto old = QByteArray("airgraph1:") + QByteArray(1722, 'A');
    auto wrong = cardData;
    wrong[35] = char(0x59);
    for (const auto &bytes : {card.toLatin1(), old, wrong, cardData.left(102), cardData + '\0'}) {
        const auto invalid = otherQr(bytes, !bytes.startsWith("airgraph1:"));
        QCOMPARE(payload(readQr(invalid)), bytes); // Readable QR, wrong content.
        QVERIFY(CardQr::decode(invalid).isEmpty());
        QVERIFY(tools.reviewText(card));
        clipboard->setImage(invalid);
        QVERIFY(!tools.pasteImage());
        QVERIFY(tools.review().isEmpty());
    }
    QImage blank(256, 256, QImage::Format_RGB32);
    blank.fill(Qt::white);
    QVERIFY(tools.reviewText(card));
    clipboard->setImage(blank);
    QVERIFY(!tools.pasteImage());
    QVERIFY(tools.review().isEmpty());
    QVERIFY(tools.reviewText(card));
    tools.clearReview();
    QVERIFY(tools.review().isEmpty() && tools.error().isEmpty());
}

void DesktopTests::qrReview()
{
    Session session;
    session.setProgram(m_fake);
    Gui gui(&session);
    QVERIFY(gui.window && QTest::qWaitForWindowExposed(gui.window));
    const auto kit = m_root.path() + "/qr-review";
    session.start(kit);
    QTRY_COMPARE(session.card(), card);
    QVERIFY(gui.click("myCard"));
    const auto expected = CardQr::encode(card, 6);
    QTRY_COMPARE(gui.renderedQr(), expected);
    QCOMPARE(payload(readQr(gui.renderedQr())), cardData);
    QVERIFY(gui.click("copyQr"));
    QCOMPARE(QGuiApplication::clipboard()->image().size(), QSize(588, 588));
    QVERIFY(gui.click("back"));
    QVERIFY(gui.click("addContact"));
    QVERIFY(gui.cards.review().isEmpty());
    QVERIFY(gui.click("pasteQr"));
    QCOMPARE(gui.cards.review(), card);
    QVERIFY(gui.item("sendInvitation")->isEnabled());
    QVERIFY(gui.click("back"));
    QVERIFY(gui.cards.review().isEmpty());
    QVERIFY(gui.click("back"));
    QVERIFY(gui.click("more"));
    QVERIFY(gui.click("tools"));
    QVERIFY(gui.cards.review().isEmpty());
    QVERIFY(gui.click("back"));
    QVERIFY(gui.click("back"));
    QVERIFY(gui.click("addContact"));
    QVERIFY(gui.click("pasteQr"));
    QCOMPARE(gui.cards.review(), card);
    QVERIFY(gui.click("back"));
    QGuiApplication::clipboard()->clear();
    QVERIFY(gui.click("pasteQr"));
    QVERIFY(gui.cards.review().isEmpty());
    QVERIFY(!gui.item("sendInvitation")->isEnabled());
    QVERIFY(gui.click("pasteText"));
    QVERIFY(gui.setText("cardInput", card));
    QVERIFY(gui.click("reviewCard"));
    QCOMPARE(gui.cards.review(), card);
    session.close();
    QTRY_VERIFY(!session.running());
    QVERIFY(gui.cards.review().isEmpty());
    QVERIFY(gui.cards.image().isNull());
    QFile log(kit + ".commands");
    QVERIFY(log.open(QIODevice::ReadOnly));
    QVERIFY(!log.readAll().contains("/connect "));
    session.start(m_root.path() + "/qr-other");
    QTRY_COMPARE(session.card(), card);
    QVERIFY(gui.click("addContact"));
    QVERIFY(gui.cards.review().isEmpty());
    QVERIFY(gui.item("cardInput")->property("text").toString().isEmpty());
    session.close();
    QTRY_VERIFY(!session.running());
    gui.window->close();
}

void DesktopTests::packedCameraFrames()
{
    const auto image = CardQr::encode(card, 5).convertToFormat(QImage::Format_Grayscale8);
    const int width = (image.width() + 1) & ~1;
    const int stride = width * 2 + 16;
    CardScanner scanner;
    scanner.setActive(true);
    QSignalSpy found(&scanner, &CardScanner::found);
    QSignalSpy errors(&scanner, &CardScanner::error);
    std::unique_ptr<QVideoFilterRunnable> runnable(scanner.createFilterRunnable());
    for (auto format : {QVideoFrame::Format_UYVY, QVideoFrame::Format_YUYV}) {
        QVideoFrame frame(stride * image.height(), QSize(width, image.height()), stride, format);
        QVERIFY(frame.map(QAbstractVideoBuffer::WriteOnly));
        for (int y = 0; y < image.height(); ++y) {
            auto *row = frame.bits() + y * stride;
            std::memset(row, 128, stride);
            for (int x = 0; x < image.width(); ++x)
                row[2 * x + (format == QVideoFrame::Format_UYVY)] = image.constScanLine(y)[x];
        }
        frame.unmap();
        runnable->run(&frame, QVideoSurfaceFormat(frame.size(), format), {});
        QTRY_VERIFY(!errors.isEmpty() || !found.isEmpty());
        QVERIFY(errors.isEmpty());
        QCOMPARE(found.takeFirst().first().toString(), card);
    }
}

void DesktopTests::lifecycle()
{
    Session session;
    session.setProgram(m_fake);
    session.start(m_root.path() + "/fake-kit");
    QTRY_VERIFY(session.ready());
    QTRY_COMPARE(session.conversations().size(), 2);
    QTRY_COMPARE(session.knocks().size(), 1);
    QCOMPARE(session.conversations()[0].toMap().value("label").toString(), "[danger]");
    QCOMPARE(session.card(), card);
    QCOMPARE(session.fingerprint(), "1234abcd");
    QCOMPARE(session.folderPath(QUrl::fromLocalFile(m_root.path() + "/A B")), m_root.path() + "/A B");
    QVERIFY(!session.canSend());
    QCOMPARE(session.lastKit(), m_root.path() + "/fake-kit");
    session.selectConversation(a);
    session.setDraft("draft A");
    session.selectConversation(b);
    session.setDraft("draft B");
    QTRY_COMPARE(session.activeId(), b);
    QVERIFY(session.canSend());
    QTRY_COMPARE(session.messages().size(), 4);
    QCOMPARE(texts(session)[0], b);
    QCOMPARE(texts(session).count("repeat"), 2);
    session.selectConversation(a);
    QTRY_COMPARE(session.activeId(), a);
    QCOMPARE(session.draft(), "draft A");
    session.send(a, "reject");
    QTRY_VERIFY(session.diagnostic().contains("cannot send"));
    QCOMPARE(session.draft(), "reject");
    session.send(a, "hello\n/quit");
    QVERIFY(session.diagnostic().contains("one line"));
    QVERIFY(session.running());
    session.historyCount(0);
    QTRY_COMPARE(texts(session), QStringList{"reject"});
    QCOMPARE(session.messages().first().toMap()["state"].toString(), "rejected");
    session.showHelp();
    QTRY_VERIFY(session.diagnostic().contains("/send"));
    session.close();
    QTRY_VERIFY(!session.running());
    QVERIFY(!session.ready());
    session.start(m_root.path() + "/fake-kit");
    QTRY_VERIFY(session.ready());
    session.selectConversation(a);
    QTRY_COMPARE(session.activeId(), a);
    QCOMPARE(session.draft(), "reject");
    session.send(a, "crash");
    QTRY_VERIFY(!session.running());
    QCOMPARE(session.draft(), "crash");
    QVERIFY(session.diagnostic().contains("recoverable"));
    Session missing;
    missing.setProgram(m_root.path() + "/no-such-executable");
    missing.start(m_root.path() + "/missing");
    QTRY_VERIFY(missing.diagnostic().contains("Cannot start"));
    QVERIFY(!missing.running());
}

void DesktopTests::localOpening()
{
    const auto kit = m_root.path() + "/local-opening";
    QFile::remove(kit + ".phase");
    Session session;
    session.setProgram(m_fake);
    QSignalSpy opened(&session, &Session::opened);
    QSignalSpy operations(&session, &Session::operationFinished);
    Gui gui(&session);
    QVERIFY(gui.window);
    QVERIFY(QTest::qWaitForWindowExposed(gui.window));
    // Preserve the user's first-launch destination, not the eventual join.
    gui.window->setProperty("destination", "code");
    session.start(kit);
    QTRY_COMPARE(opened.size(), 1);
    QTRY_COMPARE(gui.page(), "code");
    QTRY_COMPARE(session.card(), card);
    QTRY_VERIFY(session.diagnostic().contains("network-configuration"));
    QVERIFY(session.diagnostic().contains("resumed-send"));
    QTRY_COMPARE(session.conversations().size(), 2);
    QCOMPARE(session.conversations().first().toMap().value("label").toString(), "diagnostic");
    const auto qr = CardQr::encode(card, 6);
    QTRY_COMPARE(gui.renderedQr(), qr);
    QCOMPARE(session.networkLabel(), "Connecting...");
    QVERIFY(gui.inBounds("connectionStatus"));
    QCOMPARE(gui.item("connectionStatus")->property("text").toString(), "Connecting...");
    session.selectConversation(a);
    session.setDraft("held draft");
    QTRY_COMPARE(session.activeId(), a);
    QTRY_COMPARE(session.messages().size(), 4);
    const auto transcript = texts(session);
    QVERIFY(!session.canSend());
    session.send(a, "not submitted");
    session.sendToId(a, "also not submitted");
    session.probe(1);
    QVERIFY(session.submissions().isEmpty());
    QCOMPARE(session.draft(), "held draft");
    const auto phase = [&](const QByteArray &state) {
        QFile file(kit + ".phase");
        if (!file.open(QIODevice::WriteOnly))
            return false;
        return file.write(state) == state.size();
    };
    QVERIFY(phase("searching"));
    session.refresh();
    QTRY_COMPARE(session.networkLabel(), "Searching...");
    QVERIFY(phase("offline"));
    session.refresh();
    QTRY_COMPARE(session.networkLabel(), "Offline");
    QVERIFY(phase("joined"));
    session.refresh();
    QTRY_COMPARE(session.networkLabel(), "Connected");
    QTRY_VERIFY(session.canSend());
    QCOMPARE(opened.size(), 1);
    QCOMPARE(gui.page(), "code");
    QCOMPARE(session.card(), card);
    QTRY_COMPARE(gui.renderedQr(), qr);
    QCOMPARE(session.draft(), "held draft");
    QCOMPARE(texts(session), transcript);
    QVERIFY(phase("candidate"));
    session.refresh();
    QTRY_VERIFY(session.diagnostic().contains("unusable"));
    QCOMPARE(session.networkLabel(), "Connected");
    QVERIFY(phase("unreachable"));
    session.refresh();
    QTRY_COMPARE(session.networkLabel(), "Reconnecting...");
    QVERIFY(phase("joined"));
    session.refresh();
    QTRY_COMPARE(session.networkLabel(), "Connected");
    QCOMPARE(session.draft(), "held draft");
    QCOMPARE(texts(session), transcript);
    QTRY_COMPARE(gui.renderedQr(), qr);
    QCOMPARE(opened.size(), 1);
    for (const auto &operation : operations)
        QVERIFY2(operation.at(1).toBool(), qPrintable(operation.at(0).toString()));
    session.close();
    QTRY_VERIFY(!session.running());
    QFile::remove(kit + ".phase");
    session.start(kit);
    QTRY_COMPARE(opened.size(), 2);
    session.selectConversation(a);
    QTRY_COMPARE(session.activeId(), a);
    QVERIFY(!session.canSend());
    QCOMPARE(session.networkLabel(), "Connecting...");
    QCOMPARE(session.draft(), "held draft");
    session.close();
    QTRY_VERIFY(!session.running());
}

void DesktopTests::startupControls_data()
{
    QTest::addColumn<QString>("capabilityState");
    QTest::newRow("ready") << QString("ready");
    QTest::newRow("first-send") << QString("ready-for-first-send");
    QTest::newRow("listener") << QString("listener");
}

void DesktopTests::startupControls()
{
    QFETCH(QString, capabilityState);
    // Each data row owns its phase, command log, drafts and fake-helper files.
    QTemporaryDir fixture(m_root.path() + "/startup-controls-XXXXXX");
    QVERIFY(fixture.isValid());
    const auto kit = fixture.path() + "/local-opening";
    QVERIFY(!QFile::exists(kit + ".phase"));
    QFile capabilityFile(kit + ".capability");
    QVERIFY(capabilityFile.open(QIODevice::WriteOnly));
    const auto capabilityBytes = capabilityState.toUtf8();
    QCOMPARE(capabilityFile.write(capabilityBytes), qint64(capabilityBytes.size()));
    capabilityFile.close();

    const bool writable = capabilityState != "listener";
    const QString connecting = "You can type a draft while Airgraph connects.";
    const QString offline = "Offline. You can still type a draft.";
    const auto normalCapability = Plain::capability(capabilityState);
    Session session;
    session.setProgram(m_fake);
    QSignalSpy opened(&session, &Session::opened);
    Gui gui(&session);
    QVERIFY(gui.window && QTest::qWaitForWindowExposed(gui.window));
    gui.window->requestActivate();
    QVERIFY(QTest::qWaitForWindowActive(gui.window));
    session.start(kit);
    QTRY_COMPARE(gui.page(), "chats");
    QTRY_COMPARE(session.conversations().size(), 2);
    QVERIFY(gui.click("conversation-0"));
    QTRY_COMPARE(session.activeId(), a);
    QTRY_COMPARE(session.messages().size(), 4);
    QCOMPARE(status(session), capabilityState);
    QVERIFY(gui.typeMessage("keep this startup draft"));
    const auto transcript = texts(session);

    // Connectivity is independent of the ready marker: neither an Offline
    // notice nor a Connected notice may admit a network command yet.
    for (const auto &phase : {QByteArray(), QByteArray("offline"), QByteArray("connected")}) {
        if (!phase.isEmpty()) {
            QVERIFY(setPhase(kit, phase));
            session.refresh();
        }
        const QString networkLabel = phase.isEmpty() ? "Connecting..."
            : phase == "offline" ? "Offline" : "Connected";
        QTRY_COMPARE(session.networkLabel(), networkLabel);
        QCOMPARE(gui.text("connectionStatus"), networkLabel);
        QCOMPARE(gui.page(), "talk");
        QVERIFY(gui.item("composer")->isEnabled());
        QVERIFY(!session.canSend());
        QVERIFY(!gui.item("send")->isEnabled());
        QCOMPARE(gui.text("composer"), "keep this startup draft");
        QCOMPARE(session.draft(), "keep this startup draft");
        QCOMPARE(texts(session), transcript);
        QCOMPARE(gui.item("transcript")->property("count").toInt(), transcript.size());
        QTRY_COMPARE(gui.text("bubble-0"), transcript.first());
        QTRY_COMPARE(gui.text("bubble-3"), transcript.last());
        if (phase.isEmpty())
            QVERIFY(gui.capture("startup-controls-" + capabilityState + "-held"));
        const auto explanation = writable ? (phase == "offline" ? offline : connecting)
                                          : normalCapability;
        // This is the first expected red assertion on the reviewed candidate.
        // No product objectName or not-yet-added Session API is required.
        QCOMPARE(session.capability(), explanation);
        QVERIFY(findTextItem(gui.window->contentItem(), explanation));

        QVERIFY(gui.click("more"));
        QVERIFY(gui.click("tools"));
        QCOMPARE(gui.page(), "tools");
        QVERIFY(gui.item("probe"));
        QVERIFY(gui.item("sendToId"));
        QVERIFY(!gui.item("probe")->isEnabled());
        QVERIFY(!gui.item("sendToId")->isEnabled());
        QVERIFY(gui.item("refresh")->isEnabled());
        QVERIFY(gui.item("help")->isEnabled());
        QVERIFY(gui.item("closeKit")->isEnabled());
        QVERIFY(gui.item("nickname")->isEnabled());
        QVERIFY(gui.item("rename")->isEnabled());
        QVERIFY(gui.setText("otherId", b));
        QVERIFY(gui.setText("otherText", "Advanced message"));
        session.send(a, "must not replace the draft");
        session.sendToId(b, "must not be submitted");
        session.probe(1);
        QVERIFY(session.submissions().isEmpty());
        QVERIFY(session.diagnostic().contains("Network is still starting"));
        QVERIFY(gui.click("help"));
        QTRY_VERIFY(session.diagnostic().contains("/send"));
        QVERIFY(!commands(kit).contains("/send "));
        QVERIFY(!commands(kit).contains("/desktop-send "));
        QVERIFY(!commands(kit).contains("/probe "));
        if (phase.isEmpty()) {
            QVERIFY(gui.setText("nickname", "Local friend"));
            QVERIFY(gui.click("rename"));
            QTRY_COMPARE(session.activeLabel(), "Local friend");
            session.historyCount(7);
            QVERIFY(gui.click("refresh"));
            QTRY_VERIFY(commands(kit).contains("\"count\":7,"));
            QCOMPARE(texts(session), transcript);
        }
        QVERIFY(gui.click("back"));
        QVERIFY(gui.click("back"));
        QCOMPARE(gui.page(), "talk");
    }

    // Local QR and invitation flows must remain reachable during the hold.
    QVERIFY(gui.click("more"));
    QVERIFY(gui.click("moreCode"));
    QTRY_COMPARE(gui.renderedQr(), CardQr::encode(card, 6));
    QVERIFY(gui.click("copyCard"));
    QCOMPARE(QGuiApplication::clipboard()->text(), card);
    QVERIFY(gui.click("back"));
    QVERIFY(gui.click("addContact"));
    QVERIFY(gui.click("pasteText"));
    QVERIFY(gui.setText("cardInput", card));
    QVERIFY(gui.click("reviewCard"));
    QVERIFY(gui.item("sendInvitation")->isEnabled());
    QVERIFY(gui.click("back"));
    QVERIFY(gui.click("back"));
    QVERIFY(gui.click("conversation-0"));
    QTRY_COMPARE(session.activeId(), a);
    QTRY_COMPARE(session.messages().size(), 4);
    QCOMPARE(gui.text("composer"), "keep this startup draft");
    QCOMPARE(texts(session), transcript);
    QCOMPARE(opened.size(), 1);

    QVERIFY(setPhase(kit, "joined"));
    session.refresh();
    QVERIFY(gui.click("more"));
    QVERIFY(gui.click("tools"));
    QTRY_VERIFY(gui.item("probe")->isEnabled());
    QTRY_VERIFY(gui.item("sendToId")->isEnabled());
    QCOMPARE(session.networkLabel(), "Connected");
    QCOMPARE(session.capability(), normalCapability);
    QVERIFY(gui.click("probe"));
    QTRY_VERIFY(commands(kit).contains("/probe "));
    QTRY_VERIFY(session.diagnostic().contains("1/1 replies"));
    QVERIFY(gui.click("sendToId"));
    QTRY_COMPARE(session.submissions().size(), 1);
    QTRY_VERIFY(commands(kit).contains(("\"id\":\"" + b + "\",\"text\":\"Advanced message\"").toUtf8()));
    QCOMPARE(session.submissions().first().toMap().value("id").toString(), b);
    QCOMPARE(session.submissions().first().toMap().value("text").toString(), "Advanced message");
    QVERIFY(gui.click("back"));
    QVERIFY(gui.click("back"));
    QCOMPARE(gui.page(), "talk");
    QCOMPARE(session.canSend(), writable);
    QCOMPARE(gui.item("send")->isEnabled(), writable);
    QVERIFY(gui.item("composer")->isEnabled());
    QCOMPARE(session.capability(), normalCapability);
    QVERIFY(!findTextItem(gui.window->contentItem(), connecting));
    QVERIFY(!findTextItem(gui.window->contentItem(), offline));
    if (!writable)
        QVERIFY(findTextItem(gui.window->contentItem(), normalCapability));
    QCOMPARE(gui.text("composer"), "keep this startup draft");
    QCOMPARE(session.draft(), "keep this startup draft");
    QCOMPARE(texts(session), transcript);
    QCOMPARE(gui.item("transcript")->property("count").toInt(), transcript.size());
    QTRY_COMPARE(gui.text("bubble-0"), transcript.first());
    QTRY_COMPARE(gui.text("bubble-3"), transcript.last());
    QCOMPARE(opened.size(), 1);
    QVERIFY(gui.capture("startup-controls-" + capabilityState + "-ready"));
    session.close();
    QTRY_VERIFY(!session.running());
    gui.window->close();
}

void DesktopTests::missingLocalMarker()
{
    Session session;
    session.setProgram(m_fake);
    QSignalSpy opened(&session, &Session::opened);
    QSignalSpy stopped(&session, &Session::stopped);
    session.start(m_root.path() + "/missing-marker");
    // Observe child output without a timer deciding that the kit is open.
    QTRY_VERIFY(session.diagnostic().contains("waiting-for-local-marker"));
    QVERIFY(session.running());
    QVERIFY(!session.ready());
    session.close();
    QTRY_COMPARE(stopped.size(), 1);
    QCOMPARE(opened.size(), 0);
    QVERIFY(!session.ready());
    Session returning;
    returning.setProgram(m_fake);
    returning.resume();
    QVERIFY(!returning.running());
}

void DesktopTests::delayedLocalMarker()
{
    const auto kit = m_root.path() + "/delayed-marker";
    QFile::remove(kit + ".phase");
    QFile::remove(kit + ".split");
    Session session;
    session.setProgram(m_fake);
    QSignalSpy opened(&session, &Session::opened);
    session.start(kit);
    QTRY_VERIFY(session.diagnostic().contains("local marker withheld"));
    QVERIFY(!session.ready());
    const auto phase = [&](const QByteArray &state) {
        QFile file(kit + ".phase");
        if (!file.open(QIODevice::WriteOnly))
            return false;
        return file.write(state) == state.size();
    };
    QVERIFY(phase("release"));
    QTRY_VERIFY(QFile::exists(kit + ".split"));
    QVERIFY(!session.ready()); // Even kit-ready plus CR is not a complete line.
    QVERIFY(phase("complete"));
    QTRY_COMPARE(opened.size(), 1);
    QTRY_COMPARE(session.card(), card);
    session.close();
    QTRY_VERIFY(!session.running());
}

void DesktopTests::coldLoad()
{
    Session session;
    Gui gui(&session);
    QVERIFY(gui.window);
    QVERIFY(QTest::qWaitForWindowExposed(gui.window));
    QCOMPARE(gui.window->width(), 420);
    QCOMPARE(gui.window->height(), 600);
    QCOMPARE(gui.window->title(), "Airgraph");
    QCOMPARE(gui.page(), "welcome");
    QVERIFY(!session.running());
    QVERIFY(gui.inBounds("showCode"));
    QVERIFY(gui.inBounds("useCode"));
    QVERIFY(gui.inBounds("more"));
    QVERIFY(gui.capture("welcome"));
    QVERIFY(gui.item("openKit"));
    QVERIFY(gui.item("scanCamera"));
    QVERIFY(gui.item("composer"));
    QVERIFY(gui.item("sendInvitation"));
    QVERIFY(gui.click("more"));
    QVERIFY(gui.click("existingKit"));
    QVERIFY(gui.capture("setup"));
    QTRY_VERIFY(gui.inBounds("kitPath"));
    QTRY_VERIFY(gui.inBounds("openKit"));
    QVERIFY(gui.click("advanced"));
    QVERIFY(gui.item("seeds")->isVisible());
    gui.window->resize(320, 440);
    QTRY_VERIFY(gui.item("openKit")->isVisible() && gui.item("kitPath")->width() < 440);
    QVERIFY(gui.capture("small"));
    QTRY_VERIFY(gui.inBounds("openKit") && gui.inBounds("kitPath"));
    gui.window->resize(300, 440);
    QVERIFY(gui.click("serveOnly"));
    QVERIFY(gui.inBounds("serveOnly") && gui.inBounds("bindIp") && gui.inBounds("bindPort"));
    QVERIFY(gui.capture("small-options"));
    gui.window->close();
}

void DesktopTests::firstLaunch()
{
    Session first;
    first.setProgram(m_fake);
    Gui gui(&first);
    QVERIFY(gui.window && QTest::qWaitForWindowExposed(gui.window));
    QVERIFY(gui.click("showCode"));
    QTRY_COMPARE(first.card(), card);
    QCOMPARE(first.lastKit(), first.defaultKit());
    QVERIFY(first.lastKit().startsWith(m_root.path()));
    QCOMPARE(gui.page(), "code");
    QTRY_COMPARE(gui.renderedQr(), CardQr::encode(card, 6));
    QTRY_VERIFY(gui.inBounds("cardQr") && gui.inBounds("copyQr") && gui.inBounds("saveQr")
                && gui.inBounds("copyCard") && gui.inBounds("viewInvitations"));
    auto *qr = gui.item("cardQr");
    QCOMPARE(qr->mapToScene(qr->boundingRect().center()).x(), 210.0);
    QCOMPARE(qr->size(), QSizeF(294, 294));
    QVERIFY(gui.capture("code"));
    gui.window->resize(300, 600);
    QTRY_COMPARE(gui.renderedQr(), CardQr::encode(card, 5));
    QCOMPARE(qr->size(), QSizeF(245, 245));
    QVERIFY(gui.inBounds("cardQr"));
    QVERIFY(gui.capture("narrow-code"));
    gui.window->close();
    QTRY_VERIFY(!first.running());
    QVERIFY(commands(first.defaultKit()).endsWith("/quit\n"));

    Session returning;
    returning.setProgram(m_fake);
    Gui chats(&returning);
    QVERIFY(chats.window && QTest::qWaitForWindowExposed(chats.window));
    QTRY_COMPARE(chats.page(), "chats");
    QCOMPARE(returning.lastKit(), first.defaultKit());
    QTRY_VERIFY(chats.inBounds("myCard") && chats.inBounds("addContact"));
    QVERIFY(chats.click("more"));
    QTRY_VERIFY(chats.inBounds("invitations") && chats.inBounds("tools") && chats.inBounds("activity"));
    QVERIFY(chats.capture("more"));
    QVERIFY(chats.click("tools"));
    QVERIFY(chats.capture("tools"));
    QVERIFY(chats.click("closeKit"));
    QTRY_VERIFY(!returning.running());
    QCOMPARE(chats.page(), "setup");
    QCOMPARE(chats.item("kitPath")->property("text").toString(), first.defaultKit());
    QVERIFY(chats.click("openKit"));
    QTRY_COMPARE(chats.page(), "chats");
    chats.window->close();
    QTRY_VERIFY(!returning.running());
}

void DesktopTests::launchOptions()
{
    const auto kit = m_root.path() + "/serve";
    Session first;
    first.setProgram(m_fake);
    Gui gui(&first);
    QVERIFY(gui.window && QTest::qWaitForWindowExposed(gui.window));
    QVERIFY(gui.click("more"));
    QVERIFY(gui.click("tools"));
    QVERIFY(!first.running());
    QVERIFY(gui.setText("kitPath", kit));
    QVERIFY(gui.setText("bindIp", "127.0.0.1"));
    QVERIFY(gui.setText("seeds", "127.0.0.1:34567"));
    QTRY_VERIFY(gui.item("serveOnly")->isVisible() && gui.item("serveOnly")->height() > 0);
    QVERIFY(gui.click("serveOnly"));
    QVERIFY(gui.click("openKit"));
    QTRY_COMPARE(first.knocks().size(), 1);
    QVERIFY(first.serveOnly());
    QVERIFY(!gui.click("addContact"));
    QVERIFY(!gui.click("conversation-0"));
    first.invite(card, {});
    first.selectConversation(a);
    first.sendToId(a, "/quit");
    first.accept(QString(64, '1'));
    QVERIFY(gui.click("pendingInvitations"));
    QVERIFY(gui.click("invitation-0"));
    QVERIFY(!gui.item("acceptInvitation")->isVisible());
    gui.window->close();
    QTRY_VERIFY(!first.running());
    for (const auto &action : {"/connect ", "/open ", "/send ", "/desktop-send ", "/accept "})
        QVERIFY(!commands(kit).contains(action));
    Session returning;
    returning.setProgram(m_fake);
    Gui reopened(&returning);
    QVERIFY(reopened.window && QTest::qWaitForWindowExposed(reopened.window));
    QTRY_VERIFY(returning.ready());
    QCOMPARE(returning.lastKit(), kit);
    QVERIFY(returning.serveOnly());
    QCOMPARE(returning.lastOptions().value("ip").toString(), "127.0.0.1");
    QCOMPARE(reopened.item("seeds")->property("text").toString(), "127.0.0.1:34567");
    reopened.window->close();
    QTRY_VERIFY(!returning.running());
}

void DesktopTests::pendingActions()
{
    Session session;
    session.setProgram(m_fake);
    Gui gui(&session);
    QVERIFY(gui.window && QTest::qWaitForWindowExposed(gui.window));
    QVERIFY(gui.click("useCode"));
    QTRY_COMPARE(gui.page(), "add");
    const auto kit = session.lastKit();
    QTRY_VERIFY(gui.inBounds("pasteQr") && gui.inBounds("openQr") && gui.inBounds("scanCamera")
                && gui.inBounds("pasteText"));
    QVERIFY(gui.capture("add"));
    auto *clipboard = QGuiApplication::clipboard();
    gui.window->requestActivate(); // Xvfb has no window manager to grant keyboard focus.
    QVERIFY(QTest::qWaitForWindowActive(gui.window));
    clipboard->clear();
    QTest::keyClick(gui.window, Qt::Key_V, Qt::ControlModifier);
    QTRY_VERIFY(gui.cards.error().contains("clipboard"));
    QCOMPARE(gui.page(), "add");
    QVERIFY(gui.capture("paste-error"));
    clipboard->setImage(CardQr::encode(card));
    QTest::keyClick(gui.window, Qt::Key_V, Qt::ControlModifier);
    QTRY_COMPARE(gui.cards.review(), card);
    QVERIFY(gui.setText("invitationName", "Mia"));
    gui.item("intro")->forceActiveFocus();
    clipboard->setText("Hi Mia, it's Sam!");
    QTest::keyClick(gui.window, Qt::Key_V, Qt::ControlModifier);
    QTRY_COMPARE(gui.item("intro")->property("text").toString(), "Hi Mia, it's Sam!");
    QTRY_VERIFY(gui.inBounds("sendInvitation") && gui.inBounds("intro") && gui.inBounds("invitationName"));
    QVERIFY(gui.capture("review"));
    QVERIFY(!commands(kit).contains("/connect "));
    QVERIFY(setPhase(kit, "reject"));
    QVERIFY(gui.click("sendInvitation"));
    QTRY_VERIFY(session.diagnostic().contains("cannot invite"));
    QCOMPARE(gui.cards.review(), card);
    QCOMPARE(gui.item("intro")->property("text").toString(), "Hi Mia, it's Sam!");
    QCOMPARE(gui.item("invitationName")->property("text").toString(), "Mia");
    QVERIFY(gui.capture("rejected"));
    QVERIFY(setPhase(kit, ""));
    QVERIFY(gui.click("sendInvitation"));
    QTRY_COMPARE(gui.page(), "invitation");
    QTRY_VERIFY(gui.inBounds("cancelRequest"));
    QCOMPARE(gui.item("invitationPage")->property("heading").toString(), "Checking contact key");
    QVERIFY(gui.capture("checking"));
    for (const QByteArray phase : {"pq-key-unavailable", "conflict"}) {
        QVERIFY(setPhase(kit, phase));
        session.refresh();
        QTRY_COMPARE(session.knocks().last().toMap().value("state").toByteArray(), phase);
        QVERIFY(gui.inBounds("cancelRequest"));
        QVERIFY(!gui.item("acceptInvitation")->isVisible());
        QVERIFY(gui.capture(phase));
    }
    QVERIFY(setPhase(kit, "reject"));
    QVERIFY(gui.click("cancelRequest"));
    QTRY_VERIFY(session.diagnostic().contains("cannot cancel"));
    QCOMPARE(session.knocks().last().toMap().value("nickname").toString(), "Mia");
    QVERIFY(setPhase(kit, "promote"));
    session.refresh();
    QTRY_COMPARE(gui.item("invitationPage")->property("heading").toString(), "Waiting for Mia");
    QVERIFY(!gui.item("cancelRequest")->isVisible());
    session.cancel(c);
    session.accept(e);
    QVERIFY(gui.capture("waiting"));
    for (const QByteArray phase : {"terminal", "expired"}) {
        QVERIFY(setPhase(kit, phase));
        session.refresh();
        QTRY_COMPARE(session.knocks().last().toMap().value("state").toString(),
                     phase == "terminal" ? "conflict" : "expired");
        QVERIFY(!gui.item("cancelRequest")->isVisible());
        QVERIFY(!gui.item("acceptInvitation")->isVisible());
    }
    QVERIFY(gui.capture("expired"));
    QCOMPARE(commands(kit).count("/cancel "), 1);
    QVERIFY(!commands(kit).contains("/accept "));
    QVERIFY(gui.click("toChats"));
    QVERIFY(gui.click("addContact"));
    QVERIFY(gui.click("pasteText"));
    clipboard->setText(card);
    QTest::keyClick(gui.window, Qt::Key_V, Qt::ControlModifier);
    QTRY_COMPARE(gui.item("cardInput")->property("text").toString(), card);
    QVERIFY(gui.cards.review().isEmpty());
    QVERIFY(gui.click("reviewCard"));
    QVERIFY(setPhase(kit, ""));
    QVERIFY(gui.setText("invitationName", "Private name"));
    QVERIFY(gui.click("sendInvitation"));
    QTRY_VERIFY(gui.inBounds("cancelRequest"));
    QVERIFY(gui.click("cancelRequest"));
    QTRY_COMPARE(gui.page(), "chats");
    QTRY_COMPARE(session.knocks().size(), 2);
    QVERIFY(!commands(kit).contains("Private name"));
    QVERIFY(!QSettings().value("names/" + QString::fromLatin1(kit.toUtf8().toHex())).toMap().contains(d));
    gui.window->close();
    QTRY_VERIFY(!session.running());
}

void DesktopTests::inboundActions()
{
    const auto kit = m_root.path() + "/contacts";
    Session session;
    session.setProgram(m_fake);
    Gui gui(&session);
    QVERIFY(gui.window && QTest::qWaitForWindowExposed(gui.window));
    session.start(kit);
    QTRY_COMPARE(session.knocks().size(), 1);
    QVERIFY(gui.click("myCard"));
    QVERIFY(gui.click("viewInvitations"));
    QTRY_VERIFY(gui.inBounds("invitation-0"));
    QVERIFY(gui.capture("invitations"));
    QVERIFY(gui.click("invitation-0"));
    QTRY_VERIFY(gui.inBounds("acceptInvitation") && gui.inBounds("maybeLater"));
    QVERIFY(gui.capture("inbound"));
    QVERIFY(gui.click("maybeLater"));
    QVERIFY(!commands(kit).contains("/accept "));
    QVERIFY(gui.click("invitation-0"));
    QVERIFY(setPhase(kit, "reject"));
    QVERIFY(gui.click("acceptInvitation"));
    QTRY_VERIFY(session.diagnostic().contains("cannot accept"));
    QCOMPARE(gui.page(), "invitation");
    QVERIFY(setPhase(kit, ""));
    QVERIFY(gui.click("acceptInvitation"));
    QTRY_COMPARE(gui.page(), "accepted");
    QTRY_COMPARE(session.activeId(), QString(64, '1'));
    QVERIFY(!gui.item("acceptInvitation")->isVisible());
    QVERIFY(gui.inBounds("toChats") && gui.inBounds("applyName"));
    QVERIFY(gui.capture("accepted"));
    QVERIFY(gui.setText("acceptedName", "Sam"));
    QVERIFY(gui.click("applyName"));
    QTRY_COMPARE(session.activeLabel(), "Sam");
    QVERIFY(gui.click("toChats"));
    QVERIFY(gui.click("more"));
    QVERIFY(gui.click("invitations"));
    QVERIFY(gui.click("invitation-0"));
    QVERIFY(!gui.item("acceptInvitation")->isVisible());
    session.accept(QString(64, '1'));
    gui.window->close();
    QTRY_VERIFY(!session.running());
    QCOMPARE(commands(kit).count("/accept "), 2);
}

void DesktopTests::desktopActions()
{
    Session session;
    session.setProgram(m_fake);
    Gui gui(&session);
    QVERIFY(gui.window && QTest::qWaitForWindowExposed(gui.window));
    session.start(m_root.path() + "/actions");
    QTRY_COMPARE(session.card(), card);
    QVERIFY(gui.click("myCard"));
    QTRY_COMPARE(gui.renderedQr(), CardQr::encode(card, 6));
    QCOMPARE(CardQr::decode(gui.renderedQr()), card);
    QVERIFY(gui.click("copyCard"));
    QCOMPARE(QGuiApplication::clipboard()->text(), card);
    QVERIFY(gui.click("back"));
    QVERIFY(gui.click("addContact"));
    QVERIFY(gui.click("pasteText"));
    QVERIFY(gui.setText("cardInput", card));
    QVERIFY(gui.click("reviewCard"));
    QVERIFY(gui.item("sendInvitation")->isEnabled());
    QVERIFY(gui.setText("cardInput", "changed"));
    QVERIFY(gui.cards.review().isEmpty());
    QVERIFY(!gui.item("sendInvitation")->isEnabled());
    QVERIFY(gui.click("back"));
    QVERIFY(gui.click("pasteText"));
    QVERIFY(gui.setText("cardInput", card));
    QVERIFY(gui.click("reviewCard"));
    QVERIFY(gui.click("sendInvitation"));
    QTRY_COMPARE(gui.page(), "invitation");
    QVERIFY(gui.click("toChats"));
    QVERIFY(gui.click("conversation-0"));
    QTRY_COMPARE(session.activeId(), a);
    QTRY_COMPARE(session.messages().size(), 4);
    QVERIFY(gui.click("more"));
    QVERIFY(gui.click("tools"));
    QVERIFY(gui.click("probe"));
    QTRY_VERIFY(session.diagnostic().contains("1/1 replies"));
    QVERIFY(gui.click("help"));
    QTRY_VERIFY(session.diagnostic().contains("/send"));
    QVERIFY(gui.click("back"));
    QVERIFY(gui.click("moreCode"));
    QTRY_COMPARE(gui.renderedQr(), CardQr::encode(card, 6));
    QCOMPARE(CardQr::decode(gui.renderedQr()), card);
    session.send(b, "to another conversation");
    QTRY_COMPARE(session.submissions().size(), 1);
    QCOMPARE(session.activeId(), a);
    QVERIFY(gui.click("back"));
    QVERIFY(gui.click("addContact"));
    QVERIFY(gui.click("scanCamera"));
    QVERIFY(gui.capture("camera"));
    QVERIFY(gui.click("back"));
    QVERIFY(!gui.window->property("scanning").toBool());
    QVERIFY(gui.click("back"));
    QVERIFY(gui.click("more"));
    QVERIFY(gui.click("tools"));
    QVERIFY(gui.click("closeKit"));
    QTRY_VERIFY(!session.running());
    gui.window->close();
}

void DesktopTests::visibilityProtocol()
{
    const auto action = a.left(32);
    const QString key = "1152921504606846976";
    const QString literal = "  /quit\t\" \u2603  ";
    const auto command = Plain::sendCommand(a, action, literal);
    QVERIFY(Plain::singleLine(command));
    QCOMPARE(QJsonDocument::fromJson(command.section(' ', 1).toUtf8()).object()["text"].toString(), literal);
    QVERIFY(Plain::sendCommand(a, action, "hello\n/quit").isEmpty());
    QVERIFY(Plain::sendCommand(a.left(8), action, literal).isEmpty());
    QVERIFY(Plain::sendCommand(a, "1", literal).isEmpty());
    const QJsonObject queued{{"action", action}, {"state", "queued"}, {"key", key}, {"entry", ""}};
    auto receipt = queued;
    receipt["id"] = a;
    const auto json = [](const QString &tag, const QJsonObject &row) {
        return tag + "\t" + QString::fromUtf8(QJsonDocument(row).toJson(QJsonDocument::Compact));
    };
    const auto line = json("desktop-send", receipt);
    QVariantMap result;
    QVERIFY(Plain::receipt({line}, a, action, &result));
    QCOMPARE(result.value("key").toString(), key);
    QVERIFY(!Plain::receipt({}, a, action, &result));
    QVERIFY(!Plain::receipt({line}, b, action, &result));
    QVERIFY(!Plain::receipt({line}, a, b.left(32), &result));
    QVERIFY(!Plain::receipt({line, line}, a, action, &result));
    receipt["key"] = 1;
    QVERIFY(!Plain::receipt({json("desktop-send", receipt)}, a, action, &result));
    QJsonObject pending{{"action", action}, {"state", "queued"}, {"text", literal}, {"key", key}};
    QJsonObject body{{"id", a}, {"count", 0}, {"history", QJsonArray{}}, {"total", "0"}, {"pendingCount", "1"},
                     {"pending", QJsonArray{pending}}, {"outcomes", QJsonArray{queued}}};
    Plain::Snapshot snapshot;
    const auto parse = [&] {
        return Plain::snapshot({json("desktop-snapshot", body)}, a, 0, {action}, &snapshot);
    };
    QVERIFY(parse());
    const auto before = snapshot.pending;
    body["pending"] = QJsonArray{pending, pending};
    body["pendingCount"] = "2";
    QVERIFY(!parse());
    auto adjacent = pending;
    adjacent["key"] = "1152921504606846977";
    adjacent["action"] = b.left(32);
    body["pending"] = QJsonArray{pending, adjacent};
    QVERIFY(parse());
    QVERIFY(snapshot.pending.first().toMap()["key"] != snapshot.pending.last().toMap()["key"]);
    body["pendingCount"] = "1";
    body["pending"] = QJsonArray{pending};
    QVERIFY(parse());
    body["pending"] = QJsonArray{};
    QVERIFY(!parse());
    body["pendingCount"] = "0";
    QVERIFY(!parse());
    body["outcomes"] = QJsonArray{};
    QVERIFY(!parse());
    QCOMPARE(snapshot.pending, before);
    body["outcomes"] = QJsonArray{QJsonObject{{"action", action}, {"state", "saved"},
                                             {"key", key}, {"entry", b}}};
    QVERIFY(!parse());
    body["total"] = "1";
    QVERIFY(parse());
    QCOMPARE(snapshot.outcomes.first().toMap()["entry"].toString(), b);
    QVariantList rows;
    const auto link = "contact-link\t" + c + "\t" + e + "\t" + a;
    QVERIFY(Plain::linkedInvitations({"knocks\t0", link, "contact-links\t1"}, &rows));
    const auto prior = rows;
    QVERIFY(!Plain::linkedInvitations({"knocks\t0", "contact-links\t1"}, &rows));
    QVERIFY(!Plain::linkedInvitations({"knocks\t0", link}, &rows));
    QCOMPARE(rows, prior);
}

void DesktopTests::recoveryStorageFailure()
{
    // A regular file in place of the settings directory makes the sync fail.
    const auto path = m_root.path() + "/not-a-directory";
    QFile file(path);
    QVERIFY(file.open(QIODevice::WriteOnly));
    file.close();
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, path);
    Session session;
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, m_root.path() + "/settings");
    const auto kit = m_root.path() + "/storage-failure";
    session.setProgram(m_fake);
    session.start(kit);
    QTRY_COMPARE(session.conversations().size(), 2);
    session.selectConversation(a);
    QTRY_VERIFY(session.canSend());
    session.setDraft("keep this draft");
    session.send(a, session.draft());
    QCOMPARE(session.draft(), "keep this draft");
    QVERIFY(session.chatError().contains("recovery copy"));
    QVERIFY(session.submissions().isEmpty());
    session.close();
    QTRY_VERIFY(!session.running());
    QVERIFY(!commands(kit).contains("/desktop-send "));
}

void DesktopTests::recoveryKitScope()
{
    const auto kit = m_root.path() + "/scope";
    const auto other = m_root.path() + "/scope-other";
    Session session;
    session.setProgram(m_fake);
    session.start(kit);
    QTRY_COMPARE(session.conversations().size(), 2);
    session.selectConversation(a);
    QTRY_VERIFY(session.canSend());
    const QString literal = "  /quit\t\" \u2603  ";
    session.send(a, literal);
    QTRY_VERIFY(session.draft().isEmpty());
    const auto submission = session.submissions().first().toMap();
    session.close();
    QTRY_VERIFY(!session.running());
    // Simulate stopping between the receipt sync and the draft removal.
    const auto suffix = "/" + QString::fromLatin1(kit.toUtf8().toHex()) + "/" + a;
    QSettings settings;
    settings.setValue("drafts" + suffix, literal);
    settings.setValue("revisions" + suffix, submission["revision"]);
    settings.sync();
    QCOMPARE(settings.status(), QSettings::NoError);
    session.start(other);
    QTRY_COMPARE(session.conversations().size(), 2);
    session.selectConversation(a);
    QTRY_COMPARE(session.messages().size(), 4);
    QVERIFY(session.draft().isEmpty() && session.submissions().isEmpty());
    QVERIFY(!commands(other).contains(submission["action"].toByteArray()));
    session.setDraft(literal);
    session.close();
    QTRY_VERIFY(!session.running());
    session.start(kit);
    QTRY_COMPARE(session.conversations().size(), 2);
    session.selectConversation(a);
    QTRY_COMPARE(texts(session).count(literal), 1);
    QVERIFY(session.draft().isEmpty());
    QCOMPARE(session.messages().last().toMap()["key"], submission["key"]);
    QCOMPARE(commands(kit).count("/desktop-send "), 1);
    session.close();
    QTRY_VERIFY(!session.running());
    session.start(other);
    QTRY_COMPARE(session.conversations().size(), 2);
    session.selectConversation(a);
    QTRY_VERIFY(session.canSend());
    QCOMPARE(session.draft(), literal);
    QVERIFY(session.submissions().isEmpty());
    session.close();
    QTRY_VERIFY(!session.running());
}

void DesktopTests::sendVisibility()
{
    const auto kit = m_root.path() + "/visibility";
    Session session;
    session.setProgram(m_fake);
    Gui gui(&session);
    QVERIFY(gui.window && QTest::qWaitForWindowExposed(gui.window));
    session.start(kit);
    QTRY_COMPARE(session.conversations().size(), 2);
    QVERIFY(gui.click("conversation-0"));
    QTRY_COMPARE(session.messages().size(), 4);
    QVERIFY(setPhase(kit, "hold"));
    QVERIFY(gui.typeMessage("/literal first message"));
    bool gap = false;
    const auto watch = connect(&session, &Session::messagesChanged, &session, [&] {
        gap |= texts(session).count("/literal first message") != 1;
    });
    QVERIFY(gui.click("send"));
    QCOMPARE(texts(session).count("/literal first message"), 1);
    QTRY_COMPARE(gui.text("bubble-4"), "/literal first message");
    QTRY_VERIFY(gui.inBounds("bubble-4"));
    QCOMPARE(gui.text("composer"), "/literal first message");
    QTRY_COMPARE(gui.text("sendStatus-4"), "Submitting...");
    QVERIFY(!gui.item("send")->isEnabled());
    session.send(a, session.draft());
    QCOMPARE(session.submissions().size(), 1);
    QVERIFY(gui.capture("visibility-submitting"));
    session.setDraft("");
    QVERIFY(gui.typeMessage("/literal first message"));
    QVERIFY(gui.item("send")->isEnabled());
    QVERIFY(setPhase(kit, "release"));
    QTRY_COMPARE(gui.text("sendStatus-4"), "Queued on this device");
    QCOMPARE(session.draft(), "/literal first message");
    QCOMPARE(texts(session).count("/literal first message"), 1);
    QVERIFY(gui.capture("visibility-queued"));
    const auto action = session.submissions().first().toMap()["action"].toString();
    QCOMPARE(session.messages().last().toMap()["action"].toString(), action);
    QVERIFY(session.conversations().first().toMap()["preview"].toString().contains("Queued on this device"));
    for (const auto &phase : {"missing", "wrong-id", "bad-json", "truncated"}) {
        QVERIFY(setPhase(kit, phase));
        QSignalSpy batches(&session, &Session::operationFinished);
        session.refresh();
        QTRY_VERIFY(batches.contains(QList<QVariant>({QString("snapshot"), false})));
        QCOMPARE(gui.text("bubble-4"), "/literal first message");
        QCOMPARE(gui.text("sendStatus-4"), "Queued on this device");
    }
    QVERIFY(setPhase(kit, "commit"));
    session.refresh();
    QTRY_COMPARE(gui.text("sendStatus-4"), "Saved locally");
    QCOMPARE(session.conversations().first().toMap()["preview"].toString(), "/literal first message");
    QVERIFY(gui.inBounds("bubble-4") && gui.inBounds("sendStatus-4"));
    QVERIFY(gui.capture("visibility-saved"));
    QCOMPARE(session.messages().last().toMap()["action"].toString(), action);
    QVERIFY(Plain::fullId(session.messages().last().toMap()["entry"].toString()));
    QCOMPARE(session.submissions().first().toMap()["entry"], session.messages().last().toMap()["entry"]);
    const auto saved = session.messages();
    for (const auto &phase : {"partial-history", "stale", "rebound", "reordered"}) {
        QVERIFY(setPhase(kit, phase));
        QSignalSpy batches(&session, &Session::operationFinished);
        session.refresh();
        QTRY_VERIFY(batches.contains(QList<QVariant>({QString("snapshot"), false})));
        QCOMPARE(session.messages(), saved);
        QCOMPARE(gui.text("sendStatus-4"), "Saved locally");
    }
    QVERIFY(setPhase(kit, "late"));
    session.refresh();
    QTRY_COMPARE(texts(session).value(1), "late");
    QTRY_COMPARE(gui.text("bubble-5"), "/literal first message");
    QVERIFY(!gap);
    disconnect(watch);
    QVERIFY(gui.click("send"));
    QTRY_VERIFY(session.draft().isEmpty());
    QCOMPARE(texts(session).count("/literal first message"), 2);
    QVERIFY(session.submissions().last().toMap()["action"] != action);
    QVERIFY(setPhase(kit, "held"));
    session.refresh();
    QTRY_COMPARE(session.messages().last().toMap()["status"].toString(), "On hold. Saved for retry.");
    QTRY_COMPARE(gui.text("sendStatus-6"), "On hold. Saved for retry.");
    QTRY_VERIFY(gui.inBounds("bubble-6") && gui.inBounds("sendStatus-6"));
    QVERIFY(gui.capture("visibility-held"));
    QVERIFY(gui.typeMessage("new draft"));
    QVERIFY(gui.click("back"));
    QVERIFY(gui.click("conversation-1"));
    QTRY_COMPARE(session.activeId(), b);
    QTRY_COMPARE(session.messages().size(), 4);
    QVERIFY(setPhase(kit, "late-reject"));
    session.refresh();
    QTRY_COMPARE(session.submissions().last().toMap()["state"].toString(), "rejected");
    QVERIFY(session.chatError().isEmpty());
    QVERIFY(!texts(session).contains("/literal first message"));
    QVERIFY(gui.click("back"));
    QVERIFY(gui.click("conversation-0"));
    QTRY_COMPARE(gui.text("sendStatus-6"), "Not sent. Copy to edit.");
    gui.copyCaption("sendStatus-6");
    QTRY_COMPARE(QGuiApplication::clipboard()->text(), "/literal first message");
    QCOMPARE(gui.text("composer"), "new draft");
    QVERIFY(gui.capture("visibility-rejected"));
    QCOMPARE(commands(kit).count("/desktop-send "), 2);
    session.close();
    QTRY_VERIFY(!session.running());
    session.resume();
    QTRY_COMPARE(session.conversations().size(), 2);
    QVERIFY(gui.click("conversation-0"));
    QTRY_COMPARE(texts(session).count("/literal first message"), 2);
    QCOMPARE(session.messages().last().toMap()["state"].toString(), "rejected");
    QCOMPARE(session.draft(), "new draft");
    session.close();
    QTRY_VERIFY(!session.running());
}

void DesktopTests::recoveryPaths()
{
    const auto parent = m_root.path() + "/directories";
    const auto first = parent + "/one", second = parent + "/two";
    QVERIFY(QDir().mkpath(first));
    QVERIFY(QDir().mkpath(second));
    const auto spelling = QStringLiteral("nested/kit");
    const auto legacy = "drafts/" + QString::fromLatin1(spelling.toUtf8().toHex()) + "/" + a;
    QSettings settings;
    settings.setValue(legacy, "ambiguous");
    settings.sync();
    struct RestoreDirectory {
        QString path = QDir::currentPath();
        ~RestoreDirectory() { QDir::setCurrent(path); }
    } restore;
    Session session;
    session.setProgram(m_fake);
    QVERIFY(QDir::setCurrent(first));
    session.start(spelling);
    QTRY_COMPARE(session.conversations().size(), 2);
    session.selectConversation(a);
    QTRY_COMPARE(session.messages().size(), 4);
    QVERIFY(session.draft().isEmpty());
    session.send(a, "reject");
    QTRY_COMPARE(session.submissions().value(0).toMap()["state"].toString(), "rejected");
    session.setDraft("first draft");
    session.close();
    QTRY_VERIFY(!session.running());
    QVERIFY(QDir::setCurrent(second));
    session.start(spelling);
    QTRY_COMPARE(session.conversations().size(), 2);
    session.selectConversation(a);
    QTRY_COMPARE(session.messages().size(), 4);
    QVERIFY(session.draft().isEmpty() && session.submissions().isEmpty());
    QCOMPARE(session.lastKit(), QFileInfo(second).canonicalFilePath() + "/" + spelling);
    session.setDraft("second draft");
    session.close();
    QTRY_VERIFY(!session.running());
    QVERIFY(QDir::setCurrent(first));
    session.resume();
    QTRY_COMPARE(session.conversations().size(), 2);
    session.selectConversation(a);
    QTRY_VERIFY(session.canSend());
    QCOMPARE(session.draft(), "second draft");
    session.close();
    QTRY_VERIFY(!session.running());
    QVERIFY(QDir().mkpath(first + "/" + spelling));
    QString alias = first;
#ifdef Q_OS_UNIX
    alias = parent + "/alias";
    QVERIFY(QFile::link(first, alias));
#endif
    session.start(alias + "/" + spelling);
    QTRY_COMPARE(session.conversations().size(), 2);
    session.selectConversation(a);
    QTRY_VERIFY(session.canSend());
    QCOMPARE(session.draft(), "first draft");
    QCOMPARE(session.submissions().size(), 1);
    QCOMPARE(settings.value(legacy).toString(), "ambiguous");
    session.close();
    QTRY_VERIFY(!session.running());
    QString error;
    const auto args = Plain::arguments(alias + "/new/kit", {}, &error);
    QCOMPARE(args.value(args.indexOf("--data") + 1), QFileInfo(first).canonicalFilePath() + "/new/kit");
    for (const auto &bad : QStringList{"", "bad\n/..", "bad\r/..", QString("bad") + QChar(0)})
        QVERIFY(Plain::arguments(bad, {}, &error).isEmpty());
}

// A separate Qt process is necessary: QSettings shares its cache in-process.
static int handoffWriter(const QStringList &args)
{
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, args.at(2));
    QCoreApplication::setOrganizationName("AirgraphTests");
    QCoreApplication::setApplicationName("Desktop");
    Session first;
    first.setProgram(args.at(3));
    first.start(args.at(4));
    if (!QTest::qWaitFor([&] { return first.conversations().size() == 2; }))
        return 1;
    first.selectConversation(a);
    if (!QTest::qWaitFor([&] { return first.canSend(); }))
        return 2;
    first.send(a, "reject");
    if (!QTest::qWaitFor([&] { return first.submissions().value(0).toMap()["state"] == "rejected"; }))
        return 3;
    first.setDraft("from process A");
    first.close();
    return QTest::qWaitFor([&] { return !first.running(); }) ? 0 : 4;
}

void DesktopTests::recoveryClosingReceipt()
{
    const auto kit = m_root.path() + "/closing-receipt";
    Session session;
    session.setProgram(m_fake);
    session.start(kit);
    QTRY_COMPARE(session.conversations().size(), 2);
    session.selectConversation(a);
    QTRY_COMPARE(session.messages().size(), 4);
    QVERIFY(setPhase(kit, "hold"));
    session.send(a, "in flight");
    QTRY_COMPARE(commands(kit).count("/desktop-send "), 1);
    const auto key = "submissions/" + QString::fromLatin1(session.lastKit().toUtf8().toHex());
    const auto marker = QSettings().value(key).toList();
    QCOMPARE(marker.size(), 1);
    QVERIFY(marker.first().toMap()["dispatched"].toBool());
    session.close();
    QVERIFY(setPhase(kit, "release"));
    QTRY_VERIFY(!session.running());
    QCOMPARE(session.submissions().first().toMap()["state"].toString(), "queued");
    QCOMPARE(QSettings().value(key).toList(), marker);
    session.resume();
    QTRY_COMPARE(session.conversations().size(), 2);
    session.selectConversation(a);
    QTRY_COMPARE(session.submissions().first().toMap()["state"].toString(), "queued");
    QTRY_COMPARE(texts(session).count("in flight"), 1);
    QCOMPARE(session.submissions().first().toMap()["action"], marker.first().toMap()["action"]);
    QVERIFY(session.draft().isEmpty());
    QCOMPARE(commands(kit).count("/desktop-send "), 1);
}

void DesktopTests::recoveryGrantFailure()
{
    // A bad settings file must prevent opening even after the helper grants
    // the kit. Neither refresh nor a submission can race the failed read.
    const auto path = m_root.path() + "/broken-settings";
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, path);
    const auto filename = QSettings().fileName();
    Session session;
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, m_root.path() + "/settings");
    QVERIFY(filename.startsWith(path + "/"));
    QVERIFY(QDir().mkpath(QFileInfo(filename).absolutePath()));
    QFile file(filename);
    const QByteArray corrupt("[incomplete section\nkey=value\n");
    QVERIFY(file.open(QIODevice::WriteOnly));
    QCOMPARE(file.write(corrupt), qint64(corrupt.size()));
    file.close();
    const auto kit = m_root.path() + "/failed-grant";
    QSignalSpy opened(&session, &Session::opened);
    QSignalSpy stopped(&session, &Session::stopped);
    session.setProgram(m_fake);
    session.start(kit);
    QTRY_COMPARE(stopped.size(), 1);
    QVERIFY(opened.isEmpty() && !session.ready());
    QVERIFY(session.diagnostic().contains("recovery settings"));
    session.sendToId(a, "not accepted");
    QVERIFY(session.submissions().isEmpty());
    QVERIFY(!commands(kit).contains("/list") && !commands(kit).contains("/desktop-send "));
    QVERIFY(file.open(QIODevice::ReadOnly));
    QCOMPARE(file.readAll(), corrupt);
}

void DesktopTests::recoveryHandoff()
{
    const auto kit = m_root.path() + "/handoff";
    QSettings().sync();
    Session next;
    next.setProgram(m_fake);
    QFile gate(kit + ".gate");
    QVERIFY(gate.open(QIODevice::WriteOnly));
    gate.close();
    next.start(kit);
    QTRY_VERIFY(QFile::exists(kit + ".waiting"));
    QVERIFY(!next.ready() && next.submissions().isEmpty());
    QProcess writer;
    writer.start(QCoreApplication::applicationFilePath(),
                 {"--handoff-writer", m_root.path() + "/settings", m_fake, kit});
    QVERIFY(writer.waitForFinished(20000));
    QCOMPARE(writer.exitStatus(), QProcess::NormalExit);
    QCOMPARE(writer.exitCode(), 0);
    QVERIFY(QFile::remove(kit + ".waiting"));
    QTRY_COMPARE(next.conversations().size(), 2);
    next.selectConversation(a);
    QTRY_VERIFY(next.canSend());
    QCOMPARE(next.submissions().size(), 1);
    const auto previous = next.submissions().first().toMap();
    QCOMPARE(previous["state"].toString(), "rejected");
    QCOMPARE(next.draft(), "from process A");
    next.send(a, "from process B");
    QTRY_COMPARE(next.submissions().value(1).toMap()["state"].toString(), "queued");
    const auto current = next.submissions().last().toMap();
    QVERIFY(previous["action"] != current["action"]);
    next.close();
    QTRY_VERIFY(!next.running());
    Session reopened;
    reopened.setProgram(m_fake);
    reopened.resume();
    QTRY_COMPARE(reopened.conversations().size(), 2);
    reopened.selectConversation(a);
    QTRY_COMPARE(reopened.messages().size(), 6);
    QCOMPARE(reopened.submissions(), (QVariantList{previous, current}));
    QCOMPARE(texts(reopened).count("reject"), 1);
    QCOMPARE(texts(reopened).count("from process B"), 1);
    QCOMPARE(commands(kit).count("/desktop-send "), 2);
}

void DesktopTests::hiddenOwnership_data()
{
    QTest::addColumn<QByteArray>("claim");
    QTest::addColumn<bool>("intervening");
    QTest::newRow("incoming") << QByteArray("steal-in") << false;
    QTest::newRow("incoming-after-zero") << QByteArray("steal-in") << true;
    QTest::newRow("uncorrelated-out") << QByteArray("steal-out") << true;
    QTest::newRow("distinct-total") << QByteArray("undercount") << true;
}

void DesktopTests::hiddenOwnership()
{
    QFETCH(QByteArray, claim);
    QFETCH(bool, intervening);
    const auto kit = m_root.path() + "/" + QTest::currentDataTag();
    Session session;
    session.setProgram(m_fake);
    session.start(kit);
    QTRY_COMPARE(session.conversations().size(), 2);
    session.selectConversation(a);
    QTRY_COMPARE(session.messages().size(), 4);
    const auto incoming = session.messages().at(1);
    QVERIFY(setPhase(kit, "unanswered"));
    QSignalSpy batches(&session, &Session::operationFinished);
    session.send(a, "unresolved");
    QTRY_COMPARE(session.submissions().value(0).toMap()["state"].toString(), "unknown");
    QTRY_VERIFY(batches.contains(QList<QVariant>({QString("snapshot"), true})));
    const auto before = session.submissions();
    const auto preview = session.conversations().first().toMap()["preview"];
    batches.clear();
    if (intervening) {
        session.historyCount(0);
        QTRY_VERIFY(batches.contains(QList<QVariant>({QString("snapshot"), true})));
        batches.clear();
    }
    QVERIFY(setPhase(kit, claim));
    session.historyCount(0);
    QTRY_VERIFY(batches.contains(QList<QVariant>({QString("snapshot"), false}))
                || session.submissions() != before);
    QCOMPARE(session.submissions(), before);
    QCOMPARE(session.draft(), "unresolved");
    QCOMPARE(texts(session), QStringList{"unresolved"});
    QCOMPARE(session.conversations().first().toMap()["preview"], preview);
    QVERIFY(setPhase(kit, "commit"));
    session.refresh();
    QTRY_COMPARE(session.submissions().first().toMap()["state"].toString(), "saved");
    QVERIFY(session.messages().isEmpty() && session.draft().isEmpty());
    session.historyCount(20);
    QTRY_COMPARE(session.messages().size(), 5);
    QCOMPARE(session.messages().at(1), incoming);
    QCOMPARE(session.messages().last().toMap()["entry"], session.submissions().first().toMap()["entry"]);
    QCOMPARE(commands(kit).count("/desktop-send "), 1);
}

void DesktopTests::rejectedRevision()
{
    const auto kit = m_root.path() + "/rejected-revision";
    Session session;
    session.setProgram(m_fake);
    Gui gui(&session);
    QVERIFY(gui.window && QTest::qWaitForWindowExposed(gui.window));
    session.start(kit);
    QTRY_COMPARE(session.conversations().size(), 2);
    QVERIFY(gui.click("conversation-0"));
    QTRY_COMPARE(session.messages().size(), 4);
    QVERIFY(gui.typeMessage("reject"));
    QVERIFY(gui.click("send"));
    QTRY_COMPARE(gui.text("sendStatus-4"), "Not sent. Copy to edit.");
    QCOMPARE(gui.text("composer"), "reject");
    session.send(a, "reject");
    session.showHelp();
    QTRY_VERIFY(session.diagnostic().contains("/send"));
    QCOMPARE(commands(kit).count("/desktop-send "), 1);
    QVERIFY(!gui.item("send")->isEnabled());
    QCOMPARE(session.submissions().size(), 1);
    const auto original = session.submissions().first().toMap();
    session.close();
    QTRY_VERIFY(!session.running());
    session.resume();
    QTRY_COMPARE(session.conversations().size(), 2);
    QVERIFY(gui.click("conversation-0"));
    QTRY_COMPARE(gui.text("sendStatus-4"), "Not sent. Copy to edit.");
    QVERIFY(!gui.item("send")->isEnabled());
    gui.copyCaption("sendStatus-4");
    QTRY_COMPARE(QGuiApplication::clipboard()->text(), "reject");
    QTRY_VERIFY(gui.item("send")->isEnabled());
    QVERIFY(gui.click("send"));
    QTRY_COMPARE(gui.text("sendStatus-5"), "Not sent. Copy to edit.");
    session.setDraft("");
    QVERIFY(gui.typeMessage("reject"));
    QVERIFY(gui.click("send"));
    QTRY_COMPARE(gui.text("sendStatus-6"), "Not sent. Copy to edit.");
    QCOMPARE(commands(kit).count("/desktop-send "), 3);
    QVERIFY(original["revision"] != session.submissions().last().toMap()["revision"]);
    QCOMPARE(session.submissions().first().toMap(), original);
}

void DesktopTests::historyEvidence()
{
    const auto kit = m_root.path() + "/history-evidence";
    QVERIFY(QDir().mkpath(kit + "/history"));
    const auto action = a.left(32);
    const QString key = "1152921504606846977";
    const QVariantMap sent{{"id", a}, {"direction", "out"}, {"text", "/literal"}, {"entry", b},
                           {"action", action}, {"key", key}, {"state", "saved"}};
    const QVariantMap received{{"entry", c}, {"direction", "in"}, {"text", "reply"}};
    const auto log = kit + "/history/" + a + ".jsonl";
    const auto pending = kit + "/history/pending.json";
    const auto write = [](const QString &path, const QByteArray &bytes) {
        QFile file(path);
        return file.open(QIODevice::WriteOnly) && file.write(bytes) == bytes.size() && file.flush();
    };
    const auto valid = [&] { return committedHistory(kit, a, {sent, received}, {sent}); };
    const auto out = QString("{\"entry_id\":\"%1\",\"dir\":\"out\",\"text\":\"/literal\","
                             "\"publication\":{\"action\":\"%2\",\"key\":%3}}\n").arg(b, action, key).toUtf8();
    const auto in = QString("{\"entry_id\":\"%1\",\"dir\":\"in\",\"text\":\"reply\"}\n").arg(c).toUtf8();
    QVERIFY(write(pending, "{\"items\":{}}"));
    QVERIFY(write(log, out + in));
    QVERIFY(valid());
    for (const auto &bad : {in + out, out + out, out + in + in, out + in.trimmed(),
                            out + QByteArray(in).replace("reply", "other"),
                            out + QByteArray(in).replace("\"in\"", "\"out\""),
                            QByteArray(out).replace(key.toUtf8(), "1152921504606846976") + in}) {
        QVERIFY(write(log, bad));
        QVERIFY(!valid());
    }
    QVERIFY(write(log, out + in));
    QVERIFY(write(pending, "{\"items\":{\"1\":{}}}"));
    QVERIFY(!valid());
    QVERIFY(write(pending, "{\"items\":{},\"rejected\":{\"action\":{}}}"));
    QVERIFY(!valid());
}

void DesktopTests::publicationOwnership()
{
    const auto kit = m_root.path() + "/publication-ownership";
    Session session;
    session.setProgram(m_fake);
    session.start(kit);
    QTRY_COMPARE(session.conversations().size(), 2);
    session.selectConversation(a);
    QTRY_COMPARE(session.messages().size(), 4);
    QVERIFY(setPhase(kit, "commit"));
    session.send(a, "same");
    QTRY_COMPARE(session.submissions().first().toMap()["state"].toString(), "saved");
    const auto first = session.submissions().first();
    session.selectConversation(b);
    QTRY_COMPARE(session.messages().size(), 4);
    QVERIFY(setPhase(kit, "alias-key"));
    QSignalSpy batches(&session, &Session::operationFinished);
    session.send(b, "same");
    QTRY_VERIFY(batches.contains(QList<QVariant>({QString("send"), false})));
    QTRY_VERIFY(batches.contains(QList<QVariant>({QString("snapshot"), false})));
    QCOMPARE(session.submissions().last().toMap()["state"].toString(), "unknown");
    QCOMPARE(session.draft(), "same");
    QCOMPARE(texts(session).count("same"), 1);
    QVERIFY(setPhase(kit, "release"));
    session.refresh();
    QTRY_COMPARE(session.submissions().last().toMap()["state"].toString(), "queued");
    QVERIFY(session.draft().isEmpty());
    QVERIFY(session.submissions().last().toMap()["key"] != first.toMap()["key"]);
    batches.clear();
    QVERIFY(setPhase(kit, "alias-entry"));
    session.refresh();
    QTRY_VERIFY(batches.contains(QList<QVariant>({QString("snapshot"), false})));
    QCOMPARE(session.submissions().last().toMap()["state"].toString(), "queued");
    QVERIFY(setPhase(kit, "commit"));
    session.refresh();
    QTRY_COMPARE(session.submissions().last().toMap()["state"].toString(), "saved");
    QVERIFY(session.submissions().last().toMap()["entry"] != first.toMap()["entry"]);
    QCOMPARE(session.submissions().first(), first);
    QCOMPARE(texts(session).count("same"), 1);
    QCOMPARE(commands(kit).count("/desktop-send "), 2);
    session.close();
    QTRY_VERIFY(!session.running());
}

void DesktopTests::sendRecovery()
{
    const auto kit = m_root.path() + "/recovery";
    Session session;
    session.setProgram(m_fake);
    Gui gui(&session);
    QVERIFY(gui.window && QTest::qWaitForWindowExposed(gui.window));
    gui.window->resize(312, 600);
    session.start(kit);
    QTRY_COMPARE(session.conversations().size(), 2);
    QVERIFY(gui.click("conversation-0"));
    QTRY_COMPARE(session.messages().size(), 4);
    session.send(a, "crash");
    QTRY_VERIFY(!session.running());
    session.resume();
    QTRY_VERIFY(session.ready());
    QTRY_COMPARE(session.conversations().size(), 2);
    QVERIFY(gui.click("conversation-0"));
    QTRY_COMPARE(session.activeId(), a);
    QTRY_COMPARE(texts(session).count("crash"), 1);
    QCOMPARE(session.draft(), "crash");
    QTRY_COMPARE(gui.text("sendStatus-4"), "Status unknown. Check before resending.");
    QTRY_VERIFY(gui.inBounds("sendStatus-4") && gui.inBounds("bubble-4"));
    QVERIFY(gui.capture("visibility-unknown"));
    QVERIFY(!gui.item("send")->isEnabled());
    QVERIFY(setPhase(kit, "lost"));
    session.send(a, "staged");
    QTRY_VERIFY(!session.running());
    QVERIFY(setPhase(kit, "release"));
    session.resume();
    QTRY_COMPARE(session.conversations().size(), 2);
    QVERIFY(gui.click("conversation-0"));
    QTRY_COMPARE(gui.text("sendStatus-5"), "Queued on this device");
    QTRY_VERIFY(session.draft().isEmpty());
    QCOMPARE(texts(session).count("staged"), 1);
    QCOMPARE(commands(kit).count("/desktop-send "), 2);
    session.historyCount(0);
    QTRY_COMPARE(session.messages().size(), 2);
    QVERIFY(setPhase(kit, "commit"));
    session.refresh();
    QTRY_COMPARE(session.submissions().last().toMap()["state"].toString(), "saved");
    QCOMPARE(texts(session), QStringList{"crash"});
    session.historyCount(20);
    QTRY_COMPARE(texts(session).count("staged"), 1);
    QVERIFY(setPhase(kit, "silent"));
    session.send(a, "lost fence result");
    QTRY_COMPARE(session.submissions().last().toMap()["state"].toString(), "queued");
    QCOMPARE(texts(session).count("lost fence result"), 1);
    session.showHelp();
    session.send(a, "never written");
    session.close();
    QTRY_VERIFY(!session.running());
    QCOMPARE(session.submissions().last().toMap()["state"].toString(), "unsent");
    QCOMPARE(session.draft(), "never written");
    QCOMPARE(commands(kit).count("/desktop-send "), 3);
    QVERIFY(!commands(kit).contains("never written"));
}

void DesktopTests::waitingInvitations()
{
    const auto kit = m_root.path() + "/waiting-only";
    Session session;
    session.setProgram(m_fake);
    Gui gui(&session);
    QVERIFY(gui.window && QTest::qWaitForWindowExposed(gui.window));
    session.start(kit);
    QTRY_COMPARE(gui.page(), "chats");
    session.invite(card, {}, "Mia");
    QTRY_COMPARE(gui.page(), "invitation");
    QTRY_COMPARE(session.knocks().size(), 1);
    QVERIFY(gui.click("toChats"));
    QTRY_COMPARE(gui.text("pendingInvitations"), "Checking contact key");
    QVERIFY(!findTextItem(gui.window->contentItem(), "No chats yet."));
    QVERIFY(gui.click("pendingInvitations"));
    QCOMPARE(gui.window->property("selectedKey").toString(), c);
    QVERIFY(setPhase(kit, "promote"));
    session.refresh();
    QTRY_COMPARE(session.knocks().first().toMap()["title"].toString(), "Waiting for Mia");
    QVERIFY(gui.click("toChats"));
    QTRY_VERIFY(findTextItem(gui.window->contentItem(), "Waiting for Mia"));
    QVERIFY(!findTextItem(gui.window->contentItem(), "No chats yet."));
    QVERIFY(gui.capture("visibility-waiting"));
    QVERIFY(gui.click("pendingInvitations"));
    QCOMPARE(gui.page(), "invitation");
    QCOMPARE(gui.window->property("selectedKey").toString(), c);
    QVERIFY(gui.click("back"));
    QCOMPARE(gui.page(), "chats");
    session.close();
    QTRY_VERIFY(!session.running());
    session.resume();
    QTRY_COMPARE(gui.text("pendingInvitations"), "Waiting for Mia");
    const auto before = session.knocks();
    QFile drop(kit + ".drop-link");
    QVERIFY(drop.open(QIODevice::WriteOnly));
    QCOMPARE(drop.write("1"), qint64(1));
    drop.close();
    session.refresh();
    QTRY_VERIFY(session.diagnostic().contains("response to knocks"));
    QCOMPARE(session.knocks(), before);
    QCOMPARE(gui.text("pendingInvitations"), "Waiting for Mia");
    QVERIFY(drop.remove());
    QVERIFY(setPhase(kit, "partial"));
    session.refresh();
    QTRY_COMPARE(gui.text("pendingInvitations"), "Reply received");
    QVERIFY(session.conversations().isEmpty());
    QVERIFY(!findTextItem(gui.window->contentItem(), "No chats yet."));
    QVERIFY(setPhase(kit, "promote"));
    session.invite(card, {});
    QTRY_COMPARE(session.knocks().size(), 2);
    QVERIFY(gui.click("toChats"));
    QTRY_COMPARE(gui.text("pendingInvitations"), "View invitations");
    QVERIFY(gui.click("pendingInvitations"));
    QCOMPARE(gui.page(), "invitations");
    QVERIFY(gui.click("invitation-1"));
    QCOMPARE(gui.window->property("selectedKey").toString(), d);
    QCOMPARE(gui.item("invitationPage")->property("heading").toString(), "Waiting for acceptance");
    QVERIFY(gui.click("toChats"));
    QVERIFY(setPhase(kit, "second"));
    session.refresh();
    QTRY_COMPARE(session.conversations().size(), 1);
    QTRY_COMPARE(gui.text("pendingInvitations"), "Waiting for Mia");
    QCOMPARE(session.conversations().first().toMap()["id"].toString(), b);
    QVERIFY(setPhase(kit, "both"));
    session.refresh();
    QTRY_COMPARE(session.conversations().size(), 2);
    QTRY_VERIFY(!gui.item("pendingInvitations")->isVisible());
    QTRY_COMPARE(session.conversations().last().toMap()["label"].toString(), "Mia");
    QCOMPARE(commands(kit).count("/name "), 1);
    QVERIFY(!commands(kit).contains("/accept "));
    session.close();
    QTRY_VERIFY(!session.running());
}

void DesktopTests::composeAcrossRefresh()
{
    Session session;
    session.setProgram(m_fake);
    Gui gui(&session);
    QVERIFY(gui.window && QTest::qWaitForWindowExposed(gui.window));
    session.start(m_root.path() + "/compose");
    QTRY_COMPARE(session.conversations().size(), 2);
    QTRY_VERIFY(gui.inBounds("conversation-0") && gui.inBounds("conversation-1"));
    QVERIFY(gui.capture("chats"));
    QVERIFY(gui.click("conversation-0"));
    QTRY_VERIFY(session.canSend());
    QTRY_COMPARE(session.messages().size(), 4);
    QVERIFY(gui.typeMessage("/literal first message"));
    QVERIFY(gui.item("send")->isEnabled());
    QSignalSpy batches(&session, &Session::operationFinished);
    session.refresh();
    QTRY_VERIFY(!batches.isEmpty());
    QCOMPARE(gui.item("composer")->property("text").toString(), "/literal first message");
    QCOMPARE(session.draft(), "/literal first message");
    QVERIFY(gui.inBounds("composer") && gui.inBounds("send") && gui.inBounds("pulse"));
    QVERIFY(gui.capture("talk"));
    QVERIFY(gui.click("send"));
    QTRY_VERIFY(session.draft().isEmpty());
    QTRY_COMPARE(gui.text("bubble-4"), "/literal first message");
    QCOMPARE(texts(session).count("/literal first message"), 1);
    QCOMPARE(session.submissions().size(), 1);
    QCOMPARE(session.submissions().first().toMap().value("text").toString(), "/literal first message");
    session.close();
    QTRY_VERIFY(!session.running());
    gui.window->close();
}

void DesktopTests::independentDrafts()
{
    Session session;
    session.setProgram(m_fake);
    Gui gui(&session);
    QVERIFY(gui.window && QTest::qWaitForWindowExposed(gui.window));
    const auto kit = m_root.path() + "/drafts";
    session.start(kit);
    QTRY_COMPARE(session.conversations().size(), 2);
    session.selectConversation(b);
    QTRY_COMPARE(session.activeId(), b);
    session.setDraft("unfinished");
    session.selectConversation(a);
    QTRY_COMPARE(session.activeId(), a);
    QVERIFY(gui.click("more"));
    QVERIFY(gui.click("tools"));
    QVERIFY(gui.setText("otherId", b));
    QVERIFY(gui.setText("otherText", "separate message"));
    QVERIFY(gui.click("sendToId"));
    QTRY_COMPARE(session.submissions().size(), 1);
    QCOMPARE(session.activeId(), a);
    session.selectConversation(b);
    QTRY_COMPARE(session.activeId(), b);
    QCOMPARE(session.draft(), "unfinished");
    QVERIFY(gui.setText("otherText", "unfinished"));
    QVERIFY(gui.click("sendToId"));
    QTRY_COMPARE(session.submissions().size(), 2);
    QVERIFY(gui.setText("otherText", "crash"));
    QVERIFY(gui.click("sendToId"));
    QTRY_VERIFY(!session.running());
    session.start(kit);
    QTRY_VERIFY(session.ready());
    session.selectConversation(b);
    QTRY_COMPARE(session.activeId(), b);
    QCOMPARE(gui.item("composer")->property("text").toString(), "unfinished");
    QCOMPARE(session.submissions().size(), 3);
    QCOMPARE(session.submissions().last().toMap().value("text").toString(), "crash");
    session.close();
    QTRY_VERIFY(!session.running());
    gui.window->close();
}

void DesktopTests::reopenKit()
{
    Session first, second;
    first.setProgram(m_fake);
    second.setProgram(m_fake);
    Gui gui(&first);
    QVERIFY(gui.window && QTest::qWaitForWindowExposed(gui.window));
    const auto kit = m_root.path() + "/first";
    QVERIFY(gui.click("more"));
    QVERIFY(gui.click("existingKit"));
    QVERIFY(gui.setText("kitPath", kit));
    QVERIFY(gui.click("advanced"));
    QVERIFY(gui.setText("seeds", "127.0.0.1:31234"));
    QVERIFY(gui.setText("bindIp", "127.0.0.1"));
    QVERIFY(gui.click("openKit"));
    QTRY_VERIFY_WITH_TIMEOUT(!first.card().isEmpty(), 30000);
    const auto identity = first.card();
    second.start(m_root.path() + "/second", loopbackOptions(31234));
    QTRY_VERIFY_WITH_TIMEOUT(!second.card().isEmpty(), 30000);
    QVERIFY(gui.click("more"));
    QVERIFY(gui.click("tools"));
    QVERIFY(gui.click("closeKit"));
    QTRY_VERIFY_WITH_TIMEOUT(!first.running(), 30000);
    QCOMPARE(gui.item("kitPath")->property("text").toString(), kit);
    QVERIFY(gui.click("openKit"));
    QTRY_VERIFY_WITH_TIMEOUT(!first.running() || !first.card().isEmpty(), 30000);
    QVERIFY2(first.ready(), qPrintable(first.diagnostic()));
    QCOMPARE(first.card(), identity);
    first.close();
    second.close();
    QTRY_VERIFY_WITH_TIMEOUT(!first.running() && !second.running(), 30000);
    gui.window->close();
}

void DesktopTests::realLoopbackGui()
{
    const QString evidence = qEnvironmentVariable("AIRGRAPH_EVIDENCE", m_root.path() + "/evidence");
    QVERIFY(QDir().mkpath(evidence));
    QUdpSocket reserve;
    QVERIFY(reserve.bind(QHostAddress(QHostAddress::LocalHost), quint16(0)));
    const auto port = reserve.localPort();
    reserve.close();
    Session hub, alice, bob;
    hub.setProgram(CHAT_PROGRAM);
    alice.setProgram(CHAT_PROGRAM);
    bob.setProgram(CHAT_PROGRAM);
    hub.start(m_root.path() + "/hub", loopbackOptions(port, true));
    QTRY_VERIFY_WITH_TIMEOUT(hub.ready(), deliveryWait);
    qInfo("loopback: hub ready");
    Gui gui(&alice);
    QVERIFY(gui.window);
    QVERIFY(QTest::qWaitForWindowExposed(gui.window));
    QVERIFY(gui.click("more"));
    QVERIFY(gui.click("existingKit"));
    QVERIFY(gui.setText("kitPath", m_root.path() + "/alice"));
    QVERIFY(gui.click("advanced"));
    QVERIFY(gui.setText("seeds", "127.0.0.1:" + QString::number(port)));
    QVERIFY(gui.setText("bindIp", "127.0.0.1"));
    QVERIFY(gui.click("openKit"));
    bob.start(m_root.path() + "/bob", loopbackOptions(port));
    QTRY_VERIFY_WITH_TIMEOUT(alice.ready(), deliveryWait);
    QTRY_VERIFY_WITH_TIMEOUT(bob.ready(), deliveryWait);
    QTRY_COMPARE_WITH_TIMEOUT(alice.network(), "connected", deliveryWait);
    QTRY_COMPARE_WITH_TIMEOUT(bob.network(), "connected", deliveryWait);
    qInfo("loopback: both participants connected");
    QTRY_VERIFY_WITH_TIMEOUT(!bob.card().isEmpty() && !alice.card().isEmpty(), 30000);
    QCOMPARE(bob.card().size(), 148);
    const auto identity = alice.card();
    const auto bytes = Plain::cardBytes(bob.card());
    QCOMPARE(bytes.size(), 103);
    Gui recipient(&bob);
    QVERIFY(recipient.window && QTest::qWaitForWindowExposed(recipient.window));
    QVERIFY(recipient.click("myCard"));
    QTRY_COMPARE(recipient.renderedQr(), CardQr::encode(bob.card(), 6));
    QCOMPARE(payload(readQr(recipient.renderedQr())), bytes);
    const auto realQr = QUrl::fromLocalFile(evidence + "/real-card.png");
    QVERIFY(recipient.cards.saveImage(realQr));
    QCOMPARE(payload(readQr(QImage(realQr.toLocalFile()))), bytes);
    QVERIFY(gui.click("addContact"));
    QVERIFY(gui.cards.openImage(realQr));
    QCOMPARE(gui.cards.review(), bob.card());
    gui.cards.clearReview();
    QVERIFY(recipient.click("copyQr"));
    const auto clipboard = QGuiApplication::clipboard()->image();
    QCOMPARE(clipboard.convertToFormat(QImage::Format_RGB32), CardQr::encode(bob.card()));
    QCOMPARE(payload(readQr(clipboard)), bytes);
    QVERIFY(recipient.click("back"));
    QVERIFY(gui.click("pasteQr"));
    QCOMPARE(gui.cards.review(), bob.card());
    QTRY_VERIFY(gui.inBounds("sendInvitation"));
    QVERIFY(gui.setText("invitationName", "Bob"));
    QVERIFY(gui.setText("intro", "Loopback GUI invitation"));
    QVERIFY(gui.capture("real-review"));
    QVERIFY(alice.knocks().isEmpty() && bob.knocks().isEmpty());
    QVERIFY(!alice.acting());
    qInfo("loopback: rendered QR, saved file and clipboard match 103 bytes; review before submit");
    QVERIFY(gui.click("sendInvitation"));
    QTRY_COMPARE_WITH_TIMEOUT(gui.page(), "invitation", 30000);
    const auto request = gui.window->property("selectedKey").toString();
    QVERIFY(Plain::fullId(request));
    QTRY_COMPARE_WITH_TIMEOUT(alice.knocks().size(), 1, 30000);
    QCOMPARE(alice.knocks().first().toMap()["request"].toString(), request);
    QCOMPARE(alice.knocks().first().toMap()["nickname"].toString(), "Bob");
    qInfo("loopback: explicit GUI invitation saved under a full request ID");
    QTRY_VERIFY_WITH_TIMEOUT(!bob.knocks().isEmpty(), deliveryWait);
    const auto knock = bob.knocks()[0].toMap();
    QCOMPARE(knock.value("direction").toString(), "Inbound");
    QCOMPARE(knock.value("intro").toString(), "Loopback GUI invitation");
    QCOMPARE(knock.value("state").toString(), "unverified");
    QCOMPARE(knock.value("fingerprint").toString().size(), 64);
    QCOMPARE(knock.value("fingerprint").toString().left(8), alice.fingerprint());
    QTRY_COMPARE_WITH_TIMEOUT(alice.knocks().value(0).toMap()["state"].toString(), "outbound", 30000);
    QCOMPARE(alice.knocks().first().toMap()["request"].toString(), request);
    QCOMPARE(alice.knocks().first().toMap()["thread"], knock["thread"]);
    QVERIFY(gui.click("toChats"));
    QTRY_COMPARE(gui.text("pendingInvitations"), "Waiting for Bob");
    QVERIFY(gui.click("pendingInvitations"));
    QCOMPARE(gui.window->property("selectedKey").toString(), request);
    QVERIFY(recipient.click("more"));
    QVERIFY(recipient.click("invitations"));
    QVERIFY(recipient.click("invitation-0"));
    QTRY_VERIFY(recipient.inBounds("acceptInvitation"));
    QVERIFY(recipient.capture("real-inbound"));
    QVERIFY(alice.conversations().isEmpty() && bob.conversations().isEmpty());
    qInfo("loopback: unverified inbound intro and author fingerprint matched; no chat before acceptance");
    QVERIFY(recipient.click("acceptInvitation"));
    QTRY_COMPARE_WITH_TIMEOUT(recipient.page(), "accepted", 30000);
    QTRY_VERIFY_WITH_TIMEOUT(!bob.activeId().isEmpty(), 30000);
    QVERIFY(recipient.setText("acceptedName", "Alice"));
    QVERIFY(recipient.click("applyName"));
    QTRY_COMPARE_WITH_TIMEOUT(bob.activeLabel(), "Alice", 30000);
    QVERIFY(recipient.click("toChats"));
    QVERIFY(recipient.click("conversation-0"));
    QTRY_COMPARE(recipient.page(), "talk");
    qInfo("loopback: recipient explicitly accepted and named the conversation");
    QTRY_VERIFY_WITH_TIMEOUT(!alice.conversations().isEmpty(), deliveryWait);
    const auto conversation = alice.conversations()[0].toMap().value("id").toString();
    QVERIFY(Plain::fullId(conversation));
    QCOMPARE(bob.activeId(), conversation);
    QTRY_COMPARE_WITH_TIMEOUT(alice.conversations().value(0).toMap()["display"].toString(), "Bob", 30000);
    QTRY_VERIFY_WITH_TIMEOUT(gui.inBounds("openReady"), 30000);
    QCOMPARE(alice.knocks().first().toMap()["conversation"].toString(), conversation);
    QVERIFY(gui.click("openReady"));
    QTRY_COMPARE(alice.activeId(), conversation);
    QTRY_COMPARE_WITH_TIMEOUT(status(alice), "ready-for-first-send", deliveryWait);
    QTRY_VERIFY(alice.canSend());
    QVERIFY(gui.click("pulse"));
    QTRY_VERIFY(gui.inBounds("activityPanel") && !alice.activity().isEmpty());
    QVERIFY(!alice.activityFailed());
    const auto beforeTransfer = alice.activity();
    const QPointer<QQuickItem> liveDock = gui.item("activityPanel");
    QSignalSpy visibilityChanges(liveDock, &QQuickItem::visibleChanged);
    QSignalSpy parentChanges(liveDock, &QQuickItem::parentChanged);
    QVERIFY(visibilityChanges.isValid() && parentChanges.isValid());
    QVERIFY(gui.typeMessage("/literal first message"));
    QCOMPARE(alice.draft(), "/literal first message");
    QVERIFY(gui.click("send"));
    QVERIFY(liveDock && gui.item("activityPanel") == liveDock.data() && gui.inBounds("activityPanel"));
    qInfo("loopback: GUI first message clicked");
    QCOMPARE(texts(alice).count("/literal first message"), 1);
    QTRY_COMPARE(gui.text("bubble-0"), "/literal first message");
    QTRY_VERIFY(gui.inBounds("bubble-0") && gui.inBounds("sendStatus-0"));
    QVERIFY(gui.capture("visibility-real-first"));
    QTRY_VERIFY_WITH_TIMEOUT(texts(bob).contains("/literal first message"), deliveryWait);
    QTRY_COMPARE_WITH_TIMEOUT(status(bob), "ready", deliveryWait);
    QTRY_COMPARE(recipient.text("bubble-0"), "/literal first message");
    QTRY_VERIFY(bob.canSend());
    QVERIFY(recipient.click("pulse"));
    QTRY_VERIFY(recipient.inBounds("activityPanel") && !bob.activity().isEmpty());
    QVERIFY(!bob.activityFailed());
    const auto beforeReply = bob.activity();
    const QPointer<QQuickItem> replyDock = recipient.item("activityPanel");
    QSignalSpy replyVisibilityChanges(replyDock, &QQuickItem::visibleChanged);
    QSignalSpy replyParentChanges(replyDock, &QQuickItem::parentChanged);
    QVERIFY(replyVisibilityChanges.isValid() && replyParentChanges.isValid());
    QVERIFY(recipient.typeMessage("reply from Bob"));
    QCOMPARE(bob.draft(), "reply from Bob");
    QVERIFY(recipient.click("send"));
    QVERIFY(replyDock && recipient.item("activityPanel") == replyDock.data() && recipient.inBounds("activityPanel"));
    QCOMPARE(texts(bob).count("reply from Bob"), 1);
    QTRY_COMPARE(recipient.text("bubble-1"), "reply from Bob");
    QTRY_VERIFY(recipient.inBounds("bubble-1") && recipient.inBounds("sendStatus-1"));
    QVERIFY(recipient.capture("visibility-real-reply"));
    QTRY_VERIFY_WITH_TIMEOUT(texts(alice).contains("reply from Bob"), deliveryWait);
    QTRY_VERIFY_WITH_TIMEOUT(texts(alice).contains("/literal first message"), 30000);
    QTRY_VERIFY_WITH_TIMEOUT(texts(bob).contains("reply from Bob"), 30000);
    QTRY_COMPARE(gui.text("bubble-1"), "reply from Bob");
    QTRY_COMPARE(recipient.text("bubble-1"), "reply from Bob");
    QCOMPARE(alice.messages().first().toMap()["direction"].toString(), "out");
    QCOMPARE(bob.messages().first().toMap()["direction"].toString(), "in");
    QCOMPARE(alice.messages().last().toMap()["direction"].toString(), "in");
    QCOMPARE(bob.messages().last().toMap()["direction"].toString(), "out");
    QTRY_COMPARE(gui.text("sendStatus-0"), "Saved locally");
    QTRY_COMPARE(recipient.text("sendStatus-1"), "Saved locally");
    const auto firstEntry = alice.messages().first().toMap()["entry"].toString();
    const auto replyEntry = bob.messages().last().toMap()["entry"].toString();
    QVERIFY(Plain::fullId(firstEntry) && Plain::fullId(replyEntry) && firstEntry != replyEntry);
    QCOMPARE(alice.messages().size(), 2);
    QCOMPARE(bob.messages().size(), 2);
    QCOMPARE(bob.messages().first().toMap()["entry"].toString(), firstEntry);
    QCOMPARE(alice.messages().last().toMap()["entry"].toString(), replyEntry);
    QCOMPARE(alice.submissions().first().toMap()["entry"].toString(), firstEntry);
    QCOMPARE(bob.submissions().first().toMap()["entry"].toString(), replyEntry);
    QVERIFY(bob.messages().first().toMap()["action"].toString().isEmpty());
    QVERIFY(alice.messages().last().toMap()["action"].toString().isEmpty());
    const auto matchesHistory = [&](const Session &participant) {
        return participant.activeId() == conversation
            && committedHistory(participant.lastKit(), conversation, participant.messages(),
                                participant.submissions());
    };
    QVERIFY(matchesHistory(alice));
    QVERIFY(matchesHistory(bob));
    qInfo() << "loopback: exact local and peer entry IDs" << firstEntry << replyEntry;
    qInfo("loopback: slash-first message and GUI reply in both transcripts");
    QTRY_VERIFY_WITH_TIMEOUT(alice.activity() != beforeTransfer && gui.showsActivity(alice.activity()), 30000);
    QVERIFY(liveDock && gui.item("activityPanel") == liveDock.data());
    QCOMPARE(visibilityChanges.count(), 0);
    QCOMPARE(parentChanges.count(), 0);
    qInfo("loopback: same dock visible from before Send through rendered activity, no hide or reparent");
    QVERIFY(gui.inBounds("composer") && gui.inBounds("send"));
    QVERIFY(!alice.activityFailed());
    const auto activity = alice.activity();
    QSet<QString> kinds;
    for (const auto &entry : activity["recent"].toList())
        kinds.insert(entry.toMap()["kind"].toString());
    qInfo() << "loopback: live dock updated during chat:" << activity["held"].toInt() << "holdings,"
            << activity["recent"].toList().size() << "events" << kinds;
    QVERIFY(kinds.contains("created") && kinds.contains("received") && kinds.contains("sent"));
    QVERIFY(gui.capture("real-activity"));
    QVERIFY(gui.click("eventsTab"));
    QTRY_COMPARE(gui.item("activityLog")->property("count").toInt(), alice.activity()["recent"].toList().size());
    QVERIFY(liveDock && gui.item("activityPanel") == liveDock.data());
    QCOMPARE(visibilityChanges.count(), 0);
    QCOMPARE(parentChanges.count(), 0);
    QVERIFY(gui.click("closeActivity"));
    QTRY_VERIFY(!gui.inBounds("activityPanel"));
    QCOMPARE(gui.page(), "talk");
    QTRY_VERIFY_WITH_TIMEOUT(bob.activity() != beforeReply && recipient.showsActivity(bob.activity()), 30000);
    QVERIFY(replyDock && recipient.item("activityPanel") == replyDock.data());
    QCOMPARE(replyVisibilityChanges.count(), 0);
    QCOMPARE(replyParentChanges.count(), 0);
    qInfo("loopback: same recipient dock visible from before reply through rendered activity, no hide or reparent");
    QVERIFY(recipient.inBounds("composer") && recipient.inBounds("send"));
    QVERIFY(!bob.activityFailed());
    qInfo() << "loopback: recipient dock:" << bob.activity()["held"].toInt() << "holdings,"
            << bob.activity()["recent"].toList().size() << "events";
    QVERIFY(recipient.capture("real-activity-recipient"));
    QVERIFY(recipient.click("eventsTab"));
    QTRY_COMPARE(recipient.item("activityLog")->property("count").toInt(), bob.activity()["recent"].toList().size());
    QVERIFY(replyDock && recipient.item("activityPanel") == replyDock.data());
    QCOMPARE(replyVisibilityChanges.count(), 0);
    QCOMPARE(replyParentChanges.count(), 0);
    QVERIFY(recipient.click("closeActivity"));
    QTRY_VERIFY(!recipient.inBounds("activityPanel"));
    QCOMPARE(recipient.page(), "talk");
    QVERIFY(gui.click("more"));
    QVERIFY(gui.click("tools"));
    QVERIFY(gui.setText("nickname", "Bob Local"));
    QVERIFY(gui.click("rename"));
    QTRY_COMPARE(alice.activeLabel(), "Bob Local");
    QVERIFY(gui.click("back"));
    QVERIFY(gui.click("back"));
    QCOMPARE(gui.page(), "talk");
    QTRY_VERIFY(texts(alice).size() >= 2);
    const auto before = texts(alice);
    QCOMPARE(before.indexOf("/literal first message"), 0);
    QCOMPARE(before.indexOf("reply from Bob"), 1);
    QCOMPARE(before, texts(bob));
    QCOMPARE(before.size(), 2);
    QVERIFY(gui.capture("conversation"));
    QVERIFY(gui.typeMessage("unfinished draft"));
    QVERIFY(gui.click("back"));
    QVERIFY(gui.click("myCard"));
    QVERIFY(gui.cards.imageSize() > 0);
    QTRY_COMPARE(gui.renderedQr(), CardQr::encode(alice.card(), 6));
    QCOMPARE(CardQr::decode(gui.renderedQr()), alice.card());
    QVERIFY(gui.capture("public-card"));
    QVERIFY(gui.click("closeKit") == false); // Hidden tool cannot be clicked.
    QVERIFY(gui.click("back"));
    QVERIFY(gui.click("more"));
    QVERIFY(gui.click("tools"));
    QVERIFY(gui.click("closeKit"));
    QTRY_VERIFY_WITH_TIMEOUT(!alice.running(), 30000);
    QCOMPARE(gui.item("kitPath")->property("text").toString(), m_root.path() + "/alice");
    QVERIFY(gui.click("openKit"));
    QTRY_VERIFY_WITH_TIMEOUT(alice.ready() || !alice.running(), deliveryWait);
    QVERIFY2(alice.ready(), qPrintable(alice.diagnostic()));
    QTRY_VERIFY_WITH_TIMEOUT(!alice.conversations().isEmpty(), 30000);
    QCOMPARE(alice.card(), identity);
    QVERIFY(alice.conversations().first().toMap()["named"].toBool());
    QVERIFY(gui.click("conversation-0"));
    QTRY_COMPARE(alice.activeId(), conversation);
    QTRY_COMPARE(texts(alice), before);
    QCOMPARE(alice.messages().first().toMap()["entry"].toString(), firstEntry);
    QCOMPARE(alice.messages().last().toMap()["entry"].toString(), replyEntry);
    QCOMPARE(alice.messages().first().toMap()["action"], alice.submissions().first().toMap()["action"]);
    QTRY_COMPARE(gui.text("sendStatus-0"), "Saved locally");
    QCOMPARE(alice.activeLabel(), "Bob Local");
    QCOMPARE(gui.text("composer"), "unfinished draft");
    QTRY_COMPARE(gui.text("bubble-0"), before.first());
    QTRY_COMPARE(gui.text("bubble-1"), before.last());
    QVERIFY(gui.capture("real-reopen"));
    QVERIFY(matchesHistory(alice));
    QVERIFY(matchesHistory(bob));
    QCOMPARE(texts(bob), before);
    QCOMPARE(bob.messages().first().toMap()["entry"].toString(), firstEntry);
    QCOMPARE(bob.messages().last().toMap()["entry"].toString(), replyEntry);
    const QJsonObject receipt{{"conversation", conversation}, {"entries", QJsonArray{firstEntry, replyEntry}},
                              {"alice", QJsonArray{"out", "in"}}, {"bob", QJsonArray{"in", "out"}},
                              {"liveAndReopenedJsonlMatch", true}, {"pending", 0}, {"rejected", 0}};
    QFile ids(evidence + "/history-ids.json");
    QVERIFY(ids.open(QIODevice::WriteOnly));
    const auto json = QJsonDocument(receipt).toJson(QJsonDocument::Compact) + '\n';
    QCOMPARE(ids.write(json), qint64(json.size()));
    QVERIFY(ids.flush());
    qInfo("loopback: reopened same kit with identity, full conversation, nickname, ordered history and draft");
    alice.close();
    bob.close();
    hub.close();
    QTRY_VERIFY_WITH_TIMEOUT(!alice.running() && !bob.running() && !hub.running(), 30000);
    gui.window->close();
    recipient.window->close();
    QFile verdict(evidence + "/loopback.txt");
    QVERIFY(verdict.open(QIODevice::WriteOnly));
    verdict.write("PASS: real 103-byte QR rendered, file and clipboard, review, explicit invitation and acceptance, both local names, slash first text and GUI reply, live dock update, rename, same-kit restart with identity, history and draft. Physical camera not tested.\n");
}

int main(int argc, char **argv)
{
    QApplication app(argc, argv);
    QQuickStyle::setStyle("Fusion");
    if (argc == 5 && app.arguments().at(1) == "--handoff-writer")
        return handoffWriter(app.arguments());
    qmlRegisterType<CardScanner>("Airgraph", 1, 0, "CardScanner");
    DesktopTests tests;
    return QTest::qExec(&tests, argc, argv);
}
#include "tests.moc"
