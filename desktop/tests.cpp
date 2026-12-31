#include "protocol.h"
#include "qr.h"
#include "session.h"

#include <QClipboard>
#include <QApplication>
#include <QDir>
#include <QFile>
#include <QGuiApplication>
#include <QQmlApplicationEngine>
#include <QQmlContext>
#include <QQuickItem>
#include <QQuickStyle>
#include <QQuickWindow>
#include <QSignalSpy>
#include <QTemporaryDir>
#include <QTest>
#include <QUdpSocket>
#include <QVideoFilterRunnable>
#include <QVideoFrame>
#include <QVideoSurfaceFormat>
#include <ZXing/ReadBarcode.h>
#include <cstring>

namespace {
const QString a(64, 'a');
const QString b(64, 'b');
const QString card = "airgraph1:" + QString(1722, 'A');
// Match crates/chat/tests/support/delivery_wait.rs: two pulls plus a read.
constexpr int deliveryWait = (2 * 300 + 75) * 1000;

QStringList texts(const Session &session)
{
    QStringList result;
    for (const auto &row : session.messages())
        result << row.toMap().value("text").toString();
    return result;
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
    bool click(const QString &name) {
        auto *control = item(name);
        if (!control || !control->isVisible() || !control->isEnabled())
            return false;
        // Reveal controls in scroll views before the actual mouse click.
        for (auto *parent = control->parentItem(); parent; parent = parent->parentItem()) {
            if (parent->property("contentY").isValid()) {
                const qreal y = control->mapToItem(parent, QPointF()).y()
                    + parent->property("contentY").toReal();
                parent->setProperty("contentY", qMax(0.0, qMin(y - 60,
                    parent->property("contentHeight").toReal() - parent->height())));
            }
        }
        QTest::qWait(50); // Allow the scroll view's next polish/render turn.
        const auto point = control->mapToScene(QPointF(control->width() / 2, control->height() / 2));
        if (!QRectF(0, 0, window->width(), window->height()).contains(point))
            return false;
        QSignalSpy clicked(control, SIGNAL(clicked()));
        QTest::mouseClick(window, Qt::LeftButton, Qt::NoModifier, point.toPoint());
        if (clicked.count() != 1)
            qWarning() << "Mouse click missed" << name << point << control->size();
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
    void protocol();
    void qr();
    void packedCameraFrames();
    void lifecycle();
    void coldLoad();
    void desktopActions();
    void independentDrafts();
    void composeAcrossRefresh();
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
    QCoreApplication::setOrganizationName("AirgraphTests");
    QCoreApplication::setApplicationName("Desktop");
    m_fake = m_root.path() + "/fake-chat";
    QFile file(m_fake);
    QVERIFY(file.open(QIODevice::WriteOnly));
    file.write(R"PY(#!/usr/bin/env python3
import os, sys
A, B = "a"*64, "b"*64
active = A
kit = sys.argv[sys.argv.index("--data")+1]
opens = 0
def out(text):
    os.write(1, text.encode())
out("rea")
out("dy\nnetwork\tconnected\n")
for raw in sys.stdin:
    line = raw.rstrip("\n")
    with open(kit + ".commands", "a") as log: log.write(line + "\n")
    if line == "/quit": break
    if line == "/help":
        out("/list | /card | /connect <airgraph1:...> [intro...] | /knocks | /accept <knock ID or unique hex prefix> | /open <target> | /send <target> <text> | /history [n] | /name <conversation ID or unique hex prefix> <nickname> | /probe [n] | /help | /quit\n")
        out("Startup options: --distribution-centre (tenant every floor shelf) | --shelf-limit <BYTES|disk> | --no-input (plain output until interrupted)\n")
    elif line == "/card": out("Persona fingerprint: 1234abcd\nairgraph1:" + "A"*1722 + "\n")
    elif line == "/list":
        out("conversations\t2\n")
        out("[danger]\taaaaaaaa\t0\t<b>literal</b>\tready\tpeer-ready\t" + A + "\n")
        out("Bob\tbbbbbbbb\t2\tpreview\tready\tpeer-ready\t" + B + "\n")
    elif line == "/knocks": out("knocks\t1\nInbound\t" + A + "\t" + B + "\tunverified\t\n")
    elif line.startswith("/connect "): out("Knock queued.\n")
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
    elif line.startswith("/history"):
        if line != "/history 0":
            out("history [12:00] out: " + active + "\nhistory [12:00] in: repeat\nhistory [12:00] in: repeat\nhistory [12:01] in: network\\tconnected\n")
    elif line.startswith("/send "):
        if line.endswith("crash"): os._exit(3)
        if line.endswith("reject"): out("error: cannot send\n")
        else: out("send-submitted\t" + active + "\n")
)PY");
    file.close();
    QVERIFY(file.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner));
}

void DesktopTests::protocol()
{
    QVERIFY(Plain::cardShape(card));
    QVERIFY(!Plain::cardShape(card + "\n"));
    QVERIFY(!Plain::cardShape("airgraph1:old"));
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
    QCOMPARE(Plain::acceptedId({"accepted\t" + b + "\t" + a}), a);
    QVERIFY(Plain::isEvent("[12:00] Bob: network\tconnected"));
    QCOMPARE(Plain::normalizedLines({" a ", "", " \t ", " b "}), QStringList({"a", "b"}));
    for (const auto &state : {"ready", "opening", "awaiting-witness", "ready-for-first-send", "listener", "opening-failed"})
        QVERIFY(Plain::capability(state) != Plain::capability(""));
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
    QVERIFY(gui.setText("kitPath", kit));
    QVERIFY(gui.click("openKit"));
    QTRY_VERIFY(session.diagnostic().contains("Cannot start"));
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
    const auto image = CardQr::encode(card);
    QVERIFY(!image.isNull());
    QCOMPARE(image.width() % 3, 0);
    const auto gray = image.convertToFormat(QImage::Format_Grayscale8);
    const auto symbol = ZXing::ReadBarcode({gray.constBits(), gray.width(), gray.height(),
                                            ZXing::ImageFormat::Lum, gray.bytesPerLine()});
    QCOMPARE(QString::fromStdString(symbol.ecLevel()), QString("M"));
    QCOMPARE(CardQr::decode(image), card);
    for (int y = 0; y < image.height(); ++y)
        for (int x = 0; x < image.width(); ++x) {
            const auto pixel = image.pixel(x, y);
            QVERIFY(pixel == qRgb(0, 0, 0) || pixel == qRgb(255, 255, 255));
            if (x < 12 || y < 12 || x >= image.width() - 12 || y >= image.height() - 12)
                QCOMPARE(pixel, qRgb(255, 255, 255));
            QCOMPARE(pixel, image.pixel((x / 3) * 3, (y / 3) * 3));
        }
    QVERIFY(CardQr::encode("not a card").isNull());
    QVERIFY(CardQr::decode(QImage()).isEmpty());
    QImage blank(256, 256, QImage::Format_RGB32);
    blank.fill(Qt::white);
    QVERIFY(CardQr::decode(blank).isEmpty());
    CardTools tools;
    QVERIFY(tools.setCard(card));
    const auto path = QUrl::fromLocalFile(m_root.path() + "/card.png");
    QVERIFY(tools.saveImage(path));
    QVERIFY(tools.openImage(path));
    QCOMPARE(tools.review(), card);
    QVERIFY(!tools.openImage(QUrl("https://example.test/card.png")));
    QVERIFY(!tools.reviewText(card + "\r/quit"));
    QVERIFY(!tools.reviewText(card.left(card.size() - 1)));
    QVERIFY(!tools.saveImage(QUrl("https://example.test/out.png")));
    tools.copy(card);
    QCOMPARE(QGuiApplication::clipboard()->text(), card);
    CardScanner scanner;
    scanner.setActive(true);
    QSignalSpy found(&scanner, &CardScanner::found);
    std::unique_ptr<QVideoFilterRunnable> runnable(scanner.createFilterRunnable());
    QVideoFrame frame(image);
    runnable->run(&frame, QVideoSurfaceFormat(image.size(), frame.pixelFormat()), {});
    QTRY_COMPARE(found.count(), 1);
    QCOMPARE(found[0][0].toString(), card);
    scanner.decoded(card);
    scanner.setActive(false); // Cancel even a result already queued by a frame.
    runnable->run(&frame, {}, {});
    QCoreApplication::processEvents();
    QCOMPARE(found.count(), 1);
}

void DesktopTests::packedCameraFrames()
{
    const auto image = CardQr::encode(card).convertToFormat(QImage::Format_Grayscale8);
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
    QTRY_VERIFY(session.messages().isEmpty());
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

void DesktopTests::coldLoad()
{
    Session session;
    Gui gui(&session);
    QVERIFY(gui.window);
    QVERIFY(QTest::qWaitForWindowExposed(gui.window));
    QCOMPARE(gui.window->width(), 960);
    QCOMPARE(gui.window->height(), 620);
    QVERIFY(gui.item("openKit"));
    QVERIFY(gui.item("scanCamera"));
    QVERIFY(gui.item("composer"));
    QVERIFY(gui.item("sendInvitation"));
    QVERIFY(gui.click("advanced"));
    QVERIFY(gui.item("seeds")->isVisible());
    gui.window->resize(640, 440);
    QTRY_VERIFY(gui.item("openKit")->isVisible() && gui.item("kitPath")->width() < 440);
    const auto evidence = qEnvironmentVariable("AIRGRAPH_EVIDENCE");
    if (!evidence.isEmpty())
        QVERIFY(gui.window->grabWindow().save(evidence + "/small.png"));
    gui.window->close();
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
    QTRY_VERIFY(gui.item("cardQr")->width() == gui.cards.imageSize());
    auto *qr = gui.item("cardQr");
    const QRect region(qr->mapToScene(QPointF()).toPoint(), qr->size().toSize());
    QTRY_COMPARE(CardQr::decode(gui.window->grabWindow().copy(region)), card);
    QVERIFY(gui.click("copyCard"));
    QCOMPARE(QGuiApplication::clipboard()->text(), card);
    QVERIFY(gui.click("addContact"));
    QVERIFY(gui.setText("cardInput", card));
    QVERIFY(gui.click("reviewCard"));
    QVERIFY(gui.item("sendInvitation")->isEnabled());
    QVERIFY(gui.setText("cardInput", "changed"));
    QVERIFY(gui.cards.review().isEmpty());
    QVERIFY(!gui.item("sendInvitation")->isEnabled());
    QVERIFY(gui.setText("cardInput", card));
    QVERIFY(gui.click("reviewCard"));
    QVERIFY(gui.click("sendInvitation"));
    QTRY_COMPARE(gui.window->property("page").toInt(), 3);
    QVERIFY(gui.click("conversation-0"));
    QTRY_COMPARE(session.activeId(), a);
    QTRY_COMPARE(session.messages().size(), 4);
    QVERIFY(gui.click("tools"));
    QVERIFY(gui.click("probe"));
    QTRY_VERIFY(session.diagnostic().contains("1/1 replies"));
    QVERIFY(gui.click("help"));
    QTRY_VERIFY(session.diagnostic().contains("/send"));
    QVERIFY(gui.click("myCard"));
    QTRY_COMPARE(CardQr::decode(gui.window->grabWindow().copy(region)), card);
    session.send(b, "to another conversation");
    QTRY_COMPARE(session.submissions().size(), 1);
    QCOMPARE(session.activeId(), a);
    QVERIFY(gui.click("addContact"));
    QVERIFY(gui.click("scanCamera"));
    QVERIFY(gui.click("tools"));
    QVERIFY(!gui.window->property("scanning").toBool());
    QVERIFY(gui.click("closeKit"));
    QTRY_VERIFY(!session.running());
    gui.window->close();
}

void DesktopTests::composeAcrossRefresh()
{
    Session session;
    session.setProgram(m_fake);
    Gui gui(&session);
    QVERIFY(gui.window && QTest::qWaitForWindowExposed(gui.window));
    session.start(m_root.path() + "/compose");
    QTRY_COMPARE(session.conversations().size(), 2);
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
    QVERIFY(gui.click("send"));
    QTRY_VERIFY(session.draft().isEmpty());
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
    QVERIFY(gui.setText("kitPath", kit));
    QVERIFY(gui.click("advanced"));
    QVERIFY(gui.setText("seeds", "127.0.0.1:31234"));
    QVERIFY(gui.setText("bindIp", "127.0.0.1"));
    QVERIFY(gui.click("openKit"));
    QTRY_VERIFY_WITH_TIMEOUT(!first.card().isEmpty(), 30000);
    const auto identity = first.card();
    second.start(m_root.path() + "/second", loopbackOptions(31234));
    QTRY_VERIFY_WITH_TIMEOUT(!second.card().isEmpty(), 30000);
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
    QTRY_VERIFY(!bob.card().isEmpty());
    QCOMPARE(bob.card().size(), 1732);
    CardTools bobCards;
    QVERIFY(bobCards.setCard(bob.card()));
    const auto realQr = QUrl::fromLocalFile(evidence + "/real-card.png");
    QVERIFY(bobCards.saveImage(realQr));
    QVERIFY(gui.cards.openImage(realQr));
    QCOMPARE(gui.cards.review(), bob.card());
    QCOMPARE(CardQr::decode(bobCards.image()), bob.card());
    qInfo("loopback: real QR exported and decoded");
    QVERIFY(gui.click("addContact"));
    QVERIFY(gui.setText("cardInput", gui.cards.review()));
    QVERIFY(gui.click("reviewCard"));
    QVERIFY(gui.setText("intro", "Loopback GUI invitation"));
    QVERIFY(gui.click("sendInvitation"));
    qInfo("loopback: GUI invitation clicked");
    QTRY_COMPARE_WITH_TIMEOUT(gui.window->property("page").toInt(), 3, 10000);
    qInfo() << "loopback: latest local diagnostic:" << alice.diagnostic();
    QTRY_VERIFY_WITH_TIMEOUT(!bob.knocks().isEmpty(), deliveryWait);
    const auto knock = bob.knocks()[0].toMap();
    QCOMPARE(knock.value("intro").toString(), "Loopback GUI invitation");
    QCOMPARE(knock.value("state").toString(), "unverified");
    QCOMPARE(knock.value("fingerprint").toString().size(), 64);
    qInfo("loopback: inbound invitation observed");
    Gui recipient(&bob);
    QVERIFY(recipient.window && QTest::qWaitForWindowExposed(recipient.window));
    QVERIFY(recipient.click("invitations"));
    QTRY_VERIFY(recipient.item("accept-0"));
    QVERIFY(recipient.click("accept-0"));
    QTRY_VERIFY_WITH_TIMEOUT(!bob.activeId().isEmpty(), 30000);
    qInfo("loopback: Bob opened accepted conversation");
    QTRY_VERIFY_WITH_TIMEOUT(!alice.conversations().isEmpty(), deliveryWait);
    qInfo("loopback: acceptance conversation observed by both");
    const auto conversation = alice.conversations()[0].toMap().value("id").toString();
    QTRY_VERIFY(gui.item("conversation-0"));
    QVERIFY(gui.click("conversation-0"));
    QTRY_COMPARE(alice.activeId(), conversation);
    QTRY_COMPARE_WITH_TIMEOUT(status(alice), "ready-for-first-send", deliveryWait);
    QTRY_VERIFY(alice.canSend());
    QVERIFY(gui.typeMessage("/literal first message"));
    QCOMPARE(alice.draft(), "/literal first message");
    QVERIFY(gui.click("send"));
    qInfo("loopback: GUI first message clicked");
    QTRY_VERIFY_WITH_TIMEOUT(texts(bob).contains("/literal first message"), deliveryWait);
    QTRY_COMPARE_WITH_TIMEOUT(status(bob), "ready", deliveryWait);
    bob.send(bob.activeId(), "reply from Bob");
    QTRY_VERIFY_WITH_TIMEOUT(texts(alice).contains("reply from Bob"), deliveryWait);
    QTRY_VERIFY_WITH_TIMEOUT(texts(alice).contains("/literal first message"), 30000);
    qInfo("loopback: bidirectional committed history observed");
    QVERIFY(gui.click("tools"));
    QVERIFY(gui.setText("nickname", "Bob Local"));
    QVERIFY(gui.click("rename"));
    QTRY_COMPARE(alice.activeLabel(), "Bob Local");
    QVERIFY(gui.click("conversation-0"));
    QTRY_VERIFY(texts(alice).size() >= 2);
    const auto before = texts(alice);
    QCOMPARE(before.indexOf("/literal first message"), 0);
    QCOMPARE(before.indexOf("reply from Bob"), 1);
    QVERIFY(gui.window->grabWindow().save(evidence + "/conversation.png"));
    QVERIFY(gui.click("myCard"));
    QVERIFY(gui.cards.imageSize() > 0);
    auto *publicQr = gui.item("cardQr");
    const QRect qrRegion(publicQr->mapToScene(QPointF()).toPoint(), publicQr->size().toSize());
    QTRY_COMPARE(CardQr::decode(gui.window->grabWindow().copy(qrRegion)), alice.card());
    QVERIFY(gui.window->grabWindow().save(evidence + "/public-card.png"));
    QVERIFY(gui.click("closeKit") == false); // Hidden tool cannot be clicked.
    QVERIFY(gui.click("tools"));
    QVERIFY(gui.click("closeKit"));
    QTRY_VERIFY_WITH_TIMEOUT(!alice.running(), 30000);
    QCOMPARE(gui.item("kitPath")->property("text").toString(), m_root.path() + "/alice");
    QVERIFY(gui.click("openKit"));
    QTRY_VERIFY_WITH_TIMEOUT(alice.ready() || !alice.running(), deliveryWait);
    QVERIFY2(alice.ready(), qPrintable(alice.diagnostic()));
    QTRY_VERIFY_WITH_TIMEOUT(!alice.conversations().isEmpty(), 30000);
    QVERIFY(gui.click("conversation-0"));
    QTRY_COMPARE(alice.activeId(), conversation);
    QTRY_COMPARE(texts(alice), before);
    QCOMPARE(alice.activeLabel(), "Bob Local");
    alice.close();
    bob.close();
    hub.close();
    QTRY_VERIFY_WITH_TIMEOUT(!alice.running() && !bob.running() && !hub.running(), 30000);
    gui.window->close();
    QFile verdict(evidence + "/loopback.txt");
    QVERIFY(verdict.open(QIODevice::WriteOnly));
    verdict.write("PASS: real QR export/import, explicit GUI invitation, explicit acceptance, full-ID first slash text, reply, rename, orderly restart and ordered persisted local history. Physical camera not tested.\n");
}

int main(int argc, char **argv)
{
    QApplication app(argc, argv);
    QQuickStyle::setStyle("Fusion");
    qmlRegisterType<CardScanner>("Airgraph", 1, 0, "CardScanner");
    DesktopTests tests;
    return QTest::qExec(&tests, argc, argv);
}
#include "tests.moc"
