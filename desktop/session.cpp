#include "session.h"
#include "protocol.h"

#include <QCoreApplication>
#include <QDir>
#include <QStandardPaths>
#ifdef Q_OS_WIN
#include <qt_windows.h>
#endif

Session::Session(QObject *parent) : QObject(parent)
{
    // Read the shared preference once. Other windows can open different kits.
    m_lastKit = m_settings.value("lastKit", defaultKit()).toString();
    m_program = QCoreApplication::applicationDirPath() + "/airgraph-chat"
#ifdef Q_OS_WIN
        ".exe"
#endif
        ;
    connect(&m_process, &QProcess::readyReadStandardOutput, this, &Session::readOutput);
    connect(&m_process, &QProcess::readyReadStandardError, this, [this] {
        appendDiagnostic(QString::fromUtf8(m_process.readAllStandardError()));
        emit changed();
    });
    connect(&m_process, &QProcess::errorOccurred, this, [this](QProcess::ProcessError error) {
        if (error == QProcess::FailedToStart) {
            fail("Cannot start bundled participant: " + m_process.errorString());
            processStopped();
        }
    });
    connect(&m_process, qOverload<int, QProcess::ExitStatus>(&QProcess::finished),
            this, &Session::processFinished);
    m_refresh.setInterval(2000);
#ifdef Q_OS_WIN
    const auto hideConsole = [](QProcess::CreateProcessArguments *args) {
        args->flags |= CREATE_NO_WINDOW;
    };
    m_process.setCreateProcessArgumentsModifier(hideConsole);
    m_dial.setCreateProcessArgumentsModifier(hideConsole);
#endif
    connect(&m_refresh, &QTimer::timeout, this, &Session::refresh);
    connect(&m_dial, &QProcess::readyReadStandardOutput, this, [this] {
        appendDialOutput(QString::fromUtf8(m_dial.readAllStandardOutput()));
        emit changed();
    });
    connect(&m_dial, &QProcess::readyReadStandardError, this, [this] {
        appendDialOutput(QString::fromUtf8(m_dial.readAllStandardError()));
        emit changed();
    });
    connect(&m_dial, &QProcess::errorOccurred, this, [this] {
        appendDialOutput(m_dial.errorString());
        emit changed();
    });
}

Session::~Session()
{
    close();
    // The window waits asynchronously before quitting. Tests and other owners
    // also release the kit only after the child has completed orderly stop.
    if (running())
        m_process.waitForFinished(-1);
    if (m_dial.state() != QProcess::NotRunning)
        m_dial.waitForFinished(-1);
}

bool Session::running() const { return m_process.state() != QProcess::NotRunning; }
QString Session::defaultKit() const
{
    return QStandardPaths::writableLocation(QStandardPaths::AppDataLocation) + "/kit";
}
QString Session::lastKit() const { return m_lastKit; }
QString Session::diagnostic() const { return Plain::recentTail(m_diagnostic); }
QString Session::dialOutput() const { return Plain::recentTail(m_dialOutput); }
void Session::appendDiagnostic(const QString &text)
{
    m_diagnostic = Plain::recentTail(m_diagnostic + text);
}
void Session::appendDialOutput(const QString &text)
{
    m_dialOutput = Plain::recentTail(m_dialOutput + text);
}
QVariantMap Session::activeRow() const
{
    for (const auto &value : m_conversations)
        if (value.toMap().value("id") == m_requested)
            return value.toMap();
    return {};
}
QString Session::activeLabel() const { return activeRow().value("label", "No conversation").toString(); }
QString Session::capability() const
{
    return m_active == m_requested ? Plain::capability(activeRow().value("status").toString())
                                   : "Opening selected conversation...";
}
QString Session::peerStatus() const { return activeRow().value("peer").toString(); }
bool Session::canSend() const
{
    const auto state = activeRow().value("status").toString();
    return userAction() && !m_active.isEmpty() && m_active == m_requested
        && (state == "ready" || state == "ready-for-first-send");
}
QString Session::draftKey(const QString &id) const
{
    return "drafts/" + QString::fromLatin1(m_kit.toUtf8().toHex()) + "/" + id;
}
QString Session::draft() const { return m_settings.value(draftKey(m_requested)).toString(); }
void Session::setDraft(const QString &text)
{
    if (m_requested.isEmpty() || draft() == text)
        return;
    m_settings.setValue(draftKey(m_requested), text);
    emit changed();
}
void Session::fail(const QString &detail)
{
    m_diagnostic = Plain::recentTail(detail);
    emit changed();
}
bool Session::userAction() const { return m_ready && !m_stopping && !m_serveOnly; }

void Session::start(const QString &kit, const QVariantMap &options)
{
    if (running() || m_stopping)
        return fail("Close the current participant before opening a kit.");
    QString error;
    const auto args = Plain::arguments(kit, options, &error);
    if (!error.isEmpty())
        return fail(error);
    m_kit = QDir::cleanPath(kit);
    m_serveOnly = options.value("serve-only").toBool();
    m_ready = false;
    m_network = "starting";
    m_diagnostic.clear();
    m_output.clear();
    m_queue.clear();
    m_busy = m_fence = m_refreshQueued = false;
    m_tableRows = 0;
    m_active.clear();
    m_requested.clear();
    m_card.clear();
    m_fingerprint.clear();
    m_conversations.clear();
    m_knocks.clear();
    m_messages.clear();
    m_submissions = m_settings.value("submissions/" + QString::fromLatin1(m_kit.toUtf8().toHex())).toList();
    emit conversationsChanged();
    emit knocksChanged();
    emit messagesChanged();
    emit submissionsChanged();
    m_process.start(m_program, args);
    emit changed();
}

void Session::close()
{
    m_refresh.stop();
    if (!running() || m_stopping)
        return;
    m_stopping = true;
    m_queue.clear();
    m_process.write("/quit\n");
    m_process.closeWriteChannel();
    emit changed();
}

void Session::processFinished(int code, QProcess::ExitStatus status)
{
    readOutput();
    const bool expected = m_stopping && code == 0 && status == QProcess::NormalExit;
    if (!expected)
        appendDiagnostic(QString("\nParticipant stopped (%1). Drafts and submissions remain recoverable. Reopen the same kit.").arg(code));
    processStopped();
}

void Session::processStopped()
{
    m_refresh.stop();
    m_ready = m_stopping = false;
    m_network = "stopped";
    m_queue.clear();
    m_batch = {};
    m_busy = m_refreshQueued = m_fence = false;
    m_tableRows = 0;
    m_active.clear();
    emit changed();
    emit stopped();
}

void Session::enqueue(const QString &kind, const QString &command, const QString &id)
{
    if (!m_ready || m_stopping || (!command.isEmpty() && !Plain::singleLine(command)))
        return;
    m_queue.enqueue({kind, command, id, {}, {}});
    pump();
}
void Session::pump()
{
    if (m_busy || m_queue.isEmpty() || !running() || m_stopping)
        return;
    do {
        m_batch = m_queue.dequeue();
        if (targetCurrent(m_batch))
            break;
        if (m_queue.isEmpty())
            return;
    } while (true);
    m_busy = true;
    m_fence = false;
    const QString input = (m_batch.command.isEmpty() ? QString() : m_batch.command + "\n") + "/help\n";
    if (m_process.write(input.toUtf8()) < 0)
        fail("Cannot write to participant. Input is retained.");
}
bool Session::targetCurrent(const Batch &batch) const
{
    return (batch.kind != "history" && batch.kind != "probe")
        || (!batch.id.isEmpty() && batch.id == m_active && batch.id == m_requested);
}
void Session::readOutput()
{
    m_output += m_process.readAllStandardOutput();
    int end;
    while ((end = m_output.indexOf('\n')) >= 0) {
        QByteArray line = m_output.left(end);
        m_output.remove(0, end + 1);
        if (line.endsWith('\r'))
            line.chop(1);
        handleLine(QString::fromUtf8(line));
    }
}
void Session::handleLine(const QString &line)
{
    if (m_busy && m_tableRows > 0) {
        m_batch.lines << line;
        --m_tableRows;
        return;
    }
    if (m_busy && ((m_batch.kind == "list" && line.startsWith("conversations\t"))
                   || (m_batch.kind == "knocks" && line.startsWith("knocks\t")))) {
        bool ok = false;
        const int rows = line.section('\t', 1).toInt(&ok);
        m_tableRows = ok && rows >= 0 ? rows : 0;
        m_batch.lines << line;
        return;
    }
    if (line == "ready" && !m_ready) {
        m_ready = true;
        m_lastKit = m_kit;
        m_settings.setValue("lastKit", m_lastKit);
        m_refresh.start();
        enqueue("card", "/card");
        refresh();
        emit changed();
        return;
    }
    if (m_busy && line == Plain::help) {
        m_fence = true;
        return;
    }
    if (m_busy && m_fence && line == Plain::hubHelp) {
        finishBatch();
        return;
    }
    if (line.startsWith("network\t")) {
        m_network = line.section('\t', 1, 1);
        emit changed();
        return;
    }
    if (Plain::probeOutput(line) != Plain::ProbeOutput::None) {
        if (!m_busy || targetCurrent(m_batch))
            appendDiagnostic("\n" + line);
        emit changed();
        return;
    }
    if (Plain::isEvent(line)) {
        // Live output is only an invalidation. The authoritative transcript
        // comes from /history, retaining repeats and late insertions in order.
        if (line.startsWith("send-submitted\t"))
            m_diagnostic = "First message submitted. Check local history for a commit.";
        refresh();
        emit changed();
        return;
    }
    if (m_busy)
        m_batch.lines << line;
    else if (line.startsWith("error:"))
        fail(line);
}

void Session::finishBatch()
{
    const auto batch = m_batch;
    // Counted rows may start with any display name, including "error:".
    const bool table = batch.kind == "list" || batch.kind == "knocks";
    const QString error = table && m_tableRows == 0 && !batch.lines.isEmpty()
            && batch.lines.first().contains('\t') ? QString() : Plain::error(batch.lines);
    bool ok = error.isEmpty();
    if (!ok)
        m_diagnostic = error;
    if (ok && batch.kind == "card") {
        for (const auto &line : batch.lines) {
            if (line.startsWith("Persona fingerprint: "))
                m_fingerprint = line.mid(QStringLiteral("Persona fingerprint: ").size());
            if (Plain::cardShape(line))
                m_card = line;
        }
    } else if (ok && batch.kind == "list") {
        const auto previous = m_conversations;
        ok = Plain::countedRows(batch.lines, "conversations", 7,
                               {"label", "shortId", "unread", "preview", "status", "peer", "id"},
                               &m_conversations);
        if (previous != m_conversations)
            emit conversationsChanged();
    } else if (ok && batch.kind == "knocks") {
        const auto previous = m_knocks;
        ok = Plain::countedRows(batch.lines, "knocks", 5,
                               {"direction", "thread", "fingerprint", "state", "intro"}, &m_knocks);
        if (previous != m_knocks)
            emit knocksChanged();
    } else if (ok && batch.kind == "open") {
        const auto opened = Plain::openedId(batch.lines);
        if (!opened.isEmpty())
            m_active = opened; // The helper changed target even if selection moved on.
        ok = opened == batch.id;
        if (ok && m_active == m_requested) {
            enqueue("history", "/history " + QString::number(m_historyCount), batch.id);
        }
    } else if (ok && batch.kind == "history") {
        if (targetCurrent(batch)) {
            const auto history = Plain::history(batch.lines);
            if (history != m_messages) {
                m_messages = history;
                emit messagesChanged();
            }
        }
    } else if (ok && batch.kind == "connect") {
        ok = batch.lines.contains("Knock queued.");
        if (ok)
            m_diagnostic = "Invitation saved locally. Check Invitations for a reply.";
    } else if (ok && batch.kind == "accept") {
        const auto id = Plain::acceptedId(batch.lines);
        ok = !id.isEmpty();
        if (ok)
            selectConversation(id);
    } else if (batch.kind == "send") {
        updateSubmission(batch, ok);
    } else if (ok && batch.kind == "help") {
        m_diagnostic = Plain::help + "\n" + Plain::hubHelp;
    }
    if (!ok && error.isEmpty())
        m_diagnostic = "Unexpected participant response to " + batch.kind + ". Reopen if this persists.";
    if (batch.kind == "refresh-end")
        m_refreshQueued = false;
    m_busy = false;
    m_fence = false;
    emit changed();
    emit operationFinished(batch.kind, ok);
    pump();
}

void Session::refresh()
{
    if (!m_ready || m_stopping || m_refreshQueued)
        return;
    m_refreshQueued = true;
    enqueue("list", "/list");
    enqueue("knocks", "/knocks");
    if (!m_active.isEmpty() && m_active == m_requested)
        enqueue("history", "/history " + QString::number(m_historyCount), m_active);
    enqueue("refresh-end", {});
}
void Session::selectConversation(const QString &id)
{
    if (!userAction() || !Plain::fullId(id))
        return;
    m_requested = id;
    m_messages.clear();
    emit messagesChanged();
    enqueue("open", Plain::command("open", {id}), id);
    emit changed();
}
void Session::saveSubmissions()
{
    m_settings.setValue("submissions/" + QString::fromLatin1(m_kit.toUtf8().toHex()), m_submissions);
    emit submissionsChanged();
}
void Session::updateSubmission(const Batch &batch, bool ok)
{
    auto row = m_submissions.at(batch.submission).toMap();
    row["status"] = ok ? "Submitted to local participant; check committed history. Not a delivery receipt."
                       : "Rejected or interrupted. Copy this text to retry.";
    m_submissions[batch.submission] = row;
    saveSubmissions();
    if (ok && batch.fromComposer && m_settings.value(draftKey(batch.id)).toString() == batch.text)
        m_settings.remove(draftKey(batch.id));
}
void Session::send(const QString &id, const QString &text)
{
    submit(id, text, id == m_requested);
}
void Session::sendToId(const QString &id, const QString &text)
{
    submit(id, text, false);
}
void Session::submit(const QString &id, const QString &text, bool fromComposer)
{
    if (!userAction() || text.trimmed().isEmpty())
        return;
    if (!Plain::fullId(id))
        return fail("Choose a conversation or enter its full 64-character ID.");
    const auto command = Plain::command("send", {id, text});
    if (command.isEmpty())
        return fail("Messages must be one line. Your draft is unchanged.");
    if (fromComposer && pendingComposer(id, text))
        return;
    // A pending send must survive a closed pipe without borrowing a draft slot.
    if (fromComposer)
        setDraft(text);
    const int index = m_submissions.size();
    m_submissions.append(QVariantMap{{"id", id}, {"text", text},
                                     {"status", "Unconfirmed. Check local history before retrying."}});
    saveSubmissions();
    m_queue.enqueue({"send", command, id, text, {}, index, fromComposer});
    pump();
}
bool Session::pendingComposer(const QString &id, const QString &text) const
{
    const auto matches = [&id, &text](const Batch &batch) {
        return batch.kind == "send" && batch.fromComposer && batch.id == id && batch.text == text;
    };
    if (m_busy && matches(m_batch))
        return true;
    for (const auto &batch : m_queue)
        if (matches(batch))
            return true;
    return false;
}
void Session::rename(const QString &id, const QString &name)
{
    if (!userAction() || !Plain::fullId(id) || name.trimmed().isEmpty())
        return;
    const auto command = Plain::command("name", {id, name});
    if (command.isEmpty())
        return fail("Names must be one line.");
    enqueue("name", command);
    refresh();
}
void Session::invite(const QString &card, const QString &intro)
{
    if (!userAction())
        return;
    if (!Plain::cardShape(card) || !Plain::singleLine(intro))
        return fail("Use a complete, single-line airgraph1: card and a single-line introduction.");
    enqueue("connect", Plain::command("connect", intro.isEmpty() ? QStringList{card} : QStringList{card, intro}));
    refresh();
}
void Session::accept(const QString &thread)
{
    if (userAction() && Plain::fullId(thread)) {
        enqueue("accept", Plain::command("accept", {thread}));
        refresh();
    }
}
void Session::historyCount(int count)
{
    if (count < 0)
        return;
    m_historyCount = count;
    refresh();
}
void Session::probe(int count)
{
    if (userAction() && count > 0 && m_active == m_requested && !m_active.isEmpty())
        enqueue("probe", Plain::command("probe", {QString::number(count)}), m_active);
}
void Session::showHelp()
{
    if (userAction())
        enqueue("help", {});
}
void Session::dialInfo(const QString &domain, const QString &nameSpace)
{
    if (m_dial.state() != QProcess::NotRunning)
        return;
    if (!Plain::singleLine(domain) || !Plain::singleLine(nameSpace))
        return fail("Dial information arguments must be one line.");
    QStringList args = {"--dial-info"};
    if (!domain.isEmpty())
        args << domain;
    if (!nameSpace.isEmpty())
        args << "--namespace" << nameSpace;
    m_dialOutput.clear();
    m_dial.start(m_program, args);
}
