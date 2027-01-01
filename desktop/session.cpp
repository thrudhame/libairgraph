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
    m_hasKit = m_settings.contains("lastKit");
    m_lastOptions = m_settings.value("lastOptions").toMap();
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
    connect(&m_refresh, &QTimer::timeout, this, &Session::refreshActivity);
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
QString Session::networkLabel() const
{
    if (m_network == "connected")
        return "Connected";
    if (m_network == "offline" || m_network == "stopped")
        return "Offline";
    if (m_network == "unreachable")
        return "Reconnecting...";
    if (m_network == "searching")
        return "Searching...";
    return "Connecting...";
}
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
    if (m_active != m_requested)
        return "Opening selected conversation...";
    if (writableConversation() && !m_ringReady)
        return m_network == "offline" ? "Offline. You can still type a draft."
                                     : "You can type a draft while Airgraph connects.";
    return Plain::capability(activeRow().value("status").toString());
}
QString Session::peerStatus() const { return activeRow().value("peer").toString(); }
bool Session::canUseNetwork() const { return userAction() && m_ringReady; }
bool Session::canProbe() const
{
    return canUseNetwork() && !m_active.isEmpty() && m_active == m_requested;
}
bool Session::writableConversation() const
{
    const auto state = activeRow().value("status").toString();
    return state == "ready" || state == "ready-for-first-send";
}
bool Session::canSend() const { return canProbe() && writableConversation(); }
QString Session::kitKey(const QString &group) const
{
    return group + "/" + QString::fromLatin1(m_kit.toUtf8().toHex());
}
QString Session::draftKey(const QString &id) const { return kitKey("drafts") + "/" + id; }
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

void Session::resume()
{
    if (m_hasKit && !running() && !m_stopping)
        start(m_lastKit, m_lastOptions);
}

void Session::start(const QString &kit, const QVariantMap &options)
{
    if (running() || m_stopping)
        return fail("Close the current participant before opening a kit.");
    QString error;
    const auto args = Plain::arguments(kit, options, &error);
    if (!error.isEmpty())
        return fail(error);
    m_kit = QDir::cleanPath(kit);
    m_options = options;
    m_serveOnly = options.value("serve-only").toBool();
    m_ready = m_ringReady = false;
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
    m_submissions = m_settings.value(kitKey("submissions")).toList();
    m_names = m_settings.value(kitKey("names")).toMap();
    m_namedSinceList.clear();
    m_acting = m_listValid = false;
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
    watchActivity(false);
    m_queue.clear();
    m_process.write("/quit\n");
    m_process.closeWriteChannel();
    emit changed();
}

void Session::processFinished(int code, QProcess::ExitStatus status)
{
    readOutput();
    const bool expected = m_stopping && code == 0 && status == QProcess::NormalExit;
    if (expected)
        m_diagnostic.clear();
    else
        appendDiagnostic(QString("\nParticipant stopped (%1). Drafts and submissions remain recoverable. Reopen the same kit.").arg(code));
    processStopped();
}

void Session::processStopped()
{
    m_refresh.stop();
    watchActivity(false);
    m_ready = m_ringReady = m_stopping = false;
    m_acting = false;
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
    if (m_batch.kind == "list")
        m_namedSinceList.clear();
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
    // Neither help line can be a table row. A truncated response must
    // still release the batch, even if its header promised more rows.
    if (m_busy && line == Plain::help) {
        m_fence = true;
        return;
    }
    if (m_busy && m_fence && line == Plain::hubHelp) {
        finishBatch();
        return;
    }
    if (m_busy && m_tableRows > 0) {
        m_batch.lines << line;
        --m_tableRows;
        return;
    }
    if (m_busy && ((m_batch.kind == "list" && line.startsWith("conversations\t"))
                   || (m_batch.kind == "knocks" && line.startsWith("knocks\t"))
                   || (m_batch.kind == "activity" && line.startsWith("activity\t")))) {
        bool ok = false;
        const int rows = line.section('\t', 1).toInt(&ok);
        m_tableRows = ok && rows >= 0 ? rows : 0;
        m_batch.lines << line;
        return;
    }
    if (line.startsWith("diagnostic\t")) {
        appendDiagnostic("\n" + line.mid(QStringLiteral("diagnostic\t").size()));
        emit changed();
        return;
    }
    if (line == "ready") {
        if (!m_stopping) {
            m_ringReady = true;
            emit changed();
        }
        return;
    }
    if (line == "kit-ready") {
        if (m_stopping || m_ready)
            return;
        m_ready = true;
        m_lastKit = m_kit;
        m_lastOptions = m_options;
        m_hasKit = true;
        m_settings.setValue("lastKit", m_lastKit);
        m_settings.setValue("lastOptions", m_lastOptions);
        m_refresh.start();
        enqueue("card", "/card");
        refresh();
        emit changed();
        emit opened();
        return;
    }
    if (line.startsWith("network\t")) {
        const auto state = line.section('\t', 1, 1);
        if (state == "unusable")
            appendDiagnostic("\n" + line);
        else if (!m_stopping && (state == "connected" || state == "offline"
                                 || state == "unreachable" || state == "searching"))
            m_network = state;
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
        if (line.startsWith("conversation-changed\t")) {
            const auto id = Plain::namedConversation(line);
            if (!id.isEmpty())
                m_namedSinceList.insert(id);
        }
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
    const bool table = batch.kind == "list" || batch.kind == "knocks" || batch.kind == "activity";
    const QString error = table && m_tableRows == 0 && !batch.lines.isEmpty()
            && batch.lines.first().contains('\t') ? QString() : Plain::error(batch.lines);
    bool ok = error.isEmpty() && m_tableRows == 0;
    m_tableRows = 0;
    if (batch.kind == "list")
        m_listValid = false;
    if (!ok && batch.kind != "name" && batch.kind != "activity")
        m_diagnostic = error;
    if (ok && batch.kind == "card") {
        for (const auto &line : batch.lines) {
            if (line.startsWith("Persona fingerprint: "))
                m_fingerprint = line.mid(QStringLiteral("Persona fingerprint: ").size());
            if (Plain::cardShape(line))
                m_card = line;
        }
    } else if (ok && batch.kind == "list") {
        QVariantList rows;
        ok = m_listValid = Plain::conversations(batch.lines, &rows);
        if (ok && rows != m_conversations) {
            m_conversations = rows;
            emit conversationsChanged();
        }
    } else if (ok && batch.kind == "knocks") {
        ok = applyInvitations(batch.lines);
    } else if (batch.kind == "activity") {
        QVariantMap snapshot;
        ok = ok && Plain::activity(batch.lines, &snapshot);
        const bool failed = !ok;
        if (!batch.discarded && m_watchingActivity
            && (m_activityFailed != failed || (ok && snapshot != m_activity))) {
            m_activityFailed = failed;
            if (ok)
                m_activity = snapshot;
            emit activityChanged();
        }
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
        const auto request = Plain::requestId(batch.lines);
        ok = !request.isEmpty() && !m_names.contains(request);
        if (ok) {
            if (!batch.text.isEmpty()) {
                m_names[request] = QVariantMap{{"nickname", batch.text}};
                saveNames();
            }
            m_diagnostic = "Invitation saved locally. Check Invitations for a reply.";
            emit invitationSaved(request);
        }
    } else if (ok && batch.kind == "cancel") {
        ok = batch.lines == QStringList{"cancelled\t" + batch.id};
        if (ok) {
            m_names.remove(batch.id);
            saveNames();
            for (int i = 0; i < m_knocks.size(); ++i) {
                if (m_knocks.at(i).toMap().value("request") == batch.id) {
                    m_knocks.removeAt(i);
                    emit knocksChanged();
                    break;
                }
            }
        }
    } else if (ok && batch.kind == "accept") {
        const auto id = Plain::acceptedId(batch.lines, batch.id);
        ok = !id.isEmpty();
        if (ok) {
            for (auto &value : m_knocks) {
                auto row = value.toMap();
                if (row["thread"] == batch.id && row["direction"] == "Inbound") {
                    row["state"] = "accepted";
                    row["title"] = Plain::invitationTitle(row);
                    value = row;
                    emit knocksChanged();
                    break;
                }
            }
            selectConversation(id);
            emit invitationAccepted(id);
        }
    } else if (batch.kind == "name") {
        ok = ok && batch.lines == QStringList{"Named " + batch.text + "."};
        finishName(batch, ok);
    } else if (batch.kind == "send") {
        updateSubmission(batch, ok);
    } else if (ok && batch.kind == "help") {
        m_diagnostic = Plain::help + "\n" + Plain::hubHelp;
    }
    if (!ok && error.isEmpty() && batch.kind != "name" && batch.kind != "activity")
        m_diagnostic = "Unexpected participant response to " + batch.kind + ". Reopen if this persists.";
    if (batch.kind == "connect" || batch.kind == "cancel" || batch.kind == "accept") {
        m_acting = false;
        refresh();
    }
    if (batch.kind == "refresh-end")
        m_refreshQueued = false;
    m_busy = false;
    m_fence = false;
    emit changed();
    emit operationFinished(batch.kind, ok);
    if (batch.kind == "activity" && batch.discarded)
        refreshActivity();
    pump();
}

void Session::watchActivity(bool visible)
{
    m_watchingActivity = visible && m_ready && !m_stopping;
    if (m_watchingActivity) {
        refreshActivity();
        return;
    }
    // Drain an outstanding response through its fence, but never publish
    // it to a new opening. Only then can a fresh request be dispatched.
    if (m_busy && m_batch.kind == "activity")
        m_batch.discarded = true;
    for (int i = m_queue.size() - 1; i >= 0; --i)
        if (m_queue.at(i).kind == "activity")
            m_queue.removeAt(i);
    if (!m_activity.isEmpty() || m_activityFailed) {
        m_activity.clear();
        m_activityFailed = false;
        emit activityChanged();
    }
}

void Session::refreshActivity()
{
    if (!m_watchingActivity || (m_busy && m_batch.kind == "activity"))
        return;
    for (const auto &batch : m_queue)
        if (batch.kind == "activity")
            return;
    enqueue("activity", "/activity");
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
    m_settings.setValue(kitKey("submissions"), m_submissions);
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
    if (!canUseNetwork())
        return fail("Network is still starting. Your text is unchanged; retry when ready.");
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
void Session::saveNames()
{
    m_settings.setValue(kitKey("names"), m_names);
    m_settings.sync();
}

void Session::queueName(const QString &id, const QString &name)
{
    m_queue.enqueue({"name", Plain::command("name", {id, name}), id, name, {}});
    pump();
}

bool Session::applyInvitations(const QStringList &lines)
{
    QVariantList rows;
    if (!Plain::invitations(lines, &rows))
        return false;
    for (auto &value : rows) {
        auto row = value.toMap();
        const auto request = row.value("request").toString();
        const auto conversation = row.value("conversation").toString();
        auto intent = m_names.value(request).toMap();
        const auto name = intent.value("nickname").toString();
        row["key"] = request.isEmpty() ? row["thread"].toString() : request;
        row["nickname"] = name;
        row["nameIssue"] = intent.value("issue").toBool();
        if (!conversation.isEmpty() && m_listValid) {
            for (const auto &item : m_conversations) {
                const auto chat = item.toMap();
                if (chat["id"] != conversation)
                    continue;
                row["status"] = chat["status"];
                // A change event can carry the explicit-name flag between
                // /list and /knocks, even if the name equals the ID prefix.
                const bool named = chat["named"].toBool();
                if (name.isEmpty() && named)
                    row["nickname"] = chat["label"];
                if (name.isEmpty() || !userAction() || row["nameIssue"].toBool())
                    break;
                // Never race a manual edit queued while the list was being read.
                bool editing = false;
                for (const auto &batch : m_queue)
                    editing |= batch.kind == "name" && batch.id == conversation;
                if (editing)
                    break;
                if (chat["label"] == name && named) {
                    // Recovered after a crash between /name and its acknowledgement.
                    m_names.remove(request);
                    saveNames();
                } else if (named || m_namedSinceList.contains(conversation)) {
                    intent["issue"] = true;
                    row["nameIssue"] = true;
                    m_names[request] = intent;
                    saveNames();
                } else {
                    queueName(conversation, name);
                }
                break;
            }
        }
        row["title"] = Plain::invitationTitle(row);
        value = row;
    }
    if (rows != m_knocks) {
        m_knocks = rows;
        emit knocksChanged();
    }
    return true;
}

void Session::finishName(const Batch &batch, bool ok)
{
    for (const auto &value : m_knocks) {
        const auto row = value.toMap();
        const auto request = row.value("request").toString();
        if (row.value("conversation") != batch.id || !m_names.contains(request))
            continue;
        if (ok)
            m_names.remove(request);
        else
            m_names[request] = QVariantMap{{"nickname", batch.text}, {"issue", true}};
    }
    saveNames();
    // In particular, a duplicate-name error can echo the private nickname.
    m_diagnostic = ok ? "Local nickname saved." : "Could not save the local nickname. Try another name.";
    emit namingFinished(batch.id, m_diagnostic);
    refresh();
}

void Session::rename(const QString &id, const QString &name)
{
    if (!userAction() || !Plain::fullId(id) || name.trimmed().isEmpty())
        return;
    if (!Plain::singleLine(name))
        return fail("Names must be one line.");
    queueName(id, name.trimmed());
}

void Session::contactAction(const QString &kind, const QString &id, const QString &command,
                            const QString &text)
{
    m_acting = true;
    m_queue.enqueue({kind, command, id, text, {}});
    pump();
    emit changed();
}

void Session::invite(const QString &card, const QString &intro, const QString &nickname)
{
    if (!userAction() || m_acting)
        return;
    if (!Plain::cardShape(card) || !Plain::singleLine(intro) || !Plain::singleLine(nickname))
        return fail("Use a complete card and one line per field.");
    const auto args = intro.isEmpty() ? QStringList{card} : QStringList{card, intro};
    contactAction("connect", {}, Plain::command("connect", args), nickname.trimmed());
}
void Session::accept(const QString &thread)
{
    if (!userAction() || m_acting || !Plain::fullId(thread))
        return;
    for (const auto &value : m_knocks) {
        const auto row = value.toMap();
        if (row["direction"] == "Inbound" && row["state"] == "unverified" && row["thread"] == thread)
            return contactAction("accept", thread, Plain::command("accept", {thread}));
    }
}
void Session::cancel(const QString &request)
{
    if (!userAction() || m_acting || !Plain::fullId(request))
        return;
    for (const auto &value : m_knocks) {
        const auto row = value.toMap();
        if (row["direction"] == "Pending" && row["thread"] == request)
            return contactAction("cancel", request, Plain::command("cancel", {request}));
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
    if (canProbe() && count > 0)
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
