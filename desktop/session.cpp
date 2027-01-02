#include "session.h"

#include <QCoreApplication>
#include <QDir>
#include <QStandardPaths>
#include <QUuid>
#ifdef Q_OS_WIN
#include <qt_windows.h>
#endif

static QString newIdentity()
{
    return QUuid::createUuid().toString(QUuid::Id128);
}

static QString caption(const QString &state)
{
    static const QMap<QString, QString> captions = {
        {"submitting", "Submitting..."}, {"queued", "Queued on this device"},
        {"saved", "Saved locally"}, {"held", "On hold. Saved for retry."},
        {"rejected", "Not sent. Copy to edit."}, {"unsent", "Not sent. Copy to edit."},
        {"unknown", "Status unknown. Check before resending."}
    };
    return captions.value(state);
}

static void setState(QVariantMap &row, const QString &state)
{
    row["state"] = state;
    row["status"] = caption(state);
}

static void applyDisposition(QVariantMap &row, const QVariantMap &result)
{
    row["key"] = result["key"];
    row["entry"] = result["entry"];
    setState(row, result["state"].toString());
}

static bool unresolved(const QVariantMap &row)
{
    const auto state = row.value("state").toString();
    return !row.value("action").toString().isEmpty()
        && (state == "unknown" || state == "queued" || state == "held");
}

Session::Session(QObject *parent) : QObject(parent)
{
    // Read the shared preference once. Other windows can open different kits.
    m_lastKit = m_settings.value("lastKit", defaultKit()).toString();
    m_hasKit = m_settings.contains("lastKit") && QDir::isAbsolutePath(m_lastKit);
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
        } else if (error == QProcess::WriteError) {
            interruptSubmissions(true);
            fail("Cannot write to participant. Input is retained.");
            close();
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
    if (!selected())
        return "Opening selected conversation...";
    if (writableConversation() && !m_ringReady)
        return m_network == "offline" ? "Offline. You can still type a draft."
                                     : "You can type a draft while Airgraph connects.";
    return Plain::capability(activeRow().value("status").toString());
}
QString Session::peerStatus() const { return activeRow().value("peer").toString(); }
bool Session::canUseNetwork() const { return userAction() && m_ringReady; }
bool Session::selected() const
{
    return !m_active.isEmpty() && m_active == m_requested && m_selection == m_openedSelection;
}
bool Session::canProbe() const
{
    return canUseNetwork() && selected();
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
QString Session::revisionKey(const QString &id) const { return kitKey("revisions") + "/" + id; }
QString Session::draft() const { return m_settings.value(draftKey(m_requested)).toString(); }
bool Session::draftPending() const
{
    const auto revision = m_settings.value(revisionKey(m_requested)).toString();
    if (revision.isEmpty())
        return false;
    for (const auto &value : m_submissions) {
        const auto row = value.toMap();
        if (row["id"] == m_requested && row["revision"] == revision
            && (row["dispatched"].toBool() || row["state"] == "submitting" || unresolved(row)))
            return true;
    }
    return false;
}

QVariantMap Session::invitationShortcut() const
{
    return Plain::invitationShortcut(m_knocks, m_list);
}

void Session::setDraft(const QString &text)
{
    if (!userAction() || m_requested.isEmpty())
        return;
    m_settings.setValue(revisionKey(m_requested), newIdentity());
    m_settings.setValue(draftKey(m_requested), text);
    emit changed();
}
void Session::editRejected(const QString &action)
{
    const int index = submissionIndex(m_requested, action);
    if (!selected() || index < 0)
        return;
    const auto row = m_submissions.at(index).toMap();
    const auto revision = row["revision"].toString();
    if (row["state"] == "rejected" && !revision.isEmpty()
        && revision == m_settings.value(revisionKey(m_requested)).toString())
        setDraft(draft());
}

void Session::fail(const QString &detail)
{
    m_diagnostic = Plain::recentTail(detail);
    emit changed();
}
bool Session::userAction() const { return m_ready && running() && !m_stopping && !m_serveOnly; }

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
    QString directory;
    const auto args = Plain::arguments(kit, options, &error, &directory);
    if (!error.isEmpty())
        return fail(error);
    if (m_kit != directory)
        m_owners = {};
    m_kit = directory;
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
    m_list.clear();
    m_snapshots.clear();
    m_chatError.clear();
    m_knocks.clear();
    m_messages.clear();
    m_submissions.clear();
    m_names.clear();
    m_namedSinceList.clear();
    m_acting = m_listValid = false;
    emit conversationsChanged();
    emit knocksChanged();
    emit messagesChanged();
    emit submissionsChanged();
    m_process.start(m_program, args);
    emit changed();
}

bool Session::syncRecovery()
{
    m_settings.sync();
    if (m_settings.status() == QSettings::NoError)
        return true;
    fail("Cannot synchronize recovery settings. Check local storage before sending.");
    return false;
}

bool Session::restoreRecovery()
{
    // Only kit-ready grants this process ownership. Another process may
    // have saved the same kit since this Session constructed its QSettings.
    if (!syncRecovery())
        return false;
    auto submissions = m_settings.value(kitKey("submissions")).toList();
    const auto names = m_settings.value(kitKey("names")).toMap();
    auto owners = m_owners;
    for (auto &value : submissions) {
        auto row = value.toMap();
        if (row["state"] == "submitting") {
            setState(row, row["dispatched"].toBool() ? "unknown" : "unsent");
            value = row;
        }
        // A reply drained during shutdown can be newer than the last
        // synchronized dispatch marker. Preserve the stronger binding for
        // validation, but only a participant query can advance the row.
        const auto action = row["action"].toString();
        if (action.isEmpty())
            continue;
        if (unresolved(row)) {
            const auto prior = owners.actions.value(action);
            if (row["key"].toString().isEmpty())
                row["key"] = prior.key;
            if (row["entry"].toString().isEmpty())
                row["entry"] = prior.entry;
        }
        if (!owners.observe(row["id"].toString(), row)) {
            fail("Conflicting submission identifiers in recovery settings.");
            return false;
        }
    }
    if (m_settings.status() != QSettings::NoError) {
        fail("Cannot read recovery settings. Check local storage before sending.");
        return false;
    }
    m_owners = owners;
    m_submissions = submissions;
    m_names = names;
    return true;
}

void Session::close()
{
    m_refresh.stop();
    if (!running() || m_stopping)
        return;
    m_stopping = true;
    watchActivity(false);
    interruptSubmissions(false);
    m_queue.clear();
    if (m_ready)
        syncRecovery();
    m_process.write("/quit\n");
    m_process.closeWriteChannel();
    emit changed();
}

void Session::processFinished(int code, QProcess::ExitStatus status)
{
    readOutput();
    const bool expected = m_stopping && code == 0 && status == QProcess::NormalExit;
    if (expected && m_ready && m_settings.status() == QSettings::NoError)
        m_diagnostic.clear();
    else if (!expected)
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
    interruptSubmissions(true);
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
    Batch batch{kind, command, id, {}, {}};
    batch.selection = m_selection;
    m_queue.enqueue(batch);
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
    if (m_batch.kind == "send") {
        const int index = submissionIndex(m_batch.id, m_batch.action);
        Q_ASSERT(index >= 0);
        auto row = m_submissions.at(index).toMap();
        row["dispatched"] = true;
        m_submissions[index] = row;
        if (!saveSubmissions(m_batch.id)) {
            row["dispatched"] = false;
            setState(row, "unsent");
            m_submissions[index] = row;
            publishSubmissions();
            m_busy = false;
            emit operationFinished("send", false);
            pump();
            return;
        }
    }
    const QString input = (m_batch.command.isEmpty() ? QString() : m_batch.command + "\n") + "/help\n";
    const auto bytes = input.toUtf8();
    if (m_process.write(bytes) != bytes.size()) {
        interruptSubmissions(true);
        fail("Cannot write to participant. Input is retained.");
        close();
    }
}
bool Session::targetCurrent(const Batch &batch) const
{
    if (batch.kind == "snapshot")
        return batch.count == m_historyCount
            && (!batch.actions.isEmpty() || !m_snapshots.value(batch.id).pending.isEmpty()
                || (selected() && batch.id == m_requested && batch.selection == m_selection));
    return batch.kind != "probe" || (selected() && batch.id == m_requested && batch.selection == m_selection);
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
        if (m_stopping || m_ready || !running())
            return;
        if (!restoreRecovery()) {
            close();
            return;
        }
        m_ready = true;
        m_lastKit = m_kit;
        m_lastOptions = m_options;
        m_hasKit = true;
        m_settings.setValue("lastKit", m_lastKit);
        m_settings.setValue("lastOptions", m_lastOptions);
        // A previous run could stop between saving the receipt and releasing
        // its draft. The saved revision, never the draft contents, owns it.
        releaseStagedDrafts();
        emit submissionsChanged();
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
        // comes from the participant snapshot, including late insertions.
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
        if (ok && rows != m_list) {
            m_list = rows;
            project();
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
        if (ok && m_active == m_requested && batch.selection == m_selection) {
            m_openedSelection = batch.selection;
            m_chatError.clear();
            project();
            requestSnapshot(batch.id);
        }
    } else if (ok && batch.kind == "snapshot" && targetCurrent(batch)) {
        ok = applySnapshot(batch);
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
        ok = updateSubmission(batch);
    } else if (ok && batch.kind == "help") {
        m_diagnostic = Plain::help + "\n" + Plain::hubHelp;
    }
    if (!ok && error.isEmpty() && batch.kind != "name" && batch.kind != "activity")
        m_diagnostic = "Unexpected participant response to " + batch.kind + ". Reopen if this persists.";
    if (batch.kind == "open" && !ok && batch.selection == m_selection && batch.id == m_requested)
        m_chatError = m_diagnostic;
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
    QSet<QString> ids;
    if (selected())
        ids.insert(m_active);
    for (const auto &value : m_submissions) {
        const auto row = value.toMap();
        if (unresolved(row))
            ids.insert(row["id"].toString());
    }
    for (auto it = m_snapshots.cbegin(); it != m_snapshots.cend(); ++it)
        if (!it->pending.isEmpty())
            ids.insert(it.key());
    for (const auto &id : ids)
        requestSnapshot(id);
    enqueue("refresh-end", {});
}
void Session::selectConversation(const QString &id)
{
    if (!userAction() || !Plain::fullId(id))
        return;
    m_requested = id;
    ++m_selection;
    m_chatError.clear();
    project();
    enqueue("open", Plain::command("open", {id}), id);
    emit changed();
}
void Session::requestSnapshot(const QString &id)
{
    if (!userAction() || !Plain::fullId(id))
        return;
    Batch batch{"snapshot", {}, id, {}, {}};
    batch.selection = m_selection;
    batch.count = m_historyCount;
    for (const auto &value : m_submissions) {
        const auto row = value.toMap();
        if (row["id"] == id && unresolved(row))
            batch.actions.append(row["action"].toString());
    }
    batch.command = Plain::snapshotCommand(id, batch.count, batch.actions);
    m_queue.enqueue(batch);
    pump();
}

int Session::submissionIndex(const QString &id, const QString &action) const
{
    if (!action.isEmpty()) {
        for (int i = 0; i < m_submissions.size(); ++i) {
            const auto row = m_submissions.at(i).toMap();
            if (row["id"] == id && row["action"] == action)
                return i;
        }
    }
    return -1;
}

// An action may gain a publish key, then an entry. An observed entry is
// already final, including the absence of a local action on a peer record.
bool Session::PublicationOwners::observe(const QString &id, const QVariantMap &row)
{
    const Binding next{id, row["action"].toString(), row["key"].toString(),
                       row["entry"].toString(), row.value("direction", "out").toString()};
    const auto agrees = [&](const Binding &prior) {
        return prior.id == id && prior.direction == next.direction && prior.action == next.action
            && (prior.key == next.key || (prior.key.isEmpty() && prior.entry.isEmpty()))
            && (prior.entry.isEmpty() || prior.entry == next.entry);
    };
    const auto action = actions.constFind(next.action);
    const auto key = keys.constFind(next.key);
    const auto entry = entries.constFind(next.entry);
    if ((action != actions.cend() && !agrees(*action))
        || (key != keys.cend() && !agrees(*key))
        || (entry != entries.cend() && !agrees(*entry)))
        return false;
    if (!next.action.isEmpty() && (action == actions.cend() || action->key != next.key
                                   || action->entry != next.entry))
        actions.insert(next.action, next);
    if (!next.key.isEmpty() && (key == keys.cend() || key->entry != next.entry))
        keys.insert(next.key, next);
    if (!next.entry.isEmpty() && entry == entries.cend()) {
        entries.insert(next.entry, next);
        ++counts[id];
    }
    return true;
}

// History is append-only, but a late writer position can insert a new entry
// anywhere. Only a prefix of the previous window can fall out of the tail.
static bool consistentHistory(const Plain::Snapshot &prior, const Plain::Snapshot &next)
{
    if (next.total < prior.total)
        return false;
    QHash<QString, int> previous;
    for (int i = 0; i < prior.history.size(); ++i)
        previous.insert(prior.history.at(i).toMap().value("entry").toString(), i);
    const auto previousStart = prior.total - quint64(prior.history.size());
    const auto nextStart = next.total - quint64(next.history.size());
    int seen = 0;
    for (const auto &value : next.history) {
        const auto row = value.toMap();
        const int index = previous.value(row["entry"].toString(), -1);
        if (index < 0)
            continue;
        if (seen ? index != seen : (index > 0 && previousStart + quint64(index) > nextStart))
            return false;
        const auto original = prior.history.at(index).toMap();
        for (const auto &field : {"direction", "action", "key", "text"})
            if (original[field] != row[field])
                return false;
        seen = index + 1;
    }
    return seen == prior.history.size() || (!seen && nextStart >= prior.total);
}

bool Session::applySnapshot(const Batch &batch)
{
    Plain::Snapshot snapshot;
    if (!Plain::snapshot(batch.lines, batch.id, batch.count, batch.actions, &snapshot)
        || !consistentHistory(m_snapshots.value(batch.id), snapshot))
        return false;
    auto next = m_submissions;
    auto owners = m_owners;
    for (const auto &value : snapshot.outcomes) {
        const auto status = value.toMap();
        const int i = submissionIndex(batch.id, status["action"].toString());
        if (i < 0 || !owners.observe(batch.id, status))
            return false;
        auto row = next.at(i).toMap();
        if (!unresolved(row) && row["state"] != status["state"])
            return false;
        applyDisposition(row, status);
        next[i] = row;
    }
    for (const auto &value : snapshot.history + snapshot.pending) {
        const auto item = value.toMap();
        const auto action = item["action"].toString();
        if (!owners.observe(batch.id, item))
            return false;
        const int i = submissionIndex(batch.id, action);
        if (i < 0)
            continue;
        const auto row = next.at(i).toMap();
        if (row["text"] != item["text"]
            || (item.contains("entry") && row["state"] != "saved")
            || (!item.contains("entry") && row["state"] != item["state"]))
            return false;
    }
    if (owners.counts.value(batch.id) > snapshot.total)
        return false;
    m_owners = owners;
    m_snapshots.insert(batch.id, snapshot);
    // The commit can land between /list and this snapshot. Advance its
    // preview in the same projection that retires the pending bubble.
    if (!snapshot.history.isEmpty() && next != m_submissions) {
        const auto last = snapshot.history.last().toMap();
        if (batch.actions.contains(last["action"].toString())) {
            for (auto &value : m_list) {
                auto chat = value.toMap();
                if (chat["id"] == batch.id) {
                    chat["preview"] = last["text"];
                    value = chat;
                    break;
                }
            }
        }
    }
    if (next != m_submissions) {
        m_submissions = next;
        publishSubmissions(batch.id);
    } else {
        project();
    }
    return true;
}

QVariantList Session::transcript(const QString &id) const
{
    const auto snapshot = m_snapshots.value(id);
    auto rows = snapshot.history.mid(qMax(0, snapshot.history.size() - m_historyCount));
    QSet<QString> present;
    for (auto &value : rows) {
        auto row = value.toMap();
        if (row["direction"] == "out") {
            setState(row, "saved");
            present.insert(row["action"].toString());
            value = row;
        }
    }
    // Pending work without a desktop recovery copy is still participant-owned.
    for (const auto &value : snapshot.pending) {
        auto row = value.toMap();
        const auto action = row["action"].toString();
        if (!action.isEmpty() && submissionIndex(id, action) >= 0)
            continue;
        row["direction"] = "out";
        row["time"] = "";
        setState(row, row["state"].toString());
        rows.append(row);
    }
    for (const auto &value : m_submissions) {
        auto row = value.toMap();
        const auto action = row["action"].toString();
        if (row["id"] != id || action.isEmpty() || row["state"] == "saved" || present.contains(action))
            continue;
        row["direction"] = "out";
        row["time"] = "";
        rows.append(row);
    }
    return rows;
}

void Session::project()
{
    const auto rows = selected() ? transcript(m_requested) : QVariantList{};
    if (rows != m_messages) {
        m_messages = rows;
        emit messagesChanged();
    }
    auto chats = m_list;
    for (auto &value : chats) {
        auto chat = value.toMap();
        const auto id = chat["id"].toString();
        const auto messages = id == m_requested && selected() ? rows : transcript(id);
        if (messages.isEmpty())
            continue;
        const auto item = messages.last().toMap();
        if (item["direction"] == "out" && item["state"] != "saved") {
            chat["preview"] = item["status"].toString() + " " + item["text"].toString();
            value = chat;
        }
    }
    if (chats != m_conversations) {
        m_conversations = chats;
        emit conversationsChanged();
    }
}

bool Session::saveSubmissions(const QString &owner)
{
    m_settings.setValue(kitKey("submissions"), m_submissions);
    m_settings.sync();
    if (m_settings.status() == QSettings::NoError)
        return true;
    const QString detail = "Cannot save a recovery copy. Your draft is unchanged.";
    if (!owner.isEmpty() && owner == m_requested)
        m_chatError = detail;
    fail(detail);
    return false;
}

void Session::publishSubmissions(const QString &owner)
{
    project();
    emit submissionsChanged();
    // A reply can drain after /quit, when another window can already own
    // this kit. Reconcile the saved dispatch marker at the next grant.
    if (userAction() && saveSubmissions(owner))
        releaseStagedDrafts();
    emit changed();
}

void Session::releaseStagedDrafts()
{
    bool released = false;
    for (const auto &value : m_submissions) {
        const auto row = value.toMap();
        const auto revision = row["revision"].toString();
        const auto id = row["id"].toString();
        if (revision.isEmpty() || row["key"].toString().isEmpty()
            || (row["state"] != "queued" && row["state"] != "held" && row["state"] != "saved")
            || m_settings.value(revisionKey(id)).toString() != revision)
            continue;
        m_settings.remove(draftKey(id));
        m_settings.remove(revisionKey(id));
        released = true;
    }
    if (released) {
        m_settings.sync();
        if (m_settings.status() != QSettings::NoError)
            fail("Cannot persist draft changes. Check the local status before resending.");
    }
}

void Session::interruptSubmissions(bool includeCurrent)
{
    bool interrupted = false;
    for (auto &value : m_submissions) {
        auto row = value.toMap();
        if (row["state"] != "submitting" || (!includeCurrent && row["dispatched"].toBool()))
            continue;
        setState(row, row["dispatched"].toBool() ? "unknown" : "unsent");
        value = row;
        interrupted = true;
    }
    if (interrupted)
        publishSubmissions();
}

bool Session::updateSubmission(const Batch &batch)
{
    const int index = submissionIndex(batch.id, batch.action);
    if (index < 0)
        return false;
    auto row = m_submissions.at(index).toMap();
    QVariantMap result;
    const bool valid = Plain::receipt(batch.lines, batch.id, batch.action, &result)
        && m_owners.observe(batch.id, result);
    if (valid)
        applyDisposition(row, result);
    else
        setState(row, "unknown");
    m_submissions[index] = row;
    publishSubmissions(batch.id);
    if (unresolved(row))
        requestSnapshot(batch.id);
    return valid && row["state"] == "queued";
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
    if (fromComposer && !canSend())
        return;
    const auto action = newIdentity();
    const auto command = Plain::sendCommand(id, action, text);
    if (command.isEmpty())
        return fail("Messages must be one line. Your draft is unchanged.");
    if (fromComposer && (draft() != text || !m_settings.contains(revisionKey(id))))
        setDraft(text);
    if (fromComposer && draftPending())
        return;
    if (fromComposer)
        m_chatError.clear();
    QVariantMap row{{"id", id}, {"text", text}, {"action", action}, {"dispatched", false}};
    if (fromComposer)
        row["revision"] = m_settings.value(revisionKey(id));
    setState(row, "submitting");
    if (!m_owners.observe(id, row))
        return fail("Conflicting local submission identifier.");
    m_submissions.append(row);
    if (!saveSubmissions(fromComposer ? id : QString())) {
        m_submissions.removeLast();
        m_settings.setValue(kitKey("submissions"), m_submissions);
        return;
    }
    Batch batch{"send", command, id, {}, {}};
    batch.action = action;
    m_queue.enqueue(batch);
    project();
    emit submissionsChanged();
    emit changed();
    pump();
}
void Session::saveNames()
{
    if (!userAction())
        return;
    m_settings.setValue(kitKey("names"), m_names);
    m_settings.sync();
    if (m_settings.status() != QSettings::NoError)
        fail("Cannot save invitation names. Check local storage.");
}

void Session::queueName(const QString &id, const QString &name)
{
    m_queue.enqueue({"name", Plain::command("name", {id, name}), id, name, {}});
    pump();
}

bool Session::applyInvitations(const QStringList &lines)
{
    QVariantList rows;
    if (!Plain::linkedInvitations(lines, &rows))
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
    project();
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
