#include "protocol.h"

#include <QDir>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRegularExpression>
#include <QSet>

namespace Plain {
const QString help = QStringLiteral("/list | /card | /connect <airgraph1:...> [intro...] | /knocks | /cancel <request ID or unique hex prefix> | /accept <knock ID or unique hex prefix> | /open <target> | /send <target> <text> | /history [n] | /name <conversation ID or unique hex prefix> <nickname> | /probe [n] | /activity | /help | /quit");
const QString hubHelp = QStringLiteral("Startup options: --distribution-centre (tenant every floor shelf) | --shelf-limit <BYTES|disk> | --no-input (plain output until interrupted) | --activity (local box activity)");

bool singleLine(const QString &value)
{
    return !value.contains('\r') && !value.contains('\n') && !value.contains(QChar(0));
}

bool fullId(const QString &value)
{
    static const QRegularExpression expression(QStringLiteral("^[0-9a-f]{64}\\z"));
    return expression.match(value).hasMatch();
}

static const QString cardPrefix = QStringLiteral("airgraph1:");

QString cardText(const QByteArray &bytes)
{
    // Canonical CBOR [bstr32, bstr32, bstr32]. The participant validates the keys.
    if (bytes.size() != 103 || bytes[0] != char(0x83))
        return {};
    for (int offset = 1; offset < bytes.size(); offset += 34)
        if (bytes[offset] != 0x58 || bytes[offset + 1] != 0x20)
            return {};
    return cardPrefix + QString::fromLatin1(bytes.toBase64(QByteArray::Base64UrlEncoding
                                                          | QByteArray::OmitTrailingEquals));
}

QByteArray cardBytes(const QString &text)
{
    if (text.size() != cardPrefix.size() + 138 || !text.startsWith(cardPrefix))
        return {};
    const auto bytes = QByteArray::fromBase64(text.mid(cardPrefix.size()).toLatin1(),
        QByteArray::Base64UrlEncoding | QByteArray::AbortOnBase64DecodingErrors);
    // Also reject aliases with nonzero unused bits in the final character.
    return cardText(bytes) == text ? bytes : QByteArray();
}

bool cardShape(const QString &value)
{
    return !cardBytes(value).isEmpty();
}

QString command(const QString &verb, const QStringList &arguments)
{
    static const QStringList verbs = {"open", "send", "name", "connect", "accept", "cancel",
                                      "history", "probe", "list", "knocks", "card", "activity"};
    if (!verbs.contains(verb))
        return {};
    for (const auto &argument : arguments)
        if (!singleLine(argument))
            return {};
    return "/" + verb + (arguments.isEmpty() ? QString() : " " + arguments.join(' '));
}

QStringList normalizedLines(const QStringList &lines)
{
    QStringList result;
    for (const auto &line : lines) {
        const auto value = line.trimmed();
        if (!value.isEmpty())
            result << value;
    }
    return result;
}

QString recentTail(const QString &text)
{
    constexpr int limit = 64 * 1024;
    int cut = qMax(0, text.size() - limit);
    if (cut > 0 && text[cut].isLowSurrogate() && text[cut - 1].isHighSurrogate())
        ++cut;
    return text.mid(cut);
}

ProbeOutput probeOutput(const QString &line)
{
    static const QRegularExpression timestamp(QStringLiteral("^\\[(?:[0-9]{2}:[0-9]{2}|--:--)\\]"));
    // Labels may contain brackets. Match the complete participant format, not
    // a marker somewhere in a label or message, and reject live timestamps first.
    static const QRegularExpression status(QStringLiteral(
        R"(^\[[^\r\n]+\] Probe (?:summary: [0-9]+/[0-9]+ replies\.|[0-9]+ submitted \(send_ms=-?[0-9]+\)\.|[0-9]+ timed out after 10 minutes\.|[0-9]+: there=-?[0-9]+ms back=-?[0-9]+ms rtt=-?[0-9]+ms \(one-way uncorrected; send_ms=-?[0-9]+ bot_recv_ms=-?[0-9]+ bot_send_ms=-?[0-9]+ recv_ms=-?[0-9]+ reply_entry=[0-9a-f]{64}\))$)"));
    static const QRegularExpression metric(QStringLiteral(
        R"(^\[[^\r\n]+\] (?:there \(uncorrected\)|back \(uncorrected\)|round trip) ms: min=-?[0-9]+ median=-?[0-9]+ p90=-?[0-9]+ max=-?[0-9]+$)"));
    if (timestamp.match(line).hasMatch())
        return ProbeOutput::None;
    if (status.match(line).hasMatch())
        return ProbeOutput::Status;
    return metric.match(line).hasMatch() ? ProbeOutput::Metric : ProbeOutput::None;
}

// Resolve the existing ancestor even when the participant will create the
// kit. A relative spelling or a directory alias must not own recovery data.
static QString kitDirectory(const QString &kit)
{
    if (kit.isEmpty() || !singleLine(kit) || kit.startsWith(':'))
        return {};
    QFileInfo ancestor(QDir::current().absoluteFilePath(QDir::fromNativeSeparators(kit)));
    QStringList missing;
    while (!ancestor.exists()) {
        if (ancestor.isSymLink() || ancestor.isRoot() || ancestor.path() == ancestor.filePath())
            return {};
        missing.prepend(ancestor.fileName());
        ancestor = QFileInfo(ancestor.path());
    }
    const auto root = ancestor.canonicalFilePath();
    if (!ancestor.isDir() || root.isEmpty())
        return {};
    const auto path = QDir::cleanPath(QDir(root).filePath(missing.join('/')));
    return singleLine(path) && QDir::isAbsolutePath(path) ? path : QString();
}

QStringList arguments(const QString &kit, const QVariantMap &options, QString *error, QString *resolvedKit)
{
    error->clear();
    const auto directory = kitDirectory(kit);
    if (directory.isEmpty()) {
        *error = "Choose a valid data folder without line breaks.";
        return {};
    }
    if (resolvedKit)
        *resolvedKit = directory;
    QStringList result = {"--plain", "--local-first", "--activity", "--data", directory};
    const QStringList values = {"dns", "ip", "port", "profile", "shelf-limit"};
    for (const auto &key : values) {
        const QString value = options.value(key).toString();
        if (!singleLine(value)) {
            *error = "Startup arguments cannot contain line breaks.";
            return {};
        }
        if (!value.isEmpty())
            result << "--" + key << value;
    }
    for (const auto &key : {QStringLiteral("seed"), QStringLiteral("domain")}) {
        for (const auto &value : normalizedLines(options.value(key).toStringList())) {
            if (value.isEmpty() || !singleLine(value)) {
                *error = "Each seed or domain must be a nonempty single line.";
                return {};
            }
            result << "--" + key << value;
        }
    }
    for (const auto &key : {QStringLiteral("trace"), QStringLiteral("distribution-centre")})
        if (options.value(key).toBool())
            result << "--" + key;
    return result;
}

bool countedRows(const QStringList &lines, const QString &tag, int fields,
                 const QStringList &keys, QVariantList *result)
{
    for (int start = 0; start < lines.size(); ++start) {
        const auto header = lines[start].split('\t', Qt::KeepEmptyParts);
        if (header.size() != 2 || header[0] != tag)
            continue;
        bool ok = false;
        const int count = header[1].toInt(&ok);
        if (!ok || count < 0 || count > lines.size() - start - 1)
            return false;
        QVariantList rows;
        for (int i = 0; i < count; ++i) {
            const auto columns = lines[start + 1 + i].split('\t', Qt::KeepEmptyParts);
            if (columns.size() != fields || keys.size() != fields)
                return false;
            QVariantMap row;
            for (int j = 0; j < fields; ++j)
                row.insert(keys[j], columns[j]);
            if (!fullId(row.value(tag == "knocks" ? "thread" : "id").toString()))
                return false;
            if (tag == "knocks" && !fullId(row.value("fingerprint").toString()))
                return false;
            rows.append(row);
        }
        *result = rows;
        return true;
    }
    return false;
}

QString requestId(const QStringList &lines)
{
    if (lines.size() != 2 || lines.first() != "Knock queued.")
        return {};
    const auto fields = lines.last().split('\t');
    return fields.size() == 2 && fields[0] == "request" && fullId(fields[1]) ? fields[1] : QString();
}

bool invitations(const QStringList &lines, QVariantList *result)
{
    QVariantList rows;
    if (!countedRows(lines, "knocks", 5, {"direction", "thread", "fingerprint", "state", "intro"}, &rows)
        || lines.first() != "knocks\t" + QString::number(rows.size()))
        return false;

    static const QMap<QString, QStringList> states = {
        {"Pending", {"checking", "pq-key-unavailable", "conflict"}},
        {"Inbound", {"unverified", "accepted", "expired", "conflict"}},
        {"Outbound", {"outbound", "reply-received", "expired", "conflict"}}
    };
    QHash<QString, int> threads;
    QSet<QString> requests, linked, conversations;
    for (int i = 0; i < rows.size(); ++i) {
        auto row = rows[i].toMap();
        const auto direction = row["direction"].toString();
        const auto id = row["thread"].toString();
        if (!states.value(direction).contains(row["state"].toString()) || threads.contains(id))
            return false;
        threads.insert(id, i);
        if (direction == "Pending")
            row["request"] = id;
        rows[i] = row;
    }
    // A settled receipt may still link an installed conversation even
    // after its row is gone. Do not join by position or by fingerprint.
    for (int i = rows.size() + 1; i < lines.size(); ++i) {
        const auto fields = lines[i].split('\t');
        if (fields.size() != 4 || fields[0] != "contact-link")
            return false;
        const auto request = fields[1], thread = fields[2], conversation = fields[3];
        if (!fullId(request) || !fullId(thread) || request == thread
            || threads.contains(request) || linked.contains(request) || requests.contains(thread)
            || requests.contains(request) || linked.contains(thread)
            || (conversation != "-" && (!fullId(conversation) || conversations.contains(conversation))))
            return false;
        requests.insert(request);
        linked.insert(thread);
        const int index = threads.value(thread, -1);
        QVariantMap row;
        if (index >= 0) {
            row = rows[index].toMap();
            if (row["direction"] != "Outbound"
                || (row["state"] == "outbound" && conversation != "-")
                || (row["state"] == "reply-received" && conversation == "-"))
                return false;
        } else {
            if (conversation == "-")
                continue;
            row = {{"direction", "Outbound"}, {"thread", thread}, {"state", "reply-received"}};
        }
        row["request"] = request;
        if (conversation != "-") {
            conversations.insert(conversation);
            row["conversation"] = conversation;
        }
        if (index >= 0)
            rows[index] = row;
        else
            rows.append(row);
    }
    *result = rows;
    return true;
}

bool linkedInvitations(const QStringList &lines, QVariantList *result)
{
    // The ordinary /knocks count excludes links (including retired receipts).
    // A complete row table alone cannot establish that the last link arrived.
    if (lines.size() < 2)
        return false;
    bool ok = false;
    const auto rows = lines.first().section('\t', 1).toInt(&ok);
    if (!ok || rows < 0 || rows > lines.size() - 2
        || lines.last() != "contact-links\t" + QString::number(lines.size() - rows - 2))
        return false;
    return invitations(lines.mid(0, lines.size() - 1), result);
}

QVariantMap invitationShortcut(const QVariantList &rows, const QVariantList &chats)
{
    QSet<QString> listed;
    for (const auto &chat : chats)
        listed.insert(chat.toMap().value("id").toString());
    QVariantMap single;
    bool repair = false;
    int open = 0;
    for (const auto &value : rows) {
        const auto row = value.toMap();
        const auto state = row.value("state").toString();
        const bool outgoing = row.value("direction") == "Pending" || state == "outbound"
            || (state == "reply-received" && !listed.contains(row.value("conversation").toString()));
        if (row.value("nameIssue").toBool())
            repair = true;
        else if (!outgoing && state != "unverified")
            continue;
        ++open;
        if (outgoing)
            single = row;
    }
    if (!open)
        return {};
    if (!repair && open == 1 && !single.isEmpty())
        return {{"key", single["key"]}, {"title", single["title"]}, {"symbol", "clock"}};
    return {{"title", repair ? "Check local nickname" : "View invitations"}, {"symbol", "message"}};
}

QString invitationTitle(const QVariantMap &row)
{
    const auto state = row.value("state").toString();
    if (state == "outbound") {
        const auto name = row.value("nickname").toString();
        return name.isEmpty() ? "Waiting for acceptance" : "Waiting for " + name;
    }
    if (state == "reply-received") {
        const auto status = row.value("status").toString();
        return status == "ready" || status == "ready-for-first-send" ? "Ready to chat" : "Reply received";
    }
    static const QMap<QString, QString> titles = {
        {"unverified", "New invitation"}, {"accepted", "Invitation accepted"},
        {"checking", "Checking contact key"}, {"pq-key-unavailable", "Contact key unavailable"},
        {"conflict", "Conflicting contact keys"}, {"expired", "Invitation expired"}
    };
    return titles.value(state);
}

static bool decimal(const QString &text, quint64 *value)
{
    bool ok;
    *value = text.toULongLong(&ok);
    return ok && QString::number(*value) == text;
}

static bool actionId(const QString &action)
{
    static const QRegularExpression pattern("^[0-9a-f]{32}\\z");
    return pattern.match(action).hasMatch();
}

static bool publishKey(const QString &key)
{
    quint64 number;
    return decimal(key, &number) && number != 0;
}

static QString jsonCommand(const QString &verb, const QJsonObject &body)
{
    return "/" + verb + " " + QString::fromUtf8(QJsonDocument(body).toJson(QJsonDocument::Compact));
}

QString sendCommand(const QString &id, const QString &action, const QString &text)
{
    if (!fullId(id) || !actionId(action) || !singleLine(text) || text.trimmed().isEmpty())
        return {};
    return jsonCommand("desktop-send", {{"id", id}, {"action", action}, {"text", text}});
}

QString snapshotCommand(const QString &id, int count, const QStringList &actions)
{
    if (!fullId(id) || count < 0)
        return {};
    return jsonCommand("desktop-snapshot", {{"id", id}, {"count", count},
                                            {"actions", QJsonArray::fromStringList(actions)}});
}

static QJsonObject response(const QStringList &lines, const QString &tag)
{
    if (lines.size() != 1 || !lines.first().startsWith(tag + "\t"))
        return {};
    return QJsonDocument::fromJson(lines.first().mid(tag.size() + 1).toUtf8()).object();
}

static bool strings(const QJsonObject &row, const QStringList &fields)
{
    if (row.size() != fields.size())
        return false;
    for (const auto &field : fields)
        if (!row.value(field).isString())
            return false;
    return true;
}

static bool pendingState(const QString &state)
{
    return state == "queued" || state == "held" || state == "unknown";
}

static bool outcome(const QJsonObject &row)
{
    if (!strings(row, {"action", "entry", "key", "state"}) || !actionId(row["action"].toString()))
        return false;
    const auto state = row["state"].toString(), key = row["key"].toString();
    const auto entry = row["entry"].toString();
    if (state == "saved")
        return publishKey(key) && fullId(entry);
    if (state == "rejected" || state == "unknown")
        return entry.isEmpty() && (key.isEmpty() || publishKey(key));
    return pendingState(state) && entry.isEmpty() && publishKey(key);
}

bool receipt(const QStringList &lines, const QString &id, const QString &action, QVariantMap *result)
{
    auto body = lines;
    if (body.size() == 2 && body.first().startsWith("error: "))
        body.removeFirst();
    auto row = response(body, "desktop-send");
    if (!fullId(id) || row.take("id").toString() != id || !outcome(row)
        || row["action"].toString() != action || row["state"] == "saved"
        || (body.size() != lines.size() && row["state"] == "queued"))
        return false;
    *result = row.toVariantMap();
    return true;
}

bool snapshot(const QStringList &lines, const QString &id, int count, const QStringList &actions,
              Snapshot *result)
{
    const auto body = response(lines, "desktop-snapshot");
    quint64 total;
    if (body.size() != 7 || !fullId(id) || body["id"].toString() != id || count < 0
        || !decimal(body["total"].toString(), &total)
        || body["count"].toInt(-1) != count || !body["history"].isArray()
        || !body["pending"].isArray() || !body["outcomes"].isArray())
        return false;
    const auto history = body["history"].toArray(), pending = body["pending"].toArray();
    const auto outcomes = body["outcomes"].toArray();
    if (quint64(history.size()) != qMin(total, quint64(count)) || outcomes.size() != actions.size()
        || body["pendingCount"].toString() != QString::number(pending.size()))
        return false;
    QSet<QString> entries, keys, queried;
    QHash<QString, QJsonObject> indexed;
    static const QRegularExpression time("^(?:[01][0-9]|2[0-3]):[0-5][0-9]\\z");
    for (const auto &value : history) {
        const auto row = value.toObject();
        const auto action = row["action"].toString(), entry = row["entry"].toString();
        const auto key = row["key"].toString(), stamp = row["time"].toString();
        if (!strings(row, {"entry", "time", "direction", "text", "action", "key"})
            || !fullId(entry) || entries.contains(entry)
            || (stamp != "--:--" && !time.match(stamp).hasMatch())
            || (row["direction"] != "in" && row["direction"] != "out"))
            return false;
        entries.insert(entry);
        if (action.isEmpty() && key.isEmpty())
            continue;
        if (row["direction"] != "out" || !actionId(action) || indexed.contains(action)
            || !publishKey(key) || keys.contains(key))
            return false;
        keys.insert(key);
        indexed.insert(action, {{"action", action}, {"state", "saved"}, {"entry", entry}, {"key", key}});
    }
    for (const auto &value : pending) {
        const auto row = value.toObject();
        const auto action = row["action"].toString(), key = row["key"].toString();
        if (!strings(row, {"key", "action", "text", "state"}) || !publishKey(key)
            || keys.contains(key) || !pendingState(row["state"].toString())
            || (!action.isEmpty() && (!actionId(action) || indexed.contains(action))))
            return false;
        keys.insert(key);
        if (!action.isEmpty())
            indexed.insert(action, {{"action", action}, {"state", row["state"]}, {"key", key}, {"entry", ""}});
    }
    for (int i = 0; i < outcomes.size(); ++i) {
        const auto row = outcomes.at(i).toObject();
        const auto action = row["action"].toString(), key = row["key"].toString();
        if (!outcome(row) || action != actions.at(i) || queried.contains(action))
            return false;
        queried.insert(action);
        if (indexed.contains(action)) {
            if (indexed.value(action) != row)
                return false;
            continue;
        }
        if ((pendingState(row["state"].toString()) && (row["state"] != "unknown" || !key.isEmpty()))
            || (!key.isEmpty() && keys.contains(key)))
            return false;
        if (!key.isEmpty())
            keys.insert(key);
        if (row["state"] == "saved") {
            const auto entry = row["entry"].toString();
            if (entries.contains(entry) || quint64(entries.size()) >= total)
                return false;
            entries.insert(entry);
        }
    }
    *result = {history.toVariantList(), pending.toVariantList(), outcomes.toVariantList(), total};
    return true;
}

static const QMap<QString, QString> capabilities = {
    {"ready-for-first-send", "Ready for first message. Sending starts the opening controls."},
    {"ready", "Ready to chat. History below contains local commits, not delivery receipts."},
    {"opening", "Opening. Initial controls are being placed; please wait."},
    {"awaiting-witness", "Awaiting witness. A reply arrived; the root still needs to settle."},
    {"listener", "Listener (read only). This identity cannot send here."},
    {"opening-failed", "Opening failed. Queued text is retained locally, not shown as sent."}
};

bool conversations(const QStringList &lines, QVariantList *result)
{
    QVariantList rows;
    if (!countedRows(lines, "conversations", 8,
                     {"label", "shortId", "unread", "preview", "status", "peer", "id", "origin"}, &rows)
        || lines.size() != rows.size() + 1
        || lines.first() != "conversations\t" + QString::number(rows.size()))
        return false;
    static const QSet<QString> peers = {"-", "peer-ready", "awaiting-proof", "awaiting-peer-genesis"};
    QSet<QString> ids;
    for (auto &value : rows) {
        auto row = value.toMap();
        const auto id = row["id"].toString();
        const auto origin = row.take("origin").toString();
        quint64 unread;
        if (ids.contains(id) || row["shortId"] != id.left(8)
            || !decimal(row["unread"].toString(), &unread)
            || row["label"].toString().isEmpty() || !singleLine(row["label"].toString())
            || !singleLine(row["preview"].toString())
            || !peers.contains(row["peer"].toString())
            || !capabilities.contains(row["status"].toString())
            || (origin != "named" && origin != "unnamed"))
            return false;
        ids.insert(id);
        row["named"] = origin == "named";
        row["display"] = origin == "named" ? row["label"].toString() : QString("Unnamed chat");
        value = row;
    }
    *result = rows;
    return true;
}

bool activity(const QStringList &lines, QVariantMap *result)
{
    if (lines.isEmpty() || lines.first() != "activity\t" + QString::number(lines.size() - 1))
        return false;

    // Keep opaque labels as strings in QML: JavaScript numbers cannot
    // distinguish adjacent u64s. Use numeric order only during validation.
    QHash<QString, QString> owners;
    QVariantList shelves, boxes, recent;
    quint64 lastShelf = 0, lastBox = 0, lastEvent = 0;
    int held = 0;
    for (int i = 1; i < lines.size(); ++i) {
        const auto fields = lines[i].split('\t');
        if (fields.size() != 5)
            return false;
        const auto &kind = fields[0], &owner = fields[3];
        quint64 shelf, box, sequence;
        if (!decimal(fields[1], &shelf) || !shelf || !decimal(fields[2], &box) || !box
            || !decimal(fields[4], &sequence)
            || (owner != "local" && owner != "incoming" && owner != "unknown")
            || owners.value(fields[2], owner) != owner)
            return false;
        owners.insert(fields[2], owner);
        QVariantMap row{{"shelf", fields[1]}, {"box", fields[2]}, {"owner", owner}};
        if (kind == "held") {
            if (sequence || lastEvent || shelf < lastShelf || (shelf == lastShelf && box <= lastBox))
                return false;
            if (shelf != lastShelf && !boxes.isEmpty()) {
                shelves.append(QVariantMap{{"shelf", QString::number(lastShelf)}, {"boxes", boxes}});
                boxes.clear();
            }
            boxes.append(row);
            lastShelf = shelf;
            lastBox = box;
            ++held;
        } else {
            if ((kind != "created" && kind != "received" && kind != "sent")
                || (kind == "created" && owner != "local")
                || !sequence || (lastEvent && sequence >= lastEvent))
                return false;
            lastEvent = sequence;
            row["kind"] = kind;
            row["sequence"] = fields[4];
            recent.append(row);
        }
    }
    if (!boxes.isEmpty())
        shelves.append(QVariantMap{{"shelf", QString::number(lastShelf)}, {"boxes", boxes}});
    *result = {{"shelves", shelves}, {"held", held}, {"recent", recent}};
    return true;
}

QString namedConversation(const QString &event)
{
    // The optional fifth field is emitted only for an explicit nickname.
    const auto fields = event.split('\t');
    if (fields.size() == 5 && fields[0] == "conversation-changed"
        && fullId(fields[1]) && !fields[4].isEmpty())
        return fields[1];
    return {};
}

QVariantList history(const QStringList &lines)
{
    static const QRegularExpression expression(QStringLiteral("^history \\[([^\\]]+)\\] (in|out): (.*)$"));
    QVariantList rows;
    for (const auto &line : lines) {
        const auto match = expression.match(line);
        if (match.hasMatch())
            rows.append(QVariantMap{{"time", match.captured(1)}, {"direction", match.captured(2)},
                                    {"text", match.captured(3)}});
    }
    return rows;
}

QString openedId(const QStringList &lines)
{
    for (const auto &line : lines) {
        const auto columns = line.split('\t', Qt::KeepEmptyParts);
        if (columns.size() == 4 && columns[0] == "opened" && fullId(columns[1]))
            return columns[1];
    }
    return {};
}

QString acceptedId(const QStringList &lines, const QString &thread)
{
    if (lines.size() != 1)
        return {};
    const auto columns = lines.first().split('\t');
    if (columns.size() == 3 && (columns[0] == "accepted" || columns[0] == "already-accepted")
        && fullId(thread) && columns[1] == thread && fullId(columns[2]))
        return columns[2];
    return {};
}

QString error(const QStringList &lines)
{
    for (const auto &line : lines)
        if (line.startsWith("error:"))
            return line.mid(6).trimmed();
    return {};
}

bool isEvent(const QString &line)
{
    // Never inspect message bodies for tags. User text is prefixed by [HH:MM].
    return line.startsWith("network\t") || line.startsWith("conversation-changed\t")
        || line.startsWith("acceptance-candidate\t") || line.startsWith("send-submitted\t")
        || line.startsWith("Knock received ")
        || line.startsWith('[') || line.startsWith("Inbound ") || line.startsWith("Outbound ");
}

QString capability(const QString &status)
{
    return capabilities.value(status, "Choose a conversation or add a contact to begin.");
}
}
