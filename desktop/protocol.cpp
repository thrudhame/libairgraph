#include "protocol.h"

#include <QRegularExpression>

namespace Plain {
const QString help = QStringLiteral("/list | /card | /connect <airgraph1:...> [intro...] | /knocks | /accept <knock ID or unique hex prefix> | /open <target> | /send <target> <text> | /history [n] | /name <conversation ID or unique hex prefix> <nickname> | /probe [n] | /help | /quit");
const QString hubHelp = QStringLiteral("Startup options: --distribution-centre (tenant every floor shelf) | --shelf-limit <BYTES|disk> | --no-input (plain output until interrupted)");

bool singleLine(const QString &value)
{
    return !value.contains('\r') && !value.contains('\n') && !value.contains(QChar(0));
}

bool fullId(const QString &value)
{
    static const QRegularExpression expression(QStringLiteral("^[0-9a-f]{64}$"));
    return expression.match(value).hasMatch();
}

bool cardShape(const QString &value)
{
    // Only a format preflight. The bundled participant owns card validation.
    static const QRegularExpression expression(QStringLiteral("^airgraph1:[A-Za-z0-9_-]{1722}$"));
    return singleLine(value) && expression.match(value).hasMatch();
}

QString command(const QString &verb, const QStringList &arguments)
{
    static const QStringList verbs = {"open", "send", "name", "connect", "accept",
                                      "history", "probe", "list", "knocks", "card"};
    if (!verbs.contains(verb))
        return {};
    for (const auto &argument : arguments)
        if (!singleLine(argument))
            return {};
    return "/" + verb + (arguments.isEmpty() ? QString() : " " + arguments.join(' '));
}

QStringList arguments(const QString &kit, const QVariantMap &options, QString *error)
{
    QStringList result = {"--plain", "--data", kit};
    if (kit.isEmpty() || !singleLine(kit)) {
        *error = "Choose a data folder without line breaks.";
        return {};
    }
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
        for (const auto &value : options.value(key).toStringList()) {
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

QString acceptedId(const QStringList &lines)
{
    for (const auto &line : lines) {
        const auto columns = line.split('\t', Qt::KeepEmptyParts);
        if (columns.size() == 3 && (columns[0] == "accepted" || columns[0] == "already-accepted")
            && fullId(columns[1]) && fullId(columns[2]))
            return columns[2];
    }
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
        || line.startsWith('[') || line.startsWith("Inbound ") || line.startsWith("Outbound ");
}

QString capability(const QString &status)
{
    static const QMap<QString, QString> descriptions = {
        {"ready-for-first-send", "Ready for first message. Sending starts the opening controls."},
        {"ready", "Ready to chat. History below contains local commits, not delivery receipts."},
        {"opening", "Opening. Initial controls are being placed; please wait."},
        {"awaiting-witness", "Awaiting witness. A reply arrived; the root still needs to settle."},
        {"listener", "Listener (read only). This identity cannot send here."},
        {"opening-failed", "Opening failed. Queued text is retained locally, not shown as sent."}
    };
    return descriptions.value(status, "Choose a conversation or add a contact to begin.");
}
}
