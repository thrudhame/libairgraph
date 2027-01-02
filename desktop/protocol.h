#pragma once

#include <QStringList>
#include <QVariantList>
#include <QVariantMap>

namespace Plain {
enum class ProbeOutput { None, Status, Metric };
extern const QString help;
extern const QString hubHelp;
bool singleLine(const QString &value);
bool fullId(const QString &value);
QString cardText(const QByteArray &bytes);
QByteArray cardBytes(const QString &text);
bool cardShape(const QString &value);
QString command(const QString &verb, const QStringList &arguments = {});
QStringList arguments(const QString &kit, const QVariantMap &options, QString *error,
                      QString *resolvedKit = nullptr);
QStringList normalizedLines(const QStringList &lines);
QString recentTail(const QString &text);
ProbeOutput probeOutput(const QString &line);
bool countedRows(const QStringList &lines, const QString &tag, int fields,
                 const QStringList &keys, QVariantList *result);
QVariantList history(const QStringList &lines);
struct Snapshot {
    QVariantList history, pending, outcomes;
    quint64 total = 0;
};
QString sendCommand(const QString &id, const QString &action, const QString &text);
QString snapshotCommand(const QString &id, int count, const QStringList &actions);
bool receipt(const QStringList &lines, const QString &id, const QString &action, QVariantMap *result);
bool snapshot(const QStringList &lines, const QString &id, int count, const QStringList &actions,
              Snapshot *result);
bool linkedInvitations(const QStringList &lines, QVariantList *result);
QVariantMap invitationShortcut(const QVariantList &rows, const QVariantList &chats);
QString requestId(const QStringList &lines);
bool invitations(const QStringList &lines, QVariantList *result);
QString invitationTitle(const QVariantMap &row);
bool conversations(const QStringList &lines, QVariantList *result);
bool activity(const QStringList &lines, QVariantMap *result);
QString namedConversation(const QString &event);
QString openedId(const QStringList &lines);
QString acceptedId(const QStringList &lines, const QString &thread);
QString error(const QStringList &lines);
bool isEvent(const QString &line);
QString capability(const QString &status);
}
