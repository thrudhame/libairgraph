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
bool cardShape(const QString &value);
QString command(const QString &verb, const QStringList &arguments = {});
QStringList arguments(const QString &kit, const QVariantMap &options, QString *error);
QStringList normalizedLines(const QStringList &lines);
QString recentTail(const QString &text);
ProbeOutput probeOutput(const QString &line);
bool countedRows(const QStringList &lines, const QString &tag, int fields,
                 const QStringList &keys, QVariantList *result);
QVariantList history(const QStringList &lines);
QString openedId(const QStringList &lines);
QString acceptedId(const QStringList &lines);
QString error(const QStringList &lines);
bool isEvent(const QString &line);
QString capability(const QString &status);
}
