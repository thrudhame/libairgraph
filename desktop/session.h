#pragma once

#include "protocol.h"

#include <QHash>
#include <QObject>
#include <QProcess>
#include <QQueue>
#include <QSet>
#include <QSettings>
#include <QTimer>
#include <QUrl>
#include <QVariantList>
#include <QVariantMap>

class Session : public QObject
{
    Q_OBJECT
    Q_PROPERTY(bool running READ running NOTIFY changed)
    Q_PROPERTY(bool ready READ ready NOTIFY changed)
    Q_PROPERTY(bool stopping READ stopping NOTIFY changed)
    Q_PROPERTY(bool serveOnly READ serveOnly NOTIFY changed)
    Q_PROPERTY(QString network READ network NOTIFY changed)
    Q_PROPERTY(QString networkLabel READ networkLabel NOTIFY changed)
    Q_PROPERTY(QString diagnostic READ diagnostic NOTIFY changed)
    Q_PROPERTY(QString card READ card NOTIFY changed)
    Q_PROPERTY(QString fingerprint READ fingerprint NOTIFY changed)
    Q_PROPERTY(QString activeId READ activeId NOTIFY changed)
    Q_PROPERTY(QString requestedId READ requestedId NOTIFY changed)
    Q_PROPERTY(QString activeLabel READ activeLabel NOTIFY changed)
    Q_PROPERTY(QString capability READ capability NOTIFY changed)
    Q_PROPERTY(QString peerStatus READ peerStatus NOTIFY changed)
    Q_PROPERTY(bool canUseNetwork READ canUseNetwork NOTIFY changed)
    Q_PROPERTY(bool canProbe READ canProbe NOTIFY changed)
    Q_PROPERTY(bool canSend READ canSend NOTIFY changed)
    Q_PROPERTY(QString draft READ draft WRITE setDraft NOTIFY changed)
    Q_PROPERTY(bool draftPending READ draftPending NOTIFY changed)
    Q_PROPERTY(QString chatError READ chatError NOTIFY changed)
    Q_PROPERTY(QVariantMap invitationShortcut READ invitationShortcut NOTIFY changed)
    Q_PROPERTY(QString defaultKit READ defaultKit CONSTANT)
    Q_PROPERTY(QString lastKit READ lastKit NOTIFY changed)
    Q_PROPERTY(QVariantMap lastOptions READ lastOptions NOTIFY changed)
    Q_PROPERTY(bool acting READ acting NOTIFY changed)
    Q_PROPERTY(QString dialOutput READ dialOutput NOTIFY changed)
    Q_PROPERTY(QVariantList conversations READ conversations NOTIFY conversationsChanged)
    Q_PROPERTY(QVariantList knocks READ knocks NOTIFY knocksChanged)
    Q_PROPERTY(QVariantList messages READ messages NOTIFY messagesChanged)
    Q_PROPERTY(QVariantList submissions READ submissions NOTIFY submissionsChanged)
    Q_PROPERTY(QVariantMap activity READ activity NOTIFY activityChanged)
    Q_PROPERTY(bool activityFailed READ activityFailed NOTIFY activityChanged)
public:
    explicit Session(QObject *parent = nullptr);
    ~Session() override;
    bool running() const;
    bool ready() const { return m_ready; }
    bool stopping() const { return m_stopping; }
    bool serveOnly() const { return m_serveOnly; }
    QString network() const { return m_network; }
    QString networkLabel() const;
    QString diagnostic() const;
    QString card() const { return m_card; }
    QString fingerprint() const { return m_fingerprint; }
    QString activeId() const { return m_active; }
    QString requestedId() const { return m_requested; }
    QString activeLabel() const;
    QString capability() const;
    QString peerStatus() const;
    bool canUseNetwork() const;
    bool canProbe() const;
    bool canSend() const;
    QString draft() const;
    bool draftPending() const;
    QString chatError() const { return m_chatError; }
    QVariantMap invitationShortcut() const;
    void setDraft(const QString &text);
    Q_INVOKABLE void editRejected(const QString &action);
    QString defaultKit() const;
    QString lastKit() const;
    QVariantMap lastOptions() const { return m_lastOptions; }
    bool acting() const { return m_acting; }
    QString dialOutput() const;
    QVariantList conversations() const { return m_conversations; }
    QVariantList knocks() const { return m_knocks; }
    QVariantList messages() const { return m_messages; }
    QVariantList submissions() const { return m_submissions; }
    QVariantMap activity() const { return m_activity; }
    bool activityFailed() const { return m_activityFailed; }
    void setProgram(const QString &program) { m_program = program; }
    Q_INVOKABLE QString folderPath(const QUrl &url) const { return url.toLocalFile(); }
    Q_INVOKABLE void start(const QString &kit, const QVariantMap &options = {});
    Q_INVOKABLE void resume();
    Q_INVOKABLE void close();
    Q_INVOKABLE void refresh();
    Q_INVOKABLE void watchActivity(bool visible);
    Q_INVOKABLE void refreshActivity();
    Q_INVOKABLE void selectConversation(const QString &id);
    Q_INVOKABLE void send(const QString &id, const QString &text);
    Q_INVOKABLE void sendToId(const QString &id, const QString &text);
    Q_INVOKABLE void rename(const QString &id, const QString &name);
    Q_INVOKABLE void invite(const QString &card, const QString &intro, const QString &nickname = {});
    Q_INVOKABLE void accept(const QString &thread);
    Q_INVOKABLE void cancel(const QString &request);
    Q_INVOKABLE void historyCount(int count);
    Q_INVOKABLE void probe(int count);
    Q_INVOKABLE void showHelp();
    Q_INVOKABLE void dialInfo(const QString &domain, const QString &nameSpace);
signals:
    void changed();
    void conversationsChanged();
    void knocksChanged();
    void messagesChanged();
    void submissionsChanged();
    void activityChanged();
    void stopped();
    void opened();
    void invitationSaved(const QString &request);
    void invitationAccepted(const QString &id);
    void namingFinished(const QString &id, const QString &message);
    void operationFinished(const QString &kind, bool ok);
private:
    // Immutable identifiers only. A history window is a view, not the
    // lifetime of a binding. Never retain a second copy of message bodies.
    struct PublicationOwners {
        struct Binding {
            QString id, action, key, entry, direction;
        };
        QHash<QString, Binding> actions, keys, entries;
        QHash<QString, quint64> counts;
        bool observe(const QString &id, const QVariantMap &row);
    };
    struct Batch {
        QString kind;
        QString command;
        QString id;
        QString text;
        QStringList lines;
        bool discarded = false;
        QString action;
        QStringList actions;
        int count = 0;
        quint64 selection = 0;
    };
    void readOutput();
    void handleLine(const QString &line);
    void finishBatch();
    void pump();
    void enqueue(const QString &kind, const QString &command, const QString &id = {});
    void fail(const QString &detail);
    void processFinished(int code, QProcess::ExitStatus status);
    void processStopped();
    bool targetCurrent(const Batch &batch) const;
    bool selected() const;
    void requestSnapshot(const QString &id);
    bool syncRecovery();
    bool restoreRecovery();
    bool applySnapshot(const Batch &batch);
    void project();
    QVariantList transcript(const QString &id) const;
    void interruptSubmissions(bool includeCurrent);
    int submissionIndex(const QString &id, const QString &action) const;
    QString revisionKey(const QString &id) const;
    void appendDiagnostic(const QString &text);
    void appendDialOutput(const QString &text);
    QVariantMap activeRow() const;
    bool writableConversation() const;
    QString draftKey(const QString &id) const;
    void submit(const QString &id, const QString &text, bool fromComposer);
    bool saveSubmissions(const QString &owner);
    bool updateSubmission(const Batch &batch);
    void publishSubmissions(const QString &owner = {});
    void releaseStagedDrafts();
    bool userAction() const;
    void contactAction(const QString &kind, const QString &id, const QString &command,
                       const QString &text = {});
    bool applyInvitations(const QStringList &lines);
    QString kitKey(const QString &group) const;
    void saveNames();
    void queueName(const QString &id, const QString &name);
    void finishName(const Batch &batch, bool ok);

    QProcess m_process;
    QProcess m_dial;
    QTimer m_refresh;
    QSettings m_settings;
    QQueue<Batch> m_queue;
    Batch m_batch;
    QByteArray m_output;
    bool m_busy = false;
    bool m_fence = false;
    bool m_ready = false;
    bool m_ringReady = false;
    bool m_stopping = false;
    bool m_serveOnly = false;
    bool m_refreshQueued = false;
    bool m_watchingActivity = false;
    bool m_activityFailed = false;
    QVariantMap m_activity;
    bool m_acting = false;
    bool m_hasKit = false;
    bool m_listValid = false;
    QVariantMap m_options, m_lastOptions, m_names;
    QSet<QString> m_namedSinceList;
    int m_tableRows = 0;
    int m_historyCount = 20;
    quint64 m_selection = 0;
    quint64 m_openedSelection = 0;
    QString m_chatError;
    QVariantList m_list;
    QHash<QString, Plain::Snapshot> m_snapshots;
    PublicationOwners m_owners;
    QString m_program, m_kit, m_lastKit, m_network = "stopped", m_diagnostic;
    QString m_card, m_fingerprint, m_active, m_requested, m_dialOutput;
    QVariantList m_conversations, m_knocks, m_messages, m_submissions;
};
