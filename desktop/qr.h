#pragma once

#include <QAbstractVideoFilter>
#include <QImage>
#include <QQuickImageProvider>
#include <QUrl>
#include <atomic>

namespace CardQr {
QImage encode(const QString &text, int modulePixels = 12);
QString decode(const QImage &image);
}

class CardTools : public QObject
{
    Q_OBJECT
    Q_PROPERTY(QString review READ review NOTIFY changed)
    Q_PROPERTY(QString error READ error NOTIFY changed)
    Q_PROPERTY(int imageSize READ imageSize NOTIFY changed)
    Q_PROPERTY(int revision READ revision NOTIFY changed)
public:
    explicit CardTools(QObject *parent = nullptr) : QObject(parent) {}
    QString review() const { return m_review; }
    QString error() const { return m_error; }
    int imageSize() const { return m_image.width(); }
    int revision() const { return m_revision; }
    QImage image() const { return m_image; }
    Q_INVOKABLE int displaySize(int available) const;
    Q_INVOKABLE bool setCard(const QString &text);
    Q_INVOKABLE void reset();
    Q_INVOKABLE bool reviewText(const QString &text);
    Q_INVOKABLE void clearReview();
    Q_INVOKABLE bool openImage(const QUrl &url);
    Q_INVOKABLE bool saveImage(const QUrl &url);
    Q_INVOKABLE bool copyImage();
    Q_INVOKABLE bool pasteImage();
    Q_INVOKABLE void copy(const QString &text);
signals:
    void changed();
private:
    bool rejectReview(const QString &message);
    QString m_review, m_error;
    QImage m_image;
    int m_revision = 0;
};

class CardImageProvider : public QQuickImageProvider
{
public:
    explicit CardImageProvider(CardTools *tools) : QQuickImageProvider(Image), m_tools(tools) {}
    QImage requestImage(const QString &, QSize *size, const QSize &) override;
private:
    CardTools *m_tools;
};

class CardScanner : public QAbstractVideoFilter
{
    Q_OBJECT
public:
    explicit CardScanner(QObject *parent = nullptr);
    QVideoFilterRunnable *createFilterRunnable() override;
    quint64 scanEpoch() const { return m_epoch.load(); }
    void decoded(const QString &text);
    void decoded(const QString &text, quint64 epoch);
    void failed(const QString &error);
    void failed(const QString &error, quint64 epoch);
signals:
    void found(const QString &text);
    void error(const QString &message);
private:
    void activationChanged();
    std::atomic<quint64> m_epoch{1};
};
