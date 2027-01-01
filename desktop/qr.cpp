#include "qr.h"
#include "protocol.h"

#include <QClipboard>
#include <QGuiApplication>
#include <QVideoFilterRunnable>
#include <QVideoFrame>
#include <ZXing/BarcodeFormat.h>
#include <ZXing/BitMatrix.h>
#include <ZXing/CharacterSet.h>
#include <ZXing/ImageView.h>
#include <ZXing/MultiFormatWriter.h>
#include <ZXing/ReadBarcode.h>
#include <ZXing/ReaderOptions.h>

#include <exception>
#include <limits>

namespace {
constexpr int modules = 41 + 2 * 4; // Version 6 with a four-module quiet zone.
}

QImage CardQr::encode(const QString &text, int modulePixels)
{
    const auto bytes = Plain::cardBytes(text);
    if (bytes.isEmpty() || modulePixels < 1 || modulePixels > std::numeric_limits<int>::max() / modules)
        return {};
    // ZXing 2.3's default text encoder rejects the CBOR 0x83. BINARY widens
    // one unsigned byte per character and keeps the ECI outside the payload.
    const auto *data = reinterpret_cast<const unsigned char *>(bytes.constData());
    const std::wstring payload(data, data + bytes.size());
    auto matrix = ZXing::MultiFormatWriter(ZXing::BarcodeFormat::QRCode)
                      .setEncoding(ZXing::CharacterSet::BINARY)
                      .setEccLevel(3).setMargin(4).encode(payload, 0, 0);
    if (matrix.width() != modules || matrix.height() != modules)
        return {};
    QImage image(matrix.width() * modulePixels, matrix.height() * modulePixels, QImage::Format_RGB32);
    if (image.isNull())
        return {};
    image.fill(Qt::white);
    for (int y = 0; y < matrix.height(); ++y)
        for (int x = 0; x < matrix.width(); ++x)
            if (matrix.get(x, y))
                for (int dy = 0; dy < modulePixels; ++dy) {
                    auto *row = reinterpret_cast<QRgb *>(image.scanLine(y * modulePixels + dy));
                    for (int dx = 0; dx < modulePixels; ++dx)
                        row[x * modulePixels + dx] = qRgb(0, 0, 0);
                }
    return image;
}

QString CardQr::decode(const QImage &image)
{
    if (image.isNull())
        return {};
    const auto gray = image.convertToFormat(QImage::Format_Grayscale8);
    if (gray.isNull())
        return {};
    const auto barcode = ZXing::ReadBarcode(
        ZXing::ImageView(gray.constBits(), gray.width(), gray.height(), ZXing::ImageFormat::Lum,
                         gray.bytesPerLine()),
        ZXing::ReaderOptions().setFormats(ZXing::BarcodeFormat::QRCode).setTryHarder(true));
    if (!barcode.isValid())
        return {};
    const auto &bytes = barcode.bytes();
    return Plain::cardText(QByteArray(reinterpret_cast<const char *>(bytes.data()), int(bytes.size())));
}

int CardTools::displaySize(int available) const
{
    return modules * qBound(0, available / modules, 6);
}
bool CardTools::setCard(const QString &text)
{
    try {
        m_image = CardQr::encode(text);
        m_error = m_image.isNull() ? "No valid public card is available." : QString();
    } catch (const std::exception &error) {
        m_image = {};
        m_error = QString::fromUtf8(error.what());
    }
    ++m_revision;
    emit changed();
    return !m_image.isNull();
}
void CardTools::reset()
{
    m_image = {};
    ++m_revision;
    clearReview();
}
void CardTools::clearReview()
{
    m_review.clear();
    m_error.clear();
    emit changed();
}
bool CardTools::rejectReview(const QString &message)
{
    m_review.clear();
    m_error = message;
    emit changed();
    return false;
}
bool CardTools::reviewText(const QString &text)
{
    if (!Plain::cardShape(text))
        return rejectReview("Not a complete single-line Airgraph contact card.");
    m_review = text;
    m_error.clear();
    emit changed();
    return true;
}
bool CardTools::openImage(const QUrl &url)
{
    if (!url.isLocalFile())
        return rejectReview("Choose a local QR image file.");
    const QImage image(url.toLocalFile());
    if (image.isNull())
        return rejectReview("Could not read the QR image. Choose a readable image file.");
    return reviewText(CardQr::decode(image));
}
bool CardTools::saveImage(const QUrl &url)
{
    const bool ok = url.isLocalFile() && !m_image.isNull() && m_image.save(url.toLocalFile(), "PNG");
    m_error = ok ? QString() : "Could not save QR PNG. Choose a writable local file.";
    emit changed();
    return ok;
}
bool CardTools::copyImage()
{
    if (m_image.isNull())
        return false;
    QGuiApplication::clipboard()->setImage(m_image);
    m_error.clear();
    emit changed();
    return true;
}
bool CardTools::pasteImage()
{
    const auto text = CardQr::decode(QGuiApplication::clipboard()->image());
    if (text.isEmpty())
        return rejectReview("No readable Airgraph QR image on the clipboard. Copy it again or open an image.");
    return reviewText(text);
}
void CardTools::copy(const QString &text) { QGuiApplication::clipboard()->setText(text); }
QImage CardImageProvider::requestImage(const QString &, QSize *size, const QSize &)
{
    const auto image = m_tools->image();
    if (size)
        *size = image.size();
    return image;
}

class ScannerRunnable : public QVideoFilterRunnable
{
public:
    explicit ScannerRunnable(CardScanner *owner) : m_owner(owner) {}
    QVideoFrame run(QVideoFrame *input, const QVideoSurfaceFormat &, RunFlags) override
    {
        const auto epoch = m_owner->scanEpoch();
        if (!input || !input->isValid() || !(epoch & 1))
            return input ? *input : QVideoFrame();
        QVideoFrame frame(*input);
        if (!frame.map(QAbstractVideoBuffer::ReadOnly)) {
            m_owner->failed("Cannot read camera frames. Try a QR image or paste the card.", epoch);
            return *input;
        }
        QImage image;
        const auto format = QVideoFrame::imageFormatFromPixelFormat(frame.pixelFormat());
        if (format != QImage::Format_Invalid) {
            image = QImage(frame.bits(), frame.width(), frame.height(), frame.bytesPerLine(), format).copy();
        } else if (frame.pixelFormat() == QVideoFrame::Format_NV12
                   || frame.pixelFormat() == QVideoFrame::Format_NV21
                   || frame.pixelFormat() == QVideoFrame::Format_YUV420P
                   || frame.pixelFormat() == QVideoFrame::Format_YV12) {
            image = QImage(frame.bits(0), frame.width(), frame.height(), frame.bytesPerLine(0),
                           QImage::Format_Grayscale8).copy();
        }
        frame.unmap();
        // Qt converts packed camera formats such as UYVY and YUYV, including
        // their row padding. Keep the zero-chroma path for planar YUV above.
        if (image.isNull())
            image = frame.image();
        if (image.isNull()) {
            m_owner->failed("Unsupported camera frame format. Try a QR image or paste the card.", epoch);
        } else {
            const auto text = CardQr::decode(image);
            if (!text.isEmpty())
                m_owner->decoded(text, epoch);
        }
        return *input;
    }
private:
    CardScanner *m_owner;
};
QVideoFilterRunnable *CardScanner::createFilterRunnable() { return new ScannerRunnable(this); }
CardScanner::CardScanner(QObject *parent) : QAbstractVideoFilter(parent)
{
    m_epoch.store(isActive() ? 1 : 0);
    connect(this, &QAbstractVideoFilter::activeChanged, this, &CardScanner::activationChanged);
}
void CardScanner::activationChanged()
{
    m_epoch.store(((m_epoch.load() + 2) & ~quint64(1)) | quint64(isActive()));
}
void CardScanner::decoded(const QString &text)
{
    decoded(text, scanEpoch());
}
void CardScanner::decoded(const QString &text, quint64 epoch)
{
    QMetaObject::invokeMethod(this, [this, text, epoch] {
        if ((epoch & 1) && scanEpoch() == epoch)
            emit found(text);
    }, Qt::QueuedConnection);
}
void CardScanner::failed(const QString &message)
{
    failed(message, scanEpoch());
}
void CardScanner::failed(const QString &message, quint64 epoch)
{
    QMetaObject::invokeMethod(this, [this, message, epoch] {
        if ((epoch & 1) && scanEpoch() == epoch)
            emit error(message);
    }, Qt::QueuedConnection);
}
