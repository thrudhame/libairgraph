#include "qr.h"
#include "session.h"
#include <QApplication>
#include <QQmlApplicationEngine>
#include <QQmlContext>
#include <QQuickStyle>

int main(int argc, char **argv)
{
#ifdef Q_OS_WIN
    // Keep drawing on the GUI thread on legacy Windows graphics stacks.
    if (qEnvironmentVariableIsEmpty("QSG_RENDER_LOOP"))
        qputenv("QSG_RENDER_LOOP", "basic");
#endif
    QApplication app(argc, argv);
    QCoreApplication::setOrganizationName("Airgraph");
    QCoreApplication::setApplicationName("AirgraphCompact");
    QGuiApplication::setApplicationDisplayName("Airgraph");
    QQuickStyle::setStyle("Fusion");
    qmlRegisterType<CardScanner>("Airgraph", 1, 0, "CardScanner");
    Session session;
    CardTools cards;
    QQmlApplicationEngine engine;
    engine.rootContext()->setContextProperty("session", &session);
    engine.rootContext()->setContextProperty("cards", &cards);
    engine.addImageProvider("card", new CardImageProvider(&cards));
    engine.load(QUrl("qrc:/Main.qml"));
    if (engine.rootObjects().isEmpty())
        return 1;
    return app.exec();
}
