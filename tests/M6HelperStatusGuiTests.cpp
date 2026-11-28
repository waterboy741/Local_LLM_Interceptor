#include "gui/MainWindow.hpp"
#include "session/SessionController.hpp"

#include <QLabel>
#include <QPointer>
#include <QPushButton>
#include <QtTest>

using namespace interceptor;

// The read-only helper status surface (button, label, generation wiring) was removed from the
// final transparent-only GUI. These pins hold the removal: no leftover controls exist on any
// page, and the constructor shim that used to drive the status query stays accepted so existing
// call sites and tests keep compiling, while nothing consumes its result.
class M6HelperStatusGuiTests final : public QObject {
    Q_OBJECT

  private slots:
    void helperStatusControlsAreRemovedFromTheGui() {
        SessionController controller;
        MainWindow window(&controller, [] {
            XpcReadOnlyClientResult result;
            result.status = XpcReadOnlyClientStatus::ServiceUnavailable;
            return result;
        });
        QVERIFY(window.findChild<QPushButton *>("checkHelperStatusButton") == nullptr);
        QVERIFY(window.findChild<QLabel *>("helperStatus") == nullptr);
        // No label anywhere still shows a helper-status text.
        const QList<QLabel *> labels = window.findChildren<QLabel *>();
        for (const QLabel *label : labels) {
            QVERIFY(!label->text().contains(QStringLiteral("Helper status not checked")));
            QVERIFY(!label->text().contains(QStringLiteral("Checking helper service")));
        }
        // The clear-session action still exists and stays enabled without the status surface.
        auto *clear = window.findChild<QPushButton *>("clearSessionButton");
        QVERIFY(clear != nullptr);
        QVERIFY(clear->isEnabled());
    }

    void helperStatusRequestShimStaysAcceptedAndUnused() {
        SessionController controller;
        // The two-argument constructor keeps accepting the (now unconsumed) request callable.
        bool requestNeverCalled = true;
        MainWindow window(&controller, [&requestNeverCalled] {
            requestNeverCalled = false;
            XpcReadOnlyClientResult result;
            result.status = XpcReadOnlyClientStatus::Success;
            result.ok = true;
            result.state = QStringLiteral("inactive");
            result.protocolVersion = 1;
            return result;
        });
        QVERIFY(requestNeverCalled); // nothing in the final GUI drives the status query

        // The three-argument transparent-session constructor works independently of the shim.
        TransparentSessionRequests requests;
        requests.start = [](const XpcSessionControlClientTuple &, const QByteArray &,
                            const QByteArray &) {
            XpcSessionControlClientResult result;
            result.status = XpcSessionControlClientStatus::ServiceUnavailable;
            return result;
        };
        requests.stop = [](const QString &, const QByteArray &, const QByteArray &, int) {
            XpcSessionControlClientResult result;
            result.status = XpcSessionControlClientStatus::ServiceUnavailable;
            return result;
        };
        SessionController second;
        MainWindow transparentWindow(&second, [] {
            XpcReadOnlyClientResult result;
            result.status = XpcReadOnlyClientStatus::ServiceUnavailable;
            return result;
        }, requests);
        QVERIFY(transparentWindow.findChild<QPushButton *>("startTransparentButton") != nullptr);

        // Closing a window built through the shim is safe with no pending status query.
        auto *third = new SessionController;
        auto *closing = new MainWindow(third, [] {
            XpcReadOnlyClientResult result;
            result.status = XpcReadOnlyClientStatus::ServiceUnavailable;
            return result;
        });
        third->setParent(closing);
        closing->setAttribute(Qt::WA_DeleteOnClose);
        QPointer<MainWindow> guarded(closing);
        closing->close();
        QTRY_VERIFY_WITH_TIMEOUT(guarded.isNull(), 1000);
    }
};

QTEST_MAIN(M6HelperStatusGuiTests)
#include "M6HelperStatusGuiTests.moc"
