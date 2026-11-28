#include "gui/MainWindow.hpp"
#include "network/HelperIdentity.hpp"
#include "session/SessionController.hpp"

#include <QApplication>
#include <QLabel>
#include <QNetworkInterface>
#include <QPushButton>
#include <QSpinBox>
#include <QTimer>
#include <QtTest>

#include <chrono>
#include <optional>
#include <thread>

using namespace interceptor;

namespace {

std::optional<QString> activeNonLoopbackInterface() {
    for (const QNetworkInterface &entry : QNetworkInterface::allInterfaces()) {
        const auto flags = entry.flags();
        if (!flags.testFlag(QNetworkInterface::IsUp) ||
            !flags.testFlag(QNetworkInterface::IsRunning) ||
            flags.testFlag(QNetworkInterface::IsLoopBack))
            continue;
        for (const QNetworkAddressEntry &address : entry.addressEntries())
            if (address.ip().protocol() == QAbstractSocket::IPv4Protocol)
                return entry.name();
    }
    return std::nullopt;
}

SessionConfig demoConfig(const QString &interfaceName) {
    return {interfaceName, "192.0.2.10", "192.0.2.30", 18081, {"/api/generate", "/api/chat"},
            false};
}

XpcSessionControlClientResult successStart() {
    XpcSessionControlClientResult result;
    result.status = XpcSessionControlClientStatus::Success;
    result.ok = true;
    result.state = QStringLiteral("active");
    result.sessionId = QStringLiteral("0123456789abcdef");
    result.sessionCapability = QByteArray(32, 'k');
    return result;
}
XpcSessionControlClientResult rejectedStart(const QString &reason, const QString &state) {
    XpcSessionControlClientResult result;
    result.status = XpcSessionControlClientStatus::Success;
    result.ok = false;
    result.state = state;
    result.reason = reason;
    return result;
}
XpcSessionControlClientResult activeHeartbeat() {
    XpcSessionControlClientResult result;
    result.status = XpcSessionControlClientStatus::Success;
    result.ok = true;
    result.state = QStringLiteral("active");
    result.sessionId = QStringLiteral("0123456789abcdef");
    return result;
}
XpcSessionControlClientResult stoppedStop() {
    XpcSessionControlClientResult result;
    result.status = XpcSessionControlClientStatus::Success;
    result.ok = true;
    result.state = QStringLiteral("stopped");
    return result;
}

// Records every call and returns the queued outcome for each request kind.
struct RequestLog {
    int starts = 0, heartbeats = 0, stops = 0;
    int lastStopTimeoutMs = 0;
    int heartbeatDelayMs = 0;
    XpcSessionControlClientResult startResult = successStart();
    XpcSessionControlClientResult heartbeatResult = activeHeartbeat();
    XpcSessionControlClientResult stopResult = stoppedStop();
    std::atomic_int pendingStartReplies{0};
};

TransparentSessionRequests requestsFor(RequestLog &log) {
    TransparentSessionRequests requests;
    requests.start = [&log](const XpcSessionControlClientTuple &, const QByteArray &,
                           const QByteArray &) {
        ++log.starts;
        return log.startResult;
    };
    requests.heartbeat = [&log](const QString &, const QByteArray &, const QByteArray &) {
        ++log.heartbeats;
        if (log.heartbeatDelayMs > 0)
            std::this_thread::sleep_for(std::chrono::milliseconds(log.heartbeatDelayMs));
        return log.heartbeatResult;
    };
    requests.stop = [&log](const QString &, const QByteArray &, const QByteArray &, int timeoutMs) {
        ++log.stops;
        log.lastStopTimeoutMs = timeoutMs;
        return log.stopResult;
    };
    return requests;
}

} // namespace

class M6TransparentSessionFlowTests final : public QObject {
    Q_OBJECT

    std::optional<QString> interfaceName;
    bool haveInterface = false;

  private slots:
    void initTestCase() {
        const auto active = activeNonLoopbackInterface();
        haveInterface = active.has_value();
        if (active)
            interfaceName = *active;
    }

    MainWindow *makeWindow(SessionController *controller, RequestLog &log) {
        auto *window = new MainWindow(controller, [] {
            XpcReadOnlyClientResult result;
            result.status = XpcReadOnlyClientStatus::ServiceUnavailable;
            return result;
        }, requestsFor(log));
        return window;
    }

    void startSession(MainWindow &window, RequestLog &log) {
        // Automatic listen port keeps parallel GUI test binaries from colliding.
        window.findChild<QSpinBox *>(QStringLiteral("localListenPortInput"))->setValue(0);
        window.findChild<QPushButton *>(QStringLiteral("startTransparentButton"))->click();
        QTRY_COMPARE_WITH_TIMEOUT(log.starts, 1, 3000);
        QTRY_VERIFY_WITH_TIMEOUT(window.findChild<QLabel *>(
                                     QStringLiteral("transparentSessionStatus"))
                                     ->text()
                                     .contains(QStringLiteral("active")),
                                 3000);
    }

    void startSuccessActivatesHeartbeatAndStopAndFreezesTheConfiguration() {
        if (!haveInterface)
            QSKIP("An active non-loopback IPv4 interface is required for the offline flow.");
        if (loadHelperIdentity().status != HelperIdentityStatus::Loaded)
            QSKIP("A helper identity is required for the offline flow.");
        SessionController controller;
        QVERIFY(controller.prepare(demoConfig(*interfaceName)));
        RequestLog log;
        std::unique_ptr<MainWindow> window(makeWindow(&controller, log));
        auto *status = window->findChild<QLabel *>(QStringLiteral("transparentSessionStatus"));
        auto *stop = window->findChild<QPushButton *>(QStringLiteral("stopTransparentButton"));
        auto *start = window->findChild<QPushButton *>(QStringLiteral("startTransparentButton"));
        auto *timer = window->findChild<QTimer *>(QStringLiteral("transparentHeartbeatTimer"));
        QVERIFY(status && stop && start && timer);
        QVERIFY(window->findChild<QPushButton *>(QStringLiteral("startObserveButton")) == nullptr);

        startSession(*window, log);
        QVERIFY(status->text().contains(QStringLiteral("Session 0123456789abcdef")));
        QVERIFY(stop->isEnabled());
        QVERIFY(!start->isEnabled()); // the transparent Start freezes while the session is active
        QVERIFY(timer->isActive());

        // A healthy heartbeat keeps the session: the label stays on the active text.
        timer->stop(); // drive one heartbeat deterministically from the test
        QMetaObject::invokeMethod(timer, "start", Qt::DirectConnection);
        QTRY_COMPARE_WITH_TIMEOUT(log.heartbeats, 1, 3000);
        QTRY_VERIFY_WITH_TIMEOUT(!status->text().contains(QStringLiteral("could not reach")),
                                 1000);
        QVERIFY(stop->isEnabled());

        // A normal Stop reports the verified stop and releases the handle.
        stop->click();
        QTRY_COMPARE_WITH_TIMEOUT(log.stops, 1, 3000);
        QTRY_VERIFY_WITH_TIMEOUT(
            status->text().contains(QStringLiteral("stopped cleanly (state stopped).")), 3000);
        QVERIFY(!stop->isEnabled());
        QVERIFY(!timer->isActive());
        // The transparent Start unfreezes once the session is verified stopped.
        QVERIFY(start->isEnabled());
    }

    void startRejectionSurfacesTheBoundedReasonAndFinishesCleanly() {
        if (!haveInterface)
            QSKIP("An active non-loopback IPv4 interface is required for the offline flow.");
        if (loadHelperIdentity().status != HelperIdentityStatus::Loaded)
            QSKIP("A helper identity is required for the offline flow.");
        SessionController controller;
        QVERIFY(controller.prepare(demoConfig(*interfaceName)));
        RequestLog log;
        log.startResult = rejectedStart(QStringLiteral("listener_readiness_unverified"),
                                       QStringLiteral("ready"));
        std::unique_ptr<MainWindow> window(makeWindow(&controller, log));
        auto *status = window->findChild<QLabel *>(QStringLiteral("transparentSessionStatus"));
        auto *start = window->findChild<QPushButton *>(QStringLiteral("startTransparentButton"));
        auto *stop = window->findChild<QPushButton *>(QStringLiteral("stopTransparentButton"));
        auto *timer = window->findChild<QTimer *>(QStringLiteral("transparentHeartbeatTimer"));

        start->click();
        QTRY_VERIFY_WITH_TIMEOUT(
            status->text().contains(QStringLiteral("listener_readiness_unverified")), 3000);
        QVERIFY(start->isEnabled()); // finished cleanly: retryable
        QVERIFY(!stop->isEnabled());
        QVERIFY(!timer->isActive());

        // A transport-level failure surfaces the bounded status description instead.
        RequestLog transportLog;
        transportLog.startResult = [] {
            XpcSessionControlClientResult result;
            result.status = XpcSessionControlClientStatus::ServiceUnavailable;
            return result;
        }();
        std::unique_ptr<MainWindow> second(makeWindow(&controller, transportLog));
        auto *secondStatus =
            second->findChild<QLabel *>(QStringLiteral("transparentSessionStatus"));
        second->findChild<QPushButton *>(QStringLiteral("startTransparentButton"))->click();
        QTRY_VERIFY_WITH_TIMEOUT(!secondStatus->text().isEmpty() &&
                                    !secondStatus->text().contains(QStringLiteral("active")),
                                 3000);
        QVERIFY(second->findChild<QPushButton *>(QStringLiteral("startTransparentButton"))
                    ->isEnabled());
    }

    void stopRetryAfterCleanupPendingKeepsStopAvailable() {
        if (!haveInterface)
            QSKIP("An active non-loopback IPv4 interface is required for the offline flow.");
        if (loadHelperIdentity().status != HelperIdentityStatus::Loaded)
            QSKIP("A helper identity is required for the offline flow.");
        SessionController controller;
        QVERIFY(controller.prepare(demoConfig(*interfaceName)));
        RequestLog log;
        std::unique_ptr<MainWindow> window(makeWindow(&controller, log));
        auto *status = window->findChild<QLabel *>(QStringLiteral("transparentSessionStatus"));
        auto *stop = window->findChild<QPushButton *>(QStringLiteral("stopTransparentButton"));
        startSession(*window, log);

        log.stopResult = [] {
            XpcSessionControlClientResult result;
            result.status = XpcSessionControlClientStatus::Success;
            result.ok = false;
            result.state = QStringLiteral("cleanup_pending");
            result.reason = QStringLiteral("cleanup_pending");
            return result;
        }();
        stop->click();
        QTRY_VERIFY_WITH_TIMEOUT(
            status->text().contains(QStringLiteral("cleanup obligations are still pending")),
            3000);
        QVERIFY(stop->isEnabled()); // retries stay available while cleanup is pending

        // The retry verifies the teardown and reports the clean stop.
        log.stopResult = stoppedStop();
        stop->click();
        QTRY_VERIFY_WITH_TIMEOUT(
            status->text().contains(QStringLiteral("stopped cleanly (state stopped).")), 3000);
        QVERIFY(!stop->isEnabled());
    }

    void stopBindingMismatchShowsADistinctNotStoppedState() {
        if (!haveInterface)
            QSKIP("An active non-loopback IPv4 interface is required for the offline flow.");
        if (loadHelperIdentity().status != HelperIdentityStatus::Loaded)
            QSKIP("A helper identity is required for the offline flow.");
        SessionController controller;
        QVERIFY(controller.prepare(demoConfig(*interfaceName)));
        RequestLog log;
        std::unique_ptr<MainWindow> window(makeWindow(&controller, log));
        auto *status = window->findChild<QLabel *>(QStringLiteral("transparentSessionStatus"));
        auto *stop = window->findChild<QPushButton *>(QStringLiteral("stopTransparentButton"));
        auto *timer = window->findChild<QTimer *>(QStringLiteral("transparentHeartbeatTimer"));
        startSession(*window, log);

        log.stopResult = [] {
            XpcSessionControlClientResult result;
            result.status = XpcSessionControlClientStatus::Success;
            result.ok = false;
            result.state = QStringLiteral("stopped");
            result.reason = QStringLiteral("session_binding_mismatch");
            return result;
        }();
        stop->click();
        QTRY_VERIFY_WITH_TIMEOUT(
            status->text().contains(QStringLiteral("session_binding_mismatch")) &&
                status->text().contains(QStringLiteral("still running")),
            3000);
        // The session was NOT stopped: Stop stays available, the handle is retained (the
        // Start action stays frozen — the window still owns the session), and the stop path
        // has already paused the heartbeat loop.
        QVERIFY(stop->isEnabled());
        QVERIFY(!timer->isActive());
        QVERIFY(!window->findChild<QPushButton *>(QStringLiteral("startTransparentButton"))
                     ->isEnabled());
        QVERIFY(status->text().contains(QStringLiteral("not bound to the active session")));

        // Retrying with a matching handle verifies the stop normally.
        log.stopResult = stoppedStop();
        stop->click();
        QTRY_VERIFY_WITH_TIMEOUT(
            status->text().contains(QStringLiteral("stopped cleanly (state stopped).")), 3000);
        QVERIFY(!timer->isActive());
    }

    void closingAnActiveWindowRunsOneBlockingStop() {
        if (!haveInterface)
            QSKIP("An active non-loopback IPv4 interface is required for the offline flow.");
        if (loadHelperIdentity().status != HelperIdentityStatus::Loaded)
            QSKIP("A helper identity is required for the offline flow.");
        SessionController controller;
        QVERIFY(controller.prepare(demoConfig(*interfaceName)));
        RequestLog log;
        std::unique_ptr<MainWindow> window(makeWindow(&controller, log));
        startSession(*window, log);

        // Guard: dismiss the close-time result dialog as soon as it appears.
        QTimer::singleShot(0, [] {
            for (QWidget *widget : QApplication::topLevelWidgets())
                if (widget->isModal() || widget->inherits("QMessageBox"))
                    widget->close();
        });
        window->close();
        QCOMPARE(log.stops, 1);
        QCOMPARE(log.lastStopTimeoutMs, 5000); // the close path uses the blocking 5000 ms stop
        QVERIFY(!window->isVisible());
        auto *status = window->findChild<QLabel *>(QStringLiteral("transparentSessionStatus"));
        QVERIFY(status->text().contains(QStringLiteral("stopped cleanly")));
    }

    void staleHeartbeatReplyIsDiscardedByGeneration() {
        if (!haveInterface)
            QSKIP("An active non-loopback IPv4 interface is required for the offline flow.");
        if (loadHelperIdentity().status != HelperIdentityStatus::Loaded)
            QSKIP("A helper identity is required for the offline flow.");
        SessionController controller;
        QVERIFY(controller.prepare(demoConfig(*interfaceName)));
        RequestLog log;
        std::unique_ptr<MainWindow> window(makeWindow(&controller, log));
        auto *status = window->findChild<QLabel *>(QStringLiteral("transparentSessionStatus"));
        auto *stop = window->findChild<QPushButton *>(QStringLiteral("stopTransparentButton"));
        auto *timer = window->findChild<QTimer *>(QStringLiteral("transparentHeartbeatTimer"));
        startSession(*window, log);

        // Fire one slow heartbeat, then stop before its reply lands: the stale reply must be
        // discarded by the generation guard, so the stop text must survive unchanged.
        log.heartbeatDelayMs = 400;
        timer->stop();
        QMetaObject::invokeMethod(timer, "start", Qt::DirectConnection);
        QTRY_COMPARE_WITH_TIMEOUT(log.heartbeats, 1, 5000);
        stop->click();
        QTRY_VERIFY_WITH_TIMEOUT(
            status->text().contains(QStringLiteral("stopped cleanly (state stopped).")), 3000);
        const QString stopText = status->text();
        QTest::qWait(700); // let the stale heartbeat reply land and be discarded
        QCOMPARE(status->text(), stopText);
        QVERIFY(!timer->isActive());
    }
};

QTEST_MAIN(M6TransparentSessionFlowTests)
#include "M6TransparentSessionFlowTests.moc"
