#include "network/HelperWatchdog.hpp"
#include "network/LeasedHelperHost.hpp"
#include "network/PfAnchorOperations.hpp"
#include "network/PfRecoveryJournal.hpp"
#include "network/TrustedBootstrapHandoff.hpp"
#include "network/UnixPeerCredentials.hpp"

#include <QTemporaryDir>
#include <QtTest>

#include <fcntl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>

using namespace interceptor;

namespace {

// Deterministic watchdog timer seam: captures the tick handler so tests drive the watchdog
// with injected clock values instead of wall-clock waits.
class FakeWatchdogTimer final : public HelperWatchdogTimer {
  public:
    void setTimeoutHandler(std::function<void()> handler) override { handler_ = std::move(handler); }
    void start(int intervalMs) override {
        active_ = true;
        intervalMs_ = intervalMs;
    }
    void stop() override { active_ = false; }
    bool isActive() const override { return active_; }

    void fire() {
        if (handler_)
            handler_();
    }

    std::function<void()> handler_;
    bool active_ = false;
    int intervalMs_ = 0;
};

class WatchdogFakeBackend final : public SystemOperations {
  public:
    QStringList calls;
    bool releaseSucceeds = true;

    std::optional<int> readSetting(NetworkSetting) override { return 1; }
    SettingChange compareAndSetSetting(NetworkSetting, int, int) override {
        return SettingChange::Unchanged;
    }
    std::optional<QString> acquireSessionLease(const SessionSnapshot &) override {
        calls << QStringLiteral("acquire-session-lease");
        return QStringLiteral("session-lease");
    }
    bool releaseSessionLease(const QString &token) override {
        calls << QStringLiteral("release-session-lease:") + token;
        return releaseSucceeds;
    }
    std::optional<QString> acquirePfReference() override { return QStringLiteral("pf-token"); }
    bool releasePfReference(const QString &) override { return true; }
    bool installAnchor(const SessionSnapshot &) override {
        calls << QStringLiteral("install-anchor");
        return true;
    }
    bool removeAnchor(const SessionSnapshot &) override {
        calls << QStringLiteral("remove-anchor");
        return true;
    }
    bool clearOwnedState(const SessionSnapshot &) override { return true; }
    bool beginArp(const SessionSnapshot &) override { return true; }
    bool endArp(const SessionSnapshot &) override { return true; }
    bool restoreNeighbors(const SessionSnapshot &) override { return true; }
    bool interfaceAvailable(const SessionSnapshot &) override { return true; }
    bool retainRecovery(const SessionSnapshot &, const OwnershipJournal &) override { return true; }
};

class WatchdogFakeAuthorization final : public PfAnchorAuthorization {
  public:
    bool effectiveUserIsRoot() override { return true; }
    bool pfEnabled() override { return true; }
    bool verifySessionLease(const SessionSnapshot &, const QString &) override { return true; }
    bool verifyActiveAttachment(const SessionSnapshot &) override { return true; }
    bool verifyAnchorOwnership(const SessionSnapshot &, const QString &, PfAnchorOperation)
        override {
        return true;
    }
};

class WatchdogFakeRunner final : public PfAnchorCommandRunner {
  public:
    QStringList calls;
    PfAnchorCommandResult execute(const PfAnchorCommand &command, int, qsizetype) override {
        calls << (command.operation() == PfAnchorOperation::Install ? QStringLiteral("install")
                                                                    : QStringLiteral("remove"));
        return {PfAnchorCommandStatus::Completed, 0, true, true};
    }
};

class WatchdogFakeCleanupVerifier final : public PfAnchorCleanupVerifier {
  public:
    PfAnchorCleanupVerification verifyOwnedAnchorEmpty(const SessionSnapshot &) override {
        return PfAnchorCleanupVerification::Empty;
    }
};

class WatchdogFakeBootstrapAuthenticator final : public BootstrapPeerAuthenticator {
  public:
    bool authenticate(int, const QByteArray &) override { return true; }
};

class WatchdogDirectory final {
  public:
    WatchdogDirectory() : directory_(QStringLiteral("/tmp/m6-watchdog-XXXXXX")) {
        if (!directory_.isValid())
            return;
        const QByteArray path = directory_.path().toLocal8Bit();
        if (::chmod(path.constData(), 0700) != 0)
            return;
        descriptor_ = ::open(path.constData(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    }
    ~WatchdogDirectory() {
        if (descriptor_ >= 0)
            ::close(descriptor_);
    }
    bool valid() const { return directory_.isValid() && descriptor_ >= 0; }
    int fd() const { return descriptor_; }

  private:
    QTemporaryDir directory_;
    int descriptor_ = -1;
};

struct WatchdogDependencies {
    WatchdogFakeBackend backend;
    WatchdogFakeAuthorization authorization;
    WatchdogFakeRunner runner;
    PfAnchorOperations operations{authorization, runner};
    WatchdogFakeCleanupVerifier cleanupVerifier;
    PfRecoveryJournal recoveryJournal;
    PfAnchorRecoveryCoordinator coordinator{operations, recoveryJournal, cleanupVerifier};

    explicit WatchdogDependencies(int directoryFd)
        : recoveryJournal(PfRecoveryJournal::open(directoryFd)) {}
};

SessionConfig watchdogConfig() {
    return {"synthetic0", "192.0.2.10", "192.0.2.30", 18081, {"/api/generate", "/api/chat"},
            false};
}
NetworkFacts watchdogFacts() {
    NetworkFacts value;
    value.interfaceName = "synthetic0";
    value.researchIp = "192.0.2.20";
    value.researchMac = "02:00:00:00:00:20";
    value.clientMac = "02:00:00:00:00:10";
    value.serverMac = "02:00:00:00:00:30";
    value.proxyServerIp = "192.0.2.30";
    value.proxyServerPort = 18081;
    value.proxyListenPort = 11434;
    value.interfaceUp = value.sameLink = value.anchorAttached = value.proxyReady =
        value.authorized = true;
    return value;
}

VerifiedPeer kernelPeer() {
    int sockets[2] = {-1, -1};
    if (::socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) != 0)
        qFatal("Cannot create watchdog peer socket pair");
    const auto peer = verifiedPeerForUnixSocket(sockets[0]);
    ::close(sockets[0]);
    ::close(sockets[1]);
    if (!peer)
        qFatal("Cannot verify watchdog peer");
    return *peer;
}

std::optional<TrustedBootstrapHandoff> transferSnapshot(const SessionSnapshot &snapshot,
                                                        const QByteArray &secret) {
    int sockets[2] = {-1, -1};
    if (::socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) != 0)
        return std::nullopt;
    WatchdogFakeBootstrapAuthenticator writerAuthenticator, receiverAuthenticator;
    bool written = false;
    QString writeError;
    std::thread writer([&] {
        written = writeBootstrapHandoff(sockets[0], writerAuthenticator,
                                        QByteArrayLiteral("helper-code"), snapshot, secret,
                                        &writeError);
    });
    QString receiveError;
    auto handoff = receiveTrustedBootstrapHandoff(sockets[1], receiverAuthenticator,
                                                  QByteArrayLiteral("gui-code"), &receiveError);
    writer.join();
    ::close(sockets[0]);
    ::close(sockets[1]);
    if (!written || !handoff)
        return std::nullopt;
    return handoff;
}

QByteArray wireCommand(quint8 command, const QByteArray &capability, const QString &anchor) {
    const QByteArray anchorBytes = anchor.toUtf8();
    QByteArray payload;
    payload.append(char(1));
    payload.append(static_cast<char>(command));
    payload.append(static_cast<char>(capability.size()));
    payload += capability;
    payload.append(static_cast<char>(anchorBytes.size()));
    payload += anchorBytes;
    const auto length = static_cast<quint32>(payload.size());
    QByteArray frame;
    frame.append(static_cast<char>((length >> 24) & 0xff));
    frame.append(static_cast<char>((length >> 16) & 0xff));
    frame.append(static_cast<char>((length >> 8) & 0xff));
    frame.append(static_cast<char>(length & 0xff));
    frame += payload;
    return frame;
}

bool dispatchWire(LeasedHelperHost &host, const QByteArray &wire, QByteArray *response) {
    int sockets[2] = {-1, -1};
    if (::socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) != 0)
        return false;
    qsizetype offset = 0;
    while (offset < wire.size()) {
        const auto count = ::write(sockets[1], wire.constData() + offset,
                                   static_cast<size_t>(wire.size() - offset));
        if (count <= 0)
            return false;
        offset += static_cast<qsizetype>(count);
    }
    ::shutdown(sockets[1], SHUT_WR);
    const bool accepted = host.dispatchOne(sockets[0], nullptr);
    char byte = 0;
    if (::recv(sockets[1], &byte, 1, MSG_DONTWAIT) == 1)
        response->append(byte);
    ::close(sockets[0]);
    ::close(sockets[1]);
    return accepted;
}

} // namespace

class M6HelperWatchdogInjectionTests final : public QObject {
    Q_OBJECT

  private slots:
    void lostClientIsStoppedDeterministicallyThroughTheInjectedTimer() {
        WatchdogDirectory directory;
        QVERIFY(directory.valid());
        WatchdogDependencies deps(directory.fd());
        QVERIFY(deps.recoveryJournal.valid());
        const auto snapshot = SessionSnapshot::create(watchdogConfig(), watchdogFacts(), 11434,
                                                      QStringLiteral("watchdog-session"));
        QVERIFY(snapshot.has_value());
        auto handoff = transferSnapshot(*snapshot, QByteArray(32, 'q'));
        QVERIFY(handoff.has_value());

        qint64 clockMs = 1000;
        auto *fakeTimer = new FakeWatchdogTimer;
        const auto factory = [fakeTimer] { return std::unique_ptr<HelperWatchdogTimer>(fakeTimer); };
        const auto peer = kernelPeer();
        const LeasedHelperHost::BootstrapOperationsFactory factory2 =
            [&deps](const HostSessionLease &lease, const SessionSnapshot &,
                   const QByteArray &) -> std::unique_ptr<PfAnchorRecoverySystemOperations> {
            if (!lease.acquired() || !lease.descriptorHasCloseOnExec())
                return {};
            return std::make_unique<PfAnchorRecoverySystemOperations>(deps.backend, lease,
                                                                     deps.coordinator);
        };
        QString error;
        auto host = LeasedHelperHost::createFromBootstrap(
            directory.fd(), std::move(*handoff), peer, factory2,
            [&clockMs] { return clockMs; }, &error, factory);
        QVERIFY2(host, qPrintable(error));
        QVERIFY2(host->start(&error), qPrintable(error));
        auto credentials = host->takeCredentials();
        QVERIFY(credentials.has_value());
        QCOMPARE(host->state(), NetworkSession::State::Active);
        QVERIFY(host->watchdogRunning());

        // Fresh ticks keep the session: no wall-clock wait is involved anywhere.
        clockMs += 1000;
        fakeTimer->fire();
        QCOMPARE(host->state(), NetworkSession::State::Active);
        clockMs += 1000;
        fakeTimer->fire();
        QCOMPARE(host->state(), NetworkSession::State::Active);

        // A heartbeat gap beyond the 5000 ms timeout stops the session on the next tick,
        // entirely deterministically through the injected clock and timer.
        clockMs += NetworkSession::watchdogTimeoutMs + 1;
        fakeTimer->fire();
        QCOMPARE(host->state(), NetworkSession::State::Idle);
        QVERIFY(!host->watchdogRunning());
        QVERIFY(deps.runner.calls.contains(QStringLiteral("remove")));
        QVERIFY(deps.backend.calls.contains(QStringLiteral("release-session-lease:session-lease")));

        // The spent client capability is revoked: the stale handle no longer binds.
        QByteArray response;
        const auto stop = wireCommand(2, credentials->capability(), host->snapshot().anchor());
        QVERIFY(!dispatchWire(*host, stop, &response));
        QCOMPARE(host->state(), NetworkSession::State::Idle);
    }

    void defaultFactoryKeepsTheRealQTimerWatchdogBehavior() {
        WatchdogDirectory directory;
        QVERIFY(directory.valid());
        WatchdogDependencies deps(directory.fd());
        QVERIFY(deps.recoveryJournal.valid());
        const auto snapshot = SessionSnapshot::create(watchdogConfig(), watchdogFacts(), 11434,
                                                      QStringLiteral("watchdog-default"));
        QVERIFY(snapshot.has_value());
        auto handoff = transferSnapshot(*snapshot, QByteArray(32, 'q'));
        QVERIFY(handoff.has_value());
        const auto peer = kernelPeer();
        QString error;
        auto host = LeasedHelperHost::createFromBootstrap(
            directory.fd(), std::move(*handoff), peer,
            [&deps](const HostSessionLease &lease, const SessionSnapshot &,
                    const QByteArray &) {
                return std::make_unique<PfAnchorRecoverySystemOperations>(deps.backend, lease,
                                                                          deps.coordinator);
            },
            [] { return qint64(100); }, &error);
        QVERIFY2(host, qPrintable(error));
        QVERIFY2(host->start(&error), qPrintable(error));
        // Without an injected factory the real QTimer watchdog runs (and never fires during
        // this bounded test).
        QVERIFY(host->watchdogRunning());
        QCOMPARE(host->state(), NetworkSession::State::Active);
        // A healthy client keeps the session alive across the test's bounded duration.
        auto credentials = host->takeCredentials();
        QVERIFY(credentials.has_value());
        QByteArray response;
        const auto heartbeat = wireCommand(1, credentials->capability(), host->snapshot().anchor());
        QVERIFY(dispatchWire(*host, heartbeat, &response));
        QCOMPARE(response, QByteArray(1, char(1)));
        QCOMPARE(host->state(), NetworkSession::State::Active);
    }
};

QTEST_GUILESS_MAIN(M6HelperWatchdogInjectionTests)
#include "M6HelperWatchdogInjectionTests.moc"
