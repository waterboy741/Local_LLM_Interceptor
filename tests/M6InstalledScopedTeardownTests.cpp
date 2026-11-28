#include "network/InstalledScopedOperations.hpp"

#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QNetworkInterface>
#include <QTemporaryDir>
#include <QThread>
#include <QtTest>

#include <fcntl.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>

using namespace interceptor;

namespace {

// Named live-output corpus fixtures (macOS 26/27 build ground truth, from
// docs/m6/SCOPED_OPERATION_INTEGRATION.md blockers 7/8/11): pfctl writes notices and status to
// STDERR with stdout sometimes empty.
QString liveAltqPreamble() {
    return QStringLiteral("No ALTQ support in kernel\nALTQ related functions disabled\n");
}

QString liveEnableOutput(unsigned long long token) {
    return liveAltqPreamble() + QStringLiteral("pf enabled\nToken : %1\n").arg(token);
}
QString liveEmptyReferences() {
    return liveAltqPreamble() + QStringLiteral("No pf starter references held\n");
}
QString liveTokensTable(unsigned long long token, unsigned long long otherToken) {
    return liveAltqPreamble() +
           QStringLiteral("TOKENS:\nState/Target  Tok  Lst  Ref\nactive        %1    0    1\n"
                         "active        %2    0    2\n")
               .arg(token)
               .arg(otherToken);
}
QString liveArpNeighbor(const QString &address, const QString &mac, const QString &interface,
                       const char *suffix) {
    return QStringLiteral("? (%1) at %2 on %3 %4\n").arg(address, mac, interface, suffix);
}

struct CorpusCommandCall {
    QString program;
    QStringList arguments;
    QString standardInput;
};

class CorpusCommandIo final : public InstalledScopedCommandIo {
  public:
    QList<CorpusCommandCall> calls;
    QString interfaceName = QStringLiteral("en0");
    bool attachmentListingFailed = false;
    bool attachmentNatFailed = false;
    QString attachmentListing;
    QString attachmentNatListing;
    bool enableStarted = true;
    QString enableOutput = liveEnableOutput(42);
    QString enableStdout;
    bool anchorInstallSucceeds = true;
    bool listingSucceeds = true;
    bool natActive = true;
    bool rulesActive = true;
    bool flushSucceeds = true;
    bool anchorFlushed = false;
    bool releaseSucceeds = true;
    int releaseExit = 0;
    bool referencesSucceeds = true;
    QString referencesOutput = liveEmptyReferences();
    QString listingStderr = liveAltqPreamble();

    static constexpr unsigned long long token = 42;

    Result run(const std::string &program, const std::vector<std::string> &arguments,
               const std::string *standardInput, int, std::size_t) override {
        CorpusCommandCall call;
        call.program = QString::fromStdString(program);
        for (const std::string &argument : arguments)
            call.arguments << QString::fromStdString(argument);
        if (standardInput)
            call.standardInput = QString::fromStdString(*standardInput);
        calls << call;

        Result result;
        result.started = true;
        result.reaped = true;
        result.normalExit = true;
        result.exitCode = 0;
        if (call.program == QStringLiteral("/usr/sbin/arp")) {
            const QString address = call.arguments.value(1);
            const QString mac = address == QStringLiteral("192.0.2.30")
                                    ? QStringLiteral("02:00:00:00:00:30")
                                    : QStringLiteral("02:00:00:00:00:10");
            result.standardOutput = liveArpNeighbor(address, mac, interfaceName,
                                                    "ifscope [ethernet]").toStdString();
            return result;
        }
        const bool isPfctl = call.program == QStringLiteral("/sbin/pfctl");
        if (isPfctl && call.arguments.value(0) == QStringLiteral("-s") &&
            call.arguments.size() == 2 &&
            (call.arguments.value(1) == QStringLiteral("rules") ||
             call.arguments.value(1) == QStringLiteral("nat"))) {
            // The attachment verification queries BOTH listings: the NAT ruleset carries the
            // `rdr-anchor` declaration, the filter ruleset the `anchor` declaration.
            const bool isNat = call.arguments.value(1) == QStringLiteral("nat");
            if (isNat ? attachmentNatFailed : attachmentListingFailed) {
                result.exitCode = 1;
                return result;
            }
            result.standardOutput =
                (isNat ? attachmentNatListing : attachmentListing).toStdString();
            result.standardError = listingStderr.toStdString();
            return result;
        }
        if (isPfctl && call.arguments.value(0) == QStringLiteral("-E")) {
            if (!enableStarted) {
                result.started = false;
                result.reaped = false;
                return result;
            }
            result.standardOutput = enableStdout.toStdString();
            result.standardError = enableOutput.toStdString();
            return result;
        }
        if (isPfctl && call.arguments.value(2) == QStringLiteral("-f") &&
            call.arguments.value(3) == QStringLiteral("-")) {
            if (!anchorInstallSucceeds)
                result.exitCode = 1;
            return result;
        }
        if (isPfctl && call.arguments.value(0) == QStringLiteral("-s") &&
            call.arguments.value(2) == QStringLiteral("-a")) {
            if (!listingSucceeds) {
                result.exitCode = 1;
                return result;
            }
            if (anchorFlushed) {
                // Verified-empty listing: nothing on stdout, only the ALTQ status preamble.
                result.standardOutput = "";
                result.standardError = listingStderr.toStdString();
                return result;
            }
            const bool isNat = call.arguments.value(1) == QStringLiteral("nat");
            if (isNat && !natActive) {
                result.standardOutput = "";
                return result;
            }
            if (!isNat && !rulesActive) {
                result.standardOutput = "";
                return result;
            }
            result.standardOutput =
                (isNat ? QStringLiteral("rdr pass in quick on en0\n")
                       : QStringLiteral("pass in quick on en0\n"))
                    .toStdString();
            return result;
        }
        if (isPfctl && call.arguments.value(2) == QStringLiteral("-F")) {
            if (!flushSucceeds) {
                result.exitCode = 1;
                return result;
            }
            anchorFlushed = true;
            return result;
        }
        if (isPfctl && call.arguments.value(0) == QStringLiteral("-X")) {
            if (releaseExit != 0)
                result.exitCode = releaseExit;
            else if (!releaseSucceeds)
                result.exitCode = 1;
            return result;
        }
        if (isPfctl && call.arguments.value(1) == QStringLiteral("References")) {
            if (!referencesSucceeds) {
                result.exitCode = 1;
                return result;
            }
            result.standardError = referencesOutput.toStdString();
            return result;
        }
        result.exitCode = 1;
        return result;
    }

    QStringList programLines() const {
        QStringList lines;
        for (const CorpusCommandCall &call : calls)
            lines << (call.program + QStringLiteral(" ") + call.arguments.join(QStringLiteral(" ")));
        return lines;
    }
};

class CorpusArpIo final : public InstalledScopedArpIo {
  public:
    QList<QByteArray> frames;
    int openCalls = 0, closeCalls = 0;
    bool openSucceeds = true;
    int failSendsFrom = -1; // start failing sends at this frame index (-1: never)

    bool open(const std::string &, std::string *error) override {
        ++openCalls;
        if (error)
            error->clear();
        if (openSucceeds)
            return true;
        if (error)
            *error = "arb_device_unavailable";
        return false;
    }
    bool sendFrame(const unsigned char *frame, std::size_t length) override {
        if (failSendsFrom >= 0 && frames.size() >= static_cast<std::size_t>(failSendsFrom))
            return false;
        frames << QByteArray(reinterpret_cast<const char *>(frame), int(length));
        return true;
    }
    void close() override { ++closeCalls; }
};

class CorpusSettingIo final : public InstalledScopedSettingIo {
  public:
    int forwarding = 0;
    int sendRedirects = 1;
    bool readSucceeds = true;
    bool writeSucceeds = true;

    bool read(const std::string &name, int *value) override {
        if (!readSucceeds)
            return false;
        *value = name == std::string("net.inet.ip.forwarding") ? forwarding : sendRedirects;
        return true;
    }
    bool write(const std::string &name, int value) override {
        if (!writeSucceeds)
            return false;
        if (name == std::string("net.inet.ip.forwarding"))
            forwarding = value;
        else
            sendRedirects = value;
        return true;
    }
};

class FakeAttachmentVerifier final : public InstalledScopedAttachmentIo {
  public:
    int verdict = 0;
    int calls = 0;
    int verifyAttachmentReferences() override {
        ++calls;
        return verdict;
    }
};

class CorpusDirectory final {
  public:
    CorpusDirectory() : dir_(QStringLiteral("/tmp/m6-corpus-XXXXXX")) {
        if (!dir_.isValid())
            return;
        const QByteArray path = dir_.path().toLocal8Bit();
        if (::chmod(path.constData(), 0700) != 0)
            return;
        descriptor_ = ::open(path.constData(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    }
    ~CorpusDirectory() {
        if (descriptor_ >= 0)
            ::close(descriptor_);
    }
    bool valid() const { return dir_.isValid() && descriptor_ >= 0; }
    int fd() const { return descriptor_; }
    QStringList journalRecords() const {
        QFile file(dir_.filePath(QStringLiteral("scoped-session-obligations.journal")));
        if (!file.open(QIODevice::ReadOnly))
            return {};
        QStringList records;
        for (const QString &line : QString::fromUtf8(file.readAll()).split(QLatin1Char('\n')))
            if (!line.isEmpty())
                records << line;
        return records;
    }

  private:
    QTemporaryDir dir_;
    int descriptor_ = -1;
};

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

InstalledSessionTuple tupleFor(const QString &interfaceName) {
    return {interfaceName.toStdString(), "192.0.2.10", "192.0.2.30", "192.0.2.20", 18081, 11434};
}

} // namespace

class M6InstalledScopedTeardownTests final : public QObject {
    Q_OBJECT

    bool haveInterface = false;
    QString interfaceName;

  private slots:
    void initTestCase() {
        const auto active = activeNonLoopbackInterface();
        haveInterface = active.has_value();
        if (active)
            interfaceName = *active;
    }

    void liveCorpusParsesAcrossStartAndVerifiedTeardown() {
        if (!haveInterface)
            QSKIP("An active non-loopback IPv4 interface is required for the interface MAC.");
        CorpusDirectory directory;
        QVERIFY(directory.valid());
        CorpusCommandIo commands;
        commands.interfaceName = interfaceName;
        // Blocker 11 shape: enable output entirely on stderr, stdout empty.
        commands.enableStdout = QString();
        CorpusArpIo arp;
        CorpusSettingIo settings;
        InstalledScopedOperations operations(commands, arp, settings, directory.fd(),
                                             InstalledScopedOperations::minimumRefreshIntervalMs,
                                             [] { return std::string("0000cafebabe0000"); });
        std::string error;
        // The arp -n live shape with `ifscope [ethernet]` must resolve (whitespace-cut fix).
        QVERIFY2(operations.startOwnedOperations(tupleFor(interfaceName), &error),
                 qPrintable(QString::fromStdString(error)));
        QVERIFY(directory.journalRecords().contains(QStringLiteral("pf-token 42")));

        bool cleaned = false;
        // The live empty-reference state is recognized as Absent; the ALTQ-prefixed verified
        // listings count as empty.
        QVERIFY2(operations.stopOwnedOperations(&cleaned, &error),
                 qPrintable(QString::fromStdString(error)));
        QVERIFY(cleaned);
        QVERIFY(directory.journalRecords().isEmpty());

        // The TOKENS table with multiple rows classifies our token as Active: not cleaned.
        CorpusDirectory secondDirectory;
        QVERIFY(secondDirectory.valid());
        CorpusCommandIo stillActive;
        stillActive.interfaceName = interfaceName;
        stillActive.referencesOutput = liveTokensTable(42, 7);
        CorpusArpIo secondArp;
        CorpusSettingIo secondSettings;
        InstalledScopedOperations stillActiveOps(
            stillActive, secondArp, secondSettings, secondDirectory.fd(),
            InstalledScopedOperations::minimumRefreshIntervalMs,
            [] { return std::string("0000cafebabe0000"); });
        QVERIFY(stillActiveOps.startOwnedOperations(tupleFor(interfaceName), &error));
        cleaned = true;
        QVERIFY(!stillActiveOps.stopOwnedOperations(&cleaned, &error));
        QVERIFY(!cleaned);
        // The multi-row live TOKENS table with its column-header line is not a recognized
        // Active shape by the fail-closed classifier: it stays Unknown (pinned behavior),
        // never a guessed cleanup success.
        QCOMPARE(QString::fromStdString(error),
                 QStringLiteral("pf_token_absence_unknown"));
        // A Token-naming line carrying our exact decimal does classify Active.
        stillActive.referencesOutput =
            liveAltqPreamble() + QStringLiteral("Token : 42\n");
        cleaned = true;
        QVERIFY(!stillActiveOps.stopOwnedOperations(&cleaned, &error));
        QCOMPARE(QString::fromStdString(error), QStringLiteral("pf_token_still_active"));
        QVERIFY(!secondDirectory.journalRecords().isEmpty());
    }

    void attachmentVerifierGatesStartWithBoundedReasons() {
        if (!haveInterface)
            QSKIP("An active non-loopback IPv4 interface is required for the interface MAC.");
        for (const int verdict : {0, 1, -1}) {
            CorpusDirectory directory;
            QVERIFY(directory.valid());
            CorpusCommandIo commands;
            commands.interfaceName = interfaceName;
            FakeAttachmentVerifier attachment;
            attachment.verdict = verdict;
            CorpusArpIo arp;
            CorpusSettingIo settings;
            InstalledScopedOperations operations(
                commands, arp, settings, directory.fd(),
                InstalledScopedOperations::minimumRefreshIntervalMs,
                [] { return std::string("0000feedface0000"); }, &attachment);
            std::string error;
            const bool started = operations.startOwnedOperations(tupleFor(interfaceName), &error);
            QCOMPARE(attachment.calls, 1);
            if (verdict == 1) {
                QVERIFY(!started);
                QCOMPARE(QString::fromStdString(error),
                         QStringLiteral("attachment_references_missing"));
                // Rejection happened BEFORE the enable token: zero obligations, no frames.
                QVERIFY(directory.journalRecords().isEmpty());
                QVERIFY(!commands.programLines().contains(QStringLiteral("/sbin/pfctl -E")));
                QVERIFY(arp.openCalls == 0);
            } else if (verdict == -1) {
                QVERIFY(!started);
                QCOMPARE(QString::fromStdString(error),
                         QStringLiteral("attachment_references_uncertain"));
                QVERIFY(directory.journalRecords().isEmpty());
            } else {
                QVERIFY2(started, qPrintable(QString::fromStdString(error)));
                QVERIFY(directory.journalRecords().contains(QStringLiteral("pf-token 42")));
                bool cleaned = false;
                QVERIFY(operations.stopOwnedOperations(&cleaned, &error));
                QVERIFY(cleaned);
            }
        }
    }

    void spawnAttachmentClassifierClassifiesTheLiveTwoListingShapes() {
        CorpusCommandIo commands;
        // Live shapes (November 28 ground truth): the NAT ruleset carries `rdr-anchor`, the
        // filter ruleset carries `anchor`; the ALTQ status preamble arrives on stderr.
        commands.attachmentNatListing =
            QStringLiteral("rdr-anchor \"llm_interceptor/*\" all\n");
        commands.attachmentListing =
            QStringLiteral("anchor \"llm_interceptor/*\" all\nscrub-anchor \"com.apple/*\" all\n");
        InstalledScopedSpawnAttachmentIo verifier(commands);
        QCOMPARE(verifier.verifyAttachmentReferences(), 0);
        // Both listings were queried, in the fixed order NAT then rules.
        QCOMPARE(commands.calls.size(), 2);
        const QStringList natArguments = {QStringLiteral("-s"), QStringLiteral("nat")};
        const QStringList rulesArguments = {QStringLiteral("-s"), QStringLiteral("rules")};
        QCOMPARE(commands.calls.at(0).arguments, natArguments);
        QCOMPARE(commands.calls.at(1).arguments, rulesArguments);

        // Either declaration missing from its own listing rejects as missing: the
        // rdr-anchor-in-rules cross-presence never satisfies the check.
        {
            CorpusCommandIo anchorMissing;
            anchorMissing.attachmentNatListing = commands.attachmentNatListing;
            anchorMissing.attachmentListing = QStringLiteral("rdr-anchor \"llm_interceptor/*\" all\n");
            QCOMPARE(InstalledScopedSpawnAttachmentIo(anchorMissing)
                         .verifyAttachmentReferences(),
                     1);
        }
        {
            CorpusCommandIo rdrMissing;
            rdrMissing.attachmentNatListing =
                QStringLiteral("anchor \"llm_interceptor/*\" all\n"); // wrong ruleset content
            rdrMissing.attachmentListing = commands.attachmentListing;
            QCOMPARE(InstalledScopedSpawnAttachmentIo(rdrMissing).verifyAttachmentReferences(), 1);
            // Short-circuit: the missing NAT declaration stops before the rules query.
            QCOMPARE(rdrMissing.calls.size(), 1);
            QCOMPARE(rdrMissing.calls.at(0).arguments, natArguments);
        }
        {
            CorpusCommandIo emptyListings;
            QCOMPARE(InstalledScopedSpawnAttachmentIo(emptyListings)
                         .verifyAttachmentReferences(),
                     1);
        }
        // A failed/unreadable listing is uncertain, never a success — in either ruleset, and
        // the NAT failure short-circuits before the rules query runs.
        {
            CorpusCommandIo rulesFailed;
            rulesFailed.attachmentNatListing = commands.attachmentNatListing;
            rulesFailed.attachmentListingFailed = true;
            QCOMPARE(InstalledScopedSpawnAttachmentIo(rulesFailed)
                         .verifyAttachmentReferences(),
                     -1);
            QCOMPARE(rulesFailed.calls.size(), 2);
        }
        {
            CorpusCommandIo natFailed;
            natFailed.attachmentNatFailed = true;
            QCOMPARE(InstalledScopedSpawnAttachmentIo(natFailed).verifyAttachmentReferences(),
                     -1);
            QCOMPARE(natFailed.calls.size(), 1);
        }
    }

    void stopRetryRestoresNeighborsOnlyAfterAVerifiedSend() {
        if (!haveInterface)
            QSKIP("An active non-loopback IPv4 interface is required for the interface MAC.");
        CorpusDirectory directory;
        QVERIFY(directory.valid());
        CorpusCommandIo commands;
        commands.interfaceName = interfaceName;
        CorpusArpIo arp;
        CorpusSettingIo settings;
        InstalledScopedOperations operations(commands, arp, settings, directory.fd(),
                                             InstalledScopedOperations::minimumRefreshIntervalMs,
                                             [] { return std::string("0000f00dcafe0000"); });
        std::string error;
        QVERIFY2(operations.startOwnedOperations(tupleFor(interfaceName), &error),
                 qPrintable(QString::fromStdString(error)));
        const int framesAfterStart = static_cast<int>(arp.frames.size());

        // First stop: the restoration send fails, so the writer and frames stay retained and
        // the obligation is truthfully pending (never a guessed cleanup success).
        arp.failSendsFrom = framesAfterStart + 1; // pairwise redirects send, restoration fails
        bool cleaned = true;
        QVERIFY(!operations.stopOwnedOperations(&cleaned, &error));
        QVERIFY(!cleaned);
        QCOMPARE(QString::fromStdString(error), QStringLiteral("neighbor_restoration_uncertain"));
        QVERIFY(!directory.journalRecords().isEmpty());
        QCOMPARE(arp.closeCalls, 0); // the writer stays open so the retry re-drives it

        // Retry with a succeeding send: the restoration frames are re-sent and verified, then
        // the teardown completes and the journal is cleared.
        arp.failSendsFrom = -1;
        const int framesAfterFailedStop = static_cast<int>(arp.frames.size());
        QVERIFY2(operations.stopOwnedOperations(&cleaned, &error),
                 qPrintable(QString::fromStdString(error)));
        QVERIFY(cleaned);
        QCOMPARE(arp.closeCalls, 1);
        QVERIFY(arp.frames.size() > static_cast<std::size_t>(framesAfterFailedStop));
        QVERIFY(directory.journalRecords().isEmpty());
    }

    void alreadyReleasedTokenKeepsStopRetriesFailClosed() {
        if (!haveInterface)
            QSKIP("An active non-loopback IPv4 interface is required for the interface MAC.");
        CorpusDirectory directory;
        QVERIFY(directory.valid());
        CorpusCommandIo commands;
        commands.interfaceName = interfaceName;
        CorpusArpIo arp;
        CorpusSettingIo settings;
        InstalledScopedOperations operations(commands, arp, settings, directory.fd(),
                                             InstalledScopedOperations::minimumRefreshIntervalMs,
                                             [] { return std::string("0000deadbeef0000"); });
        std::string error;
        QVERIFY(operations.startOwnedOperations(tupleFor(interfaceName), &error));

        // Partial stop: the -X ran but the reference absence could not be verified.
        commands.referencesOutput = QStringLiteral("weird unknown shape\n");
        bool cleaned = true;
        QVERIFY(!operations.stopOwnedOperations(&cleaned, &error));
        QVERIFY(!cleaned);
        QCOMPARE(QString::fromStdString(error), QStringLiteral("pf_token_absence_unknown"));
        QVERIFY(!directory.journalRecords().isEmpty());

        // Retry: the token was in fact already released, so pfctl -X now fails; the retry
        // stays fail-closed cleanup_pending with the durable record (current pinned behavior).
        commands.releaseExit = 1;
        cleaned = true;
        QVERIFY(!operations.stopOwnedOperations(&cleaned, &error));
        QVERIFY(!cleaned);
        QCOMPARE(QString::fromStdString(error), QStringLiteral("pf_token_release_failed"));
        QVERIFY(!directory.journalRecords().isEmpty());
    }

    void concurrentRequestsSerializeOnTheSingleOwnerQueue() {
        if (!haveInterface)
            QSKIP("An active non-loopback IPv4 interface is required for the interface MAC.");
        CorpusDirectory directory;
        QVERIFY(directory.valid());
        CorpusCommandIo commands;
        commands.interfaceName = interfaceName;
        CorpusArpIo arp;
        CorpusSettingIo settings;
        InstalledScopedOperations operations(commands, arp, settings, directory.fd(),
                                             InstalledScopedOperations::minimumRefreshIntervalMs,
                                             [] { return std::string("0000c0ffee000000"); });
        const auto tuple = tupleFor(interfaceName);
        std::string startError;
        QVERIFY(operations.startOwnedOperations(tuple, &startError));

        // Watchdog-driven stop racing a client stop and heartbeats: the private serial queue
        // must serialize every mutation; exactly one caller observes the verified teardown.
        std::atomic_int cleanedCount = 0;
        std::atomic_int notCleanedCount = 0;
        const auto stopper = [&] {
            bool cleaned = false;
            const bool ok = operations.stopOwnedOperations(&cleaned, nullptr);
            if (ok && cleaned)
                cleanedCount.fetch_add(1);
            else
                notCleanedCount.fetch_add(1);
        };
        std::thread first(stopper);
        std::thread second(stopper);
        operations.heartbeatOwnedOperations();
        std::thread third(stopper);
        first.join();
        second.join();
        third.join();
        // Every stopper reports the verified teardown (later stops are verified no-ops), but the
        // serial queue guarantees the real teardown mutations ran exactly once.
        QCOMPARE(cleanedCount.load(), 3);
        QCOMPARE(notCleanedCount.load(), 0);
        const QStringList lines = commands.programLines();
        int releaseCalls = 0, flushCalls = 0, referenceCalls = 0;
        for (const QString &line : lines) {
            if (line.contains(QStringLiteral(" -X 42")))
                ++releaseCalls;
            if (line.contains(QStringLiteral(" -F nat")))
                ++flushCalls;
            if (line.contains(QStringLiteral(" -s References")))
                ++referenceCalls;
        }
        QCOMPARE(releaseCalls, 1);
        QCOMPARE(flushCalls, 1);
        QCOMPARE(referenceCalls, 1);
        QVERIFY(directory.journalRecords().isEmpty());
        QCOMPARE(arp.closeCalls, 1);
    }
};

QTEST_GUILESS_MAIN(M6InstalledScopedTeardownTests)
#include "M6InstalledScopedTeardownTests.moc"
