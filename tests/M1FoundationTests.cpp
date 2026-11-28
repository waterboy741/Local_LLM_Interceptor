#include "core/BoundedHistory.hpp"
#include "core/SessionConfig.hpp"
#include "gui/MainWindow.hpp"
#include "network/HelperIdentity.hpp"
#include "session/SessionController.hpp"

#include <QCheckBox>
#include <QComboBox>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QNetworkInterface>
#include <QPushButton>
#include <QRegularExpression>
#include <QScrollBar>
#include <QSet>
#include <QSignalSpy>
#include <QSpinBox>
#include <QTabWidget>
#include <QTcpServer>
#include <QTcpSocket>
#include <QTextEdit>
#include <QTreeWidget>
#include <QTreeWidgetItem>
#include <QtTest>

#include <memory>
#include <stdexcept>

using namespace interceptor;

class M1FoundationTests : public QObject {
    Q_OBJECT

  private:
    static SessionConfig validConfig() {
        SessionConfig config;
        config.interfaceName = "synthetic0";
        config.clientIp = "192.0.2.10";
        config.serverIp = "198.51.100.30";
        config.serverPort = 18081;
        return config;
    }

  private slots:
    void configurableDestination() {
        auto config = validConfig();
        QVERIFY(config.validate().isEmpty());
        config.serverIp = "203.0.113.50";
        config.serverPort = 65535;
        QVERIFY(config.validate().isEmpty());
        config.serverPort = 1;
        QVERIFY(config.validate().isEmpty());
    }

    void invalidTargets() {
        auto config = validConfig();
        config.interfaceName.clear();
        QVERIFY(!config.validate().isEmpty());
        for (const auto &address :
             {"", "not-an-ip", "::1", "0.0.0.0", "127.0.0.1", "224.0.0.1", "255.255.255.255"}) {
            config = validConfig();
            config.clientIp = address;
            QVERIFY2(!config.validate().isEmpty(), address);
            config = validConfig();
            config.serverIp = address;
            QVERIFY2(!config.validate().isEmpty(), address);
        }
        config = validConfig();
        config.serverIp = config.clientIp;
        QVERIFY(!config.validate().isEmpty());
        for (const auto port : {-1, 0, 65536}) {
            config = validConfig();
            config.serverPort = port;
            QVERIFY(!config.validate().isEmpty());
        }
        config = validConfig();
        config.apiPaths = {"api/generate"};
        QVERIFY(!config.validate().isEmpty());
    }

    void explicitProxyAllowsSameDeviceWithoutNetworkInterface() {
        auto config = validConfig();
        config.explicitProxy = true;
        config.interfaceName.clear();
        config.clientIp = "127.0.0.1";
        config.serverIp = "127.0.0.1";
        QVERIFY(config.validate().isEmpty());
        SessionController controller;
        QVERIFY(controller.prepare(config));
        QCOMPARE(controller.config()->clientIp, QString("127.0.0.1"));
        QCOMPARE(controller.config()->serverIp, QString("127.0.0.1"));
        QVERIFY(controller.config()->interfaceName.isEmpty());
        config.explicitProxy = false;
        QVERIFY(!config.validate().isEmpty());
    }

    void localClientCanUseRemoteUpstreamOnTheSamePort() {
        auto config = validConfig();
        config.interfaceName = "lo0";
        config.clientIp = "127.0.0.1";
        config.serverIp = "192.168.1.141";
        config.serverPort = 11434;
        config.explicitProxy = true;
        QVERIFY(config.validate().isEmpty());
        SessionController controller;
        QVERIFY(controller.prepare(config));
        QCOMPARE(controller.config()->serverPort, 11434);
    }

    void preparationUsesIndependentSnapshot() {
        SessionController controller;
        QCOMPARE(controller.state(), SessionController::State::Idle);
        QVERIFY(!controller.config().has_value());
        auto config = validConfig();
        QVERIFY(controller.prepare(config));
        QCOMPARE(controller.state(), SessionController::State::Ready);
        config.serverPort = 12345;
        config.serverIp = "203.0.113.60";
        QVERIFY(controller.config().has_value());
        QCOMPARE(controller.config()->serverPort, 18081);
        QCOMPARE(controller.config()->serverIp, QString("198.51.100.30"));
        QVERIFY(!controller.prepare(config));
        QCOMPARE(controller.config()->serverPort, 18081);
    }

    void invalidPreparationAndIdempotentStop() {
        SessionController controller;
        QSignalSpy changes(&controller, &SessionController::stateChanged);
        auto config = validConfig();
        config.serverPort = 0;
        QVERIFY(!controller.prepare(config));
        QCOMPARE(controller.state(), SessionController::State::Idle);
        QVERIFY(!controller.config().has_value());
        QCOMPARE(changes.count(), 0);
        controller.stop();
        QCOMPARE(changes.count(), 0);
        QVERIFY(controller.prepare(validConfig()));
        controller.stop();
        QCOMPARE(controller.state(), SessionController::State::Idle);
        QVERIFY(!controller.config().has_value());
        QCOMPARE(changes.count(), 3);
        QCOMPARE(changes.at(0).at(0).value<SessionController::State>(),
                 SessionController::State::Ready);
        QCOMPARE(changes.at(1).at(0).value<SessionController::State>(),
                 SessionController::State::Stopping);
        QCOMPARE(changes.at(2).at(0).value<SessionController::State>(),
                 SessionController::State::Idle);
        const auto count = changes.count();
        controller.stop();
        QCOMPARE(changes.count(), count);
        QVERIFY(controller.prepare(validConfig()));
    }

    void boundedHistoryEvictsOldestAndOwnsSnapshots() {
        QVERIFY_THROWS_EXCEPTION(std::invalid_argument, BoundedHistory(0));
        BoundedHistory history(2);
        history.append({1, "first"});
        history.append({2, "second"});
        auto snapshot = history.snapshot();
        history.append({3, "third"});
        QCOMPARE(history.size(), std::size_t(2));
        QCOMPARE(snapshot.front().id, quint64(1));
        QCOMPARE(history.snapshot().front().id, quint64(2));
        QCOMPARE(history.snapshot().back().id, quint64(3));
        snapshot.front().summary = "changed copy";
        QCOMPARE(history.snapshot().front().summary, QString("second"));
        history.clear();
        QCOMPARE(history.size(), std::size_t(0));
        QVERIFY(history.snapshot().empty());
        history.append({4, "after clear"});
        QCOMPARE(history.snapshot().front().id, quint64(4));
    }

    void boundedHistoryLimitsMetadata() {
        BoundedHistory history(1);
        history.append({1, QString(10000, QChar('x'))});
        QCOMPARE(history.snapshot().front().summary.size(), qsizetype(4096));
    }

    void offscreenWindowStartsIdleAndStopsOnClose() {
        SessionController controller;
        MainWindow window(&controller);
        window.show();
        QCoreApplication::processEvents();
        QVERIFY(window.isVisible());
        QCOMPARE(controller.state(), SessionController::State::Idle);
        QVERIFY(!controller.config().has_value());
        QVERIFY(controller.prepare(validConfig()));
        QVERIFY(window.close());
        QCoreApplication::processEvents();
        QVERIFY(!window.isVisible());
        QCOMPARE(controller.state(), SessionController::State::Idle);
        QVERIFY(!controller.config().has_value());
    }

    void interfaceChoicesUseAvailableCanonicalNames() {
        SessionController controller;
        MainWindow window(&controller);
        auto *interfaces = window.findChild<QComboBox *>("interfaceInput");
        QVERIFY(interfaces);
        QVERIFY(!interfaces->isEditable());
        QSet<QString> expected;
        for (const auto &interface : QNetworkInterface::allInterfaces())
            expected.insert(interface.name());
        QSet<QString> actual;
        for (int index = 0; index < interfaces->count(); ++index) {
            const auto name = interfaces->itemData(index).toString();
            QVERIFY(!name.isEmpty());
            QVERIFY(!interfaces->itemText(index).isEmpty());
            actual.insert(name);
        }
        QCOMPARE(actual, expected);
        QCOMPARE(interfaces->count(), expected.size());
        if (expected.isEmpty()) {
            auto *prepare = window.findChild<QPushButton *>("prepareButton");
            QVERIFY(prepare);
            QVERIFY(!prepare->isEnabled());
        }
        QCOMPARE(controller.state(), SessionController::State::Idle);
    }

    void selectedInterfaceAndPlainPortPrepareConfiguration() {
        SessionController controller;
        MainWindow window(&controller);
        auto *interfaces = window.findChild<QComboBox *>("interfaceInput");
        auto *client = window.findChild<QLineEdit *>("clientIpInput");
        auto *server = window.findChild<QLineEdit *>("serverIpInput");
        auto *port = window.findChild<QSpinBox *>("serverPortInput");
        auto *prepare = window.findChild<QPushButton *>("prepareButton");
        auto *refresh = window.findChild<QPushButton *>("refreshInterfacesButton");
        QVERIFY(interfaces && client && server && port && prepare && refresh);
        QCOMPARE(port->buttonSymbols(), QAbstractSpinBox::NoButtons);
        QCOMPARE(port->minimum(), 1);
        QCOMPARE(port->maximum(), 65535);
        if (interfaces->count() == 0)
            QSKIP("No interfaces available for selection; empty-list behavior checked separately.");
        interfaces->setCurrentIndex(interfaces->count() - 1);
        const auto selectedName = interfaces->currentData().toString();
        refresh->click();
        QCOMPARE(interfaces->currentData().toString(), selectedName);
        client->setText("192.0.2.10");
        server->setText("198.51.100.30");
        port->setValue(18081);
        prepare->click();
        QCOMPARE(controller.state(), SessionController::State::Ready);
        QVERIFY(controller.config().has_value());
        QCOMPARE(controller.config()->interfaceName, selectedName);
        QCOMPARE(controller.config()->serverPort, 18081);
        QVERIFY(!interfaces->isEnabled());
        QVERIFY(!port->isEnabled());
        QVERIFY(!refresh->isEnabled());
        controller.stop();
        QVERIFY(interfaces->isEnabled());
        QVERIFY(port->isEnabled());
        QVERIFY(refresh->isEnabled());
    }

    void emptyInterfaceSelectionCannotPrepare() {
        SessionController controller;
        MainWindow window(&controller);
        auto *interfaces = window.findChild<QComboBox *>("interfaceInput");
        auto *client = window.findChild<QLineEdit *>("clientIpInput");
        auto *server = window.findChild<QLineEdit *>("serverIpInput");
        auto *prepare = window.findChild<QPushButton *>("prepareButton");
        QVERIFY(interfaces && client && server && prepare);
        interfaces->clear();
        client->setText("192.0.2.10");
        server->setText("198.51.100.30");
        prepare->click();
        QCOMPARE(controller.state(), SessionController::State::Idle);
        QVERIFY(!controller.config().has_value());
    }

    void openAiCompatiblePathIsIncludedInDefaults() {
        const SessionConfig config;
        QVERIFY(config.apiPaths.contains("/v1/chat/completions"));
        SessionController controller;
        MainWindow window(&controller);
        auto *paths = window.findChild<QLineEdit *>("apiPathsInput");
        QVERIFY(paths);
        QVERIFY(paths->text().split(',').contains("/v1/chat/completions"));
        auto *tabs = window.findChild<QTabWidget *>();
        auto *requests = window.findChild<QListWidget *>("observedRequests");
        QVERIFY(tabs && requests);
        // Final tab order: Configuration, Settings, Requests, Held.
        QCOMPARE(tabs->tabText(0), QString("Configuration"));
        QCOMPARE(tabs->tabText(1), QString("Settings"));
        QCOMPARE(tabs->tabText(2), QString("Requests"));
        QCOMPARE(tabs->tabText(3), QString("Held"));
        QVERIFY(tabs->widget(0)->isAncestorOf(paths));
        QVERIFY(tabs->widget(2)->isAncestorOf(requests));
    }

    void oversizedAndDeepJsonDetailsUseBoundedRawFallback() {
        SessionController controller;
        MainWindow window(&controller);
        auto *list = window.findChild<QListWidget *>("observedRequests");
        // The read-only details view is now a bounded JSON tree with the established name.
        auto *details = window.findChild<QTreeWidget *>("requestDetails");
        auto *container = window.findChild<QWidget *>("requestDetailsTreeView");
        QVERIFY(list && details && container);
        QVERIFY(container->isAncestorOf(details));
        auto *expandToggle = container->findChild<QPushButton *>();
        QVERIFY(expandToggle != nullptr);
        const auto show = [&](quint64 id, const QByteArray &body) {
            auto *item = new QListWidgetItem("Synthetic resource-bound record", list);
            item->setData(Qt::UserRole, id);
            item->setData(Qt::UserRole + 1, body);
            list->setCurrentItem(item);
        };
        QByteArray deep = "{\"nested\":";
        deep += QByteArray(128, '[') + "0" + QByteArray(128, ']') + '}';
        QVERIFY(!QJsonDocument::fromJson(deep).isNull());
        show(1001, deep);
        // Over-deep JSON falls back to the unchanged raw bytes as one read-only row.
        QCOMPARE(details->topLevelItemCount(), 1);
        QCOMPARE(details->topLevelItem(0)->text(0), QString::fromUtf8(deep));
        const QByteArray large = "{\"content\":\"" + QByteArray(600 * 1024, 'x') + "\"}";
        QVERIFY(!QJsonDocument::fromJson(large).isNull());
        show(1002, large);
        QCOMPARE(details->topLevelItemCount(), 1);
        QCOMPARE(details->topLevelItem(0)->text(0), QString::fromUtf8(large));
        // Invalid JSON never becomes a tree.
        const QByteArray invalid = "{\"broken\": ";
        show(1004, invalid);
        QCOMPARE(details->topLevelItemCount(), 1);
        QCOMPARE(details->topLevelItem(0)->text(0), QString::fromUtf8(invalid));
        // Bounded valid JSON renders as a tree: object label with child count, scalar leaves
        // with the compact serialization, first two levels expanded by default.
        const QByteArray shallow = "{\"text\":\"brackets [ and { inside strings\"}";
        show(1003, shallow);
        QCOMPARE(details->topLevelItemCount(), 1);
        auto *root = details->topLevelItem(0);
        QCOMPARE(root->text(0), QString("{1}"));
        QVERIFY(root->isExpanded()); // depth 0 defaults expanded
        QCOMPARE(root->childCount(), 1);
        QCOMPARE(root->child(0)->text(0), QString("text: \"brackets [ and { inside strings\""));
        // The expand/collapse-all toggle flips every row and its own label.
        // The toggle starts as "Expand all": one click expands every level and relabels.
        expandToggle->click();
        QCOMPARE(expandToggle->text(), QString("Collapse all"));
        QVERIFY(root->isExpanded());
        expandToggle->click();
        QCOMPARE(expandToggle->text(), QString("Expand all"));
        QVERIFY(!root->isExpanded());
        list->setCurrentRow(-1);
        // Pinned current behavior: an empty selection renders one empty row (the widget only
        // clear()s on explicit reset, never mid-selection), so the stale body is gone.
        QCOMPARE(details->topLevelItemCount(), 1);
        QCOMPARE(details->topLevelItem(0)->text(0), QString());
    }

    void transparentOnlyLayoutRemovesObserveAndKeepsTheFourTabs() {
        SessionController controller;
        MainWindow window(&controller);
        auto *tabs = window.findChild<QTabWidget *>();
        QVERIFY(tabs != nullptr);
        QCOMPARE(tabs->count(), 4);
        // Final tab order: Configuration, Settings, Requests, Held.
        QCOMPARE(tabs->tabText(0), QString("Configuration"));
        QCOMPARE(tabs->tabText(1), QString("Settings"));
        QCOMPARE(tabs->tabText(2), QString("Requests"));
        QCOMPARE(tabs->tabText(3), QString("Held"));

        // The Observe proxy surface is gone entirely.
        QVERIFY(window.findChild<QPushButton *>("startObserveButton") == nullptr);
        // The kept configuration controls still exist with the renamed listener-port row.
        auto *interfaces = window.findChild<QComboBox *>("interfaceInput");
        auto *listenPort = window.findChild<QSpinBox *>("localListenPortInput");
        auto *prepare = window.findChild<QPushButton *>("prepareButton");
        QVERIFY(interfaces && listenPort && prepare);
        QCOMPARE(listenPort->value(), 11434);
        bool renamed = false, baseUrls = false, observeText = false;
        const QList<QLabel *> labels = window.findChildren<QLabel *>();
        for (const QLabel *label : labels) {
            renamed = renamed || label->text().contains("Transparent listener port");
            baseUrls = baseUrls || label->text().contains("Ollama base URL");
            observeText = observeText || label->text().contains("Start Observe proxy") ||
                          label->text().contains("Proxy listen port");
        }
        QVERIFY(renamed);
        QVERIFY(!baseUrls); // no base-URL-change instructions remain anywhere
        QVERIFY(!observeText);

        // The transparent session controls now live on the Configuration page.
        auto *start = window.findChild<QPushButton *>("startTransparentButton");
        auto *stop = window.findChild<QPushButton *>("stopTransparentButton");
        auto *status = window.findChild<QLabel *>("transparentSessionStatus");
        QVERIFY(start && stop && status);
        // The helper status surface is removed with the final transparent-only GUI.
        QVERIFY(window.findChild<QPushButton *>("checkHelperStatusButton") == nullptr);
        QVERIFY(window.findChild<QLabel *>("helperStatus") == nullptr);
        QVERIFY(tabs->widget(0)->isAncestorOf(start));
        QVERIFY(tabs->widget(0)->isAncestorOf(stop));
        QVERIFY(tabs->widget(0)->isAncestorOf(status));
        QVERIFY(start->isEnabled());
        QVERIFY(!stop->isEnabled());
        QCOMPARE(status->text(), QString("No transparent session."));

        // Defaults: the interface combo selects en0 when present, and the address fields
        // carry the 192.168.1.0 templates until edited; Prepare rejects them (unicast
        // validation) without ever reaching a session shape.
        if (interfaces->findData(QString("en0")) >= 0)
            QCOMPARE(interfaces->currentData().toString(), QString("en0"));
        auto *clientInput = window.findChild<QLineEdit *>("clientIpInput");
        auto *serverInput = window.findChild<QLineEdit *>("serverIpInput");
        auto *configStatus = window.findChild<QLabel *>("sessionStatus");
        QVERIFY(clientInput && serverInput && configStatus);
        QCOMPARE(clientInput->text(), QString("192.168.1.0"));
        QCOMPARE(serverInput->text(), QString("192.168.1.0"));
        prepare->click();
        QCOMPARE(controller.state(), SessionController::State::Idle);
        QVERIFY(!controller.config().has_value());
        QVERIFY2(configStatus->text().contains("unicast") ||
                     configStatus->text().contains("must differ"),
                 qPrintable(configStatus->text()));
    }

    void clearSessionReleasesTheTransparentSessionAndResetsTheController() {
        const auto interfaceName = [] {
            for (const QNetworkInterface &entry : QNetworkInterface::allInterfaces()) {
                const auto flags = entry.flags();
                if (flags.testFlag(QNetworkInterface::IsUp) &&
                    flags.testFlag(QNetworkInterface::IsRunning) &&
                    !flags.testFlag(QNetworkInterface::IsLoopBack)) {
                    for (const QNetworkAddressEntry &address : entry.addressEntries())
                        if (address.ip().protocol() == QAbstractSocket::IPv4Protocol)
                            return entry.name();
                }
            }
            return QString();
        }();
        if (interfaceName.isEmpty())
            QSKIP("An active non-loopback IPv4 interface is required for the release flow.");
        if (loadHelperIdentity().status != HelperIdentityStatus::Loaded)
            QSKIP("A helper identity is required for the release flow.");

        SessionController controller;
        int stops = 0;
        TransparentSessionRequests requests;
        requests.start = [](const XpcSessionControlClientTuple &, const QByteArray &,
                            const QByteArray &) {
            XpcSessionControlClientResult result;
            result.status = XpcSessionControlClientStatus::Success;
            result.ok = true;
            result.state = QStringLiteral("active");
            result.sessionId = QStringLiteral("0123456789abcdef");
            result.sessionCapability = QByteArray(32, 'k');
            return result;
        };
        requests.stop = [&stops](const QString &, const QByteArray &, const QByteArray &, int) {
            ++stops;
            XpcSessionControlClientResult result;
            result.status = XpcSessionControlClientStatus::Success;
            result.ok = true;
            result.state = QStringLiteral("stopped");
            return result;
        };
        MainWindow window(
            &controller,
            [] {
                XpcReadOnlyClientResult result;
                result.status = XpcReadOnlyClientStatus::ServiceUnavailable;
                return result;
            },
            requests);
        auto *interfaces = window.findChild<QComboBox *>("interfaceInput");
        auto *client = window.findChild<QLineEdit *>("clientIpInput");
        auto *server = window.findChild<QLineEdit *>("serverIpInput");
        auto *prepare = window.findChild<QPushButton *>("prepareButton");
        auto *start = window.findChild<QPushButton *>("startTransparentButton");
        auto *stopButton = window.findChild<QPushButton *>("stopTransparentButton");
        auto *clear = window.findChild<QPushButton *>("clearSessionButton");
        auto *status = window.findChild<QLabel *>("transparentSessionStatus");
        QVERIFY(interfaces && client && server && prepare && start && stopButton && clear &&
                status);
        // Automatic listen port keeps parallel GUI test binaries from colliding.
        window.findChild<QSpinBox *>("localListenPortInput")->setValue(0);
        const int interfaceRow = interfaces->findData(interfaceName);
        if (interfaceRow < 0)
            QSKIP("The active interface is not offered by the configuration combo.");
        interfaces->setCurrentIndex(interfaceRow);
        client->setText("192.0.2.10");
        server->setText("198.51.100.30");
        prepare->click();
        QCOMPARE(controller.state(), SessionController::State::Ready);
        start->click();
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains("active"), 3000);
        QVERIFY(!start->isEnabled()); // the transparent Start stays frozen while active

        // Clear session releases the transparent session: the helper stop runs first, then
        // the listener and the controller reset.
        clear->click();
        QTRY_COMPARE_WITH_TIMEOUT(stops, 1, 3000);
        QCOMPARE(controller.state(), SessionController::State::Idle);
        QTRY_VERIFY_WITH_TIMEOUT(!status->text().contains("active"), 3000);
        QTRY_VERIFY_WITH_TIMEOUT(start->isEnabled(), 3000); // finish un-freezes the Start
        QTRY_VERIFY_WITH_TIMEOUT(!stopButton->isEnabled(), 3000);
    }

    void transparentStartGatingRejectsUnpreparedAndLoopbackOnlyShapes() {
        // The Observe loopback relay case moved here as the GUI-level transparent gating
        // matrix; its engine coverage already exists in the non-GUI proxy suites.
        SessionController controller;
        MainWindow window(&controller);
        auto *start = window.findChild<QPushButton *>("startTransparentButton");
        auto *status = window.findChild<QLabel *>("transparentSessionStatus");
        QVERIFY(start && status);
        QCOMPARE(status->text(), QString("No transparent session."));

        // Nothing prepared: the transparent session reuses the prepared configuration.
        start->click();
        QCOMPARE(status->text(),
                 QString("Prepare an interface configuration first; the transparent session "
                         "reuses it."));
        QVERIFY(start->isEnabled());

        // A loopback-only configuration cannot redirect.
        const auto loopback = QNetworkInterface::interfaceFromName("lo0");
        if (!loopback.isValid())
            QSKIP("The macOS lo0 interface is unavailable.");
        auto *interfaces = window.findChild<QComboBox *>("interfaceInput");
        auto *client = window.findChild<QLineEdit *>("clientIpInput");
        auto *server = window.findChild<QLineEdit *>("serverIpInput");
        auto *prepare = window.findChild<QPushButton *>("prepareButton");
        QVERIFY(interfaces && client && server && prepare);
        const int loopbackRow = interfaces->findData(loopback.name());
        if (loopbackRow < 0)
            QSKIP("The lo0 interface is not offered by the configuration combo.");
        interfaces->setCurrentIndex(loopbackRow);
        client->setText("127.0.0.1");
        server->setText("127.0.0.1");
        prepare->click();
        // Transparent validation rejects loopback-only configurations at Prepare: no session
        // shape is ever handed to the helper.
        QCOMPARE(controller.state(), SessionController::State::Idle);
        QVERIFY(!controller.config().has_value());
        start->click();
        QCOMPARE(status->text(),
                 QString("Prepare an interface configuration first; the transparent session "
                         "reuses it."));
        QVERIFY(start->isEnabled());
    }

    void rulesInputGlueValidatesThroughTheRealWidgets() {
        SessionController controller;
        MainWindow window(&controller);
        auto *rules = window.findChild<QTextEdit *>("rulesInput");
        auto *apply = window.findChild<QPushButton *>("applyModificationOptionsButton");
        QVERIFY(rules && apply);
        QCOMPARE(rules->toPlainText(), QString("[]"));
        QVERIFY(rules->placeholderText().contains("prompt-rule"));

        apply->click();
        bool activeObserve = false;
        for (QLabel *candidate : window.findChildren<QLabel *>())
            activeObserve =
                activeObserve || candidate->text() == QString("Active mode: Observe — no edits");
        QVERIFY(activeObserve);

        rules->setPlainText("not-json");
        apply->click();
        bool arrayError = false;
        for (QLabel *candidate : window.findChildren<QLabel *>())
            arrayError = arrayError || candidate->text() == QString("Rules must be a JSON array; "
                                                                    "settings were not applied.");
        QVERIFY2(arrayError, "the bounded rules error must surface on the Settings page");

        rules->setPlainText("[\"not-an-object\"]");
        apply->click();
        bool eachRule = false;
        for (QLabel *candidate : window.findChildren<QLabel *>())
            eachRule = eachRule || candidate->text() == QString("Each rule must be an object.");
        QVERIFY(eachRule);

        rules->setPlainText("[{\"id\":\"r\",\"path\":\"/api/generate\",\"fieldPath\":"
                            "[\"prompt\"],\"value\":\"Synthetic prompt\"}]");
        apply->click();
        bool active = false;
        for (QLabel *candidate : window.findChildren<QLabel *>())
            active = active || candidate->text().contains("Active mode: Observe");
        QVERIFY(active);
    }

    void heldEditorGlueAppliesLastMessageThroughTheWidgets() {
        SessionController controller;
        MainWindow window(&controller);
        auto *editor = window.findChild<QTextEdit *>("heldBodyEditor");
        auto *lastEditor = window.findChild<QTextEdit *>("heldLastMessageEditor");
        auto *applyLast = window.findChild<QPushButton *>("applyLastMessageButton");
        auto *forwardOriginal = window.findChild<QPushButton *>("forwardOriginalButton");
        auto *forwardEdited = window.findChild<QPushButton *>("forwardEditedButton");
        QVERIFY(editor && lastEditor && applyLast && forwardOriginal && forwardEdited);
        // No held request selected: the forward actions stay disabled and the last-message
        // surface starts empty and disabled.
        QVERIFY(!forwardOriginal->isEnabled());
        QVERIFY(!forwardEdited->isEnabled());
        QVERIFY(!lastEditor->isEnabled());
        QVERIFY(!applyLast->isEnabled());
        bool noLastMessage = false;
        for (QLabel *candidate : window.findChildren<QLabel *>())
            noLastMessage =
                noLastMessage || candidate->text() == QString("No last message in the editable "
                                                              "JSON.");
        QVERIFY(noLastMessage);

        // A valid editable body with messages enables the last-message surface.
        editor->setPlainText(
            "{\"model\":\"fixture\",\"messages\":[{\"role\":\"user\",\"content\":\"hello\"}]}");
        QVERIFY(lastEditor->isEnabled());
        QVERIFY(applyLast->isEnabled());
        QVERIFY(lastEditor->toPlainText().contains("hello"));

        // An invalid replacement value is rejected with the bounded error.
        lastEditor->setPlainText("{ broken");
        applyLast->click();
        bool invalidValue = false;
        for (QLabel *candidate : window.findChildren<QLabel *>())
            invalidValue =
                invalidValue ||
                candidate->text() == QString("Last message must be one valid JSON value.");
        QVERIFY(invalidValue);

        // A valid replacement rewrites the last message in the editable JSON.
        lastEditor->setPlainText("{\"role\":\"assistant\",\"content\":\"edited\"}");
        applyLast->click();
        QVERIFY(editor->toPlainText().contains("assistant"));
        QVERIFY(editor->toPlainText().contains("edited"));
        bool applied = false;
        for (QLabel *candidate : window.findChildren<QLabel *>())
            applied = applied || candidate->text().contains("Applied to editable JSON.");
        QVERIFY(applied);

        // A non-object editable body is rejected once the last-message surface is engaged
        // (the last editor must hold a pending edit so the buttons stay enabled).
        editor->setPlainText(
            "{\"model\":\"fixture\",\"messages\":[{\"role\":\"user\",\"content\":\"hello\"}]}");
        lastEditor->setPlainText("true"); // dirty the last-message edit
        editor->setPlainText("[]");
        applyLast->click();
        bool mustBeObject = false;
        for (QLabel *candidate : window.findChildren<QLabel *>())
            mustBeObject = mustBeObject ||
                           candidate->text() == QString("Editable request must be a JSON object.");
        QVERIFY(mustBeObject);
    }

    void jsonTreeRendersTheNodeBudgetAndKeepsToggleStateAfterRerender() {
        SessionController controller;
        MainWindow window(&controller);
        auto *list = window.findChild<QListWidget *>("observedRequests");
        auto *details = window.findChild<QTreeWidget *>("requestDetails");
        auto *container = window.findChild<QWidget *>("requestDetailsTreeView");
        QVERIFY(list && details && container);
        auto *expandToggle = container->findChild<QPushButton *>();
        QVERIFY(expandToggle != nullptr);
        const auto show = [&](quint64 id, const QByteArray &body) {
            auto *item = new QListWidgetItem("Synthetic record", list);
            item->setData(Qt::UserRole, id);
            item->setData(Qt::UserRole + 1, body);
            list->setCurrentItem(item);
        };
        // Node budget: root(1) + array(1) + 998 leaves = 1000 nodes renders as a tree.
        QByteArray within = "{\"a\":[";
        for (int index = 0; index < 998; ++index) {
            if (index)
                within += ',';
            within += QByteArray::number(index);
        }
        within += "]}";
        show(1, within);
        QCOMPARE(details->topLevelItemCount(), 1);
        QCOMPARE(details->topLevelItem(0)->text(0), QString("{1}"));
        QCOMPARE(details->topLevelItem(0)->child(0)->text(0), QString("a [998]"));
        // One more leaf (1001 nodes) exceeds the budget and falls back to the raw bytes.
        QByteArray over = within;
        over.replace("]}", ",997]}");
        show(2, over);
        QCOMPARE(details->topLevelItemCount(), 1);
        // The fallback row carries the readable (pretty-printed) text unchanged in structure.
        const QString expectedRaw =
            QString::fromUtf8(QJsonDocument::fromJson(over).toJson(QJsonDocument::Indented));
        QCOMPARE(details->topLevelItem(0)->text(0), expectedRaw);

        // Toggle pin: a re-render resets the toggle label to "Expand all" (the truthful
        // default-expansion state) while the fresh root renders expanded by default.
        show(3, QByteArray("{\"text\":\"second\"}"));
        QCOMPARE(expandToggle->text(), QString("Expand all"));
        expandToggle->click();
        QCOMPARE(expandToggle->text(), QString("Collapse all"));
        show(4, QByteArray("{\"text\":\"third\"}"));
        QVERIFY(details->topLevelItem(0)->isExpanded());
        QCOMPARE(expandToggle->text(), QString("Expand all"));
    }
};

QTEST_MAIN(M1FoundationTests)
#include "M1FoundationTests.moc"
