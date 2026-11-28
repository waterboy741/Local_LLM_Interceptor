#include "MainWindow.hpp"
#include "inspection/InspectionArchive.hpp"
#include "network/HelperIdentity.hpp"
#include <QCheckBox>
#include <QCloseEvent>
#include <QComboBox>
#include <QFile>
#include <QFileDialog>
#include <QFontDatabase>
#include <QFormLayout>
#include <QFutureWatcher>
#include <QHBoxLayout>
#include <QHostAddress>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMenuBar>
#include <QMessageBox>
#include <QNetworkInterface>
#include <QPushButton>
#include <QSaveFile>
#include <QScrollBar>
#include <QSet>
#include <QSignalBlocker>
#include <QSpinBox>
#include <QSplitter>
#include <QTabWidget>
#include <QTextEdit>
#include <QTimer>
#include <QVBoxLayout>
#include <QtConcurrent/QtConcurrentRun>
#include <functional>
#include <memory>
#include <optional>
namespace interceptor {
namespace {

// Long informative labels wrap and impose an ignored horizontal size policy, so their full
// text width never forces the main window wide.
QLabel *infoLabel(const QString &text, QWidget *parent) {
    auto *label = new QLabel(text, parent);
    label->setWordWrap(true);
    label->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Minimum);
    return label;
}

std::optional<QString> usableInterfaceIPv4(const QString &interfaceName) {
    const auto networkInterface = QNetworkInterface::interfaceFromName(interfaceName);
    if (!networkInterface.isValid() ||
        !networkInterface.flags().testFlag(QNetworkInterface::IsUp) ||
        !networkInterface.flags().testFlag(QNetworkInterface::IsRunning))
        return std::nullopt;
    for (const auto &entry : networkInterface.addressEntries()) {
        const auto address = entry.ip();
        if (address.protocol() != QAbstractSocket::IPv4Protocol || address.isNull() ||
            address.isLoopback() || address.isMulticast() || address == QHostAddress::AnyIPv4 ||
            address == QHostAddress::Broadcast || address == entry.broadcast() ||
            (address.toIPv4Address() & 0xffff0000U) == 0xa9fe0000U)
            continue;
        return address.toString();
    }
    return std::nullopt;
}

QString readableJson(const QByteArray &raw) {
    // Bound indentation expansion before asking Qt to allocate the formatted document.
    constexpr auto maxPrettyBytes = 64 * 1024;
    constexpr auto maxPrettyDepth = 32;
    if (raw.size() > maxPrettyBytes)
        return QString::fromUtf8(raw);
    int depth = 0;
    bool quoted = false, escaped = false;
    for (const auto character : raw) {
        if (quoted) {
            if (escaped)
                escaped = false;
            else if (character == '\\')
                escaped = true;
            else if (character == '"')
                quoted = false;
        } else if (character == '"') {
            quoted = true;
        } else if (character == '{' || character == '[') {
            if (++depth > maxPrettyDepth)
                return QString::fromUtf8(raw);
        } else if (character == '}' || character == ']') {
            --depth;
        }
    }
    const auto document = QJsonDocument::fromJson(raw);
    return QString::fromUtf8(document.isNull() ? raw : document.toJson(QJsonDocument::Indented));
}
QString unwrapJsonArrayItem(QString wrapped) {
    wrapped = wrapped.trimmed();
    return wrapped.size() >= 2 && wrapped.front() == '[' && wrapped.back() == ']'
               ? wrapped.mid(1, wrapped.size() - 2).trimmed()
               : QString();
}
QString lastMessageText(const QByteArray &body) {
    const auto document = QJsonDocument::fromJson(body);
    if (!document.isObject())
        return {};
    const auto messages = document.object().value("messages").toArray();
    if (messages.isEmpty())
        return {};
    const auto wrapped =
        readableJson(QJsonDocument(QJsonArray{messages.last()}).toJson(QJsonDocument::Compact));
    return unwrapJsonArrayItem(wrapped);
}
QString jsonDiff(const QByteArray &original, const QByteArray &edited) {
    if (original == edited)
        return "No changes";
    if (original.size() > 1048576 || edited.size() > 1048576)
        return "Diff unavailable: edit exceeds the 1 MiB preview limit.";
    const auto before = QJsonDocument::fromJson(original), after = QJsonDocument::fromJson(edited);
    if (!before.isObject() || !after.isObject())
        return "Invalid JSON object — diff unavailable";
    QStringList lines;
    int changes = 0;
    const auto preview = [](const QJsonValue &value) {
        if (value.isUndefined())
            return QString("<missing>");
        auto text =
            QString::fromUtf8(QJsonDocument(QJsonArray{value}).toJson(QJsonDocument::Compact));
        text = text.mid(1, text.size() - 2);
        return text.size() > 1024 ? text.left(1024) + "…" : text;
    };
    std::function<void(const QJsonValue &, const QJsonValue &, QString)> visit;
    visit = [&](const QJsonValue &oldValue, const QJsonValue &newValue, QString path) {
        if (changes >= 64 || oldValue == newValue)
            return;
        if (oldValue.isObject() && newValue.isObject()) {
            const auto oldObject = oldValue.toObject(), newObject = newValue.toObject();
            QSet<QString> keys;
            for (const auto &key : oldObject.keys())
                keys.insert(key);
            for (const auto &key : newObject.keys())
                keys.insert(key);
            auto sorted = keys.values();
            sorted.sort();
            for (auto key : sorted) {
                QString component = key;
                component.replace("~", "~0");
                component.replace("/", "~1");
                visit(oldObject.value(key), newObject.value(key), path + "/" + component);
                if (changes >= 64)
                    break;
            }
            return;
        }
        ++changes;
        lines.append("- " + path + ": " + preview(oldValue));
        lines.append("+ " + path + ": " + preview(newValue));
    };
    visit(before.object(), after.object(), {});
    if (changes >= 64)
        lines.append("Diff preview limited to 64 changes.");
    return lines.join("\n").left(65536);
}
} // namespace

namespace {
QString describeSessionClientStatus(XpcSessionControlClientStatus status) {
    switch (status) {
    case XpcSessionControlClientStatus::Success:
        return "succeeded";
    case XpcSessionControlClientStatus::InvalidTimeout:
        return "invalid request timeout";
    case XpcSessionControlClientStatus::InvalidRequest:
        return "the session request is incomplete";
    case XpcSessionControlClientStatus::InvalidPeerRequirement:
        return "helper identity is not configured";
    case XpcSessionControlClientStatus::ConnectionFailed:
        return "the helper service could not be reached";
    case XpcSessionControlClientStatus::PeerVerificationSetupFailed:
        return "helper identity verification could not be set up";
    case XpcSessionControlClientStatus::PeerIdentityMismatch:
        return "the helper identity does not match the configured requirement";
    case XpcSessionControlClientStatus::TimedOut:
        return "the helper did not answer in time";
    case XpcSessionControlClientStatus::ServiceUnavailable:
        return "the helper service is not installed or not running";
    case XpcSessionControlClientStatus::InvalidReply:
        return "the helper reply did not match the session-control contract";
    }
    return "unknown failure";
}

// Default transparent-session request seam: the real pinned-helper client, so the injectable
// constructor keeps byte-identical default behavior.
TransparentSessionRequests defaultTransparentRequests() {
    TransparentSessionRequests requests;
    requests.start = [](const XpcSessionControlClientTuple &tuple, const QByteArray &probeSecret,
                        const QByteArray &helperRequirement) {
        return XpcSessionControlClient::start(tuple, probeSecret, helperRequirement);
    };
    requests.heartbeat = [](const QString &sessionId, const QByteArray &capability,
                            const QByteArray &helperRequirement) {
        return XpcSessionControlClient::heartbeat(sessionId, capability, helperRequirement);
    };
    requests.stop = [](const QString &sessionId, const QByteArray &capability,
                       const QByteArray &helperRequirement, int timeoutMs) {
        return XpcSessionControlClient::stop(sessionId, capability, helperRequirement, timeoutMs);
    };
    return requests;
}
} // namespace

MainWindow::MainWindow(SessionController *controller, QWidget *parent)
    : MainWindow(
          controller,
          [] {
              return queryTrustedHelperStatus(loadHelperIdentity(), [](const QByteArray &value) {
                  return XpcReadOnlyServiceClient{}.trustedStatus(value);
              });
          },
          parent) {}

MainWindow::MainWindow(SessionController *controller,
                       std::function<XpcReadOnlyClientResult()> helperStatusRequest,
                       QWidget *parent)
    : MainWindow(controller, std::move(helperStatusRequest), defaultTransparentRequests(), parent) {
}

MainWindow::MainWindow(SessionController *controller,
                       std::function<XpcReadOnlyClientResult()> helperStatusRequest,
                       TransparentSessionRequests sessionRequests, QWidget *parent)
    : QMainWindow(parent), controller_(controller),
      transparentRequests_(std::move(sessionRequests)) {
    Q_ASSERT(controller_);
    setWindowTitle("llm_interceptor");
    auto *panel = new QWidget(this);
    auto *mainLayout = new QVBoxLayout(panel);
    auto *tabs = new QTabWidget(panel);
    mainLayout->addWidget(tabs);
    auto *configPage = new QWidget(tabs);
    auto *layout = new QVBoxLayout(configPage);
    tabs->addTab(configPage, "Configuration");
    layout->addWidget(infoLabel("Prepare a proxy configuration, then explicitly "
                                "start the Observe proxy.",
                                panel));
    auto *form = new QFormLayout;
    interface_ = new QComboBox(panel);
    interface_->setPlaceholderText("No network interfaces available");
    interface_->setObjectName("interfaceInput");
    client_ = new QLineEdit(panel);
    client_->setObjectName("clientIpInput");
    server_ = new QLineEdit(panel);
    server_->setObjectName("serverIpInput");
    port_ = new QSpinBox(panel);
    port_->setRange(1, 65535);
    port_->setButtonSymbols(QAbstractSpinBox::NoButtons);
    port_->setValue(11434);
    port_->setObjectName("serverPortInput");
    paths_ = new QLineEdit(SessionConfig{}.apiPaths.join(','), panel);
    paths_->setObjectName("apiPathsInput");
    auto *interfaceRow = new QWidget(panel);
    auto *interfaceLayout = new QHBoxLayout(interfaceRow);
    interfaceLayout->setContentsMargins(0, 0, 0, 0);
    interfaceLayout->addWidget(interface_);
    auto *refresh = new QPushButton("Refresh", interfaceRow);
    refresh->setObjectName("refreshInterfacesButton");
    interfaceLayout->addWidget(refresh);
    form->addRow("Mac interface", interfaceRow);
    form->addRow("Client IPv4", client_);
    form->addRow("LLM IPv4", server_);
    form->addRow("LLM TCP port", port_);
    listenPort_ = new QSpinBox(panel);
    listenPort_->setObjectName("localListenPortInput");
    listenPort_->setRange(0, 65535);
    listenPort_->setValue(11434);
    listenPort_->setButtonSymbols(QAbstractSpinBox::NoButtons);
    listenPort_->setSpecialValueText("Automatic");
    form->addRow("Proxy listen port", listenPort_);
    form->addRow("API paths (comma separated)", paths_);
    auto *historyLimit = new QSpinBox(panel);
    historyLimit->setObjectName("historyRecordLimitInput");
    historyLimit->setRange(1, 1000);
    historyLimit->setValue(100);
    historyLimit->setSuffix(" requests");
    form->addRow("Retained request count", historyLimit);
    auto *historyMemory = new QSpinBox(panel);
    historyMemory->setObjectName("historyMemoryLimitInput");
    historyMemory->setRange(1, 256);
    historyMemory->setValue(8);
    historyMemory->setSuffix(" MiB");
    form->addRow("Retained body memory", historyMemory);
    layout->addLayout(form);
    auto *prepare = new QPushButton("Prepare configuration", panel);
    prepare->setObjectName("prepareButton");
    prepare->setEnabled(interface_->count() > 0);
    layout->addWidget(prepare);
    auto *stop = new QPushButton("Clear session", panel);
    stop->setObjectName("clearSessionButton");
    layout->addWidget(stop);
    status_ = infoLabel(
        interface_->count() == 0
            ? "No network interfaces available. Reopen after an interface becomes available."
            : "Idle — no network changes",
        panel);
    status_->setObjectName("sessionStatus");
    layout->addWidget(status_);
    auto *startProxy = new QPushButton("Start Observe proxy", panel);
    startProxy->setObjectName("startObserveButton");
    startProxy->setEnabled(false);
    explicitProxyStart_ = startProxy;
    layout->addWidget(startProxy);
    auto *helperRow = new QWidget(panel);
    auto *helperLayout = new QHBoxLayout(helperRow);
    helperLayout->setContentsMargins(0, 0, 0, 0);
    auto *checkHelperStatus = new QPushButton("Check helper status", helperRow);
    checkHelperStatus->setSizePolicy(QSizePolicy::Minimum, QSizePolicy::Fixed);
    checkHelperStatus->setObjectName("checkHelperStatusButton");
    auto *helperStatus = new QLabel("Helper status not checked.", helperRow);
    helperStatus->setObjectName("helperStatus");
    helperStatus->setWordWrap(true);
    helperStatus->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Minimum);
    helperLayout->addWidget(checkHelperStatus);
    helperLayout->addWidget(helperStatus, 1);
    layout->addWidget(helperRow);
    connect(
        checkHelperStatus, &QPushButton::clicked, this,
        [this, checkHelperStatus, helperStatus, helperStatusRequest] {
            checkHelperStatus->setEnabled(false);
            helperStatus->setText("Checking helper service…");
            const auto requestGeneration = ++helperStatusGeneration_;
            auto *watcher = new QFutureWatcher<XpcReadOnlyClientResult>(this);
            connect(
                watcher, &QFutureWatcher<XpcReadOnlyClientResult>::finished, this,
                [this, watcher, checkHelperStatus, helperStatus, requestGeneration] {
                    // The worker owns only the copied request callable. Its bounded XPC
                    // wait can finish after this window closes or the session is cleared.
                    if (requestGeneration != helperStatusGeneration_) {
                        watcher->deleteLater();
                        return;
                    }
                    const auto result = watcher->result();
                    if (result.succeeded()) {
                        helperStatus->setText(
                            QString(result.peerIdentityVerified
                                        ? "Helper identity verified — state: %1 (protocol v%2)."
                                        : "Helper available — state: %1 (protocol v%2).")
                                .arg(result.state)
                                .arg(result.protocolVersion));
                    } else if (result.status == XpcReadOnlyClientStatus::ServiceUnavailable) {
                        helperStatus->setText(
                            "Helper unavailable — launchd service is not available.");
                    } else if (result.status == XpcReadOnlyClientStatus::HelperIdentityMissing) {
                        helperStatus->setText("Helper identity not configured.");
                    } else if (result.status == XpcReadOnlyClientStatus::HelperIdentityInvalid) {
                        helperStatus->setText("Helper identity configuration is invalid.");
                    } else if (result.status == XpcReadOnlyClientStatus::PeerIdentityMismatch) {
                        helperStatus->setText(
                            "Helper identity does not match the configured requirement.");
                    } else if (result.status ==
                               XpcReadOnlyClientStatus::PeerVerificationSetupFailed) {
                        helperStatus->setText("Helper identity verification could not be set up.");
                    } else if (result.status == XpcReadOnlyClientStatus::TimedOut) {
                        helperStatus->setText("Helper status check timed out.");
                    } else {
                        helperStatus->setText("Helper status check failed.");
                    }
                    checkHelperStatus->setEnabled(true);
                    watcher->deleteLater();
                });
            watcher->setFuture(QtConcurrent::run(helperStatusRequest));
        });
    connect(stop, &QPushButton::clicked, this, [this, helperStatus, checkHelperStatus] {
        ++helperStatusGeneration_;
        helperStatus->setText("Helper status not checked.");
        checkHelperStatus->setEnabled(true);
        controller_->stop();
    });
    auto *requestPage = new QWidget(tabs);
    auto *requestLayout = new QVBoxLayout(requestPage);
    tabs->addTab(requestPage, "Requests");
    requests_ = new QListWidget(requestPage);
    requests_->setObjectName("observedRequests");
    requestLayout->addWidget(requests_);
    auto *archiveRow = new QHBoxLayout;
    auto *exportArchive = new QPushButton("Export sanitized archive", requestPage);
    exportArchive->setSizePolicy(QSizePolicy::Minimum, QSizePolicy::Fixed);
    exportArchive->setObjectName("exportArchiveButton");
    auto *importArchive = new QPushButton("Import offline replay", requestPage);
    importArchive->setSizePolicy(QSizePolicy::Minimum, QSizePolicy::Fixed);
    importArchive->setObjectName("importReplayButton");
    auto *clearReplay = new QPushButton("Clear replay", requestPage);
    clearReplay->setSizePolicy(QSizePolicy::Minimum, QSizePolicy::Fixed);
    clearReplay->setObjectName("clearReplayButton");
    archiveRow->addWidget(exportArchive);
    archiveRow->addWidget(importArchive);
    archiveRow->addWidget(clearReplay);
    requestLayout->addLayout(archiveRow);
    auto *summary = infoLabel("No retained requests", requestPage);
    summary->setObjectName("inspectionSummary");
    requestLayout->addWidget(summary);
    auto *requestDetailsSplit = new QSplitter(Qt::Vertical, requestPage);
    requestLayout->addWidget(requestDetailsSplit);
    auto *fullJsonSection = new QWidget(requestDetailsSplit);
    auto *fullJsonLayout = new QVBoxLayout(fullJsonSection);
    fullJsonLayout->setContentsMargins(0, 0, 0, 0);
    fullJsonLayout->addWidget(new QLabel("Full JSON", fullJsonSection));
    details_ = new QTextEdit(fullJsonSection);
    details_->setReadOnly(true);
    details_->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    details_->setObjectName("requestDetails");
    fullJsonLayout->addWidget(details_);
    requestDetailsSplit->addWidget(fullJsonSection);
    auto *messagesSection = new QWidget(requestDetailsSplit);
    auto *messagesLayout = new QVBoxLayout(messagesSection);
    messagesLayout->setContentsMargins(0, 0, 0, 0);
    messagesLayout->addWidget(new QLabel("Messages", messagesSection));
    messageItems_ = new QListWidget(messagesSection);
    messageItems_->setObjectName("messageItems");
    messagesLayout->addWidget(messageItems_);
    messageDetails_ = new QTextEdit(messagesSection);
    messageDetails_->setReadOnly(true);
    messageDetails_->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    messageDetails_->setObjectName("messageDetails");
    messagesLayout->addWidget(messageDetails_);
    requestDetailsSplit->addWidget(messagesSection);
    requestDetailsSplit->setStretchFactor(0, 1);
    requestDetailsSplit->setStretchFactor(1, 1);
    connect(messageItems_, &QListWidget::currentItemChanged, this, [this](QListWidgetItem *item) {
        const auto text = item ? item->data(Qt::UserRole).toString() : QString();
        if (messageDetails_->toPlainText() != text)
            messageDetails_->setPlainText(text);
    });
    auto *diff = new QTextEdit(requestPage);
    diff->setReadOnly(true);
    diff->setObjectName("modificationDiff");
    requestLayout->addWidget(diff);
    auto *settingsPage = new QWidget(tabs);
    auto *settingsLayout = new QVBoxLayout(settingsPage);
    tabs->addTab(settingsPage, "Modify settings");
    auto *mode = new QComboBox(settingsPage);
    mode->addItems({"Observe", "Modify"});
    mode->setObjectName("interceptionModeInput");
    settingsLayout->addWidget(mode);
    auto *holdMatching = new QCheckBox("Hold matching requests for manual editing", settingsPage);
    holdMatching->setObjectName("holdMatchingInput");
    settingsLayout->addWidget(holdMatching);
    auto *holdSeconds = new QSpinBox(settingsPage);
    holdSeconds->setRange(1, 300);
    holdSeconds->setValue(30);
    holdSeconds->setSuffix(" seconds");
    holdSeconds->setObjectName("holdDeadlineSecondsInput");
    settingsLayout->addWidget(holdSeconds);
    auto *automaticOperation = new QComboBox(settingsPage);
    automaticOperation->addItems({"None", "Replace final messages item",
                                  "Append to final message content", "Replace all messages"});
    automaticOperation->setObjectName("automaticOperationInput");
    settingsLayout->addWidget(new QLabel("Automatic operation", settingsPage));
    settingsLayout->addWidget(automaticOperation);
    auto *automaticMessage = new QTextEdit(settingsPage);
    automaticMessage->setObjectName("automaticMessageInput");
    automaticMessage->setPlaceholderText("{\"role\":\"user\",\"content\":\"Synthetic message\"}");
    automaticMessage->setMaximumHeight(100);
    settingsLayout->addWidget(new QLabel("Replacement message JSON", settingsPage));
    settingsLayout->addWidget(automaticMessage);
    auto *automaticAppendText = new QLineEdit(settingsPage);
    automaticAppendText->setObjectName("automaticAppendTextInput");
    automaticAppendText->setPlaceholderText("Text to append to final message content");
    settingsLayout->addWidget(new QLabel("Text to append", settingsPage));
    settingsLayout->addWidget(automaticAppendText);
    const auto updateAutomaticEditors = [automaticOperation, automaticMessage,
                                         automaticAppendText] {
        const auto operation = automaticOperation->currentIndex();
        automaticMessage->setEnabled(operation == 1 || operation == 3);
        automaticAppendText->setEnabled(operation == 2);
    };
    connect(automaticOperation, &QComboBox::currentIndexChanged, this,
            [updateAutomaticEditors](int) { updateAutomaticEditors(); });
    updateAutomaticEditors();
    settingsLayout->addWidget(
        infoLabel("Timeout forwards original bytes. Observe releases held originals. Stop cancels "
                  "held requests.\nRules replace existing object fields in order; missing fields "
                  "remain unchanged. Automatic chat edits run before rules and do nothing when "
                  "the selected operation has no applicable message.",
                  settingsPage));
    auto *rules = new QTextEdit(settingsPage);
    rules->setPlainText("[]");
    rules->setObjectName("rulesInput");
    rules->setPlaceholderText(
        "[{\"id\":\"prompt-rule\",\"path\":\"/api/"
        "generate\",\"fieldPath\":[\"prompt\"],\"value\":\"Synthetic prompt\"}]");
    settingsLayout->addWidget(rules);
    auto *applyMode = new QPushButton("Apply mode and rules", settingsPage);
    applyMode->setObjectName("applyModificationOptionsButton");
    settingsLayout->addWidget(applyMode);
    auto *modeStatus = infoLabel("Active mode: Observe", settingsPage);
    settingsLayout->addWidget(modeStatus);
    const auto applySettings = [this, mode, holdMatching, holdSeconds, rules, modeStatus,
                                automaticOperation, automaticMessage, automaticAppendText] {
        const auto ruleBytes = rules->toPlainText().toUtf8();
        if (ruleBytes.size() > 2 * 1048576) {
            modeStatus->setText("Rule configuration exceeds 2 MiB; settings were not applied.");
            return false;
        }
        const auto document = QJsonDocument::fromJson(ruleBytes);
        if (!document.isArray()) {
            modeStatus->setText("Rules must be a JSON array; settings were not applied.");
            return false;
        }
        ModificationOptions options;
        options.mode =
            mode->currentIndex() == 0 ? InterceptionMode::Observe : InterceptionMode::Modify;
        options.holdMatching = holdMatching->isChecked();
        options.holdTimeoutMs = holdSeconds->value() * 1000;
        options.automaticOperation =
            options.mode == InterceptionMode::Modify
                ? static_cast<AutomaticOperation>(automaticOperation->currentIndex())
                : AutomaticOperation::None;
        if (options.automaticOperation == AutomaticOperation::ReplaceLastMessage ||
            options.automaticOperation == AutomaticOperation::ReplaceMessages) {
            const auto messageDocument =
                QJsonDocument::fromJson(automaticMessage->toPlainText().toUtf8());
            if (!messageDocument.isObject()) {
                modeStatus->setText("Automatic message must be a JSON object; settings were not "
                                    "applied.");
                return false;
            }
            options.automaticMessage = messageDocument.object();
        }
        if (options.automaticOperation == AutomaticOperation::AppendToLastContent)
            options.automaticAppendText = automaticAppendText->text();
        for (const auto &value : document.array()) {
            if (!value.isObject()) {
                modeStatus->setText("Each rule must be an object.");
                return false;
            }
            const auto object = value.toObject();
            if (object.contains("model") && !object.value("model").isString()) {
                modeStatus->setText("Optional rule model must be a string.");
                return false;
            }
            JsonRule rule;
            rule.id = object.value("id").toString();
            rule.path = object.value("path").toString();
            rule.model = object.value("model").toString();
            rule.value = object.value("value");
            if (!object.value("fieldPath").isArray()) {
                modeStatus->setText("fieldPath must be an array of object field names.");
                return false;
            }
            for (const auto &field : object.value("fieldPath").toArray())
                rule.fieldPath.append(field.toString());
            options.rules.push_back(std::move(rule));
        }
        if (!proxy_.setModificationOptions(options)) {
            modeStatus->setText("Invalid rules or requests are held. Release them, or apply "
                                "Observe to forward originals.");
            return false;
        }
        const auto automaticLabel = automaticOperation->currentText();
        modeStatus->setText(mode->currentIndex() == 0
                                ? "Active mode: Observe — no edits"
                                : (automaticOperation->currentIndex() == 0
                                       ? "Active mode: Modify"
                                       : "Active mode: Modify — automatic: " + automaticLabel));
        return true;
    };
    connect(applyMode, &QPushButton::clicked, this, [applySettings] { applySettings(); });
    auto *heldPage = new QWidget(tabs);
    auto *heldLayout = new QVBoxLayout(heldPage);
    tabs->addTab(heldPage, "Held requests");
    auto *heldList = new QListWidget(heldPage);
    heldList->setObjectName("heldRequests");
    heldLayout->addWidget(heldList);
    auto *heldDetailsSplit = new QSplitter(Qt::Vertical, heldPage);
    heldLayout->addWidget(heldDetailsSplit);
    auto *originalSection = new QWidget(heldDetailsSplit);
    auto *originalLayout = new QVBoxLayout(originalSection);
    originalLayout->setContentsMargins(0, 0, 0, 0);
    originalLayout->addWidget(new QLabel("Original JSON", originalSection));
    auto *original = new QTextEdit(originalSection);
    original->setReadOnly(true);
    original->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    original->setObjectName("heldOriginalBody");
    originalLayout->addWidget(original);
    heldDetailsSplit->addWidget(originalSection);
    auto *editSection = new QWidget(heldDetailsSplit);
    auto *editLayout = new QVBoxLayout(editSection);
    editLayout->setContentsMargins(0, 0, 0, 0);
    editLayout->addWidget(new QLabel("Editable JSON", editSection));
    auto *editor = new QTextEdit(editSection);
    editor->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    editor->setObjectName("heldBodyEditor");
    editLayout->addWidget(editor);
    heldDetailsSplit->addWidget(editSection);
    auto *lastSection = new QWidget(heldDetailsSplit);
    auto *lastLayout = new QVBoxLayout(lastSection);
    lastLayout->setContentsMargins(0, 0, 0, 0);
    lastLayout->addWidget(new QLabel("Last message (JSON)", lastSection));
    auto *lastEditor = new QTextEdit(lastSection);
    lastEditor->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    lastEditor->setObjectName("heldLastMessageEditor");
    lastLayout->addWidget(lastEditor);
    auto *applyLast = new QPushButton("Apply last message to editable JSON", lastSection);
    applyLast->setObjectName("applyLastMessageButton");
    lastLayout->addWidget(applyLast);
    auto *lastStatus = new QLabel(lastSection);
    lastStatus->setObjectName("lastMessageStatus");
    lastStatus->setWordWrap(true);
    lastLayout->addWidget(lastStatus);
    heldDetailsSplit->addWidget(lastSection);
    auto *diffSection = new QWidget(heldDetailsSplit);
    auto *diffLayout = new QVBoxLayout(diffSection);
    diffLayout->setContentsMargins(0, 0, 0, 0);
    diffLayout->addWidget(new QLabel("Changes", diffSection));
    auto *heldDiff = new QTextEdit(diffSection);
    heldDiff->setReadOnly(true);
    heldDiff->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    heldDiff->setObjectName("heldModificationDiff");
    diffLayout->addWidget(heldDiff);
    heldDetailsSplit->addWidget(diffSection);
    connect(editor, &QTextEdit::textChanged, this, [editor, original, heldDiff] {
        heldDiff->setPlainText(
            jsonDiff(original->toPlainText().toUtf8(), editor->toPlainText().toUtf8()));
    });
    const auto lastMessageDirty = std::make_shared<bool>(false);
    const auto refreshLast = [editor, lastEditor, applyLast, lastStatus,
                              lastMessageDirty](bool force) {
        if (*lastMessageDirty && !force)
            return;
        const auto text = lastMessageText(editor->toPlainText().toUtf8());
        {
            const QSignalBlocker blocker(lastEditor);
            lastEditor->setPlainText(text);
        }
        lastEditor->setEnabled(!text.isEmpty());
        applyLast->setEnabled(!text.isEmpty());
        lastStatus->setText(text.isEmpty() ? "No last message in the editable JSON." : QString());
        *lastMessageDirty = false;
    };
    connect(lastEditor, &QTextEdit::textChanged, this,
            [lastMessageDirty] { *lastMessageDirty = true; });
    connect(editor, &QTextEdit::textChanged, this, [refreshLast] { refreshLast(false); });
    connect(applyLast, &QPushButton::clicked, this,
            [editor, lastEditor, lastStatus, lastMessageDirty, refreshLast] {
                const auto document = QJsonDocument::fromJson(editor->toPlainText().toUtf8());
                if (!document.isObject()) {
                    lastStatus->setText("Editable request must be a JSON object.");
                    return;
                }
                auto object = document.object();
                auto messages = object.value("messages").toArray();
                if (messages.isEmpty()) {
                    lastStatus->setText("Editable request has no messages to update.");
                    return;
                }
                QJsonParseError error;
                const auto wrapped =
                    QJsonDocument::fromJson("[" + lastEditor->toPlainText().toUtf8() + "]", &error);
                if (error.error != QJsonParseError::NoError || !wrapped.isArray() ||
                    wrapped.array().size() != 1) {
                    lastStatus->setText("Last message must be one valid JSON value.");
                    return;
                }
                messages.replace(messages.size() - 1, wrapped.array().first());
                object.insert("messages", messages);
                editor->setPlainText(
                    QString::fromUtf8(QJsonDocument(object).toJson(QJsonDocument::Indented)));
                *lastMessageDirty = false;
                refreshLast(true);
                lastStatus->setText("Applied to editable JSON. Review it, then forward the edit.");
            });
    auto *releaseOriginal = new QPushButton("Forward original", heldPage);
    releaseOriginal->setObjectName("forwardOriginalButton");
    heldLayout->addWidget(releaseOriginal);
    auto *releaseEdited = new QPushButton("Validate and forward edit", heldPage);
    releaseEdited->setObjectName("forwardEditedButton");
    heldLayout->addWidget(releaseEdited);
    const auto showHeld = [heldList, original, editor, releaseOriginal, releaseEdited, refreshLast,
                           lastMessageDirty] {
        const auto *item = heldList->currentItem();
        original->setPlainText(item ? readableJson(item->data(Qt::UserRole + 1).toByteArray())
                                    : QString());
        editor->setPlainText(item ? readableJson(item->data(Qt::UserRole + 2).toByteArray())
                                  : QString());
        *lastMessageDirty = false;
        refreshLast(true);
        releaseOriginal->setEnabled(item);
        releaseEdited->setEnabled(item);
    };
    connect(heldList, &QListWidget::currentRowChanged, this, [showHeld](int) { showHeld(); });
    showHeld();
    connect(releaseOriginal, &QPushButton::clicked, this, [this, heldList] {
        const auto *item = heldList->currentItem();
        if (item && !proxy_.resolveHeld(item->data(Qt::UserRole).toULongLong(), {}, true))
            status_->setText("Request expired or was cancelled.");
    });
    connect(releaseEdited, &QPushButton::clicked, this,
            [this, heldList, editor, lastMessageDirty, lastStatus] {
                if (*lastMessageDirty) {
                    lastStatus->setText("Apply the last-message edit before forwarding.");
                    return;
                }
                const auto *item = heldList->currentItem();
                if (item && !proxy_.resolveHeld(item->data(Qt::UserRole).toULongLong(),
                                                editor->toPlainText().toUtf8()))
                    status_->setText(
                        "Edit rejected or request expired. Invalid JSON stays held; forward "
                        "the original to continue.");
            });
    const auto displayedRequest = std::make_shared<quint64>(0);
    const auto showRequest = [this, diff, displayedRequest] {
        const auto *item = requests_->currentItem();
        const auto id = item ? item->data(Qt::UserRole).toULongLong() : 0;
        // Completed history records are immutable. Parse JSON only when selection changes.
        if (id == *displayedRequest)
            return;
        *displayedRequest = id;
        const auto rawBody = item ? item->data(Qt::UserRole + 1).toByteArray() : QByteArray();
        const auto bodyText = readableJson(rawBody);
        const auto diffText =
            item ? (item->data(Qt::UserRole + 4).toBool()
                        ? jsonDiff(rawBody, item->data(Qt::UserRole + 2).toByteArray())
                        : "Unmodified") +
                       "\nAudit:\n" + item->data(Qt::UserRole + 3).toString()
                 : QString();
        // Replacing a QTextDocument resets scroll and text selection, even for identical text.
        if (details_->toPlainText() != bodyText)
            details_->setPlainText(bodyText);
        {
            const QSignalBlocker blocker(messageItems_);
            messageItems_->clear();
            messageDetails_->clear();
            // Display extraction is bounded independently of the retained raw request.
            if (rawBody.size() <= 1024 * 1024) {
                const auto document = QJsonDocument::fromJson(rawBody);
                const auto messages = document.isObject()
                                          ? document.object().value("messages").toArray()
                                          : QJsonArray();
                constexpr int maxDisplayedMessages = 1000;
                for (int index = 0; index < messages.size() && index < maxDisplayedMessages;
                     ++index) {
                    const auto value = messages.at(index);
                    const auto formatted = readableJson(
                        QJsonDocument(QJsonArray{value}).toJson(QJsonDocument::Compact));
                    const auto display = unwrapJsonArrayItem(formatted);
                    auto *message = new QListWidgetItem(
                        QString("%1. %2").arg(index + 1).arg(display.left(160)), messageItems_);
                    message->setData(Qt::UserRole, display);
                }
                if (messages.size() > maxDisplayedMessages)
                    new QListWidgetItem(QString("… %1 more messages (display limited to 1000)")
                                            .arg(messages.size() - maxDisplayedMessages),
                                        messageItems_);
            }
        }
        if (diff->toPlainText() != diffText)
            diff->setPlainText(diffText);
    };
    auto *poll = new QTimer(this);
    poll->setInterval(250);
    connect(poll, &QTimer::timeout, this, [this, heldList, showHeld, showRequest, summary] {
        const auto pending = proxy_.held();
        const auto selectedHeld =
            heldList->currentItem() ? heldList->currentItem()->data(Qt::UserRole).toULongLong() : 0;
        {
            const QSignalBlocker blocker(heldList);
            heldList->clear();
            for (const auto &entry : pending) {
                auto *item = new QListWidgetItem(
                    QString("%1 — %2 ms remaining").arg(entry.path).arg(entry.remainingMs),
                    heldList);
                item->setData(Qt::UserRole, entry.id);
                item->setData(Qt::UserRole + 1, entry.originalBody);
                item->setData(Qt::UserRole + 2, entry.proposedBody);
                if (entry.id == selectedHeld)
                    heldList->setCurrentItem(item);
            }
        }
        if (!heldList->currentItem()) {
            if (heldList->count())
                heldList->setCurrentRow(0);
            else
                showHeld();
        }
        const auto history = proxy_.history();
        const auto totals = summarizeRequests(history);
        if (!history.empty()) {
            summary->setText(
                proxy_.listenPort() == 0
                    ? QString("Offline replay: %1 requests, %2 modified, %3 body bytes. "
                              "Replay cannot contact a server.")
                          .arg(totals.count)
                          .arg(totals.modifiedCount)
                          .arg(totals.totalBodyBytes)
                    : QString("Retained %1 requests (%2 modified), %3 body bytes")
                          .arg(totals.count)
                          .arg(totals.modifiedCount)
                          .arg(totals.totalBodyBytes));
        }
        const auto selected = requests_->currentItem()
                                  ? requests_->currentItem()->data(Qt::UserRole).toULongLong()
                                  : 0;
        const int listScroll = requests_->verticalScrollBar()->value();
        {
            const QSignalBlocker blocker(requests_);
            // Reconcile immutable history IDs in place. Idle polls do not destroy list items.
            QSet<quint64> retained;
            for (const auto &event : history)
                retained.insert(event.id);
            for (int row = requests_->count() - 1; row >= 0; --row)
                if (!retained.contains(requests_->item(row)->data(Qt::UserRole).toULongLong()))
                    delete requests_->takeItem(row);
            if (selected && !retained.contains(selected))
                requests_->setCurrentItem(nullptr);
            for (int row = 0; row < static_cast<int>(history.size()); ++row) {
                const auto &event = history[row];
                auto *item = row < requests_->count() ? requests_->item(row) : nullptr;
                if (!item || item->data(Qt::UserRole).toULongLong() != event.id) {
                    item = new QListWidgetItem;
                    requests_->insertItem(row, item);
                }
                item->setText(
                    QString("%1 %2 — %3").arg(event.method, event.path).arg(event.status));
                item->setData(Qt::UserRole, event.id);
                item->setData(Qt::UserRole + 1, event.body);
                item->setData(Qt::UserRole + 2, event.modifiedBody);
                item->setData(Qt::UserRole + 3, event.audit.join("\n"));
                item->setData(Qt::UserRole + 4, event.modified);
                if (event.id == selected && requests_->currentItem() != item)
                    requests_->setCurrentItem(item);
            }
        }
        requests_->verticalScrollBar()->setValue(listScroll);
        showRequest();
    });
    poll->start();
    connect(requests_, &QListWidget::currentItemChanged, this,
            [showRequest](QListWidgetItem *, QListWidgetItem *) { showRequest(); });
    connect(exportArchive, &QPushButton::clicked, this, [this, summary] {
        const auto fileName = QFileDialog::getSaveFileName(
            this, "Export sanitized request archive", "requests.jsonl", "JSON Lines (*.jsonl)");
        if (fileName.isEmpty())
            return;
        QSaveFile file(fileName);
        QString error;
        if (!file.open(QIODevice::WriteOnly) || !exportRequests(file, proxy_.history(), &error) ||
            !file.commit()) {
            QMessageBox::warning(this, "Archive export failed",
                                 error.isEmpty() ? file.errorString() : error);
            return;
        }
        summary->setText("Sanitized archive exported.");
    });
    connect(importArchive, &QPushButton::clicked, this, [this, summary] {
        if (proxy_.listenPort() != 0) {
            QMessageBox::information(this, "Replay unavailable",
                                     "Stop the live proxy before importing an offline replay.");
            return;
        }
        const auto fileName = QFileDialog::getOpenFileName(
            this, "Import offline request archive", {}, "JSON Lines (*.jsonl);;All files (*)");
        if (fileName.isEmpty())
            return;
        QFile file(fileName);
        if (!file.open(QIODevice::ReadOnly)) {
            QMessageBox::warning(this, "Archive import failed", file.errorString());
            return;
        }
        std::vector<ObservedRequest> records;
        QString error;
        if (!importRequests(file, records, &error, 1000, 16 * 1024 * 1024) ||
            !proxy_.loadOfflineReplay(records)) {
            QMessageBox::warning(this, "Archive import failed",
                                 error.isEmpty()
                                     ? "Replay exceeds the 1000-record or 16 MiB archive limit."
                                     : error);
            return;
        }
        const auto totals = summarizeRequests(records);
        summary->setText(QString("Offline replay: %1 requests, %2 modified, %3 body bytes. "
                                 "Replay cannot contact a server.")
                             .arg(totals.count)
                             .arg(totals.modifiedCount)
                             .arg(totals.totalBodyBytes));
    });
    connect(clearReplay, &QPushButton::clicked, this, [this, summary, displayedRequest] {
        if (proxy_.listenPort() != 0) {
            summary->setText("Stop the proxy before clearing request history.");
            return;
        }
        proxy_.clearOfflineReplay();
        requests_->clear();
        details_->clear();
        messageItems_->clear();
        messageDetails_->clear();
        *displayedRequest = 0;
        summary->setText("Replay cleared.");
    });
    connect(
        startProxy, &QPushButton::clicked, this,
        [this, startProxy, applySettings, historyLimit, historyMemory] {
            if (!applySettings())
                return;
            const auto config = controller_->config();
            if (!config)
                return;
            ProxyOptions options;
            options.listenPort = listenPort_->value();
            options.maxHistory = static_cast<std::size_t>(historyLimit->value());
            options.maxHistoryBytes =
                static_cast<std::size_t>(historyMemory->value()) * 1024 * 1024;
            // A first Ollama request may load the model before sending response headers.
            options.timeoutMs = 120000;
            const bool local = config->interfaceName.isEmpty();
            if (local) {
                options.listenAddress = "127.0.0.1";
            } else {
                const auto address = usableInterfaceIPv4(config->interfaceName);
                if (!address) {
                    status_->setText("The selected interface is inactive or has no usable "
                                     "IPv4 address. Refresh interfaces and try again.");
                    return;
                }
                options.listenAddress = *address;
                options.allowedClientIp = config->clientIp;
            }
            if (proxy_.start(*config, options)) {
                const QString url =
                    QString("http://%1:%2").arg(options.listenAddress).arg(proxy_.listenPort());
                status_->setText(local
                                     ? QString("Proxy listening at %1 — set the local client's "
                                               "Ollama base URL to this address.")
                                           .arg(url)
                                     : QString("Proxy listening at %1 — set the remote client's "
                                               "Ollama base URL to this Mac LAN address. Requests "
                                               "sent to the unchanged server address are not "
                                               "redirected.")
                                           .arg(url));
                startProxy->setEnabled(false);
                listenPort_->setEnabled(false);
            } else
                status_->setText("Could not start the proxy. Clear any loaded replay, then check "
                                 "the selected endpoint and listener port.");
        });
    connect(controller_, &SessionController::stateChanged, this,
            [this, startProxy, displayedRequest, summary](SessionController::State state) {
                if (state == SessionController::State::Stopping) {
                    proxy_.stop();
                    proxy_.clearOfflineReplay();
                    *displayedRequest = 0;
                    requests_->clear();
                    details_->clear();
                    messageItems_->clear();
                    messageDetails_->clear();
                    summary->setText("No retained requests");
                }
                startProxy->setEnabled(state == SessionController::State::Ready &&
                                       proxy_.listenPort() == 0 && transparentSessionId_.isEmpty());
                listenPort_->setEnabled(state == SessionController::State::Idle);
            });
    auto *about = menuBar()->addAction("About / License");
    connect(about, &QAction::triggered, this, [this] {
        QMessageBox::about(this, "llm_interceptor",
                           "Copyright © 2026 waterboy741\nGPL-3.0-only\nSource and license: "
                           "repository LICENSE and docs/LICENSING.md");
    });
    const auto refreshInterfaces = [this, prepare] {
        const QString previous = interface_->currentData().toString();
        interface_->clear();
        for (const auto &networkInterface : QNetworkInterface::allInterfaces()) {
            const QString name = networkInterface.name();
            const QString description = networkInterface.humanReadableName();
            interface_->addItem(description.isEmpty() || description == name
                                    ? name
                                    : description + " (" + name + ")",
                                name);
        }
        const int preserved = interface_->findData(previous);
        if (preserved >= 0)
            interface_->setCurrentIndex(preserved);
        prepare->setEnabled(controller_->state() == SessionController::State::Idle &&
                            interface_->count() > 0);
        status_->setText(
            interface_->count() == 0
                ? "No network interfaces available. Refresh after an interface becomes available."
                : "Idle — no network changes");
    };
    connect(refresh, &QPushButton::clicked, this, refreshInterfaces);
    refreshInterfaces();
    connect(prepare, &QPushButton::clicked, this, [this] {
        if (QHostAddress(server_->text()).isLoopback() && listenPort_->value() == port_->value())
            listenPort_->setValue(0);
        SessionConfig config{interface_->currentData().toString(), client_->text(), server_->text(),
                             port_->value(), paths_->text().split(',')};
        config.explicitProxy = true;
        const auto selectedInterface = QNetworkInterface::interfaceFromName(config.interfaceName);
        if (selectedInterface.flags().testFlag(QNetworkInterface::IsLoopBack) &&
            config.clientIp == "127.0.0.1" && config.serverIp == "127.0.0.1")
            config.interfaceName.clear();
        auto errors = config.validate();
        if (QHostAddress(config.serverIp).isLoopback() && listenPort_->value() != 0 &&
            config.serverPort == listenPort_->value())
            errors << "LLM port and local listen port must differ for loopback upstreams.";
        if (!errors.isEmpty()) {
            status_->setText(errors.join("\n"));
            return;
        }
        if (!controller_->prepare(config))
            status_->setText("Clear the current session before preparing another.");
    });
    connect(controller_, &SessionController::stateChanged, this,
            [this, prepare, refresh](SessionController::State state) {
                const bool idle = state == SessionController::State::Idle;
                interface_->setEnabled(idle);
                refresh->setEnabled(idle);
                for (auto *input : {client_, server_, paths_})
                    input->setEnabled(idle);
                port_->setEnabled(idle);
                prepare->setEnabled(idle && interface_->count() > 0);
                status_->setText(idle ? "Idle — no network changes"
                                      : "Configuration prepared — no network changes");
            });
    auto *transparentPage = new QWidget(tabs);
    auto *transparentLayout = new QVBoxLayout(transparentPage);
    tabs->addTab(transparentPage, "Transparent session");
    transparentLayout->addWidget(infoLabel(
        "Start requests an authenticated scoped PF/ARP session over the fixed privileged XPC "
        "service. It needs the installed, operator-configured helper; when the helper is absent "
        "or its identity is not configured, the request fails closed and nothing is mutated.",
        transparentPage));
    transparentSessionStart_ = new QPushButton("Start Transparent session", transparentPage);
    transparentSessionStart_->setObjectName("startTransparentButton");
    transparentSessionStop_ = new QPushButton("Stop Transparent session", transparentPage);
    transparentSessionStop_->setObjectName("stopTransparentButton");
    transparentSessionStop_->setEnabled(false);
    transparentSessionStatus_ = new QLabel("No transparent session.", transparentPage);
    transparentSessionStatus_->setObjectName("transparentSessionStatus");
    transparentSessionStatus_->setWordWrap(true);
    transparentSessionStatus_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Minimum);
    transparentLayout->addWidget(transparentSessionStart_);
    transparentLayout->addWidget(transparentSessionStop_);
    transparentLayout->addWidget(transparentSessionStatus_);
    transparentHeartbeatTimer_ = new QTimer(this);
    transparentHeartbeatTimer_->setObjectName("transparentHeartbeatTimer");
    transparentHeartbeatTimer_->setInterval(2000);
    connect(transparentHeartbeatTimer_, &QTimer::timeout, this, [this] {
        if (transparentSessionId_.isEmpty() || transparentHeartbeatInFlight_)
            return;
        transparentHeartbeatInFlight_ = true;
        const QString sessionId = transparentSessionId_;
        const QByteArray capability = transparentSessionCapability_;
        const quint64 generation = ++transparentRequestGeneration_;
        auto *watcher = new QFutureWatcher<XpcSessionControlClientResult>(this);
        connect(watcher, &QFutureWatcher<XpcSessionControlClientResult>::finished, this,
                [this, watcher, generation] {
                    const auto result = watcher->result();
                    watcher->deleteLater();
                    if (generation != transparentRequestGeneration_)
                        return;
                    transparentHeartbeatInFlight_ = false;
                    if (result.succeeded() && result.ok && result.state == "active")
                        return;
                    if (result.succeeded()) {
                        transparentSessionStatus_->setText(
                            QString("Helper reports the session is %1; attempting to stop it.")
                                .arg(result.state));
                        beginStopTransparentSession(false);
                    } else {
                        transparentSessionStatus_->setText(
                            QString("Heartbeat could not reach a verified helper session (%1). "
                                    "The helper watchdog stops its side; stop here to force a "
                                    "final stop attempt.")
                                .arg(describeSessionClientStatus(result.status)));
                        finishTransparentSession();
                    }
                });
        watcher->setFuture(QtConcurrent::run([sessionId, capability,
                                              requirement = loadHelperIdentity().requirement,
                                              request = transparentRequests_.heartbeat] {
            return request(sessionId, capability, requirement);
        }));
    });
    connect(transparentSessionStart_, &QPushButton::clicked, this,
            [this] { beginStartTransparentSession(); });
    connect(transparentSessionStop_, &QPushButton::clicked, this,
            [this] { beginStopTransparentSession(false); });
    setCentralWidget(panel);
    setMinimumWidth(400);
    resize(680, 660);
}
void MainWindow::beginStartTransparentSession() {
    if (!transparentSessionId_.isEmpty())
        return; // An active or cleanup-pending session already owns this window.
    const auto config = controller_->config();
    if (!config) {
        transparentSessionStatus_->setText(
            "Prepare an interface configuration first; the transparent session reuses it.");
        return;
    }
    if (config->interfaceName.isEmpty()) {
        transparentSessionStatus_->setText(
            "Transparent sessions need a selected physical interface; loopback-only explicit "
            "configurations cannot redirect.");
        return;
    }
    // Derive the transparent shape of the prepared configuration: the explicit-proxy flag
    // belongs to the Observe proxy, and the transparent listener rejects explicitProxy
    // configurations. One copy feeds the listener, the readiness revalidation, and the Start
    // tuple so every value agrees.
    SessionConfig transparentConfig = *config;
    transparentConfig.explicitProxy = false;
    const auto configurationErrors = transparentConfig.validate();
    if (!configurationErrors.isEmpty()) {
        transparentSessionStatus_->setText(configurationErrors.join("\n"));
        return;
    }
    const bool proxyAlreadyRunning = proxy_.listenPort() != 0;
    if (proxyAlreadyRunning && !proxy_.transparentReadiness()) {
        transparentSessionStatus_->setText(
            "An explicit proxy session is active. Stop it before starting a transparent one.");
        return;
    }
    const auto address = usableInterfaceIPv4(config->interfaceName);
    if (!address) {
        transparentSessionStatus_->setText(
            "The selected interface is inactive or has no usable IPv4 address.");
        return;
    }
    if (!proxyAlreadyRunning) {
        ProxyOptions options;
        options.transparentRedirect = true;
        options.listenAddress = *address;
        options.allowedClientIp = transparentConfig.clientIp;
        options.listenPort = listenPort_->value();
        options.timeoutMs = 120000;
        if (!proxy_.start(transparentConfig, options)) {
            transparentSessionStatus_->setText(
                "Could not start the transparent listener. Clear any loaded replay and retry.");
            return;
        }
    }
    const auto readiness = proxy_.transparentReadiness();
    const auto secret = proxy_.transparentProbeSecret();
    if (!readiness || !secret || secret->size() != 32 ||
        !proxy_.isTransparentReadinessCurrent(*readiness) || !readiness->isCurrent()) {
        transparentSessionStatus_->setText(
            "The transparent listener is not bound with a current readiness token.");
        return;
    }
    const HelperIdentity identity = loadHelperIdentity();
    if (identity.status != HelperIdentityStatus::Loaded || identity.requirement.isEmpty()) {
        transparentSessionStatus_->setText(
            "Helper identity is not configured; transparent start fails closed.");
        return;
    }
    XpcSessionControlClientTuple tuple;
    tuple.interfaceName = readiness->interfaceName();
    tuple.clientIpv4 = readiness->allowedClientIp();
    tuple.upstreamIpv4 = readiness->upstreamServerIp();
    tuple.listenAddress = readiness->listenAddress();
    tuple.upstreamPort = static_cast<quint16>(readiness->upstreamServerPort());
    tuple.listenerPort = static_cast<quint16>(readiness->listenerPort());

    transparentSessionStatus_->setText("Requesting a transparent session from the helper…");
    transparentSessionStart_->setEnabled(false);
    const quint64 generation = ++transparentRequestGeneration_;
    auto *watcher = new QFutureWatcher<XpcSessionControlClientResult>(this);
    connect(watcher, &QFutureWatcher<XpcSessionControlClientResult>::finished, this,
            [this, watcher, generation] {
                watcher->deleteLater();
                const auto result = watcher->result();
                if (generation != transparentRequestGeneration_) {
                    return; // A newer stop/start owns this window's session view.
                }
                if (result.succeeded() && result.ok && result.state == "active" &&
                    result.sessionCapability.size() == XpcSessionControlClient::capabilityBytes &&
                    !result.sessionId.isEmpty()) {
                    transparentSessionId_ = result.sessionId;
                    transparentSessionCapability_ = result.sessionCapability;
                    transparentSessionStatus_->setText(
                        QString("Transparent session active — the helper owns the scoped PF/ARP "
                                "operations and verifies heartbeats. Session %1.")
                            .arg(transparentSessionId_));
                    transparentSessionStop_->setEnabled(true);
                    explicitProxyStart_->setEnabled(false);
                    transparentHeartbeatInFlight_ = false;
                    transparentHeartbeatTimer_->start();
                    return;
                }
                QString message;
                if (!result.succeeded()) {
                    message = describeSessionClientStatus(result.status);
                } else if (!result.reason.isEmpty()) {
                    // The helper names the failing boundary; show it whenever it is present.
                    message = QString("Helper rejected the session start (state %1, %2).")
                                  .arg(result.state)
                                  .arg(result.reason);
                } else {
                    message =
                        QString("Helper rejected the session start (state %1).").arg(result.state);
                }
                transparentSessionStatus_->setText(message);
                finishTransparentSession();
            });
    watcher->setFuture(QtConcurrent::run(
        [tuple, secret = *secret, requirement = identity.requirement,
         request = transparentRequests_.start] { return request(tuple, secret, requirement); }));
}

void MainWindow::beginStopTransparentSession(bool blocking) {
    if (transparentSessionId_.isEmpty())
        return;
    transparentHeartbeatTimer_->stop();
    transparentSessionStop_->setEnabled(false);
    transparentSessionStatus_->setText(blocking ? "Stopping transparent session…" : "Stopping…");
    const QString sessionId = transparentSessionId_;
    const QByteArray capability = transparentSessionCapability_;
    const HelperIdentity identity = loadHelperIdentity();
    if (blocking) {
        ++transparentRequestGeneration_;
        const auto result =
            transparentRequests_.stop(sessionId, capability, identity.requirement, 5000);
        handleStopReply(result);
        return;
    }
    const quint64 generation = ++transparentRequestGeneration_;
    auto *watcher = new QFutureWatcher<XpcSessionControlClientResult>(this);
    connect(watcher, &QFutureWatcher<XpcSessionControlClientResult>::finished, this,
            [this, watcher, generation] {
                watcher->deleteLater();
                if (generation != transparentRequestGeneration_)
                    return;
                handleStopReply(watcher->result());
            });
    watcher->setFuture(QtConcurrent::run([sessionId, capability, requirement = identity.requirement,
                                          request = transparentRequests_.stop] {
        return request(sessionId, capability, requirement,
                       XpcSessionControlClient::defaultTimeoutMs);
    }));
}

void MainWindow::handleStopReply(const XpcSessionControlClientResult &result) {
    if (!result.succeeded()) {
        transparentSessionStatus_->setText(
            QString("Stop could not reach a verified helper (%1). The helper watchdog stops its "
                    "side; keep this window open or retry after the helper recovers.")
                .arg(describeSessionClientStatus(result.status)));
        transparentSessionStop_->setEnabled(true); // Stop retries stay available.
        return;
    }
    if (result.state == "cleanup_pending") {
        transparentSessionStatus_->setText(
            "Helper reports cleanup obligations are still pending (cleanup_pending); Stop remains "
            "available for a retry.");
        transparentSessionStop_->setEnabled(true);
        return;
    }
    if (!result.ok && result.reason == QStringLiteral("session_binding_mismatch")) {
        // The session was NOT stopped; show a distinct not-stopped state instead of "stopped".
        transparentSessionStatus_->setText(
            QStringLiteral("The helper rejected this Stop as not bound to the active session "
                           "(session_binding_mismatch). The session is still running on the "
                           "helper; check the helper status before retrying."));
        transparentSessionStop_->setEnabled(true); // Stop retries stay available.
        return;
    }
    const QString stateText = result.ok ? QString("stopped cleanly (state %1).").arg(result.state)
                                        : QString("stopped with reason %1.").arg(result.reason);
    transparentSessionStatus_->setText("Transparent session " + stateText);
    finishTransparentSession();
}

void MainWindow::finishTransparentSession() {
    transparentHeartbeatTimer_->stop();
    transparentHeartbeatInFlight_ = false;
    for (char &value : transparentSessionCapability_)
        value = '\0';
    transparentSessionCapability_.clear();
    transparentSessionId_.clear();
    transparentSessionStop_->setEnabled(false);
    transparentSessionStart_->setEnabled(true);
    explicitProxyStart_->setEnabled(controller_->state() == SessionController::State::Ready &&
                                    proxy_.listenPort() == 0);
}

void MainWindow::closeEvent(QCloseEvent *event) {
    ++helperStatusGeneration_;
    const bool hadTransparentSession = !transparentSessionId_.isEmpty();
    if (hadTransparentSession) {
        beginStopTransparentSession(true);
        QMessageBox::information(this, "llm_interceptor",
                                 "Transparent session stop result:\n" +
                                     transparentSessionStatus_->text());
    }
    proxy_.stop();
    controller_->stop();
    QMainWindow::closeEvent(event);
}
} // namespace interceptor
