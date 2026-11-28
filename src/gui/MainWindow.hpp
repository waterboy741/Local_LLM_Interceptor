#pragma once
#include "network/XpcReadOnlyServiceClient.hpp"
#include "network/XpcSessionControlClient.hpp"
#include "proxy/ProxyServer.hpp"
#include "session/SessionController.hpp"
#include <QMainWindow>
#include <functional>
class QLineEdit;
class QComboBox;
class QSpinBox;
class QLabel;
class QListWidget;
class QTextEdit;
class QTimer;
class QPushButton;
namespace interceptor {

class JsonTreeViewWidget;

// Injectable transparent-session request seam: each callable runs off the GUI thread and
// defaults to the real pinned-helper XpcSessionControlClient. Tests inject fakes through the
// requests constructor; default behavior is byte-identical.
struct TransparentSessionRequests {
    std::function<XpcSessionControlClientResult(const XpcSessionControlClientTuple &tuple,
                                                const QByteArray &probeSecret,
                                                const QByteArray &helperRequirement)>
        start;
    std::function<XpcSessionControlClientResult(const QString &sessionId,
                                                const QByteArray &capability,
                                                const QByteArray &helperRequirement)>
        heartbeat;
    std::function<XpcSessionControlClientResult(const QString &sessionId,
                                                const QByteArray &capability,
                                                const QByteArray &helperRequirement, int timeoutMs)>
        stop;
};

class MainWindow : public QMainWindow {
    Q_OBJECT
  public:
    explicit MainWindow(SessionController *controller, QWidget *parent = nullptr);
    // Kept for existing call sites (GUI test suites): the helper-status request seam is unused
    // since the manual status control was removed — the callable is accepted and ignored.
    MainWindow(SessionController *controller,
               std::function<XpcReadOnlyClientResult()> helperStatusRequest,
               QWidget *parent = nullptr);
    MainWindow(SessionController *controller,
               std::function<XpcReadOnlyClientResult()> helperStatusRequest,
               TransparentSessionRequests sessionRequests, QWidget *parent = nullptr);

  protected:
    void closeEvent(QCloseEvent *event) override;

  private:
    // Transparent session-control wiring. The heartbeat timer ticks on the GUI thread but
    // every XPC request runs off the GUI thread; stale replies are dropped by generation.
    void beginStartTransparentSession();
    void beginStopTransparentSession(bool blocking);
    void handleStopReply(const XpcSessionControlClientResult &result);
    void finishTransparentSession();

    SessionController *controller_;
    TransparentSessionRequests transparentRequests_;
    QComboBox *interface_;
    QLineEdit *client_, *server_, *paths_;
    QSpinBox *port_;
    QLabel *status_;
    ProxyServer proxy_;
    QSpinBox *listenPort_;
    QListWidget *requests_;
    JsonTreeViewWidget *details_ = nullptr;
    QListWidget *messageItems_;
    JsonTreeViewWidget *messageDetails_ = nullptr;
    QTimer *transparentHeartbeatTimer_ = nullptr;
    quint64 transparentRequestGeneration_ = 0;
    QString transparentSessionId_;
    QByteArray transparentSessionCapability_;
    QLabel *transparentSessionStatus_ = nullptr;
    QPushButton *transparentSessionStart_ = nullptr;
    QPushButton *transparentSessionStop_ = nullptr;
    bool transparentHeartbeatInFlight_ = false;
};
} // namespace interceptor
