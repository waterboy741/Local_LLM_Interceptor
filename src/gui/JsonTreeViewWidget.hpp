#pragma once

#include <QString>
#include <QWidget>

class QPushButton;
class QTreeWidget;

namespace interceptor {

// Read-only collapsible JSON tree for the GUI's display-only surfaces. Objects and arrays
// become expandable parent nodes; scalars become leaves rendered with the same compact
// serialization quoting/escaping as the previous indented-text view. The existing display
// limits map to tree bounds: source over 64 KiB, nesting over depth 32, invalid JSON, or more
// than 1000 nodes (node 1001 aborts the render; exactly 1000 renders) falls back to the raw-text
// view with unchanged bytes instead of a tree. The first two levels default to expanded; deeper
// levels start collapsed, with one expand/collapse-all control. Display only: nothing here alters
// forwarded or retained bytes.
class JsonTreeViewWidget final : public QWidget {
  public:
    // `viewerObjectName` is placed on the tree itself so the replaced read-only detail views
    // keep their established object names; the container carries the same name + "TreeView".
    explicit JsonTreeViewWidget(const QString &viewerObjectName, QWidget *parent = nullptr);

    // Renders valid bounded JSON as a tree; anything else shows the raw text unchanged.
    // Re-rendering the same text is a no-op so selection/scroll state survives refreshes.
    void setJsonText(const QString &text);
    void clear();

  private:
    void setAllExpanded(bool expanded);

    QTreeWidget *tree_ = nullptr;
    QPushButton *expandToggle_ = nullptr;
    QString renderedText_;
};

} // namespace interceptor
