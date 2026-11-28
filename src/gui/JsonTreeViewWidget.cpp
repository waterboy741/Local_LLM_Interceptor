#include "JsonTreeViewWidget.hpp"

#include <QFontDatabase>
#include <QHBoxLayout>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonValue>
#include <QPushButton>
#include <QTreeWidget>
#include <QTreeWidgetItem>
#include <QVBoxLayout>

#include <functional>

namespace interceptor {
namespace {

// Same display bounds as the previous indented-text views: pretty-source byte cap, nesting
// depth cap, and the 1000-item display cap mapped to a node budget.
constexpr qsizetype maximumSourceBytes = 64 * 1024;
constexpr int maximumTreeDepth = 32;
constexpr int maximumTreeNodes = 1000;

QString scalarText(const QJsonValue &value) {
    if (value.isUndefined())
        return QStringLiteral("<missing>");
    // Compact serialization of a single-element wrapper gives the same quoting/escaping
    // semantics the previous text view used for scalar previews.
    const auto wrapped =
        QString::fromUtf8(QJsonDocument(QJsonArray{value}).toJson(QJsonDocument::Compact));
    return wrapped.size() >= 2 ? wrapped.mid(1, wrapped.size() - 2) : wrapped;
}

QTreeWidgetItem *createItem(QTreeWidget *tree, QTreeWidgetItem *parent, const QString &text) {
    return parent ? new QTreeWidgetItem(parent, QStringList{text})
                  : new QTreeWidgetItem(tree, QStringList{text});
}

// Appends one value as tree items; false aborts the whole render (budget or depth exceeded),
// which the caller turns into the raw-text fallback.
bool appendValue(QTreeWidget *tree, const QString &key, const QJsonValue &value,
                 QTreeWidgetItem *parent, int depth, int *nodeBudget) {
    if (depth > maximumTreeDepth || *nodeBudget <= 0)
        return false;
    const bool isObject = value.isObject(), isArray = value.isArray();
    if (!isObject && !isArray) {
        const QString text =
            key.isEmpty() ? scalarText(value) : key + QStringLiteral(": ") + scalarText(value);
        createItem(tree, parent, text);
        --*nodeBudget;
        return true; // the pre-check alone guards the budget: node 1001 aborts, 1000 renders
    }
    const int childCount = isObject ? value.toObject().size() : value.toArray().size();
    const QString label = key.isEmpty()
                              ? (isObject ? QStringLiteral("{%1}").arg(childCount)
                                          : QStringLiteral("[%1]").arg(childCount))
                              : key + (isObject ? QStringLiteral(" {%1}").arg(childCount)
                                                : QStringLiteral(" [%1]").arg(childCount));
    auto *item = createItem(tree, parent, label);
    --*nodeBudget;
    // Only the first two levels default to expanded; deeper levels start collapsed.
    item->setExpanded(depth < 2);
    if (isObject) {
        const auto object = value.toObject();
        for (auto entry = object.constBegin(); entry != object.constEnd(); ++entry) {
            if (!appendValue(tree, entry.key(), entry.value(), item, depth + 1, nodeBudget))
                return false;
        }
    } else {
        const auto array = value.toArray();
        for (int index = 0; index < array.size(); ++index) {
            if (!appendValue(tree, QString::number(index), array.at(index), item, depth + 1,
                             nodeBudget))
                return false;
        }
    }
    return true; // the pre-check alone guards the budget: node 1001 aborts, 1000 renders
}

} // namespace

JsonTreeViewWidget::JsonTreeViewWidget(const QString &viewerObjectName, QWidget *parent)
    : QWidget(parent) {
    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    auto *controls = new QHBoxLayout();
    controls->setContentsMargins(0, 0, 0, 0);
    expandToggle_ = new QPushButton(QStringLiteral("Expand all"), this);
    expandToggle_->setSizePolicy(QSizePolicy::Minimum, QSizePolicy::Fixed);
    controls->addWidget(expandToggle_);
    controls->addStretch(1);
    layout->addLayout(controls);
    tree_ = new QTreeWidget(this);
    tree_->setObjectName(viewerObjectName);
    tree_->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    tree_->setHeaderHidden(true);
    layout->addWidget(tree_);
    setObjectName(viewerObjectName + QStringLiteral("TreeView"));
    connect(expandToggle_, &QPushButton::clicked, this, [this] {
        const bool expand = expandToggle_->text() == QStringLiteral("Expand all");
        setAllExpanded(expand);
        expandToggle_->setText(expand ? QStringLiteral("Collapse all")
                                      : QStringLiteral("Expand all"));
    });
}

void JsonTreeViewWidget::setJsonText(const QString &text) {
    if (text == renderedText_)
        return;
    renderedText_ = text;
    tree_->clear();
    // The default expansion (first two levels) is the truthful post-render state, so the
    // toggle label restarts at "Expand all" instead of desyncing from a previous document.
    expandToggle_->setText(QStringLiteral("Expand all"));
    const QByteArray raw = text.toUtf8();
    bool rendered = false;
    if (raw.size() <= maximumSourceBytes) {
        const auto document = QJsonDocument::fromJson(raw);
        if (!document.isNull()) {
            const QJsonValue root =
                document.isObject() ? QJsonValue(document.object()) : QJsonValue(document.array());
            int nodeBudget = maximumTreeNodes;
            rendered = appendValue(tree_, QString(), root, nullptr, 0, &nodeBudget);
        }
    }
    if (rendered)
        return;
    // Fallback for oversized, over-deep, invalid, or over-budget JSON: the raw text, unchanged
    // bytes, as one read-only row. A mid-render abort clears the partial tree first.
    tree_->clear();
    auto *rawItem = createItem(tree_, nullptr, text);
    rawItem->setFlags(Qt::ItemIsEnabled);
}

void JsonTreeViewWidget::clear() {
    renderedText_.clear();
    tree_->clear();
}

void JsonTreeViewWidget::setAllExpanded(bool expanded) {
    const std::function<void(QTreeWidgetItem *)> visit = [&](QTreeWidgetItem *item) {
        item->setExpanded(expanded);
        for (int index = 0; index < item->childCount(); ++index)
            visit(item->child(index));
    };
    for (int index = 0; index < tree_->topLevelItemCount(); ++index)
        visit(tree_->topLevelItem(index));
}

} // namespace interceptor
