#pragma once
#include <cstddef>
#include <utility>
#include <vector>

// План хранит только группы и индексы выбранных соединений, но не тяжёлые
// строки UI. Число итоговых строк известно до выделения массива Row.
class TreeRowPlan {
public:
    struct Source {
        size_t index = 0;
        size_t childCount = 0;
        bool expanded = false;
        bool matches = false;
        bool sharedChildMatch = false;
        bool filterCollapsed = false; // Явное сворачивание только на время фильтра.
    };

    static constexpr size_t kNoParent = static_cast<size_t>(-1);

    struct Group {
        size_t source = 0;
        size_t childBegin = 0;
        size_t childCount = 0;
        bool expanded = false;
        bool allChildren = true;
        size_t parent = kNoParent; // Индекс родительской группы в готовом плане.
        size_t depth = 0;
        bool lastChild = false;
        bool hasProcessChildren = false;
        bool filterCollapsed = false;
    };

    explicit TreeRowPlan(bool filtering) : filtering_(filtering) {}

    template <class MatchChild>
    void AddGroup(const Source& source, MatchChild&& matchChild) {
        if (!filtering_) {
            AddVisible(source, source.expanded ? source.childCount : 0,
                       source.expanded, true);
            return;
        }
        if (source.sharedChildMatch && source.childCount) {
            AddVisible(source, source.childCount, true, true);
            return;
        }
        if (source.matches) {
            bool expanded = source.expanded;
            // Совпавшая группа показывает всех детей, если раскрыта либо
            // найден хотя бы один ребёнок. После первого совпадения поиск не нужен.
            for (size_t i = 0; !expanded && i < source.childCount; ++i)
                expanded = matchChild(i);
            AddVisible(source, expanded ? source.childCount : 0, expanded, true);
            return;
        }

        const size_t begin = children_.size();
        for (size_t i = 0; i < source.childCount; ++i)
            if (matchChild(i)) children_.push_back(i);
        const size_t count = children_.size() - begin;
        if (count) AddVisible(source, count, true, false, begin);
    }

    // Родители заданы индексами исходных процессов. Фильтр оставляет цепочку
    // предков совпавшей группы, но не добавляет их неподходящие соединения.
    // И построение дерева, и обход итеративны: глубина не расходует стек.
    void ArrangeTree(const std::vector<size_t>& parents) {
        ArrangeTree(parents, [](size_t) { return false; });
    }

    template <class IsCollapsed>
    void ArrangeTree(const std::vector<size_t>& parents, IsCollapsed&& isCollapsed) {
        std::vector<size_t> bySource(parents.size(), kNoParent);
        for (size_t i = 0; i < groups_.size(); ++i)
            bySource[groups_[i].source] = i;
        for (size_t i = 0; i < groups_.size(); ++i) {
            size_t parent = parents[groups_[i].source];
            while (parent < parents.size() && bySource[parent] == kNoParent) {
                bySource[parent] = groups_.size();
                groups_.push_back({parent, 0, 0, true, true});
                groups_.back().filterCollapsed = isCollapsed(parent);
                parent = parents[parent];
            }
        }

        const size_t count = groups_.size();
        std::vector<size_t> parentGroup(count, kNoParent);
        for (size_t i = 0; i < count; ++i) {
            const size_t parent = parents[groups_[i].source];
            if (parent < parents.size()) parentGroup[i] = bySource[parent];
        }

        // Даже повреждённый цикл должен стать конечным деревом, не потеряв строк.
        std::vector<unsigned char> state(count, 0);
        for (size_t i = 0; i < count; ++i) {
            size_t node = i;
            while (node != kNoParent && !state[node]) {
                state[node] = 1;
                node = parentGroup[node];
            }
            if (node != kNoParent && state[node] == 1) {
                const size_t root = node;
                // Сначала завершаем весь цикл: после разрыва обратная цепочка
                // от i уже не достигнет всех его участников.
                do {
                    state[node] = 2;
                    node = parentGroup[node];
                } while (node != root);
                parentGroup[root] = kNoParent;
            }
            node = i;
            while (node != kNoParent && state[node] == 1) {
                state[node] = 2;
                node = parentGroup[node];
            }
        }

        // Односвязные списки детей сохраняют исходный порядок соседей без
        // отдельного vector и выделения памяти для каждого процесса.
        std::vector<size_t> firstChild(count, kNoParent), nextSibling(count, kNoParent);
        size_t firstRoot = kNoParent;
        for (size_t source = bySource.size(); source-- > 0;) {
            const size_t i = bySource[source];
            if (i == kNoParent) continue;
            const size_t parent = parentGroup[i];
            size_t& first = parent == kNoParent ? firstRoot : firstChild[parent];
            nextSibling[i] = first;
            first = i;
        }

        struct Pending { size_t index, parent, depth; };
        std::vector<Pending> pending;
        std::vector<Group> ordered;
        ordered.reserve(count);
        if (firstRoot != kNoParent) pending.push_back({firstRoot, kNoParent, 0});
        rowCount_ = 0;
        while (!pending.empty()) {
            const Pending current = pending.back();
            pending.pop_back();
            Group group = groups_[current.index];
            group.parent = current.parent;
            group.depth = current.depth;
            group.lastChild = nextSibling[current.index] == kNoParent;
            group.hasProcessChildren = firstChild[current.index] != kNoParent;
            if (filtering_ && group.hasProcessChildren) group.expanded = true;
            if (filtering_ && group.filterCollapsed) {
                group.expanded = false;
                group.childCount = 0;
            }
            const size_t index = ordered.size();
            ordered.push_back(group);
            rowCount_ += 1 + group.childCount;
            if (nextSibling[current.index] != kNoParent)
                pending.push_back({nextSibling[current.index], current.parent, current.depth});
            if (group.expanded && group.hasProcessChildren)
                pending.push_back({firstChild[current.index], index, current.depth + 1});
        }
        groups_ = std::move(ordered);
    }

    const std::vector<Group>& groups() const { return groups_; }
    size_t rowCount() const { return rowCount_; }
    size_t ChildIndex(const Group& group, size_t index) const {
        return group.allChildren ? index : children_[group.childBegin + index];
    }

private:
    void AddVisible(const Source& source, size_t childCount, bool expanded,
                    bool allChildren, size_t childBegin = 0) {
        const bool collapsed = filtering_ && source.filterCollapsed;
        if (collapsed) {
            childCount = 0;
            expanded = false;
        }
        groups_.push_back({source.index, childBegin, childCount, expanded, allChildren});
        groups_.back().filterCollapsed = collapsed;
        rowCount_ += 1 + childCount;
    }

    bool filtering_;
    size_t rowCount_ = 0;
    std::vector<Group> groups_;
    std::vector<size_t> children_;
};
