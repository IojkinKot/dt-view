#pragma once
#include "dt/folder.hpp"

namespace dt {
enum class CfFormat { classic, wide, extension };
struct CfSelection {
    struct SavedItem {
        std::size_t toc_row;
        std::optional<std::size_t> base_entry;
    };
    CfFormat format;
    std::vector<std::size_t> indices;  // Logical TOC order.
    std::vector<SavedItem> saved_first{};  // Explicit physical prefix; other rows follow in TOC order.
    std::vector<std::u16string> names{};  // When present, output names parallel to indices.
};
std::optional<CfSelection> select_cf(const std::vector<Entry>& entries, bool saved);

using CfRead = std::function<void(std::uint64_t offset, std::uint64_t length, const Sink& sink)>;
class CfPlan {
public:
    std::uint64_t size() const noexcept { return size_; }
private:
    struct Item {
        std::u16string name;
        std::uint64_t source, size, created, modified;
        std::uint32_t flags;
        std::uint64_t attributes, data;
    };
    CfFormat format_ = CfFormat::classic;
    std::uint64_t size_ = 0;
    std::vector<Item> items_;  // Physical write order.
    std::vector<std::size_t> toc_order_;  // Logical row to physical item.
    std::vector<std::uint64_t> toc_pages_;
    CfPlan() = default;
    friend std::optional<CfPlan> plan_cf(const std::vector<Entry>&, const CfSelection&);
    friend void write_cf(const CfPlan&, const CfRead&, const Sink&);
};
std::optional<CfPlan> plan_cf(const std::vector<Entry>& entries, const CfSelection& selection);
void write_cf(const CfPlan& plan, const CfRead& read, const Sink& sink);
}
