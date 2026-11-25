#pragma once
#include "wcx/sdk.hpp"
#include <cstdint>
#include <limits>
#include <optional>
#include <string>
#include <type_traits>
#include <vector>

namespace wcx {
struct Item {
    std::wstring path;
    bool directory;
    std::uint64_t offset = 0, size = 0;
    std::optional<std::size_t> plan_index{};
    bool is_cfe = false;
    std::string in_memory{};  // Non-empty for virtual items served from memory (e.g. Users.csv).
    std::uint32_t file_time = 0;  // DOS date/time for the WCX FileTime field.
};
inline bool fits_classic_header(const Item& item) noexcept {
    return item.size <= static_cast<std::uint64_t>((std::numeric_limits<int>::max)());
}
inline bool oversized_virtual_item(const Item& item) noexcept {
    return item.plan_index.has_value() && !fits_classic_header(item);
}
template<class Header>
std::size_t header_item_index(const std::vector<Item>& items, std::size_t cursor, bool pending) noexcept {
    if constexpr (std::is_same_v<Header, tHeaderData>) {
        if (!pending) {
            while (cursor < items.size() && oversized_virtual_item(items[cursor])) ++cursor;
        }
    }
    return cursor;
}
}
