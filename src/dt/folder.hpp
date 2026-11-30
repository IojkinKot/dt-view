#pragma once
#include "dt/reader.hpp"
#include <vector>

namespace dt {
using VersionSet = std::array<bool, 3>;
struct Entry {
    std::u16string group;
    std::u16string name;
    std::uint64_t offset;
    std::uint64_t size;
    std::uint64_t created = 0, modified = 0;
    std::int64_t cf_flags = 0;
    std::vector<std::uint8_t> cf_version{};
};
inline constexpr std::size_t max_cf_version = 4096;
enum class FolderBoundary { users, users_spr };
struct FolderObserver {
    std::function<Sink(const Entry&, std::size_t)> begin;
    std::function<void()> end;
};
VersionSet supported_versions() noexcept;
std::vector<Entry> scan_folders(Reader& reader, const Sink& sink,
                                const FolderObserver& observer = {}, FolderBoundary* boundary = nullptr,
                                std::int64_t* compatibility_mode = nullptr);
}
