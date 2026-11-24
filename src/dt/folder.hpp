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
};
VersionSet supported_versions() noexcept;
std::vector<Entry> scan_folders(Reader& reader, const Sink& sink);
}
