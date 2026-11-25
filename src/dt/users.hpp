#pragma once
#include "dt/folder.hpp"
#include <functional>
#include <string>
#include <vector>

namespace dt {
struct UserRow {
    std::u16string id, name, descr;
};
// Reads the Users/UsersSpr section body (the reader is positioned there by
// scan_folders) and leaves the reader at the next FA section header. Throws
// dt::Error on malformed structure or when a limit is exceeded.
std::vector<UserRow> read_users(Reader& reader, FolderBoundary boundary,
                                const std::function<void()>& checkpoint = {});
// Serializes rows to a UTF-8 CSV string with BOM and an Id,Name,Descr header.
std::string users_csv(const std::vector<UserRow>& rows);
}
