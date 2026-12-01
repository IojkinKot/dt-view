#pragma once
#include "dt/folder.hpp"
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace dt {
struct UserRow {
    std::u16string id, name, descr, os_name;
    std::optional<std::int64_t> changed;   // 1C timestamp: 100 us since 0001-01-01.
    std::optional<std::int64_t> roles_id, uss_prh;
    std::optional<bool> show, eauth, adm_role;
    // UsersSpr-only fields are absent in a Users section. DATA is stored as
    // XOR-masked 1C text (like Params\users.usr) and kept here decoded, UTF-8
    // without BOM; a non-text payload is kept as uppercase hex.
    std::string data;
};
// Reads the Users/UsersSpr section body (the reader is positioned there by
// scan_folders) and leaves the reader at the next FA section header. Throws
// dt::Error on malformed structure or when a limit is exceeded. A requested
// brace dump is published only on success and if it fits the output budget.
std::vector<UserRow> read_users(Reader& reader, FolderBoundary boundary,
                                const std::function<void()>& checkpoint = {},
                                std::optional<std::string>* brace_dump = nullptr);
// UTF-8 CSV with BOM. Users appends the identified fields from Data to the
// original columns. UsersSpr retains its original EAuth,AdmRole,UssPrh suffix.
std::string users_csv(const std::vector<UserRow>& rows, bool users_spr = false);
}
