#include "dt/users.hpp"
#include <windows.h>
#include <array>
#include <cstddef>
#include <string_view>
#include <utility>

namespace dt {
namespace {
constexpr std::uint64_t byte_budget = 512ULL * 1024 * 1024;
constexpr std::size_t max_rows = 100000;

unsigned tag(const Token& token) noexcept { return token.flags | token.opcode; }
[[noreturn]] void corrupt(const char* why) { throw Error(Fault::corrupt, why); }
[[noreturn]] void limit(const char* why) { throw Error(Fault::limit, why); }
Token take(Reader& reader) {
    auto value = reader.next();
    if (!value) corrupt("truncated Users section");
    return std::move(*value);
}
void expect(const Token& token, unsigned wanted) {
    if (tag(token) != wanted) corrupt("unexpected Users framing token");
}

std::u16string guid_text(const Token& token) {
    const auto& value = std::get<std::array<std::uint8_t, 16>>(token.value);
    constexpr unsigned order[] = {3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15};
    constexpr char16_t digits[] = u"0123456789ABCDEF";
    std::u16string text;
    text.reserve(36);
    for (std::size_t i = 0; i < 16; ++i) {
        if (i == 4 || i == 6 || i == 8 || i == 10) text.push_back(u'-');
        const auto c = value[order[i]];
        text.push_back(digits[c >> 4]);
        text.push_back(digits[c & 15]);
    }
    return text;
}

// One nullable string column: 0x81 (NULL) -> empty; 0x82 -> a value token that
// is either UTF-16 text or 0x81 (empty).
std::u16string string_column(Reader& reader) {
    const auto flag = take(reader);
    if (tag(flag) == 0x81) return {};
    if (tag(flag) != 0x82) corrupt("unexpected Users string field marker");
    const auto value = take(reader);
    if (const auto* text = std::get_if<std::u16string>(&value.value)) return *text;
    if (tag(value) == 0x81) return {};
    corrupt("unexpected Users string field value");
}

// Skips one column value of any supported kind: NULL, scalar, or a blob.
void skip_column(Reader& reader) {
    const auto flag = take(reader);
    if (tag(flag) == 0x81) return;
    if (tag(flag) != 0x82) corrupt("unexpected Users column marker");
    const auto value = take(reader);
    if (tag(value) == 0xc1) {
        const auto blob = take(reader);
        const auto* length = std::get_if<BlobLength>(&blob.value);
        if (!length) corrupt("expected Users blob length");
        reader.read_blob(length->bytes, {});
        expect(take(reader), 0x20);
    }
}

std::string utf8(const std::u16string& text) {
    if (text.empty()) return {};
    std::wstring wide;
    wide.reserve(text.size());
    for (const auto c : text) wide.push_back(static_cast<wchar_t>(c));
    const int n = WideCharToMultiByte(CP_UTF8, 0, wide.c_str(), static_cast<int>(wide.size()), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string result(static_cast<std::size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, wide.c_str(), static_cast<int>(wide.size()), result.data(), n, nullptr, nullptr);
    return result;
}

std::string csv_field(const std::u16string& field) {
    const std::string bytes = utf8(field);
    if (bytes.find_first_of(",\"\r\n") == std::string::npos) return bytes;
    std::string quoted;
    quoted.reserve(bytes.size() + 2);
    quoted.push_back('"');
    for (const auto c : bytes) {
        if (c == '"') quoted.push_back('"');
        quoted.push_back(c);
    }
    quoted.push_back('"');
    return quoted;
}
}

std::vector<UserRow> read_users(Reader& reader, FolderBoundary boundary, const std::function<void()>& checkpoint) {
    if (boundary != FolderBoundary::users && boundary != FolderBoundary::users_spr) return {};
    reader.set_byte_budget(byte_budget);
    struct Reset { Reader& reader; ~Reset() { reader.set_byte_budget({}); } } reset{reader};
    expect(take(reader), 0xc1);
    std::vector<UserRow> rows;
    auto row = take(reader);
    if (tag(row) == 0x20) return rows;  // Empty section.
    if (tag(row) != 0xc2) corrupt("bad first Users row");
    for (;;) {
        if (rows.size() >= max_rows) limit("Users row count exceeded");
        if ((rows.size() & 255) == 0 && checkpoint) checkpoint();
        UserRow user;
        const auto guid = take(reader);
        if (tag(guid) != 0x95) corrupt("expected Users id GUID");
        user.id = guid_text(guid);
        user.name = string_column(reader);
        user.descr = string_column(reader);
        for (unsigned i = 0; i < 5; ++i) skip_column(reader);
        rows.push_back(std::move(user));
        row = take(reader);
        if (tag(row) != 0xe2) break;
    }
    expect(row, 0x20);
    expect(take(reader), 0x20);
    return rows;
}

std::string users_csv(const std::vector<UserRow>& rows) {
    std::string out = "\xEF\xBB\xBF" "Id,Name,Descr\r\n";
    for (const auto& row : rows) {
        out += csv_field(row.id);
        out.push_back(',');
        out += csv_field(row.name);
        out.push_back(',');
        out += csv_field(row.descr);
        out += "\r\n";
    }
    return out;
}
}
