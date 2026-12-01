#include "dt/user_record.hpp"
#include "dt/xor_mask.hpp"
#include <windows.h>
#include <algorithm>
#include <charconv>
#include <functional>
#include <limits>
#include <vector>

namespace dt {
namespace {
constexpr std::string_view bom = "\xef\xbb\xbf";
constexpr std::string_view base_header = "Id,Name,Descr,OsName,Changed,RolesId,Show,Data";
using Fields = std::vector<std::string_view>;

bool whitespace(char c) { return c == ' ' || c == '\r' || c == '\n' || c == '\t'; }
bool valid_utf8(std::string_view text) {
    return text.size() <= static_cast<std::size_t>((std::numeric_limits<int>::max)()) &&
        text.find('\0') == text.npos && (text.empty() ||
            MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), nullptr, 0) > 0);
}

class Braces {
public:
    using FieldVisitor = std::function<bool(std::string_view)>;
    explicit Braces(std::string_view text) : rest(text) {}
    bool parse(const FieldVisitor& visit = {}) {
        space();
        if (!group(1, visit ? &visit : nullptr)) return false;
        space();
        return rest.empty();
    }
private:
    std::string_view rest;
    void space() { while (!rest.empty() && whitespace(rest.front())) rest.remove_prefix(1); }
    bool take(char c) {
        if (rest.empty() || rest.front() != c) return false;
        rest.remove_prefix(1);
        return true;
    }
    bool quoted() {
        while (!rest.empty()) {
            const auto quote = rest.find('"');
            if (quote == rest.npos) return false;
            rest.remove_prefix(quote + 1);
            if (!take('"')) return true;
        }
        return false;
    }
    bool group(unsigned depth, const FieldVisitor* visit = nullptr) {
        if (depth > 32 || !take('{')) return false;
        space();
        if (take('}')) return true;
        for (;;) {
            space();
            if (rest.empty()) return false;
            const auto before = rest;
            if (take('"')) {
                if (!quoted()) return false;
            } else if (rest.front() == '{') {
                if (!group(depth + 1)) return false;
            } else {
                while (!rest.empty() && !whitespace(rest.front()) &&
                       std::string_view(",{}\"").find(rest.front()) == std::string_view::npos)
                    rest.remove_prefix(1);
            }
            if (visit && !(*visit)(before.substr(0, before.size() - rest.size()))) return false;
            space();
            if (take('}')) return true;
            if (!take(',')) return false;
        }
    }
};

int hex_digit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
bool guid(std::string_view value) {
    if (value.size() != 36) return false;
    for (std::size_t i = 0; i < value.size(); ++i)
        if (i == 8 || i == 13 || i == 18 || i == 23 ? value[i] != '-' : hex_digit(value[i]) < 0) return false;
    return true;
}
bool digits(std::string_view value) {
    return !value.empty() && std::all_of(value.begin(), value.end(), [](char c) { return c >= '0' && c <= '9'; });
}
std::string unquote(std::string_view value) {
    if (value.size() < 2 || value.front() != '"' || value.back() != '"') return {};
    std::string result;
    result.reserve(value.size() - 2);
    for (std::size_t i = 1; i + 1 < value.size(); ++i) {
        result += value[i];
        if (value[i] == '"') ++i;
    }
    return result;
}
std::string roles(std::string_view value) {
    std::optional<std::size_t> remaining;
    std::string result;
    const auto valid = Braces(value).parse([&](std::string_view field) {
        if (!remaining) {
            std::size_t count{};
            if (!digits(field) || std::from_chars(field.data(), field.data() + field.size(), count).ec != std::errc{})
                return false;
            remaining = count;
            return true;
        }
        if (!*remaining || !guid(field)) return false;
        --*remaining;
        if (!result.empty()) result += ';';
        result += field;
        return true;
    });
    if (!valid || !remaining || *remaining) return {};
    return result;
}
std::string os_name(std::string_view value) {
    if (value.empty() || value.size() % 2 != 0) return {};
    std::string result;
    result.reserve(value.size() / 2 + 2);
    for (std::size_t i = 0; i < value.size(); i += 2) {
        const auto high = hex_digit(value[i]), low = hex_digit(value[i + 1]);
        if (high < 0 || low < 0) return {};
        result += static_cast<char>(high * 16 + low);
    }
    if (!valid_utf8(result)) return {};
    const auto host_start = result.compare(0, 2, "\\\\") == 0 ? 2U : 0U;
    const auto separator = result.find('\\', host_start);
    if (separator == result.npos || separator == host_start || separator + 1 == result.size()) return {};
    if (!host_start) result.insert(0, "\\\\");
    return result;
}
std::string date(std::string_view v) {
    if (v.size() != 14 || !digits(v)) return {};
    std::string result(v.substr(0, 4));
    result += '-'; result += v.substr(4, 2);
    result += '-'; result += v.substr(6, 2);
    result += ' '; result += v.substr(8, 2);
    result += ':'; result += v.substr(10, 2);
    result += ':'; result += v.substr(12, 2);
    return result;
}

enum class Kind { guid, text, os_name, date, integer, flag, roles };
struct Column { unsigned position; Kind kind; std::string_view name{}; };
constexpr Column common[] = {
    {1,Kind::guid}, {2,Kind::text}, {4,Kind::text}, {10,Kind::os_name}, {17,Kind::date}, {16,Kind::integer}, {9,Kind::flag}
};
constexpr Column extended[] = {
    {6,Kind::roles,"RoleGuids"}, {7,Kind::guid,"LanguageId"}, {8,Kind::flag,"Auth1C"}, {11,Kind::flag,"AuthOs"},
    {13,Kind::text,"PasswordHash13"}, {14,Kind::text,"PasswordHash14"}, {15,Kind::integer,"LaunchMode"},
    {19,Kind::flag,"AuthOpenId"}, {21,Kind::flag,"DangerousActionProtection"}, {24,Kind::flag,"AuthOpenIdConnect"},
    {25,Kind::flag,"PasswordRecoveryForbidden"}, {26,Kind::text,"Email"}, {27,Kind::flag,"AuthAccessToken"},
    {32,Kind::text,"PasswordHash32"}, {35,Kind::flag,"AuthQrCode"}, {37,Kind::flag,"AuthEmail"},
    {38,Kind::text,"AssignmentRequirementKey"}, {39,Kind::flag,"AuthAllowed"},
    {40,Kind::date,"AuthAllowedFrom"}, {41,Kind::date,"AuthAllowedUntil"}
};
std::string project(Column column, const Fields& fields) {
    if (column.position > fields.size()) return {};
    const auto v = fields[column.position - 1];
    switch (column.kind) {
    case Kind::guid: return guid(v) ? std::string(v) : std::string{};
    case Kind::text: return unquote(v);
    case Kind::os_name: return os_name(v);
    case Kind::date: return date(v);
    case Kind::integer: return digits(!v.empty() && v.front() == '-' ? v.substr(1) : v) ? std::string(v) : std::string{};
    case Kind::flag: return v == "0" || v == "1" ? std::string(v) : std::string{};
    case Kind::roles: return roles(v);
    }
    return {};
}
bool read_record(std::string_view text, Fields& fields) {
    constexpr std::size_t last_known_position = extended[std::size(extended) - 1].position;
    const auto valid = Braces(text).parse([&](std::string_view field) {
        if (fields.empty() && !guid(field)) return false;
        if (fields.size() < last_known_position) fields.push_back(field);
        return true;
    });
    return valid && !fields.empty();
}
void append_extended(std::string& csv, const Fields& fields) {
    for (const auto& column : extended) {
        csv += ',';
        append_csv_field(csv, project(column, fields));
    }
}
}

bool valid_user_brace_text(std::string_view text) { return valid_utf8(text) && Braces(text).parse(); }

void append_csv_field(std::string& csv, std::string_view field) {
    if (field.find_first_of(",\"\r\n") == field.npos) {
        csv += field;
        return;
    }
    csv += '"';
    for (const auto c : field) {
        if (c == '"') csv += c;
        csv += c;
    }
    csv += '"';
}

void append_user_data_header(std::string& csv) {
    for (const auto& column : extended) {
        csv += ',';
        csv += column.name;
    }
}
void append_user_data_fields(std::string& csv, std::string_view data) {
    Fields fields;
    if (valid_utf8(data) && read_record(data, fields)) append_extended(csv, fields);
    else csv.append(std::size(extended), ',');
}

std::optional<std::string> users_usr_csv(std::string_view payload) {
    if (payload.size() > max_users_usr_bytes) return {};
    std::string decoded;
    if (payload.substr(0, bom.size()) != bom) {
        const MaskRead read = [&](std::uint64_t offset, std::uint64_t count, const Sink& sink) {
            const auto part = payload.substr(static_cast<std::size_t>(offset), static_cast<std::size_t>(count));
            if (!part.empty()) sink(reinterpret_cast<const std::uint8_t*>(part.data()), part.size());
        };
        try {
            unmask_xor(read, 0, payload.size(), [&](const auto* bytes, auto size) {
                decoded.append(reinterpret_cast<const char*>(bytes), size);
            });
        } catch (const Error&) { return {}; }
        payload = decoded;
    }
    payload.remove_prefix(bom.size());
    if (!valid_utf8(payload)) return {};
    std::string csv(bom);
    csv += base_header;
    append_user_data_header(csv);
    csv += "\r\n";
    bool first = true, ends_with_marker = false, has_rows = false;
    const auto valid = Braces(payload).parse([&](std::string_view value) {
        ends_with_marker = digits(value);  // Outer markers are not a verified row count.
        if (first) {
            first = false;
            return ends_with_marker;
        }
        if (ends_with_marker) return true;
        Fields fields;
        if (!read_record(value, fields)) return false;
        has_rows = true;
        for (const auto& column : common) {
            append_csv_field(csv, project(column, fields));
            csv += ',';
        }
        append_csv_field(csv, value);
        append_extended(csv, fields);
        csv += "\r\n";
        return true;
    });
    if (!valid || !ends_with_marker || !has_rows) return {};
    return csv;
}
}
