#include "dt/users.hpp"
#include "dt/user_record.hpp"
#include <windows.h>
#include <algorithm>
#include <array>
#include <cstddef>
#include <limits>
#include <string_view>
#include <utility>

namespace dt {
namespace {
constexpr std::uint64_t byte_budget = 512ULL * 1024 * 1024;
constexpr std::uint64_t max_string_bytes = 1ULL << 20;
constexpr std::uint64_t max_data_bytes = 16ULL << 20;
constexpr std::size_t max_rows = 100000, max_depth = 96;

unsigned tag(const Token& token) noexcept { return token.flags | token.opcode; }
[[noreturn]] void corrupt(const char* why) { throw Error(Fault::corrupt, why); }
[[noreturn]] void limit(const char* why) { throw Error(Fault::limit, why); }
std::u16string guid_text(const Token& token);
std::string utf8(const std::u16string& text);

class BraceDump {
public:
    static constexpr std::size_t max_bytes = 64 * 1024 * 1024;
    explicit BraceDump(bool enabled, std::size_t budget = max_bytes) : enabled_(enabled), budget_(budget) {}
    explicit operator bool() const noexcept { return enabled_; }
    std::size_t remaining() const noexcept { return budget_ - out.size(); }
    std::string_view text() const noexcept { return out; }
    void append(std::string_view text) {
        if (allow(text.size())) out += text;
    }
    void quoted(std::string_view text) {
        append("\"");
        for (const auto c : text) {
            if (!enabled_) break;
            if (c == '"') append("\"");
            append(std::string_view(&c, 1));
        }
        append("\"");
    }
    void hex(std::string_view bytes) {
        if (!enabled_) return;
        if (bytes.size() > remaining() / 2) { disable(); return; }
        static constexpr char digits[] = "0123456789ABCDEF";
        const auto start = out.size();
        out.resize(start + bytes.size() * 2);
        auto at = start;
        for (const unsigned char c : bytes) {
            out[at++] = digits[c >> 4];
            out[at++] = digits[c & 15];
        }
    }
    void token(const Token& token) {
        if (!enabled_) return;
        if (token.flags & 0x20) append("}");
        if (token.flags & 0x80) append(",");
        if (token.flags & 0x40) append("{");
        if (const auto* n = std::get_if<std::int64_t>(&token.value)) append(std::to_string(*n));
        else if (const auto* text = std::get_if<std::u16string>(&token.value)) quoted(utf8(*text));
        else if (std::holds_alternative<std::array<std::uint8_t, 16>>(token.value)) append(utf8(guid_text(token)));
        // A byte string's token carries the length; its consumer renders its value.
    }
    void append_dump(const BraceDump& other) {
        if (other) append(other.out);
        else disable();
    }
    void finish(std::optional<std::string>& sink) {
        append("}\r\n");
        if (enabled_) sink = std::move(out);
    }
private:
    bool enabled_;
    std::size_t budget_;
    std::string out;
    void disable() { enabled_ = false; std::string{}.swap(out); }
    bool allow(std::size_t n) {
        if (enabled_ && n > remaining()) disable();
        return enabled_;
    }
};

struct UserScan {
    Reader& source;
    BraceDump& dump;
};
Token take(UserScan& reader, bool render = true) {
    auto value = reader.source.next();
    if (!value) corrupt("truncated Users section");
    if (render) reader.dump.token(*value);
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

std::u16string utf8_to_u16(const std::string& bytes) {
    if (bytes.empty()) return {};
    const int n = MultiByteToWideChar(CP_UTF8, 0, bytes.data(), static_cast<int>(bytes.size()), nullptr, 0);
    if (n <= 0) return {};
    std::u16string result(static_cast<std::size_t>(n), u'\0');
    MultiByteToWideChar(CP_UTF8, 0, bytes.data(), static_cast<int>(bytes.size()),
                        reinterpret_cast<wchar_t*>(result.data()), n);
    return result;
}

// 1C timestamps count 100 us intervals from 0001-01-01 and store local wall-clock
// time, so decode them without a timezone shift.
std::u16string timestamp_text(std::optional<std::int64_t> ticks) {
    constexpr std::uint64_t filetime_epoch = 504911232000000000ULL;  // 100 ns to 1601-01-01.
    if (!ticks || *ticks <= 0) return {};
    const auto value = static_cast<std::uint64_t>(*ticks);
    if (value > (std::numeric_limits<std::uint64_t>::max)() / 1000) return {};
    const auto hundred_ns = value * 1000;
    if (hundred_ns < filetime_epoch) return {};
    const auto stamp = hundred_ns - filetime_epoch;
    const FILETIME ft{static_cast<DWORD>(stamp), static_cast<DWORD>(stamp >> 32)};
    SYSTEMTIME st{};
    if (!FileTimeToSystemTime(&ft, &st)) return {};
    std::u16string text;
    text.reserve(19);
    const auto append = [&](unsigned number, unsigned width) {
        const auto start = text.size();
        for (unsigned i = 0; i < width; ++i) {
            text.push_back(static_cast<char16_t>(u'0' + number % 10));
            number /= 10;
        }
        std::reverse(text.begin() + static_cast<std::ptrdiff_t>(start), text.end());
    };
    append(st.wYear, 4);
    text.push_back(u'-');
    append(st.wMonth, 2);
    text.push_back(u'-');
    append(st.wDay, 2);
    text.push_back(u' ');
    append(st.wHour, 2);
    text.push_back(u':');
    append(st.wMinute, 2);
    text.push_back(u':');
    append(st.wSecond, 2);
    return text;
}

std::u16string string_value(UserScan& reader, const Token& value) {
    if (const auto* text = std::get_if<std::u16string>(&value.value)) return *text;
    if (tag(value) == 0x81) return {};
    if (const auto* blob = std::get_if<BlobLength>(&value.value)) {
        if (blob->bytes > max_string_bytes) limit("Users string byte field too large");
        std::string bytes;
        bytes.reserve(static_cast<std::size_t>(blob->bytes));
        reader.source.read_blob(blob->bytes, [&](const auto* p, auto n) {
            bytes.append(reinterpret_cast<const char*>(p), n);
        });
        if (reader.dump) {
            if (bytes.empty() || (bytes.find('\0') == bytes.npos && MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
                    bytes.data(), static_cast<int>(bytes.size()), nullptr, 0) > 0))
                reader.dump.quoted(bytes);
            else reader.dump.hex(bytes);
        }
        return utf8_to_u16(bytes);
    }
    corrupt("unexpected Users string field value");
}

std::int64_t number_value(const Token& token) {
    const auto* number = std::get_if<std::int64_t>(&token.value);
    if (!number) corrupt("unexpected Users number field");
    return *number;
}
bool bool_value(const Token& token) { return number_value(token) != 0; }

bool masked_text(const std::string& text) {
    constexpr std::size_t bom = 3;
    if (text.size() < bom + 2) return false;
    if (static_cast<unsigned char>(text[0]) != 0xef || static_cast<unsigned char>(text[1]) != 0xbb ||
        static_cast<unsigned char>(text[2]) != 0xbf || text[bom] != '{')
        return false;
    auto last = text.size();
    while (last && (text[last - 1] == ' ' || text[last - 1] == '\t' || text[last - 1] == '\r' || text[last - 1] == '\n'))
        --last;
    return last && text[last - 1] == '}';
}

std::string hex_text(const std::string& bytes) {
    constexpr char digits[] = "0123456789ABCDEF";
    std::string text;
    text.reserve(bytes.size() * 2);
    for (const auto byte : bytes) {
        const auto value = static_cast<unsigned char>(byte);
        text.push_back(digits[value >> 4]);
        text.push_back(digits[value & 15]);
    }
    return text;
}

// DATA of a Users row is XOR-masked 1C text: a mask length byte, the mask and
// the payload, exactly like Params\users.usr. Anything else is kept as hex.
std::string decode_data(const std::string& raw) {
    const auto mask_length = raw.empty() ? 0U : static_cast<unsigned>(static_cast<unsigned char>(raw[0]));
    if (mask_length != 0 && raw.size() >= 5 && mask_length <= raw.size() - 4) {
        std::string text(raw.size() - 1 - mask_length, '\0');
        for (std::size_t i = 0; i < text.size(); ++i)
            text[i] = static_cast<char>(raw[1 + mask_length + i] ^ raw[1 + (i % mask_length)]);
        if (masked_text(text)) return text.substr(3);  // Drop the UTF-8 BOM.
    }
    return hex_text(raw);
}

std::string data_value(UserScan& reader, const Token& value) {
    if (tag(value) == 0x81) return {};
    std::string bytes;
    const auto read_part = [&](std::uint64_t size, BraceDump* fallback = nullptr) {
        if (size > max_data_bytes || bytes.size() > max_data_bytes - size) limit("Users DATA field too large");
        reader.source.read_blob(size, [&](const auto* p, auto n) {
            const std::string_view part(reinterpret_cast<const char*>(p), n);
            bytes += part;
            if (fallback) fallback->hex(part);
        });
    };
    if (const auto* blob = std::get_if<BlobLength>(&value.value)) {
        read_part(blob->bytes);
        auto decoded = decode_data(bytes);
        if (reader.dump) {
            if (valid_user_brace_text(decoded)) reader.dump.append(decoded);
            else reader.dump.hex(bytes);
        }
        return decoded;
    }
    if (!(value.flags & 0x40)) corrupt("expected Users DATA blob");
    // Defer the interior until decoding is known to succeed. Its fallback
    // must not exhaust the real output budget if the decoded text fits.
    BraceDump fallback(static_cast<bool>(reader.dump), reader.dump.remaining());
    BraceDump shell(static_cast<bool>(reader.dump), reader.dump.remaining());
    std::optional<std::size_t> decoded_at;
    bool replaceable = true;
    auto current = take(reader, false);
    std::size_t depth = 1;
    for (;;) {
        if (current.flags & 0x20) {
            if (--depth == 0) break;
        }
        if (current.flags & 0x40 && ++depth > max_depth) limit("Users nesting limit exceeded");
        fallback.token(current);
        if (const auto* blob = std::get_if<BlobLength>(&current.value)) {
            // Subsequent simple byte fragments are part of the same value.
            // Don't collapse fragments whose own tokens change scope.
            if (!decoded_at) {
                shell.token(current);
                decoded_at = shell.text().size();
            } else if (current.flags & 0x60) {
                replaceable = false;
            }
            read_part(blob->bytes, &fallback);
        } else {
            shell.token(current);
        }
        current = take(reader, false);
    }
    auto decoded = decode_data(bytes);
    if (reader.dump) {
        if (replaceable && shell && decoded_at && valid_user_brace_text(decoded)) {
            const auto framing = shell.text();
            reader.dump.append(framing.substr(0, *decoded_at));
            reader.dump.append(decoded);
            reader.dump.append(framing.substr(*decoded_at));
        } else {
            reader.dump.append_dump(fallback);
        }
        // A2 is both a close and the literal `,1`; neither part is lost.
        reader.dump.token(current);
    }
    return decoded;
}

struct Field {
    bool ended = false;   // The row closed before this field.
    bool present = false; // False means an explicit NULL marker.
    Token value{};
};
// A nullable field is a 0x81 (NULL) or 0x82 (value follows) marker. Rare writers
// omit the marker for the last numeric column, so a bare value token is accepted.
Field next_field(UserScan& reader) {
    auto marker = take(reader);
    if (marker.flags & 0x20) return {true, false, std::move(marker)};
    if (tag(marker) == 0x81) return {};
    if (tag(marker) == 0x82) return {false, true, take(reader)};
    return {false, true, std::move(marker)};
}

void discard(UserScan& reader, const Token& token) {
    if (const auto* blob = std::get_if<BlobLength>(&token.value)) {
        Sink sink;
        if (reader.dump) sink = [&](const auto* bytes, auto size) {
            reader.dump.hex({reinterpret_cast<const char*>(bytes), size});
        };
        reader.source.read_blob(blob->bytes, sink);
    }
}
// Skips columns until the row's closing token, which is returned. Tracks nesting
// so a blob column (0xc1 ... 0xa2/0x20) is skipped as one unit.
Token row_close(UserScan& reader) {
    auto current = take(reader);
    std::size_t depth = 1;
    for (;;) {
        if (current.flags & 0x20) {
            if (--depth == 0) return current;
        }
        if ((current.flags & 0x40) && ++depth > max_depth) limit("Users nesting limit exceeded");
        discard(reader, current);
        current = take(reader);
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

std::string csv_number(const std::optional<std::int64_t>& number) {
    return number ? std::to_string(*number) : std::string{};
}
std::string csv_bool(const std::optional<bool>& value) {
    return value ? (*value ? "1" : "0") : std::string{};
}
}

std::vector<UserRow> read_users(Reader& source, FolderBoundary boundary, const std::function<void()>& checkpoint,
                                std::optional<std::string>* brace_dump) {
    if (brace_dump) brace_dump->reset();
    if (boundary != FolderBoundary::users && boundary != FolderBoundary::users_spr) return {};
    BraceDump dump(brace_dump != nullptr);
    dump.append(boundary == FolderBoundary::users_spr ? "\xef\xbb\xbf{\"UsersSpr\"" : "\xef\xbb\xbf{\"Users\"");
    UserScan reader{source, dump};
    source.set_byte_budget(byte_budget);
    struct Reset { Reader& reader; ~Reset() { reader.set_byte_budget({}); } } reset{source};
    expect(take(reader), 0xc1);
    std::vector<UserRow> rows;
    auto row = take(reader);
    if (tag(row) == 0x20) {
        if (brace_dump) dump.finish(*brace_dump);
        return rows;
    }
    if (tag(row) != 0xc2) corrupt("bad first Users row");
    for (;;) {
        if (rows.size() >= max_rows) limit("Users row count exceeded");
        if ((rows.size() & 255) == 0 && checkpoint) checkpoint();
        UserRow user;
        const auto guid = take(reader);
        if (tag(guid) != 0x95) corrupt("expected Users id GUID");
        user.id = guid_text(guid);
        bool ended = false;
        Token closing{};
        const auto next = [&] {
            if (ended) return Field{true, false, {}};
            auto field = next_field(reader);
            ended = field.ended;
            if (field.ended) closing = field.value;
            return field;
        };
        const auto string_field = [&](std::u16string& target) {
            const auto field = next();
            if (field.present) target = string_value(reader, field.value);
        };
        string_field(user.name);
        string_field(user.descr);
        string_field(user.os_name);
        if (const auto field = next(); field.present) user.changed = number_value(field.value);
        if (const auto field = next(); field.present) user.roles_id = number_value(field.value);
        if (const auto field = next(); field.present) user.show = bool_value(field.value);
        if (const auto field = next(); field.present) user.data = data_value(reader, field.value);
        // UsersSpr adds EAUTH, ADMROLE and USSPRH; a Users row closes after DATA.
        if (const auto field = next(); field.present) user.eauth = bool_value(field.value);
        if (const auto field = next(); field.present) user.adm_role = bool_value(field.value);
        if (const auto field = next(); field.present) user.uss_prh = number_value(field.value);
        if (!ended) closing = row_close(reader);
        rows.push_back(std::move(user));
        row = std::move(closing);
        if (tag(row) != 0xe2) break;
    }
    expect(row, 0x20);
    expect(take(reader), 0x20);
    if (brace_dump) dump.finish(*brace_dump);
    return rows;
}

std::string users_csv(const std::vector<UserRow>& rows, bool users_spr) {
    std::string out = "\xEF\xBB\xBF" "Id,Name,Descr,OsName,Changed,RolesId,Show,Data";
    if (users_spr) out += ",EAuth,AdmRole,UssPrh";
    else append_user_data_header(out);
    out += "\r\n";
    for (const auto& row : rows) {
        append_csv_field(out, utf8(row.id));
        out.push_back(',');
        append_csv_field(out, utf8(row.name));
        out.push_back(',');
        append_csv_field(out, utf8(row.descr));
        out.push_back(',');
        append_csv_field(out, utf8(row.os_name));
        out.push_back(',');
        append_csv_field(out, utf8(timestamp_text(row.changed)));
        out.push_back(',');
        out += csv_number(row.roles_id);
        out.push_back(',');
        out += csv_bool(row.show);
        out.push_back(',');
        append_csv_field(out, row.data);
        if (users_spr) {
            out.push_back(',');
            out += csv_bool(row.eauth);
            out.push_back(',');
            out += csv_bool(row.adm_role);
            out.push_back(',');
            out += csv_number(row.uss_prh);
        } else {
            append_user_data_fields(out, row.data);
        }
        out += "\r\n";
    }
    return out;
}
}
