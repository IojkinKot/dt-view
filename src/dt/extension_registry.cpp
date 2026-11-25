#include "dt/extension_registry.hpp"
#include <algorithm>
#include <map>
#include <string_view>
#include <utility>

namespace dt {
namespace {
constexpr std::uint64_t byte_budget = 512ULL * 1024 * 1024;
constexpr std::size_t token_budget = 25'000'000, max_tables = 65536, max_columns = 8192;
constexpr std::size_t max_depth = 96, max_rows = 4096, max_info = 65536;
unsigned tag(const Token& t) { return t.flags | t.opcode; }
[[noreturn]] void corrupt(const char* why) { throw Error(Fault::corrupt, why); }
[[noreturn]] void limit(const char* why) { throw Error(Fault::limit, why); }
void expect(const Token& t, unsigned wanted) {
    if (tag(t) != wanted) {
        const auto detail = "unexpected ExtensionsInfo framing token: expected " + std::to_string(wanted) +
                            ", found " + std::to_string(tag(t));
        corrupt(detail.c_str());
    }
}
std::int64_t number(const Token& t, unsigned flags) {
    const auto* n = std::get_if<std::int64_t>(&t.value);
    if (!n || t.flags != flags) corrupt("expected ExtensionsInfo integer");
    return *n;
}
std::size_t count(const Token& t, unsigned flags, std::size_t maximum) {
    const auto n = number(t, flags);
    if (n < 0 || static_cast<std::uint64_t>(n) > maximum) limit("ExtensionsInfo collection limit exceeded");
    return static_cast<std::size_t>(n);
}
class Cursor {
public:
    Cursor(Reader& reader, const std::function<void()>& checkpoint) : reader_(reader), checkpoint_(checkpoint) {}
    Token take(bool materialize_text = true) {
        if (++tokens_ > token_budget) limit("ExtensionsInfo token budget exceeded");
        if ((tokens_ & 4095) == 1 && checkpoint_) checkpoint_();
        auto t = reader_.next(materialize_text);
        if (!t) corrupt("truncated DataBase structure");
        return std::move(*t);
    }
    void discard(const Token& t) {
        if (const auto* blob = std::get_if<BlobLength>(&t.value)) reader_.read_blob(blob->bytes, {});
    }
    std::string blob(const Token& t, unsigned flags, std::size_t maximum) {
        const auto* value = std::get_if<BlobLength>(&t.value);
        if (!value || t.flags != flags) corrupt("expected ExtensionsInfo byte field");
        if (value->bytes > maximum) limit("ExtensionsInfo byte field too large");
        std::string result;
        result.reserve(static_cast<std::size_t>(value->bytes));
        reader_.read_blob(value->bytes, [&](const auto* p, auto n) { result.append(reinterpret_cast<const char*>(p), n); });
        return result;
    }
    std::string label(const Token& t, unsigned exact_tag) {
        expect(t, exact_tag);
        return blob(t, exact_tag & 0xe0, 255);
    }
    // The opener has already been consumed. Return the token that ends the outer scope,
    // without consuming its value: a combined close/open token may belong to the next scope.
    Token close_scope() { return close_scope(take(false), 1); }
    Token close_scope(Token current, std::size_t depth) {
        for (;;) {
            if (current.flags & 0x20) {
                if (--depth == 0) return current;
            }
            if ((current.flags & 0x40) && ++depth > max_depth) limit("ExtensionsInfo nesting limit exceeded");
            discard(current);
            current = take(false);
        }
    }
private:
    Reader& reader_;
    const std::function<void()>& checkpoint_;
    std::size_t tokens_ = 0;
};

template<class Body>
Token named_collection(Cursor& in, std::size_t n, Body&& body) {
    auto token = in.take();
    for (std::size_t i = 0; i < n; ++i) {
        const auto name = in.label(token, i == 0 ? 0xda : 0xfa);
        token = body(name, i);
    }
    if (n != 0) {
        expect(token, 0x20);  // Close the last member, then leave the collection itself.
        token = in.take();
    }
    if (!(token.flags & 0x20)) corrupt("unclosed DataBase named collection");
    return token;
}
constexpr std::pair<std::string_view, int> registry_columns[] = {
    {"ID",'R'}, {"ExtensionOrder",'N'}, {"ExtName",'S'}, {"UpdateTime",'T'},
    {"ExtensionUsePurpose",'N'}, {"ExtensionScope",'N'}, {"ExtensionZippedInfo",'B'},
    {"MasterNode",'S'}, {"UsedInDistributedInfoBase",'L'}, {"Version",'V'},
    {"DataSeparationUse",'L'}, {"Fld",'N'}
};
bool column_name(std::string_view name, std::size_t ordinal) {
    const auto wanted = registry_columns[ordinal].first;
    if (ordinal < 10) return name == wanted;
    return name.size() > wanted.size() && name.substr(0, wanted.size()) == wanted &&
        std::all_of(name.begin() + wanted.size(), name.end(), [](char c) { return c >= '0' && c <= '9'; });
}
Token columns(Cursor& in, bool registry) {
    const auto n = count(in.take(), 0xc0, max_columns);
    if (registry && n != std::size(registry_columns)) corrupt("unrecognized ExtensionsInfo columns");
    return named_collection(in, n, [&](std::string_view name, std::size_t ordinal) {
        if (!registry) return in.close_scope();
        if (!column_name(name, ordinal)) corrupt("unexpected ExtensionsInfo column");
        (void)number(in.take(), 0x80);  // Flags leading the typed column descriptor.
        expect(in.take(), 0xc2);
        if (number(in.take(), 0xc0) != registry_columns[ordinal].second) corrupt("unexpected ExtensionsInfo column type");
        return in.close_scope(in.take(), 3);
    });
}
struct Schema { std::size_t partitions = 0; std::optional<std::size_t> registry; };
Schema read_schema(Cursor& in) {
    expect(in.take(), 0xc0);
    expect(in.take(), 0x41);
    const auto parents = count(in.take(), 0xc0, max_tables);
    Schema schema;
    const auto schema_end = named_collection(in, parents, [&](const std::string& name, std::size_t) {
        const auto registry = name == "ExtensionsInfo";
        if (registry) {
            if (schema.registry) corrupt("duplicate ExtensionsInfo table");
            schema.registry = schema.partitions;
        }
        (void)number(in.take(), 0x80);  // Class, physical table ID, flags.
        (void)number(in.take(), 0x80);
        (void)number(in.take(), 0x80);
        const auto children = count(columns(in, registry), 0xe0, max_tables);
        if (children + 1 > max_tables - schema.partitions) limit("DataBase partition limit exceeded");
        schema.partitions += children + 1;
        auto after_children = named_collection(in, children, [&](std::string_view, std::size_t) {
            if (number(in.take(), 0x80) != 73 || number(in.take(), 0x80) != 0 || in.label(in.take(), 0x9a) != name)
                corrupt("unexpected DataBase child descriptor");
            auto grandchildren = columns(in, false);
            expect(grandchildren, 0xe1);  // This child schema has no children of its own.
            return in.close_scope(std::move(grandchildren), 2);
        });
        // Index and key descriptors do not create physical data partitions.
        return in.close_scope(std::move(after_children), 2);
    });
    expect(schema_end, 0x20);
    return schema;
}

class InfoCursor {
public:
    explicit InfoCursor(std::string_view bytes) : bytes_(bytes) {}
    unsigned get() {
        const auto c = peek();
        bytes_.remove_prefix(1);
        return c;
    }
    unsigned peek() const {
        if (bytes_.empty()) corrupt("truncated ExtensionZippedInfo");
        return static_cast<std::uint8_t>(bytes_.front());
    }
    void expect(unsigned tag) { if (get() != tag) corrupt("invalid ExtensionZippedInfo framing"); }
    std::string_view blob() { return take(length(0x9a)); }
    void text() {
        const auto units = length(0x97);
        if (units > bytes_.size() / 2) corrupt("invalid ExtensionZippedInfo UTF-16 length");
        (void)take(units * 2);
    }
    void scalar() {
        const auto op = get();
        if (op >= 0x81 && op <= 0x8a) return;
        if (op < 0x8b || op > 0x91) corrupt("invalid ExtensionZippedInfo integer");
        (void)take(std::uint64_t{1} << ((op - 0x8b) / 2));
    }
    bool empty() const { return bytes_.empty(); }
private:
    std::string_view take(std::uint64_t length) {
        if (length > bytes_.size()) corrupt("invalid ExtensionZippedInfo length");
        const auto n = static_cast<std::size_t>(length);
        const auto value = bytes_.substr(0, n);
        bytes_.remove_prefix(n);
        return value;
    }
    std::uint64_t length(unsigned first) {
        const auto tag = get();
        if (tag < first || tag > first + 2) corrupt("unexpected ExtensionZippedInfo field type");
        constexpr unsigned widths[] = {1, 2, 8};
        const auto raw = take(widths[tag - first]);
        std::uint64_t n = 0;
        for (auto it = raw.rbegin(); it != raw.rend(); ++it) n = (n << 8) | static_cast<std::uint8_t>(*it);
        return n;
    }
    std::string_view bytes_;
};
Sha1Digest manifest_key(std::string_view bytes) {
    InfoCursor in(bytes);
    in.expect(0x43); in.expect(0xc2);
    const auto raw = in.blob();
    Sha1Digest key{};
    if (raw.size() != key.size()) corrupt("invalid ExtensionsInfo manifest digest length");
    std::copy(raw.begin(), raw.end(), key.begin());
    const auto kind = in.get();
    if ((kind != 0xa1 && kind != 0xa2) || in.blob().size() != 8) corrupt("unsupported ExtensionZippedInfo header");
    in.expect(0x82); in.expect(0x81);
    in.text(); // Presentation, not the technical name.
    if (in.peek() == 0x81) in.expect(0x81);
    else (void)in.blob();
    in.scalar(); in.scalar(); in.expect(0x20);
    if (!in.empty()) corrupt("trailing ExtensionZippedInfo data");
    return key;
}
std::u16string guid_text(const Token& token) {
    expect(token, 0x95);
    const auto& value = std::get<std::array<std::uint8_t, 16>>(token.value);
    constexpr unsigned order[] = {3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15};
    constexpr char16_t digits[] = u"0123456789abcdef";
    std::u16string text;
    text.reserve(36);
    for (std::size_t i = 0; i < 16; ++i) {
        if (i == 4 || i == 6 || i == 8 || i == 10) text.push_back(u'-');
        const auto c = value[order[i]];
        text.push_back(digits[c >> 4]); text.push_back(digits[c & 15]);
    }
    return text;
}
std::u16string technical_name(Token token) {
    auto* text = std::get_if<std::u16string>(&token.value);
    if (!text || token.flags != 0x80) corrupt("invalid ExtensionsInfo technical name");
    for (std::size_t i = 0; i < text->size(); ++i) {
        const auto c = (*text)[i];
        if (c >= 0xd800 && c <= 0xdbff) {
            if (++i == text->size() || (*text)[i] < 0xdc00 || (*text)[i] > 0xdfff) corrupt("invalid UTF-16 extension name");
        } else if (c >= 0xdc00 && c <= 0xdfff) corrupt("invalid UTF-16 extension name");
    }
    // No Windows name can use a stem this long, even before appending .cfe.
    if (text->size() > 255) return {};
    return std::move(*text);
}
void row_number(Cursor& in) {
    expect(in.take(), 0x82);
    (void)number(in.take(), 0x80);
}
ExtensionRow registry_row(Cursor& in) {
    auto id = guid_text(in.take());
    row_number(in);  // Extension order.
    expect(in.take(), 0x82);
    auto name = technical_name(in.take());
    row_number(in); row_number(in); row_number(in);  // UpdateTime, purpose, scope.
    expect(in.take(), 0x82); expect(in.take(), 0xc1);
    const auto key = manifest_key(in.blob(in.take(), 0x80, max_info));
    expect(in.take(), 0xa2);
    const auto master = in.take();
    if (!std::holds_alternative<BlobLength>(master.value) || master.flags != 0x80) corrupt("invalid ExtensionsInfo MasterNode");
    in.discard(master);
    // The DT row has three scalar fields here despite the four trailing schema columns.
    for (unsigned i = 0; i < 3; ++i) row_number(in);
    return {std::move(id), std::move(name), key};
}

std::vector<ExtensionRow> registry_partition(Cursor& in, const Schema& schema) {
    if (!schema.registry) return {};
    auto marker = in.take();
    std::map<std::u16string, std::optional<ExtensionRow>> entries;
    std::size_t rows = 0;
    // Body partitions have no IDs. Validate the full partition count and closing
    // tokens before publishing any rows, so a missing partition cannot shift NGS into this slot.
    for (std::size_t part = 0; part < schema.partitions; ++part) {
        expect(marker, 0xe1);
        marker = in.take();
        if (tag(marker) != 0xc2) continue;  // Empty partition: marker starts the next partition or ends DataBase.
        do {
            if (part == *schema.registry) {
                if (++rows > max_rows) limit("ExtensionsInfo row count exceeded");
                auto row = registry_row(in);
                const auto found = entries.find(row.id);
                if (found == entries.end()) {
                    auto id = row.id;
                    entries.emplace(std::move(id), std::move(row));
                } else if (found->second && (found->second->name != row.name || found->second->manifest != row.manifest)) {
                    found->second.reset();  // Do not conflate ambiguous versions; only this identity is affected.
                }
                marker = in.take();
            } else {
                marker = in.close_scope();
            }
        } while (tag(marker) == 0xe2);
        expect(marker, 0x20);
        marker = in.take();
    }
    expect(marker, 0x20);
    expect(in.take(), 0x20);
    expect(in.take(), 0x20);
    std::vector<ExtensionRow> result;
    result.reserve(entries.size());
    for (auto& item : entries) if (item.second) result.push_back(std::move(*item.second));
    return result;
}
}

std::vector<ExtensionRow> read_extension_registry(Reader& reader, FolderBoundary boundary,
                                                   const std::function<void()>& checkpoint) {
    if (reader.version() != '3' || boundary != FolderBoundary::users_spr) return {};
    reader.set_byte_budget(byte_budget);
    struct Reset { Reader& reader; ~Reset() { reader.set_byte_budget({}); } } reset{reader};
    Cursor in(reader, checkpoint);
    // read_users has already consumed the Users/UsersSpr section, so the reader
    // is positioned at the PasswordPolicies FA header. Read each section name,
    // then skip its body via close_scope, which hands back the next section's
    // header token (whose blob is still pending) for the following iteration.
    auto section = in.take();
    for (const std::string_view name : {"PasswordPolicies", "CompromisedPasswords", "DataBase"}) {
        if (in.label(section, 0xfa) != name) throw Error(Fault::unsupported, "unsupported prelude before DataBase");
        if (name != "DataBase") section = in.close_scope();
    }
    return registry_partition(in, read_schema(in));
}
}
