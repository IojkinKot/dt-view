#include "dt/cfe.hpp"
#include <windows.h>
#include <bcrypt.h>
#include <zlib.h>
#include <algorithm>
#include <map>
#include <new>
#include <string_view>
#include <utility>

namespace dt {
namespace {
constexpr std::size_t max_compressed = 1024 * 1024, max_inflated = 4 * 1024 * 1024;
constexpr std::size_t metadata_limit = 16 * 1024 * 1024;
constexpr std::size_t inflate_budget = 32 * 1024 * 1024;
constexpr std::size_t no_entry = SIZE_MAX;
constexpr std::u16string_view info_name = u"configinfo";

int hex_digit(char16_t c) noexcept {
    if (c >= u'0' && c <= u'9') return c - u'0';
    if (c >= u'a' && c <= u'f') return 10 + c - u'a';
    if (c >= u'A' && c <= u'F') return 10 + c - u'A';
    return -1;
}
std::optional<Sha1Digest> hex_digest(std::u16string_view text) {
    Sha1Digest digest{};
    if (text.size() != 2 * digest.size()) return {};
    for (std::size_t i = 0; i < digest.size(); ++i) {
        const auto a = hex_digit(text[2 * i]), b = hex_digit(text[2 * i + 1]);
        if (a < 0 || b < 0) return {};
        digest[i] = static_cast<std::uint8_t>(a * 16 + b);
    }
    return digest;
}
bool is_uuid(std::u16string_view name) noexcept {
    if (name.size() != 36) return false;
    for (std::size_t i = 0; i < name.size(); ++i) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (name[i] != u'-') return false;
        } else if (hex_digit(name[i]) < 0) return false;
    }
    return true;
}
std::u16string lower(std::u16string_view name) {
    std::u16string result(name);
    for (auto& c : result) if (c >= u'A' && c <= u'Z') c = static_cast<char16_t>(c - u'A' + u'a');
    return result;
}
bool internal_name(std::u16string_view name) {
    if (name.empty() || name.size() > 255 || name == u"." || name == u"..") return false;
    return std::all_of(name.begin(), name.end(), [](char16_t c) {
        return (c >= u'a' && c <= u'z') || (c >= u'A' && c <= u'Z') || (c >= u'0' && c <= u'9') ||
               c == u'.' || c == u'_' || c == u'-';
    });
}
int base64_digit(char c) noexcept {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return 26 + c - 'a';
    if (c >= '0' && c <= '9') return 52 + c - '0';
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}
std::optional<Sha1Digest> base64_digest(std::string_view text) {
    if (text.size() != 28 || text.back() != '=') return {};
    Sha1Digest hash{};
    unsigned accumulator = 0, bits = 0;
    std::size_t pos = 0;
    for (const auto c : text.substr(0, 27)) {
        const auto digit = base64_digit(c);
        if (digit < 0) return {};
        accumulator = (accumulator << 6) | static_cast<unsigned>(digit);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            hash[pos++] = static_cast<std::uint8_t>(accumulator >> bits);
        }
    }
    if ((accumulator & 3U) != 0) return {};
    return hash;
}
bool whitespace(char c) noexcept { return c == ' ' || c == '\r' || c == '\n' || c == '\t'; }
struct Text {
    std::string_view rest;
    void space() { while (!rest.empty() && whitespace(rest.front())) rest.remove_prefix(1); }
    bool take(std::string_view value) {
        space();
        if (rest.substr(0, value.size()) != value) return false;
        rest.remove_prefix(value.size());
        return true;
    }
    std::optional<unsigned> number(unsigned max) {
        space();
        if (rest.empty() || rest.front() < '0' || rest.front() > '9') return {};
        unsigned n = 0;
        while (!rest.empty() && rest.front() >= '0' && rest.front() <= '9') {
            n = n * 10 + static_cast<unsigned>(rest.front() - '0');
            if (n > max) return {};
            rest.remove_prefix(1);
        }
        return n;
    }
};
struct ManifestFile { std::u16string name; Sha1Digest hash; };
struct Manifest {
    std::map<std::u16string, ManifestFile> files;
    std::size_t memory = 0;
};
bool configinfo_prefix(Text& text) {
    (void)text.take("\xef\xbb\xbf");
    return text.take("{") && text.take("0") && text.take(",") && text.take("{") &&
           text.take("216") && text.take(",") && text.take("0") && text.take(",") && text.take("{");
}
std::optional<Manifest> parse_manifest(std::string_view input) {
    Text text{input};
    if (!configinfo_prefix(text)) return {};
    const auto compatibility = text.number(99999);
    if (!compatibility || *compatibility < 80000 || !text.take(",") || !text.take("0") || !text.take("}") ||
        !text.take("}") || !text.take("}") || !text.take(",") || !text.take("{") || !text.take("2") || !text.take(",")) return {};
    text.space();
    if (text.rest.size() < 36) return {};
    auto root = std::u16string(text.rest.begin(), text.rest.begin() + 36);
    if (!is_uuid(root)) return {};
    text.rest.remove_prefix(36);
    if (!text.take(",")) return {};
    // This field is not a payload digest and is not needed for export.
    const auto brace = text.rest.find('}');
    if (brace == text.rest.npos || !std::all_of(text.rest.begin(), text.rest.begin() + brace,
        [](char c) { return whitespace(c) || c == '=' || base64_digit(c) >= 0; })) return {};
    text.rest.remove_prefix(brace + 1);
    if (!text.take(",") || !text.take("{")) return {};
    const auto count = text.number(100000);
    if (!count || *count == 0) return {};
    Manifest result;
    for (unsigned i = 0; i < *count; ++i) {
        if (!text.take(",") || !text.take("\"")) return {};
        const auto quote = text.rest.find('"');
        if (quote == text.rest.npos || quote > 255) return {};
        std::u16string name(text.rest.begin(), text.rest.begin() + quote);
        text.rest.remove_prefix(quote + 1);
        if (!internal_name(name) || !text.take(",")) return {};
        text.space();
        const auto hash = base64_digest(text.rest.substr(0, 28));
        if (!hash) return {};
        text.rest.remove_prefix(28);
        auto key = lower(name);
        if (key == info_name) return {};
        result.memory += 128 + 4 * name.size();  // Includes map-node overhead and both name copies.
        if (result.memory > metadata_limit || !result.files.emplace(std::move(key), ManifestFile{std::move(name), *hash}).second)
            return {};
    }
    if (!text.take("}")) return {};
    text.space();
    if (!text.rest.empty() || result.files.find(lower(root)) == result.files.end()) return {};
    return result;
}
std::optional<Manifest> decode_manifest(const std::vector<std::uint8_t>& compressed, std::size_t& remaining) {
    if (compressed.empty()) return {};
    z_stream stream{};
    const auto init = inflateInit2(&stream, -MAX_WBITS);
    if (init == Z_MEM_ERROR) throw std::bad_alloc{};
    if (init != Z_OK) return {};
    struct Cleanup { z_stream& stream; ~Cleanup() { inflateEnd(&stream); } } cleanup{stream};
    stream.next_in = const_cast<std::uint8_t*>(compressed.data());
    stream.avail_in = static_cast<uInt>(compressed.size());
    std::array<char, 4096> chunk{};
    std::string text;
    for (;;) {
        stream.next_out = reinterpret_cast<Bytef*>(chunk.data());
        stream.avail_out = static_cast<uInt>(chunk.size());
        const auto status = inflate(&stream, Z_NO_FLUSH);
        if (status == Z_MEM_ERROR) throw std::bad_alloc{};
        const auto n = chunk.size() - stream.avail_out;
        if (n > remaining) throw Error(Fault::limit, "CFE candidate inflation budget exceeded");
        remaining -= n;
        if (status != Z_OK && status != Z_STREAM_END) return {};
        if (text.empty()) {
            Text prefix{std::string_view(chunk.data(), n)};
            if (!configinfo_prefix(prefix)) return {};
        }
        if (n > max_inflated - text.size()) return {};
        text.append(chunk.data(), n);
        if (status == Z_STREAM_END) return stream.avail_in == 0 ? parse_manifest(text) : std::nullopt;
    }
}
struct Record {
    std::size_t index = no_entry;
    Sha1Digest digest{};
    std::optional<Manifest> info;
};
using SavedKey = std::pair<std::u16string, std::u16string>;
bool hash_ok(NTSTATUS status) {
    // STATUS_NO_MEMORY and STATUS_INSUFFICIENT_RESOURCES must not be hidden as absent extensions.
    const auto code = static_cast<unsigned long>(status);
    if (code == 0xc0000017UL || code == 0xc000009aUL) throw std::bad_alloc{};
    return status >= 0;
}
}

struct CasCollector::Impl {
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    std::map<Sha1Digest, Record> base;
    std::map<SavedKey, Record> saved;
    Record* active = nullptr;
    std::optional<Sha1Digest> expected;
    std::vector<std::uint8_t> bytes;
    std::size_t memory = 0, remaining_inflate = inflate_budget;
    bool capture = false, disabled = false;
    ~Impl() {
        if (hash) BCryptDestroyHash(hash);
        if (algorithm) BCryptCloseAlgorithmProvider(algorithm, 0);
    }
    void disable() {
        disabled = true;
        base.clear(); saved.clear(); active = nullptr;
    }
    void append(const std::uint8_t* data, std::size_t n) {
        if (disabled) return;
        if (!hash_ok(BCryptHashData(hash, const_cast<PUCHAR>(data), static_cast<ULONG>(n), 0))) { disable(); return; }
        if (capture) bytes.insert(bytes.end(), data, data + n);
    }
};
CasCollector::CasCollector() : impl_(std::make_unique<Impl>()) {}
CasCollector::~CasCollector() = default;
Sink CasCollector::begin(const Entry& entry, std::size_t index) {
    auto& p = *impl_;
    if (p.disabled || (entry.group != u"ConfigCAS" && entry.group != u"ConfigCASSave")) return {};
    Record* record = nullptr;
    bool inserted = false, inspect = false;
    std::size_t expense = 192;
    p.expected.reset();
    if (entry.group == u"ConfigCAS") {
        p.expected = hex_digest(entry.name);
        if (!p.expected) return {};
        auto result = p.base.try_emplace(*p.expected);
        record = &result.first->second; inserted = result.second;
        inspect = true;
    } else {
        const std::u16string_view name(entry.name);
        if (name.size() <= 38 || name.substr(36, 2) != u"__" || !is_uuid(name.substr(0, 36)) || !internal_name(name.substr(38)))
            return {};
        auto inner = lower(name.substr(38));
        inspect = inner == info_name;
        expense += 2 * name.size();
        auto result = p.saved.try_emplace(SavedKey{lower(name.substr(0, 36)), std::move(inner)});
        record = &result.first->second; inserted = result.second;
    }
    if (!inserted) { record->index = no_entry; record->info.reset(); return {}; }
    if (expense > metadata_limit - p.memory) { p.disable(); return {}; }
    p.memory += expense;
    if ((!p.algorithm && !hash_ok(BCryptOpenAlgorithmProvider(&p.algorithm, BCRYPT_SHA1_ALGORITHM, nullptr, 0))) ||
        !hash_ok(BCryptCreateHash(p.algorithm, &p.hash, nullptr, 0, nullptr, 0, 0))) { p.disable(); return {}; }
    record->index = index;
    p.active = record;
    p.capture = inspect && entry.size <= max_compressed;
    p.bytes.clear();
    if (p.capture) p.bytes.reserve(static_cast<std::size_t>(entry.size));
    return [&p](const auto* data, auto n) { p.append(data, n); };
}
void CasCollector::end() {
    auto& p = *impl_;
    if (p.disabled || !p.active) return;
    auto& record = *p.active;
    const auto status = BCryptFinishHash(p.hash, record.digest.data(), static_cast<ULONG>(record.digest.size()), 0);
    BCryptDestroyHash(p.hash);
    p.hash = nullptr;
    p.active = nullptr;
    if (!hash_ok(status)) { p.disable(); return; }
    if (p.expected && *p.expected != record.digest) { record.index = no_entry; return; }
    if (!p.capture) return;
    try {
        if (auto metadata = decode_manifest(p.bytes, p.remaining_inflate)) {
            if (metadata->memory > metadata_limit - p.memory) { p.disable(); return; }
            p.memory += metadata->memory;
            record.info = std::move(metadata);
        }
    } catch (const Error& error) {
        if (error.fault != Fault::limit) throw;
        p.disable();
    }
}

std::optional<CfSelection> select_cfe(const std::vector<Entry>& entries, const CasCollector& cas,
                                      const ExtensionRow& extension, bool saved, std::size_t* remaining_work) {
    const auto& p = *cas.impl_;
    if (p.disabled || !is_uuid(extension.id)) return {};
    const auto id = lower(extension.id);
    const auto base_record = [&](const Sha1Digest& key) -> const Record* {
        const auto at = p.base.find(key);
        return at == p.base.end() ? nullptr : &at->second;
    };
    const auto saved_record = [&](const std::u16string& key) -> const Record* {
        const auto at = p.saved.find({id, key});
        return at == p.saved.end() ? nullptr : &at->second;
    };
    const auto usable = [&](const Record* record) {
        return record && record->index < entries.size() && entries[record->index].size != 0;
    };
    const auto* manifest = saved ? saved_record(std::u16string(info_name)) : base_record(extension.manifest);
    if (!usable(manifest) || !manifest->info) return {};
    const auto count = manifest->info->files.size() + 1;
    if (remaining_work) {
        if (count > *remaining_work) throw Error(Fault::limit, "CFE planning work budget exceeded");
        *remaining_work -= count;
    }
    struct Item { std::u16string_view key, name; std::size_t source; bool first; };
    std::vector<Item> items;
    items.reserve(count);
    for (const auto& [key, file] : manifest->info->files) {
        const auto* override = saved ? saved_record(key) : nullptr;
        const auto* record = override ? override : base_record(file.hash);
        if (!usable(record) || record->digest != file.hash) return {};
        items.push_back({key, file.name, record->index, !saved || override != nullptr});
    }
    items.push_back({info_name, info_name, manifest->index, saved});
    std::sort(items.begin(), items.end(), [](const auto& a, const auto& b) { return a.key < b.key; });
    CfSelection result{CfFormat::extension, {}};
    result.indices.reserve(items.size()); result.names.reserve(items.size());
    for (const auto& item : items) {
        if (item.first) result.saved_first.push_back({result.indices.size(), std::nullopt});
        result.indices.push_back(item.source);
        result.names.emplace_back(item.name);
    }
    return result;
}
}
