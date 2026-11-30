#include "dt/folder.hpp"
#include <string_view>
#include <utility>

namespace dt {
namespace {
constexpr std::size_t max_files = 100000, max_groups = 1024, max_flags = 1024;
constexpr std::size_t max_name_units = 8 * 1024 * 1024;
constexpr std::uint64_t max_stored = 64ULL * 1024 * 1024 * 1024;

unsigned tag(const Token& token) noexcept { return token.flags | token.opcode; }
[[noreturn]] void corrupt(const char* why) { throw Error(Fault::corrupt, why); }
Token take(Reader& reader) {
    auto value = reader.next();
    if (!value) corrupt("incomplete Folder structure");
    return std::move(*value);
}
void expect(Reader& reader, unsigned expected) {
    if (tag(take(reader)) != expected) corrupt("unexpected Folder framing token");
}
std::int64_t number(const Token& token) {
    const auto* value = std::get_if<std::int64_t>(&token.value);
    if (token.flags != 0x80 || !value) corrupt("expected Folder integer");
    return *value;
}
std::string short_bytes(Reader& reader, const Token& token, unsigned expected) {
    if (tag(token) != expected) corrupt("expected short byte value in Folder");
    const auto n = std::get<BlobLength>(token.value).bytes;
    std::string bytes;
    reader.read_blob(n, [&bytes](const auto* data, auto size) {
        bytes.append(reinterpret_cast<const char*>(data), size);
    });
    return bytes;
}
Token skip_preamble_scope(Reader& reader) {
    constexpr std::size_t max_depth = 96, max_tokens = 100000;
    std::uint64_t remaining = 16ULL * 1024 * 1024;
    std::size_t depth = 1;  // The section label has already opened the outer scope.
    for (std::size_t i = 0; i < max_tokens; ++i) {
        auto token = take(reader);
        if ((token.flags & 0x20) && --depth == 0) {
            // FA closes this scope and opens the next section; leave its label pending.
            if (tag(token) != 0xfa) corrupt("expected section header after DT preamble scope");
            return token;
        }
        if ((token.flags & 0x40) && ++depth > max_depth)
            throw Error(Fault::limit, "DT preamble nesting limit exceeded");
        const auto* blob = std::get_if<BlobLength>(&token.value);
        const auto* text = std::get_if<std::u16string>(&token.value);
        const auto bytes = blob ? blob->bytes : text ? static_cast<std::uint64_t>(text->size()) * 2 : 0;
        if (bytes > remaining) throw Error(Fault::limit, "DT preamble value-byte limit exceeded");
        remaining -= bytes;
        if (blob) reader.read_blob(bytes, {});
    }
    throw Error(Fault::limit, "DT preamble token limit exceeded");
}
std::u16string utf8(std::string_view bytes) {
    if (bytes.empty()) corrupt("empty Folder identifier");
    std::u16string result;
    for (std::size_t pos = 0; pos < bytes.size();) {
        std::uint32_t value = static_cast<std::uint8_t>(bytes[pos++]);
        if (value >= 0x80) {
            unsigned count;
            std::uint32_t minimum;
            if (value >= 0xc2 && value <= 0xdf) { value &= 0x1f; count = 1; minimum = 0x80; }
            else if (value >= 0xe0 && value <= 0xef) { value &= 0x0f; count = 2; minimum = 0x800; }
            else if (value >= 0xf0 && value <= 0xf4) { value &= 0x07; count = 3; minimum = 0x10000; }
            else throw Error(Fault::unsupported, "Folder name is not UTF-8");
            if (count > bytes.size() - pos) throw Error(Fault::unsupported, "incomplete UTF-8 Folder name");
            while (count--) {
                const auto c = static_cast<std::uint8_t>(bytes[pos++]);
                if ((c & 0xc0) != 0x80) throw Error(Fault::unsupported, "Folder name is not UTF-8");
                value = (value << 6) | (c & 0x3f);
            }
            if (value < minimum || value > 0x10ffff || (value >= 0xd800 && value <= 0xdfff))
                throw Error(Fault::unsupported, "invalid UTF-8 Folder name");
        }
        if (value >= 0x10000) {
            value -= 0x10000;
            result.push_back(static_cast<char16_t>(0xd800 + (value >> 10)));
            value = 0xdc00 + (value & 0x3ff);
        }
        result.push_back(static_cast<char16_t>(value));
    }
    return result;
}
void record_metadata(Reader& reader, Entry& entry) {
    // Three or four scalar fields; the last one is DATASIZE.
    std::array<std::int64_t, 4> fields{};
    std::size_t count = 0;
    for (;;) {
        expect(reader, 0x82);
        const auto field = take(reader);
        if (tag(field) == 0xc1) break;
        if (count == fields.size()) corrupt("too many Folder metadata fields");
        fields[count++] = number(field);
    }
    if (count < 3 || fields[count - 1] < 0) corrupt("invalid Folder record size or metadata");
    entry.size = static_cast<std::uint64_t>(fields[count - 1]);
    entry.created = static_cast<std::uint64_t>(fields[0]);
    entry.modified = static_cast<std::uint64_t>(fields[1]);
    if (count == 4) entry.cf_flags = fields[2];
}
void payload(Reader& reader, std::uint64_t remaining, const Sink& sink) {
    std::size_t empty_chunks = 0;
    for (;;) {
        const auto data = take(reader);
        if (tag(data) == 0x20) break;
        if (data.flags != 0x80) corrupt("invalid Folder payload token");
        if (const auto* blob = std::get_if<BlobLength>(&data.value)) {
            if (blob->bytes > remaining) corrupt("Folder payload exceeds declared size");
            if (!blob->bytes && ++empty_chunks > max_files) throw Error(Fault::limit, "too many empty payload fragments");
            reader.read_blob(blob->bytes, sink);
            remaining -= blob->bytes;
        } else {
            const auto value = number(data);
            if (value < 0 || value > 255 || !remaining) corrupt("invalid numeric byte in Folder payload");
            const auto byte = static_cast<std::uint8_t>(value);
            if (sink) sink(&byte, 1);
            --remaining;
        }
    }
    if (remaining) corrupt("Folder payload shorter than declared size");
}
}

VersionSet supported_versions() noexcept { return {false, true, true}; }

std::vector<Entry> scan_folders(Reader& reader, const Sink& sink,
                                const FolderObserver& observer, FolderBoundary* boundary,
                                std::int64_t* compatibility_mode) {
    if (!supported_versions()[static_cast<unsigned>(reader.version() - '1')])
        throw Error(Fault::unsupported, "DT version does not have a supported Folder layout");
    const auto first = take(reader);
    if (tag(first) != 0x5a || short_bytes(reader, first, 0x5a) != "CompatibilityMode")
        throw Error(Fault::unsupported, "unsupported DT preamble");
    const auto compatibility = number(take(reader));
    auto section = short_bytes(reader, take(reader), 0xfa);
    const bool version3 = reader.version() == '3';
    if (version3 && section == "IBVersion") {
        (void)number(take(reader));
        (void)number(take(reader));
        if (short_bytes(reader, take(reader), 0xfa) != "ConfigVersion")
            throw Error(Fault::unsupported, "expected ConfigVersion after IBVersion");
        section = short_bytes(reader, skip_preamble_scope(reader), 0xfa);
    }
    for (std::size_t count = 0; section == "CustomFlag"; ++count) {
        if (count >= max_flags) throw Error(Fault::limit, "too many DT preamble flags");
        (void)short_bytes(reader, take(reader), 0x9a);
        (void)number(take(reader));
        section = short_bytes(reader, take(reader), 0xfa);
    }
    if (version3 && section == "Generations") section = short_bytes(reader, skip_preamble_scope(reader), 0xfa);
    if (section != "Folder") throw Error(Fault::unsupported, "expected initial Folder section");
    std::vector<Entry> files;
    std::uint64_t offset = 0;
    std::size_t units = 0;
    for (std::size_t group_count = 0; section == "Folder"; ++group_count) {
        if (group_count >= max_groups) throw Error(Fault::limit, "too many Folder groups");
        const auto group = utf8(short_bytes(reader, take(reader), 0x9a));
        expect(reader, 0xc1);
        auto record = tag(take(reader));
        bool captured_version = false;
        if (record != 0x20) {
            if (record != 0xc2) corrupt("bad first Folder record");
            for (;;) {
                if (files.size() >= max_files) throw Error(Fault::limit, "too many dt files");
                auto name = utf8(short_bytes(reader, take(reader), 0x9a));
                units += name.size() + group.size();
                if (units > max_name_units) throw Error(Fault::limit, "Folder name memory limit exceeded");
                Entry entry{group, std::move(name), offset, 0};
                record_metadata(reader, entry);
                if (entry.size > max_stored - offset) throw Error(Fault::limit, "Folder payload limit exceeded");
                const auto probe = observer.begin ? observer.begin(entry, files.size()) : Sink{};
                const auto capture_version = !captured_version && entry.size <= max_cf_version && entry.name == u"version" &&
                    (group == u"Config" || group == u"ConfigSave");
                if (capture_version) {
                    captured_version = true;
                    entry.cf_version.reserve(static_cast<std::size_t>(entry.size));
                }
                if (capture_version || probe) {
                    payload(reader, entry.size, [&](const auto* data, auto count) {
                        if (capture_version) entry.cf_version.insert(entry.cf_version.end(), data, data + count);
                        if (sink) sink(data, count);
                        if (probe) probe(data, count);
                    });
                    if (probe && observer.end) observer.end();
                } else {
                    payload(reader, entry.size, sink);
                }
                offset += entry.size;
                files.push_back(std::move(entry));
                record = tag(take(reader));
                if (record != 0xe2) break;
            }
            if (record != 0x20) corrupt("bad last Folder record");
            expect(reader, 0x20);
        }
        section = short_bytes(reader, take(reader), 0xfa);
    }
    if (section != "Users" && section != "UsersSpr")
        throw Error(Fault::unsupported, "unsupported section after Folder");
    if (boundary) *boundary = section == "Users" ? FolderBoundary::users : FolderBoundary::users_spr;
    if (compatibility_mode) *compatibility_mode = compatibility;
    return files;
}
}
