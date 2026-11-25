#pragma once
#include "dt_fixture.hpp"

namespace fixture {
inline void byte_value(Bytes& out, std::uint8_t tag, std::string_view value) {
    check(value.size() <= 255, "short byte value fixture");
    out.push_back(tag);
    out.push_back(static_cast<std::uint8_t>(value.size()));
    for (char c : value) out.push_back(static_cast<std::uint8_t>(c));
}
inline Bytes prefix(bool custom = false) {
    Bytes out;
    byte_value(out, 0x5a, "CompatibilityMode");
    out.push_back(0x83);
    if (custom) {
        byte_value(out, 0xfa, "CustomFlag");
        byte_value(out, 0x9a, "test-flag");
        out.push_back(0x82);
    }
    return out;
}
inline void folder_start(Bytes& out, std::string_view group) {
    byte_value(out, 0xfa, "Folder");
    byte_value(out, 0x9a, group);
    out.push_back(0xc1);
}
inline void record_start(Bytes& out, bool first, std::string_view name, unsigned declared, bool with_attributes = true,
                         unsigned created = 0, unsigned modified = 0, unsigned flags = 0) {
    out.push_back(first ? 0xc2 : 0xe2);
    byte_value(out, 0x9a, name);
    const auto attribute = [&](unsigned value) {
        if (!value) out.insert(out.end(), {0x82, 0x81});
        else { out.insert(out.end(), {0x82, 0x8f}); le(out, value, 4); }
    };
    attribute(created);
    attribute(modified);
    if (with_attributes) attribute(flags);
    out.insert(out.end(), {0x82, 0x8f});
    le(out, declared, 4);
    out.insert(out.end(), {0x82, 0xc1});
}
inline void record_start_64(Bytes& out, bool first, std::string_view name, unsigned declared,
                            std::uint64_t created, std::uint64_t modified, std::uint64_t flags = 0) {
    out.push_back(first ? 0xc2 : 0xe2);
    byte_value(out, 0x9a, name);
    const auto attribute = [&](std::uint64_t value) {
        if (!value) out.insert(out.end(), {0x82, 0x81});
        else { out.insert(out.end(), {0x82, 0x91}); le(out, value, 8); }
    };
    attribute(created);
    attribute(modified);
    attribute(flags);
    out.insert(out.end(), {0x82, 0x8f});
    le(out, declared, 4);
    out.insert(out.end(), {0x82, 0xc1});
}
inline void folder_end(Bytes& out) { out.insert(out.end(), {0x20, 0x20, 0x20}); }
inline void users(Bytes& out) { byte_value(out, 0xfa, "Users"); out.insert(out.end(), {0xc1, 0x20}); }
inline Bytes cf_version(bool wide) {
    const std::string_view text = wide ? "\xef\xbb\xbf{\r\n{216,0,\r\n{80327,0}\r\n}\r\n}"
                                      : "\xef\xbb\xbf{\r\n{216,0}\r\n}";
    const auto wrapped = dt(Bytes(text.begin(), text.end()));
    return {wrapped.begin() + 9, wrapped.end()};
}
inline Bytes folders(unsigned declared = 10, bool with_boundary = true) {
    auto out = prefix(true);
    folder_start(out, "Config");
    record_start(out, true, u8"А.bin", declared);
    byte_value(out, 0x9a, "Datab");
    byte_value(out, 0x9a, std::string_view("ase\0", 4));
    out.insert(out.end(), {0x8b, 0xff});
    folder_end(out);
    folder_start(out, "ConfigSave");
    out.push_back(0x20);
    folder_start(out, "Files");
    record_start(out, true, "B.bin", 0, false);
    folder_end(out);
    if (with_boundary) users(out);
    return out;
}
inline constexpr char expected_payload[] = "Database\0\xff";
inline constexpr std::size_t expected_payload_size = 10;
}
