#pragma once
#include "cfe_fixture.hpp"
#include <tuple>

namespace fixture {
using Guid = std::array<std::uint8_t, 16>;
inline constexpr Guid ext_guid1{0x6b,0x0c,0x4d,0x5d,0x06,0xe8,0xf1,0x11,0xa2,0xe0,0x4c,0xcc,0x6a,0xfd,0xec,0x91};
inline constexpr Guid ext_guid2{0x82,0x30,0x29,0x44,0x1a,0xd4,0x24,0x4a,0xbc,0x60,0xd1,0xd7,0x60,0x9c,0x6c,0x37};
struct RegistryEntry { Guid guid; std::u16string name; Digest manifest; };
inline void text16(Bytes& out, std::u16string_view text) {
    check(text.size() <= 65535, "registry text fixture length");
    const auto width = text.size() <= 255 ? 1U : 2U;
    out.push_back(static_cast<std::uint8_t>(0x96 + width));
    le(out, text.size(), width);
    for (const auto c : text) le(out, c, 2);
}
inline void user_row(Bytes& out, bool first, const Guid& guid, std::u16string_view name, std::u16string_view descr,
                     std::string_view data = "user-blob") {
    out.push_back(first ? 0xc2 : 0xe2);
    out.push_back(0x95);
    out.insert(out.end(), guid.begin(), guid.end());
    out.push_back(0x82);
    if (name.empty()) out.push_back(0x81); else text16(out, name);
    out.push_back(0x82);
    if (descr.empty()) out.push_back(0x81); else text16(out, descr);
    out.push_back(0x81);                                  // column 4 (OSNAME): NULL
    out.insert(out.end(), {0x82, 0x91}); le(out, 639022433310000, 8);  // column 5 (CHANGED)
    out.insert(out.end(), {0x82, 0x84});                  // column 6 (ROLESID): 3
    out.insert(out.end(), {0x82, 0x82});                  // column 7 (SHOW): true
    out.insert(out.end(), {0x82, 0xc1});                  // column 8 (DATA): blob open
    byte_value(out, 0x9a, data);               // column 8: blob bytes
    out.push_back(0x20);                       // column 8: blob close
}
inline void users_section(Bytes& out, std::string_view name,
                          const std::vector<std::tuple<Guid, std::u16string, std::u16string>>& rows) {
    byte_value(out, 0xfa, name);
    out.push_back(0xc1);
    for (std::size_t i = 0; i < rows.size(); ++i)
        user_row(out, i == 0, std::get<0>(rows[i]), std::get<1>(rows[i]), std::get<2>(rows[i]));
    if (!rows.empty()) out.push_back(0x20);
    out.push_back(0x20);
}
inline void registry_row(Bytes& out, bool first, const RegistryEntry& row) {
    out.insert(out.end(), {static_cast<std::uint8_t>(first ? 0xc2 : 0xe2), 0x95});
    out.insert(out.end(), row.guid.begin(), row.guid.end());
    out.insert(out.end(), {0x82,0x82,0x82});
    text16(out, row.name);
    out.insert(out.end(), {0x82,0x91}); le(out, 123, 8);
    out.insert(out.end(), {0x82,0x82,0x82,0x82,0x82,0xc1});
    Bytes zipped{0x43,0xc2,0x9a,20};
    zipped.insert(zipped.end(), row.manifest.begin(), row.manifest.end());
    zipped.insert(zipped.end(), {0xa1,0x9a,8,0,0,0,1,0,0,0,0,0x82,0x81});
    text16(zipped, u"Представление");
    zipped.insert(zipped.end(), {0x81,0x82,0x82,0x20});
    byte_value(out, 0x9a, {reinterpret_cast<const char*>(zipped.data()), zipped.size()});
    out.push_back(0xa2);
    byte_value(out, 0x9a, "0:00000000000000000000000000000000");
    out.insert(out.end(), {0x82,0x81,0x82,0x81,0x82,0x81});
}
inline void registry_columns(Bytes& out, bool registry) {
    constexpr std::pair<std::string_view, std::uint8_t> columns[] = {
        {"ID",'R'}, {"ExtensionOrder",'N'}, {"ExtName",'S'}, {"UpdateTime",'T'},
        {"ExtensionUsePurpose",'N'}, {"ExtensionScope",'N'}, {"ExtensionZippedInfo",'B'},
        {"MasterNode",'S'}, {"UsedInDistributedInfoBase",'L'}, {"Version",'V'},
        {"DataSeparationUse1056",'L'}, {"Fld1000",'N'}
    };
    const auto add = [&](bool first, std::string_view field, std::uint8_t type) {
        byte_value(out, first ? 0xda : 0xfa, field);
        out.insert(out.end(), {0x81,0xc2,0xcb,type,0x81,0x81,0x81,0x81,0x20,0xa1,0x81});
    };
    if (registry) {
        out.insert(out.end(), {0xcb,12});
        for (std::size_t i = 0; i < 12; ++i) add(!i, columns[i].first, columns[i].second);
    } else {
        out.push_back(0xc2);
        add(true, "ID", 'B');
    }
    out.push_back(0x20);
}
inline void registry_tail(Bytes& out, const std::vector<RegistryEntry>& rows, bool has_registry = true,
                          bool long_unrelated_text = false, bool omit_registry_partition = false) {
    byte_value(out, 0xfa, "UsersSpr");
    out.insert(out.end(), {0xc1, 0x20});  // Empty UsersSpr, consumed by read_users.
    byte_value(out, 0xfa, "PasswordPolicies"); out.insert(out.end(), {0xc1,0x20});
    byte_value(out, 0xfa, "CompromisedPasswords"); out.insert(out.end(), {0xc1,0x20});
    byte_value(out, 0xfa, "DataBase"); out.insert(out.end(), {0xc0,0x41,static_cast<std::uint8_t>(has_registry ? 0xc5 : 0xc4)});
    byte_value(out, 0xda, "Parent"); out.insert(out.end(), {0x8b,78,0x88,0x81});
    registry_columns(out, false);
    out.push_back(0xe2);
    byte_value(out, 0xda, "Child"); out.insert(out.end(), {0x8b,73,0x81});
    byte_value(out, 0x9a, "Parent"); registry_columns(out, false);
    out.insert(out.end(), {0xe1,0xe1,0xa1,0x81,0x81,0x20,0xe1,0xa1,0x81,0x81});
    const auto table = [&](std::string_view name, std::uint8_t number) {
        byte_value(out, 0xfa, name);
        out.insert(out.end(), {0x8b,78,number,0x81}); registry_columns(out, true);
        out.insert(out.end(), {0xe1,0xe1,0xa1,0x81,0x81});
    };
    if (has_registry) table("ExtensionsInfo", 0x89);
    table("ExtensionsInfoNGS", 0x8a);
    table("AfterNGS", 0x87);
    out.insert(out.end(), {0x20,0x20,0xe1,0xc2});
    byte_value(out, 0x9a, std::string_view("\xfa\x0e" "ExtensionsInfo\xe1\xc2\x95", 19));
    if (long_unrelated_text) {
        out.push_back(0x99); le(out, 65537, 8);
        out.insert(out.end(), 2 * 65537, 0x41);
    }
    out.insert(out.end(), {0x20,0xe1});  // Child partition precedes ExtensionsInfo.
    registry_row(out, true, {ext_guid2, u"Decoy in child", {}});
    out.push_back(0x20);
    const auto partition = [&](const std::vector<RegistryEntry>& entries) {
        out.push_back(0xe1);
        for (std::size_t i = 0; i < entries.size(); ++i) registry_row(out, !i, entries[i]);
        if (!entries.empty()) out.push_back(0x20);
    };
    if (has_registry && !omit_registry_partition) partition(rows);
    partition({{ext_guid1, u"NGS decoy", {}}});
    partition({});
    out.insert(out.end(), {0x20,0x20,0x20});
}
}
