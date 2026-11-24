#pragma once
#include "folder_fixture.hpp"
#include <bcrypt.h>
#include <array>

namespace fixture {
using Digest = std::array<std::uint8_t, 20>;
inline Digest sha1(const Bytes& bytes) {
    BCRYPT_ALG_HANDLE algorithm{};
    check(BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA1_ALGORITHM, nullptr, 0) == 0, "open fixture SHA-1");
    Digest hash{};
    const auto status = BCryptHash(algorithm, nullptr, 0, const_cast<PUCHAR>(bytes.data()),
                                  static_cast<ULONG>(bytes.size()), hash.data(), static_cast<ULONG>(hash.size()));
    BCryptCloseAlgorithmProvider(algorithm, 0);
    check(status == 0, "hash fixture bytes");
    return hash;
}
inline std::string hex(const Digest& hash) {
    std::string result;
    for (const auto byte : hash) {
        result += "0123456789abcdef"[byte >> 4];
        result += "0123456789abcdef"[byte & 15];
    }
    return result;
}
inline std::string base64(const Digest& hash) {
    constexpr char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string text;
    for (std::size_t i = 0; i < hash.size(); i += 3) {
        const auto a = hash[i], b = hash[i + 1];
        const unsigned c = i + 2 < hash.size() ? hash[i + 2] : 0;
        text += alphabet[a >> 2];
        text += alphabet[(a & 3) << 4 | (b >> 4)];
        text += alphabet[(b & 15) << 2 | (c >> 6)];
        text += i + 2 < hash.size() ? alphabet[c & 63] : '=';
    }
    return text;
}
inline Bytes compressed(std::string_view text) {
    const auto wrapped = dt(Bytes(text.begin(), text.end()));
    return {wrapped.begin() + 9, wrapped.end()};
}
inline constexpr char cfe_root[] = "95ba5d35-8db1-4663-9cd3-12f4da05d942";
inline std::string manifest_text(const std::vector<std::pair<std::string, Bytes>>& items) {
    std::string text = "\xef\xbb\xbf{0,\r\n{216,0,{80327,0}}},\r\n{2,";
    text += cfe_root;
    text += ",QUJD\r\r\nREVG},\r\n{" + std::to_string(items.size());
    for (const auto& [name, raw] : items) text += ",\"" + name + "\"," + base64(sha1(raw));
    return text + "}";
}
using Records = std::vector<std::pair<std::string, Bytes>>;
inline void cas_folder(Bytes& out, std::string_view group, const Records& rows) {
    folder_start(out, group);
    if (rows.empty()) { out.push_back(0x20); return; }
    bool first = true;
    for (const auto& [name, raw] : rows) {
        if (!first) out.push_back(0x20);
        record_start(out, first, name, static_cast<unsigned>(raw.size()));
        first = false;
        for (std::size_t pos = 0; pos < raw.size();) {
            const auto n = (std::min)(std::size_t{251}, raw.size() - pos);
            byte_value(out, 0x9a, {reinterpret_cast<const char*>(raw.data() + pos), n});
            pos += n;
        }
    }
    folder_end(out);
}
}
