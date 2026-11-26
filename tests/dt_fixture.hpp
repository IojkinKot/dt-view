#pragma once
#include <windows.h>
#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace fixture {
using Bytes = std::vector<std::uint8_t>;
inline void check(bool ok, const char* what) { if (!ok) throw std::runtime_error(what); }
inline void le(Bytes& out, std::uint64_t value, unsigned width) {
    while (width--) { out.push_back(static_cast<std::uint8_t>(value)); value >>= 8; }
}
inline Bytes dt(const Bytes& input, char version = '3') {
    // Independent fixture: raw Deflate stored blocks (BTYPE=00), no zlib wrapper.
    Bytes out{'1','C','I','B','D','m','p','F',static_cast<std::uint8_t>(version)};
    std::size_t pos = 0;
    do {
        const auto len = (std::min)(input.size() - pos, std::size_t{65535});
        out.push_back(static_cast<std::uint8_t>(pos + len == input.size()));
        le(out, len, 2);
        le(out, 65535 - len, 2);
        for (std::size_t i = 0; i < len; ++i) out.push_back(input[pos + i]);
        pos += len;
    } while (pos < input.size());
    return out;
}
inline Bytes deflate_stored(const Bytes& input) {
    auto packed = dt(input);
    return {packed.begin() + 9, packed.end()};
}
inline Bytes dt_with_invalid_tail(const Bytes& tokens) {
    check(tokens.size() <= 65535, "one stored block followed by an invalid block");
    auto packed = dt(tokens);
    packed[9] = 0;       // The first block is not final.
    packed.push_back(7); // BTYPE=11, reserved by the Deflate format.
    return packed;
}
inline void save(const std::filesystem::path& path, const Bytes& data) {
    std::ofstream file(path, std::ios::binary | std::ios::trunc);
    if (!data.empty()) file.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    check(bool(file), "write synthetic fixture");
}
struct TempDir {
    std::filesystem::path path;
    TempDir() {
        const auto base = std::filesystem::temp_directory_path();
        for (unsigned i = 0; i < 100; ++i) {
            auto candidate = base / (L"dtview-test-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(i));
            if (std::filesystem::create_directory(candidate)) { path = std::move(candidate); return; }
        }
        throw std::runtime_error("cannot create test directory");
    }
    ~TempDir() { std::error_code ec; std::filesystem::remove_all(path, ec); }
    TempDir(const TempDir&) = delete;
    TempDir& operator=(const TempDir&) = delete;
};
}
