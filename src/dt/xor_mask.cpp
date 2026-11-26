#include "dt/xor_mask.hpp"
#include <algorithm>
#include <array>

namespace dt {
namespace {
constexpr std::size_t max_mask = 255;
constexpr std::size_t buffer_size = 4096;

struct Decoded {
    std::size_t count = 0;
    std::array<std::uint8_t, 4> first{};
    int last = -1;  // Last non-whitespace decoded byte.
};

bool whitespace(std::uint8_t value) noexcept {
    return value == ' ' || value == '\t' || value == '\r' || value == '\n';
}

bool walk(const MaskRead& read, std::uint64_t offset, std::uint64_t length,
          const Sink& sink, Decoded& seen) {
    if (length < 5) return false;
    std::uint8_t length_byte = 0;
    read(offset, 1, [&](const std::uint8_t* data, std::size_t n) {
        if (n) length_byte = data[0];
    });
    const auto mask_length = static_cast<std::uint64_t>(length_byte);
    if (mask_length == 0 || mask_length > length - 4) return false;
    std::array<std::uint8_t, max_mask> mask{};
    std::size_t have = 0;
    read(offset + 1, mask_length, [&](const std::uint8_t* data, std::size_t n) {
        if (n > mask.size() - have) throw Error(Fault::corrupt, "invalid XOR mask");
        std::copy(data, data + n, mask.begin() + have);
        have += n;
    });
    if (have != mask_length) return false;

    const auto data_length = length - 1 - mask_length;
    std::array<std::uint8_t, buffer_size> out;
    std::size_t used = 0;
    std::uint64_t pos = 0;
    read(offset + 1 + mask_length, data_length, [&](const std::uint8_t* data, std::size_t n) {
        for (std::size_t i = 0; i < n; ++i, ++pos) {
            const auto value = static_cast<std::uint8_t>(data[i] ^ mask[static_cast<std::size_t>(pos % mask_length)]);
            if (seen.count < seen.first.size()) seen.first[seen.count] = value;
            ++seen.count;
            if (!whitespace(value)) seen.last = value;
            out[used++] = value;
            if (used == out.size()) {
                if (sink) sink(out.data(), used);
                used = 0;
            }
        }
    });
    if (used && sink) sink(out.data(), used);

    const auto& first = seen.first;
    return seen.count >= first.size() && first[0] == 0xef && first[1] == 0xbb && first[2] == 0xbf &&
           first[3] == '{' && seen.last == '}';
}
}

bool is_xor_masked(const MaskRead& read, std::uint64_t offset, std::uint64_t length) {
    Decoded seen;
    return walk(read, offset, length, {}, seen);
}
void unmask_xor(const MaskRead& read, std::uint64_t offset, std::uint64_t length, const Sink& sink) {
    Decoded seen;
    if (!walk(read, offset, length, sink, seen))
        throw Error(Fault::corrupt, "invalid XOR-masked payload");
}
}
