#pragma once
#include "dt/reader.hpp"
#include <cstdint>
#include <functional>

namespace dt {
// Reads an archive range, delivering it in bounded chunks.
using InflateRead = std::function<void(std::uint64_t offset, std::uint64_t length, const Sink& sink)>;

// Per-record cap for decompressed data (zip-bomb guard).
inline constexpr std::uint64_t max_inflated = 4ULL * 1024 * 1024 * 1024;

// True only when [offset, offset+length) is one complete raw-Deflate stream
// that ends exactly at the last byte. Empty or malformed ranges are false.
// Throws Error(Fault::limit) when the output would exceed limit.
bool is_raw_deflate(const InflateRead& read, std::uint64_t offset, std::uint64_t length,
                    std::uint64_t limit = max_inflated);

// Inflates [offset, offset+length) into sink. Requires a valid stream; throws
// Error(Fault::corrupt) otherwise and Error(Fault::limit) past limit.
void inflate_raw(const InflateRead& read, std::uint64_t offset, std::uint64_t length,
                 const Sink& sink, std::uint64_t limit = max_inflated);
}
