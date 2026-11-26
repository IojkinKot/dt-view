#include "dt/inflate.hpp"
#include <zlib.h>
#include <array>
#include <limits>
#include <new>

namespace dt {
namespace {
constexpr std::size_t chunk = 65536;
struct Invalid {};

bool pump(const InflateRead& read, std::uint64_t offset, std::uint64_t length,
          const Sink& sink, std::uint64_t limit, std::uint64_t& total) {
    if (!length) return false;
    z_stream stream{};
    const auto init = inflateInit2(&stream, -MAX_WBITS);
    if (init == Z_MEM_ERROR) throw std::bad_alloc{};
    if (init != Z_OK) throw Error(Fault::read, "cannot initialize raw Deflate decoder");
    struct Cleanup { z_stream& stream; ~Cleanup() { inflateEnd(&stream); } } cleanup{stream};
    std::array<std::uint8_t, chunk> out;
    bool ended = false, leftover = false;
    const auto emit = [&](std::size_t produced) {
        const auto before = total;
        total += produced;
        if (total > limit || total < before) throw Error(Fault::limit, "inflated payload limit exceeded");
        if (produced && sink) sink(out.data(), produced);
    };
    try {
        read(offset, length, [&](const std::uint8_t* data, std::size_t size) {
            if (!size) return;
            if (ended) { leftover = true; return; }
            if (size > (std::numeric_limits<uInt>::max)()) throw Invalid{};
            stream.next_in = const_cast<Bytef*>(data);
            stream.avail_in = static_cast<uInt>(size);
            while (stream.avail_in) {
                stream.next_out = out.data();
                stream.avail_out = static_cast<uInt>(out.size());
                const auto status = inflate(&stream, Z_NO_FLUSH);
                const auto produced = out.size() - stream.avail_out;
                if (status == Z_MEM_ERROR) throw std::bad_alloc{};
                if (status != Z_OK && status != Z_STREAM_END && status != Z_BUF_ERROR) throw Invalid{};
                if (status == Z_BUF_ERROR && produced == 0) throw Invalid{};
                emit(produced);
                if (status == Z_STREAM_END) {
                    ended = true;
                    if (stream.avail_in) leftover = true;
                    break;
                }
            }
        });
    } catch (const Invalid&) { return false; }
    if (!ended) {
        // The last input byte may have completed the stream while filling the
        // output buffer; drain once with no input to collect Z_STREAM_END.
        stream.next_in = nullptr;
        stream.avail_in = 0;
        for (;;) {
            stream.next_out = out.data();
            stream.avail_out = static_cast<uInt>(out.size());
            const auto status = inflate(&stream, Z_FINISH);
            const auto produced = out.size() - stream.avail_out;
            if (status == Z_MEM_ERROR) throw std::bad_alloc{};
            if (status != Z_OK && status != Z_STREAM_END && status != Z_BUF_ERROR) return false;
            emit(produced);
            if (status == Z_STREAM_END) { ended = true; break; }
            if (produced == 0) break;
        }
    }
    return ended && !leftover;
}
}

bool is_raw_deflate(const InflateRead& read, std::uint64_t offset, std::uint64_t length,
                    std::uint64_t limit) {
    std::uint64_t total = 0;
    return pump(read, offset, length, {}, limit, total);
}
void inflate_raw(const InflateRead& read, std::uint64_t offset, std::uint64_t length,
                 const Sink& sink, std::uint64_t limit) {
    std::uint64_t total = 0;
    if (!pump(read, offset, length, sink, limit, total))
        throw Error(Fault::corrupt, "invalid raw Deflate payload");
}
}
