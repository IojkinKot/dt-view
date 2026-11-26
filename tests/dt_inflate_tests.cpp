#include "dt/inflate.hpp"
#include "dt_fixture.hpp"
#include <algorithm>
#include <iostream>
#include <stdexcept>
#include <string>

using fixture::check;

namespace {
dt::InflateRead range(const fixture::Bytes& data, std::size_t chunk = 2) {
    return [data, chunk](std::uint64_t offset, std::uint64_t length, const dt::Sink& sink) {
        if (offset > data.size() || length > data.size() - offset) throw std::runtime_error("bad range");
        for (std::uint64_t pos = 0; pos < length;) {
            const auto n = static_cast<std::size_t>((std::min)(length - pos, static_cast<std::uint64_t>(chunk)));
            if (sink) sink(data.data() + offset + pos, n);
            pos += n;
        }
    };
}
template<class Fn> void fault(dt::Fault want, Fn fn, const char* what) {
    try { fn(); }
    catch (const dt::Error& err) { check(err.fault == want, what); return; }
    throw std::runtime_error(what);
}
void cases() {
    const fixture::Bytes plain{'a', 'b', 'c'};
    const auto packed = fixture::deflate_stored(plain);
    check(dt::is_raw_deflate(range(packed), 0, packed.size()), "stored blocks are raw Deflate");
    check(!dt::is_raw_deflate(range(plain), 0, plain.size()), "plain bytes are not Deflate");
    check(!dt::is_raw_deflate(range({}), 0, 0), "empty payload is not Deflate");
    const fixture::Bytes bom{0xef, 0xbb, 0xbf, '{', '}'};
    check(!dt::is_raw_deflate(range(bom), 0, bom.size()), "BOM text is not Deflate");
    const fixture::Bytes empty_stream{0x03, 0x00};
    check(dt::is_raw_deflate(range(empty_stream), 0, empty_stream.size()), "canonical empty stream is Deflate");
    auto trailing = packed;
    trailing.push_back(0);
    check(!dt::is_raw_deflate(range(trailing), 0, trailing.size()), "trailing byte is rejected");
    auto truncated = packed;
    truncated.pop_back();
    check(!dt::is_raw_deflate(range(truncated), 0, truncated.size()), "truncated stream is rejected");
    fixture::Bytes wrapped{0x00};
    wrapped.insert(wrapped.end(), packed.begin(), packed.end());
    wrapped.push_back(0x00);
    check(dt::is_raw_deflate(range(wrapped), 1, packed.size()), "reads only the requested range");
    std::string out;
    const auto collect = [&](const std::uint8_t* data, std::size_t n) { out.append(reinterpret_cast<const char*>(data), n); };
    dt::inflate_raw(range(packed), 0, packed.size(), collect);
    check(out == "abc", "stored blocks inflate");
    out.clear();
    dt::inflate_raw(range(empty_stream), 0, empty_stream.size(), collect);
    check(out.empty(), "empty stream inflates to nothing");
    fault(dt::Fault::corrupt, [&] {
        dt::inflate_raw(range(plain), 0, plain.size(), collect);
    }, "inflate_raw rejects plain bytes");
    fault(dt::Fault::limit, [&] {
        (void)dt::is_raw_deflate(range(packed), 0, packed.size(), 2);
    }, "probe enforces limit");
    fault(dt::Fault::limit, [&] {
        dt::inflate_raw(range(packed), 0, packed.size(), collect, 2);
    }, "inflate enforces limit");
}
}
int wmain() {
    try { cases(); return 0; }
    catch (const std::exception& err) { std::cerr << err.what() << '\n'; return 1; }
}
