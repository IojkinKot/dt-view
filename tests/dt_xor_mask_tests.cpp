#include "dt/xor_mask.hpp"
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
fixture::Bytes masked(const fixture::Bytes& text, const fixture::Bytes& mask) {
    fixture::Bytes out;
    out.push_back(static_cast<std::uint8_t>(mask.size()));
    out.insert(out.end(), mask.begin(), mask.end());
    for (std::size_t i = 0; i < text.size(); ++i) out.push_back(static_cast<std::uint8_t>(text[i] ^ mask[i % mask.size()]));
    return out;
}
template<class Fn> void fault(dt::Fault want, Fn fn, const char* what) {
    try { fn(); }
    catch (const dt::Error& err) { check(err.fault == want, what); return; }
    throw std::runtime_error(what);
}
void cases() {
    const fixture::Bytes mask{0x10, 0x20, 0x30};
    const fixture::Bytes text{0xef, 0xbb, 0xbf, '{', '1', ',', '0', '}'};
    const auto encoded = masked(text, mask);
    check(dt::is_xor_masked(range(encoded), 0, encoded.size()), "masked BOM value is recognized");
    check(!dt::is_xor_masked(range(text), 0, text.size()), "plain text is not masked");
    check(!dt::is_xor_masked(range({}), 0, 0), "empty payload is not masked");
    auto no_tail = masked(fixture::Bytes{0xef, 0xbb, 0xbf, '{', '1', ',', '0'}, mask);
    check(!dt::is_xor_masked(range(no_tail), 0, no_tail.size()), "value without closing brace is rejected");
    auto no_bom = masked(fixture::Bytes{'{', '1', ',', '0', '}'}, mask);
    check(!dt::is_xor_masked(range(no_bom), 0, no_bom.size()), "value without BOM is rejected");
    fixture::Bytes zero_mask{0};
    zero_mask.insert(zero_mask.end(), text.begin(), text.end());
    check(!dt::is_xor_masked(range(zero_mask), 0, zero_mask.size()), "zero mask length is rejected");
    std::string out;
    const auto collect = [&](const std::uint8_t* data, std::size_t n) {
        out.append(reinterpret_cast<const char*>(data), n);
    };
    dt::unmask_xor(range(encoded), 0, encoded.size(), collect);
    check(out == std::string(reinterpret_cast<const char*>(text.data()), text.size()), "masked value decodes");
    out.clear();
    fixture::Bytes wrapped{0x00};
    wrapped.insert(wrapped.end(), encoded.begin(), encoded.end());
    wrapped.push_back(0x00);
    dt::unmask_xor(range(wrapped), 1, encoded.size(), collect);
    check(out == std::string(reinterpret_cast<const char*>(text.data()), text.size()), "decodes only the requested range");
    out.clear();
    fault(dt::Fault::corrupt, [&] {
        dt::unmask_xor(range(text), 0, text.size(), collect);
    }, "unmask rejects plain text");
}
}
int wmain() {
    try { cases(); return 0; }
    catch (const std::exception& err) { std::cerr << err.what() << '\n'; return 1; }
}
