#include "dt/reader.hpp"
#include "dt_fixture.hpp"
#include <iostream>

using fixture::Bytes;
using fixture::check;
namespace {
template<class Fn> void fault(dt::Fault want, Fn fn, const char* what) {
    try { fn(); }
    catch (const dt::Error& err) { check(err.fault == want, what); return; }
    throw std::runtime_error(what);
}
void reader_cases(const std::filesystem::path& p) {
    fixture::save(p, {'P','K',3,4});
    check(!dt::probe(p), "reject_non_dt_header");
    fault(dt::Fault::unknown_format, [&]{ dt::Reader reader(p); }, "wrong magic error");
    fixture::save(p, {'1','C','I','B','D','m','p','F'});
    check(!dt::probe(p), "truncated header not recognized");
    fixture::save(p, fixture::dt({0xd8, 3, 0, 'A',0,'B',0,'C',0, 0x8e, 0x34, 0x12, 0x20}, '2'));
    check(dt::probe(p) == '2', "read_ascii_version_and_le_lengths: probe");
    {
        dt::Reader reader(p);
        check(reader.version() == '2', "read_ascii_version_and_le_lengths: reader");
        auto tok = reader.next();
        check(tok && tok->flags == 0xc0 && tok->opcode == 0x18 && std::get<std::u16string>(tok->value) == u"ABC", "preserve_combined_flags");
        tok = reader.next();
        check(tok && std::get<std::int64_t>(tok->value) == -4660, "read signed magnitude");
        tok = reader.next();
        check(tok && tok->flags == 0x20 && tok->opcode == 0 && !reader.next(), "end of raw stream");
    }
    fixture::save(p, fixture::dt({0x9d}));
    fault(dt::Fault::unsupported, [&]{ dt::Reader r(p); r.next(); }, "reject_unknown_opcode");
    auto truncated = fixture::dt({0x01, 0x02});
    truncated.pop_back();
    fixture::save(p, truncated);
    fault(dt::Fault::corrupt, [&]{ dt::Reader r(p); while (r.next()) {} }, "reject_truncated_deflate");
    fixture::save(p, fixture::dt_with_invalid_tail({0x83}));
    {
        dt::Reader r(p);
        const auto value = r.next();
        check(value && std::get<std::int64_t>(value->value) == 2, "valid bytes before Deflate error");
        fault(dt::Fault::corrupt, [&]{ r.next(); }, "surface deferred Deflate error to full-stream consumer");
    }
    fixture::save(p, fixture::dt({0x1c,0,0,0,0,1,0,0,0,'x'}));
    fault(dt::Fault::corrupt, [&]{
        dt::Reader r(p);
        const auto length = std::get<dt::BlobLength>(r.next()->value).bytes;
        check(length == 0x100000000ULL, "retain high word of blob length");
        r.read_blob(length, [](const auto*, auto n){ check(n <= 65536, "bound callback chunk"); });
    }, "reject_truncated_large_blob");
    fixture::save(p, fixture::dt({0x1c,255,255,255,255,255,255,255,255}));
    fault(dt::Fault::corrupt, [&]{ dt::Reader r(p); r.next(); }, "negative blob length");
    Bytes tokens{0x1c,1,0,2,0,0,0,0,0};
    tokens.insert(tokens.end(), 131073U, 0x5a);
    tokens.insert(tokens.end(), {0x1a, 0});
    fixture::save(p, fixture::dt(tokens));
    {
        dt::Reader r(p);
        const auto length = std::get<dt::BlobLength>(r.next()->value).bytes;
        std::size_t copied = 0;
        r.read_blob(length, [&](const auto* data, auto n){
            check(n <= 65536 && std::all_of(data, data+n, [](auto b){return b==0x5a;}), "bounded matching payload");
            copied += n;
        });
        check(copied == 131073, "copy all payload chunks");
        check(std::get<dt::BlobLength>(r.next()->value).bytes == 0, "consume empty blob");
        r.read_blob(0, [](const auto*, auto){ throw std::runtime_error("unexpected empty chunk"); });
        check(!r.next(), "no remaining tokens");
    }
}
}
int main() {
    try { fixture::TempDir dir; reader_cases(dir.path / L"образец.dt"); return 0; }
    catch (const std::exception& err) { std::cerr << err.what() << '\n'; return 1; }
}
