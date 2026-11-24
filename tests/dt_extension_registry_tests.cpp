#include "dt/extension_registry.hpp"
#include "registry_fixture.hpp"
#include <iostream>

namespace {
using namespace fixture;
const Digest a{20,19,18,17,16,15,14,13,12,11,10,9,8,7,6,5,4,3,2,1}, b{1,2,3};
std::vector<dt::ExtensionRow> read(const std::filesystem::path& file, const Bytes& tail,
                                  const std::function<void()>& checkpoint = {}) {
    auto bytes = prefix();
    cas_folder(bytes, "ConfigCAS", {{"blob", {'R','a','w'}}});
    bytes.insert(bytes.end(), tail.begin(), tail.end());
    save(file, fixture::dt(bytes));
    dt::Reader reader(file);
    dt::FolderBoundary boundary{};
    Bytes seen;
    const auto entries = dt::scan_folders(reader, [&](const auto* p, auto n) { seen.insert(seen.end(), p, p + n); }, {}, &boundary);
    check(entries.size() == 1 && seen == Bytes{'R','a','w'}, "Folder output stops before registry and users");
    auto rows = dt::read_extension_registry(reader, boundary, checkpoint);
    check(seen == Bytes{'R','a','w'}, "optional registry does not modify the raw spool");
    return rows;
}
void reads_only_authoritative_extension_rows(const std::filesystem::path& file) {
    Bytes tail;
    registry_tail(tail, {{ext_guid1, u"Расширение1", a}, {ext_guid2, u"Other", b}});
    const auto rows = read(file, tail);
    check(rows.size() == 2, "read precisely the two authoritative rows, not other table rows or blob decoys");
    const auto& first = rows[0].name == u"Расширение1" ? rows[0] : rows[1];
    check(first.id == u"5d4d0c6b-e806-11f1-a2e0-4ccc6afdec91" && first.manifest == a,
          "registry name, mixed-endian GUID and typed SHA-1 field are decoded");
    tail.clear();
    registry_tail(tail, {{ext_guid1, u"First", a}, {ext_guid1, u"Conflicting", b}, {ext_guid2, u"Other", b}});
    const auto clean = read(file, tail);
    check(clean.size() == 1 && clean[0].name == u"Other", "conflicting registry id does not remove valid unrelated rows");
    tail.clear();
    registry_tail(tail, {}, false);
    check(read(file, tail).empty(), "ExtensionsInfoNGS is not substituted for absent ExtensionsInfo");
    tail.clear();
    registry_tail(tail, {});
    check(read(file, tail).empty(), "empty ExtensionsInfo never returns next partition's rows");
    tail.clear();
    registry_tail(tail, {{ext_guid1, u"One after large field", a}}, true, true);
    const auto after_large = read(file, tail);
    check(after_large.size() == 1 && after_large[0].manifest == a, "unrelated long typed text is skipped without decoding it");
    tail.clear();
    registry_tail(tail, {{ext_guid1, std::u16string(256, u'x'), a}, {ext_guid2, u"Other", b}});
    const auto with_long_name = read(file, tail);
    check(with_long_name.size() == 2 && with_long_name[0].name == u"Other" && with_long_name[1].name.empty() &&
          with_long_name[1].manifest == a, "names too long for Windows allow GUID fallback without suppressing other rows");
}
void rejects_broken_registry_without_spooling_tail(const std::filesystem::path& file) {
    Bytes tail;
    const auto reject = [&](dt::Fault fault) {
        bool failed = false;
        try { (void)read(file, tail); }
        catch (const dt::Error& e) { failed = e.fault == fault; }
        check(failed, "optional registry reports invalid framing or limit");
    };
    registry_tail(tail, {}, true, false, true);
    reject(dt::Fault::corrupt);  // Missing body partition must not pass off NGS as authoritative.
    tail.clear();
    registry_tail(tail, {{ext_guid1, std::u16string(1, static_cast<char16_t>(0xd800)), a}});
    reject(dt::Fault::corrupt);
    tail.clear();
    registry_tail(tail, {{ext_guid1, u"One", a}});
    auto sha1 = std::search(tail.begin(), tail.end(), a.begin(), a.end());
    check(sha1 != tail.end(), "registry fixture known digest");
    sha1[-1] = 19;
    reject(dt::Fault::corrupt);
    tail.clear();
    byte_value(tail, 0xfa, "UsersSpr");
    tail.insert(tail.end(), {0xc1,0x9c}); le(tail, 1024ULL * 1024 * 1024, 8);
    reject(dt::Fault::limit);
    tail.clear();
    byte_value(tail, 0xfa, "UsersSpr");
    tail.insert(tail.end(), 150, 0xc1);
    reject(dt::Fault::limit);
    tail.clear();
    registry_tail(tail, {});
    struct Cancel {};
    bool cancelled = false;
    try { (void)read(file, tail, [] { throw Cancel{}; }); }
    catch (const Cancel&) { cancelled = true; }
    check(cancelled, "cancellation during optional registry read propagates");
}
}
int wmain(int argc, wchar_t** argv) {
    try {
        if (argc == 2) {
            dt::Reader reader(argv[1]);
            dt::FolderBoundary boundary{};
            (void)dt::scan_folders(reader, {}, {}, &boundary);
            const auto rows = dt::read_extension_registry(reader, boundary);
            std::vector<std::u16string> names;
            for (const auto& row : rows) names.push_back(row.name);
            std::sort(names.begin(), names.end());
            check(names == std::vector<std::u16string>{u"Расширение1", u"Расширение2", u"ФормированиеТестовыхДанных"},
                  "real registry names match sample 3");
            std::cout << "real registry: 3 verified extension rows\n";
            return 0;
        }
        TempDir dir;
        const auto path = dir.path / L"registry.dt";
        reads_only_authoritative_extension_rows(path);
        rejects_broken_registry_without_spooling_tail(path);
        return 0;
    } catch (const std::exception& error) { std::cerr << error.what() << '\n'; return 1; }
}
