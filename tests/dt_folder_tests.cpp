#include "dt/folder.hpp"
#include "folder_fixture.hpp"
#include <iostream>
#include <string>

using fixture::check;
namespace {
void reject(const std::filesystem::path& p, const fixture::Bytes& data, dt::Fault want, const char* test, char version = '3') {
    fixture::save(p, fixture::dt(data, version));
    try { dt::Reader r(p); (void)dt::scan_folders(r, [](const auto*, auto){}); }
    catch (const dt::Error& err) { check(err.fault == want, test); return; }
    throw std::runtime_error(test);
}
void folder_cases(const std::filesystem::path& p) {
    fixture::save(p, fixture::dt(fixture::folders()));
    {
        dt::Reader r(p);
        std::string payload;
        const auto found = dt::scan_folders(r, [&](const auto* buf, auto n){
            payload.append(reinterpret_cast<const char*>(buf), n);
        });
        check(found.size() == 2, "catalogs_two_groups: entry count");
        check(found[0].group == u"Config" && found[0].name == u"А.bin" && found[0].size == 10 && found[0].offset == 0,
              "catalogs_two_groups: Config data");
        check(found[1].group == u"Files" && found[1].name == u"B.bin" && found[1].size == 0 && found[1].offset == 10,
              "catalogs_two_groups: Files data");
        check(payload == std::string(fixture::expected_payload, fixture::expected_payload_size), "embedded Database text and numeric byte remain payload");
    }
    fixture::save(p, fixture::dt_with_invalid_tail(fixture::folders()));
    {
        dt::Reader r(p);
        check(dt::scan_folders(r, {}).size() == 2, "Folder must not depend on Deflate data after Users boundary");
    }
    auto nested = fixture::prefix();
    fixture::folder_start(nested, "Files");
    fixture::record_start(nested, true, "sub/item.bin", 0);
    nested.push_back(0x20);
    fixture::record_start(nested, false, "root.bin", 0);
    fixture::folder_end(nested);
    fixture::users(nested);
    fixture::save(p, fixture::dt(nested, '2'));
    {
        dt::Reader r(p);
        const auto found = dt::scan_folders(r, [](const auto*, auto){});
        check(found.size() == 2 && found[0].name == u"sub/item.bin" && found[1].name == u"root.bin",
              "reads subsequent records and preserves slash within raw name");
    }
    {
        auto tokens = fixture::folders(10, false);
        fixture::byte_value(tokens, 0xfa, "UsersSpr");
        fixture::save(p, fixture::dt(tokens));
        dt::Reader r(p);
        check(dt::scan_folders(r, {}).size() == 2, "lists files when UsersSpr follows Folder");
    }
    {
        auto tokens = fixture::folders(10, false);
        fixture::byte_value(tokens, 0xfa, "UnknownSection");
        reject(p, tokens, dt::Fault::unsupported, "reject_unknown_section_after_folder");
    }
    reject(p, fixture::folders(11), dt::Fault::corrupt, "reject_size_mismatch");
    reject(p, fixture::folders(), dt::Fault::unsupported, "reject_unseen_version", '1');
    reject(p, fixture::folders(10, false), dt::Fault::corrupt, "reject_incomplete_folder_boundary");
    auto partial = fixture::prefix();
    fixture::folder_start(partial, "Config");
    fixture::record_start(partial, true, "interrupted.bin", 9);
    partial.insert(partial.end(), {0x9a, 9, 'x'});
    reject(p, partial, dt::Fault::corrupt, "reject_truncated_record");
    auto many = fixture::prefix();
    fixture::folder_start(many, "Config");
    for (int i = 0; i <= 100000; ++i) {
        fixture::record_start(many, i == 0, "file" + std::to_string(i), 0);
        if (i < 100000) many.push_back(0x20);
    }
    fixture::folder_end(many);
    fixture::users(many);
    reject(p, many, dt::Fault::limit, "reject_more_than_100000_files");
}
}
int wmain(int argc, wchar_t** argv) {
    try {
        check(argc == 1 || argc == 3 || argc == 4, "expected zero, two, or three sample paths");
        if (argc >= 3) {
            const std::size_t expected[] = {3042, 722, 78955};
            for (int i = 1; i < argc; ++i) {
                dt::Reader reader(argv[i]);
                std::uint64_t emitted = 0;
                const auto entries = dt::scan_folders(reader, [&](const auto*, auto n){ emitted += n; });
                check(entries.size() == expected[i - 1], "real sample catalog count");
                check(entries.back().offset + entries.back().size == emitted, "real sample contiguous payload lengths");
                std::cout << "DT " << reader.version() << ": " << entries.size() << " file records verified\n";
            }
            return 0;
        }
        fixture::TempDir dir;
        folder_cases(dir.path / "synthetic.dt");
        return 0;
    } catch (const std::exception& err) { std::cerr << err.what() << '\n'; return 1; }
}
