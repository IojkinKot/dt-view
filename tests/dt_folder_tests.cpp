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
void captures_configuration_version_and_attributes(const std::filesystem::path& p) {
    auto tokens = fixture::prefix();
    const auto version = fixture::cf_version(true);
    fixture::folder_start(tokens, "Config");
    fixture::record_start(tokens, true, "version", static_cast<unsigned>(version.size()), true, 11, 23, 9);
    tokens.insert(tokens.end(), {0x9a, static_cast<std::uint8_t>(version.size())});
    tokens.insert(tokens.end(), version.begin(), version.end());
    tokens.push_back(0x20);
    fixture::record_start(tokens, false, "ordinary", 1, false, 13, 29);
    fixture::byte_value(tokens, 0x9a, "y");
    fixture::folder_end(tokens);
    fixture::folder_start(tokens, "ConfigSave");
    fixture::record_start(tokens, true, "version", 4097);
    tokens.push_back(0x9b);
    fixture::le(tokens, 4097, 2);
    tokens.insert(tokens.end(), 4097, 'x');
    fixture::folder_end(tokens);
    fixture::users(tokens);
    fixture::save(p, fixture::dt(tokens));
    dt::Reader r(p);
    fixture::Bytes spool;
    const auto files = dt::scan_folders(r, [&](const auto* data, auto n){ spool.insert(spool.end(), data, data+n); });
    check(files.size() == 3 && files[0].created == 11 && files[0].modified == 23 && files[0].cf_flags == 9,
          "preserves timestamps and flags for CF descriptions");
    check(files[1].created == 13 && files[1].modified == 29 && files[1].cf_flags == 0, "missing flags default to zero");
    check(files[0].cf_version == version && files[1].cf_version.empty() && files[2].cf_version.empty(),
          "captures only bounded version records");
    auto expected = version;
    expected.push_back('y');
    expected.insert(expected.end(), 4097, 'x');
    check(spool == expected && files[2].offset == version.size() + 1, "capture does not change spool bytes or offsets");
}
void extended_preamble_cases(const std::filesystem::path& p) {
    auto preamble = fixture::prefix();
    fixture::byte_value(preamble, 0xfa, "IBVersion");
    preamble.insert(preamble.end(), {0x88, 0x8f});
    fixture::le(preamble, 80313, 4);
    fixture::byte_value(preamble, 0xfa, "ConfigVersion");
    preamble.insert(preamble.end(), {0xcb, 0xd9, 0x81, 0xcf});
    fixture::le(preamble, 80504, 4);
    preamble.insert(preamble.end(), {0x82, 0xd5});
    preamble.insert(preamble.end(), 16, 0);  // GUID value.
    preamble.insert(preamble.end(), {0x20, 0x20, 0x20});
    fixture::byte_value(preamble, 0xfa, "CustomFlag");
    fixture::byte_value(preamble, 0x9a, "test-flag");
    preamble.push_back(0x82);
    fixture::byte_value(preamble, 0xfa, "Generations");
    preamble.insert(preamble.end(), {0xc5, 0xc2});
    fixture::byte_value(preamble, 0x9a, "\xfa\x06" "Folder");
    preamble.insert(preamble.end(), {0xe2, 0x81, 0x20, 0x20});

    auto tokens = preamble;
    const auto folders = fixture::folders();
    tokens.insert(tokens.end(), folders.begin() + fixture::prefix(true).size(), folders.end());
    fixture::save(p, fixture::dt(tokens));
    {
        dt::Reader r(p);
        dt::FolderBoundary boundary = dt::FolderBoundary::users_spr;
        std::string payload;
        const auto files = dt::scan_folders(r, [&](const auto* data, auto n) {
            payload.append(reinterpret_cast<const char*>(data), n);
        }, {}, &boundary);
        check(files.size() == 2 && files[0].group == u"Config" && files[1].group == u"Files",
              "lists the real Folder sections after the DT 3 preamble");
        check(files[0].offset == 0 && files[0].size == 10 && files[1].offset == 10 && files[1].size == 0 &&
              payload == std::string(fixture::expected_payload, fixture::expected_payload_size),
              "skipped preamble bytes do not enter the spool or offsets");
        check(boundary == dt::FolderBoundary::users, "preserves the Users boundary");
    }
    reject(p, tokens, dt::Fault::unsupported, "DT 2 does not accept the extended DT 3 preamble", '2');

    auto unknown = preamble;
    fixture::byte_value(unknown, 0xfa, "UnknownSection");
    unknown.insert(unknown.end(), folders.begin() + fixture::prefix(true).size(), folders.end());
    reject(p, unknown, dt::Fault::unsupported, "rejects unknown sections before Folder");

    preamble.pop_back();
    reject(p, preamble, dt::Fault::corrupt, "rejects truncated Generations");

    auto nested = fixture::prefix();
    fixture::byte_value(nested, 0xfa, "Generations");
    nested.insert(nested.end(), 96, 0xc1);
    reject(p, nested, dt::Fault::limit, "rejects nesting beyond 96 scopes");

    auto huge = fixture::prefix();
    fixture::byte_value(huge, 0xfa, "Generations");
    huge.push_back(0x9c);
    fixture::le(huge, 16 * 1024 * 1024 + 1, 8);
    reject(p, huge, dt::Fault::limit, "rejects excessive preamble blob size before reading the blob");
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
        check(argc == 1 || (argc >= 3 && argc <= 5), "expected zero, two, three, or four sample paths");
        if (argc >= 3) {
            const std::size_t expected[] = {3042, 722, 78987, 15};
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
        const auto synthetic = dir.path / "synthetic.dt";
        captures_configuration_version_and_attributes(synthetic);
        extended_preamble_cases(synthetic);
        folder_cases(synthetic);
        return 0;
    } catch (const std::exception& err) { std::cerr << err.what() << '\n'; return 1; }
}
