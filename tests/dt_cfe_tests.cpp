#include "dt/cfe.hpp"
#include "cfe_fixture.hpp"
#include <iostream>

using namespace fixture;
namespace {
const std::string id1 = "5d4d0c6b-e806-11f1-a2e0-4ccc6afdec91", id2 = "44293082-d41a-4a24-bc60-d1d7609c6c37";
std::u16string utf16(std::string_view text) { return {text.begin(), text.end()}; }
void add(Records& rows, const Bytes& data) { rows.emplace_back(hex(sha1(data)), data); }
struct Case {
    Records base, saved;
    Bytes b1{'A'}, b2{'B'}, shared{'C'}, removed{'D'}, changed{'E'}, added{'F'}, changed2{'G'};
    Bytes info1 = compressed(manifest_text({{cfe_root, b1}, {"common.0", shared}, {"removed", removed}}));
    Bytes info2 = compressed(manifest_text({{cfe_root, b2}}));
    Bytes save1 = compressed(manifest_text({{cfe_root, changed}, {"common.0", shared}, {"added", added}}));
    Bytes save2 = compressed(manifest_text({{cfe_root, changed2}}));
    Case() {
        for (const auto* data : {&b1, &b2, &shared, &removed, &info1, &info2}) add(base, *data);
        add(base, compressed(manifest_text({{cfe_root, b1}})));  // Stale manifest with the same root UUID.
        saved = {{id2 + "__configinfo", save2}, {id1 + "__configinfo", save1}, {id1 + "__added", added},
                 {id1 + "__" + cfe_root, changed}, {id2 + "__" + cfe_root, changed2}};
    }
    std::vector<dt::Entry> run(const std::filesystem::path& file, dt::CasCollector& collector) const {
        auto tokens = prefix();
        cas_folder(tokens, "ConfigCAS", base);
        cas_folder(tokens, "ConfigCASSave", saved);
        users(tokens);
        save(file, fixture::dt(tokens));
        dt::Reader reader(file);
        Bytes spool, original;
        for (const auto* rows : {&base, &saved}) for (const auto& row : *rows)
            original.insert(original.end(), row.second.begin(), row.second.end());
        const auto entries = dt::scan_folders(reader, [&](const auto* bytes, auto n) {
            spool.insert(spool.end(), bytes, bytes + n);
        }, {[&](const dt::Entry& entry, auto i) { return collector.begin(entry, i); }, [&] { collector.end(); }});
        check(spool == original && entries.size() == base.size() + saved.size(), "CAS probe preserves raw bytes");
        std::uint64_t offset = 0;
        for (const auto& entry : entries) { check(entry.offset == offset, "CAS probe preserves offsets"); offset += entry.size; }
        return entries;
    }
    dt::ExtensionRow ext1() const { return {utf16(id1), u"One", sha1(info1)}; }
    dt::ExtensionRow ext2() const { return {utf16(id2), u"Two", sha1(info2)}; }
};
void selects_multiple_checked_extensions(const std::filesystem::path& file) {
    Case test;
    dt::CasCollector collector;
    const auto entries = test.run(file, collector);
    const auto active1 = dt::select_cfe(entries, collector, test.ext1(), false);
    const auto active2 = dt::select_cfe(entries, collector, test.ext2(), false);
    const auto saved1 = dt::select_cfe(entries, collector, test.ext1(), true);
    const auto saved2 = dt::select_cfe(entries, collector, test.ext2(), true);
    using Sizes = std::vector<std::size_t>;
    using Names = std::vector<std::u16string>;
    check(active1 && active1->format == dt::CfFormat::extension && active1->indices == Sizes{0, 2, 4, 3} &&
          active1->saved_first.size() == 3 && active1->saved_first[2].toc_row == 3,
          "registry hash selects active manifest and moves configinfo to the end physically");
    check(active2 && active2->indices == Sizes{1, 5}, "same internal name in another extension selects another payload");
    check(saved1 && saved1->indices == Sizes{10, 9, 2, 8} &&
          saved1->names == Names{utf16(cfe_root), u"added", u"common.0", u"configinfo"} &&
          saved1->saved_first.size() == 3 && saved1->saved_first[2].toc_row == 3,
          "saved manifest adds and removes, with its own blobs physically first");
    check(saved2 && saved2->indices == Sizes{11, 7}, "fully saved second extension is isolated from the first");
    auto missing_active = test.ext2();
    missing_active.manifest = {};
    check(!dt::select_cfe(entries, collector, missing_active, false) && dt::select_cfe(entries, collector, missing_active, true),
          "saved projection does not depend on active projection");
}
void caps_inflation_of_rejected_candidates(const std::filesystem::path& file) {
    Case test;
    for (unsigned i = 0; i < 80; ++i) {
        // Recognized prefix, large bounded output, invalid final manifest. None become retained metadata.
        auto text = std::string("{0,{216,0,{80327,0}}},") + std::string(450000, ' ') + std::to_string(i);
        add(test.base, compressed(text));
    }
    dt::CasCollector collector;
    const auto entries = test.run(file, collector);
    check(!dt::select_cfe(entries, collector, test.ext1(), false), "rejected candidates exhaust archive-wide CFE inflate budget");
}
void charges_failed_selections(const std::filesystem::path& file) {
    Case test;
    const auto bad = compressed(manifest_text({{cfe_root, test.b1}, {"missing", {'Z'}}}));
    add(test.base, bad);
    dt::CasCollector collector;
    const auto entries = test.run(file, collector);
    auto ext = test.ext1(); ext.manifest = sha1(bad);
    std::size_t work = 4;
    check(!dt::select_cfe(entries, collector, ext, false, &work) && work == 1,
          "failed selection still charges the manifest's declared entries and configinfo");
    bool exhausted = false;
    try { (void)dt::select_cfe(entries, collector, ext, false, &work); }
    catch (const dt::Error& error) { exhausted = error.fault == dt::Fault::limit; }
    check(exhausted, "repeated failed selection cannot exceed aggregate work budget");
}
void rejects_invalid_extension_manifest(const std::filesystem::path& file) {
    const auto reject = [&](Case& test, bool saved) {
        dt::CasCollector collector;
        const auto entries = test.run(file, collector);
        check(!dt::select_cfe(entries, collector, test.ext1(), saved), "reject malformed or unverifiable CFE manifest or dependency");
        check(dt::select_cfe(entries, collector, test.ext2(), false).has_value(), "bad extension leaves a different extension available");
    };
    {
        Case test;
        // An active CAS blob satisfies the requested hash; a wrong saved override must not fall through to it.
        test.saved.emplace_back(id1 + "__common.0", Bytes{'X'});
        reject(test, true);
    }
    {
        Case test;
        test.base[0].second = test.b2;  // Key was computed from b1, not the bytes actually stored.
        reject(test, false);
    }
    {
        Case test;
        test.saved[1].second.pop_back();
        reject(test, true);
    }
    {
        Case test;
        auto text = manifest_text({{cfe_root, test.changed}, {"duplicate", test.added}, {"Duplicate", test.added}});
        test.saved[1].second = compressed(text);
        reject(test, true);
        text = manifest_text({{cfe_root, test.changed}});
        text.erase(text.size() - 4, 1);
        test.saved[1].second = compressed(text);
        reject(test, true);
    }
    {
        Case test;
        test.saved[1].second.resize(1024 * 1024 + 1, 'x');
        reject(test, true);
    }
}
}
int wmain() {
    try {
        TempDir dir;
        const auto path = dir.path / L"extensions.dt";
        selects_multiple_checked_extensions(path);
        rejects_invalid_extension_manifest(path);
        caps_inflation_of_rejected_candidates(path);
        charges_failed_selections(path);
        return 0;
    } catch (const std::exception& error) { std::cerr << error.what() << '\n'; return 1; }
}
