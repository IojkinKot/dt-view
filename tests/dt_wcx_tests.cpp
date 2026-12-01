#include "registry_fixture.hpp"
#include "dt/users.hpp"
#include "wcx/catalog.hpp"
#include "wcx/sdk.hpp"
#include "wcx/timestamp.hpp"
#include <cstring>
#include <iostream>
#include <iterator>
#include <map>
#include <type_traits>

namespace fs = std::filesystem;
using fixture::check;
using namespace wcx;
namespace {
struct Module {
    const HMODULE dll;
    explicit Module(const wchar_t* path) : dll(LoadLibraryW(path)) { check(dll != nullptr, "load WCX DLL"); }
    ~Module() { FreeLibrary(dll); }
    Module(const Module&) = delete;
    template<class F> F get(const char* name) const {
        auto address = GetProcAddress(dll, name);
        check(address != nullptr, name);
        std::remove_const_t<F> entry;
        static_assert(sizeof(entry) == sizeof(address));
        std::memcpy(&entry, &address, sizeof(entry));
        return entry;
    }
};
struct Api {
    const Module module;
    const decltype(&OpenArchiveW) open = module.get<decltype(open)>("OpenArchiveW");
    const decltype(&CloseArchive) close = module.get<decltype(close)>("CloseArchive");
    const decltype(&ReadHeaderExW) read = module.get<decltype(read)>("ReadHeaderExW");
    const decltype(&ProcessFileW) process = module.get<decltype(process)>("ProcessFileW");
    const decltype(&SetProcessDataProcW) progress = module.get<decltype(progress)>("SetProcessDataProcW");
    const decltype(&CanYouHandleThisFileW) probe = module.get<decltype(probe)>("CanYouHandleThisFileW");
    explicit Api(const wchar_t* path) : module(path) {
        (void)module.get<decltype(&SetChangeVolProcW)>("SetChangeVolProcW");
        check(module.get<decltype(&GetPackerCaps)>("GetPackerCaps")() == PK_CAPS_BY_CONTENT, "read-only capabilities");
        check(!GetProcAddress(module.dll, "PackFilesW") && !GetProcAddress(module.dll,"DeleteFilesW"), "no mutation exports");
    }
};
struct Archive {
    const Api& api;
    HANDLE handle{};
    Archive(const Api& a, const fs::path& path, int mode) : api(a) {
        auto name = path.wstring();
        tOpenArchiveDataW data{};
        data.ArcName = name.data();
        data.OpenMode = mode;
        handle = api.open(&data);
        check(handle && data.OpenResult == 0, "open WCX handle");
    }
    ~Archive() { api.close(handle); }
    Archive(const Archive&) = delete;
    tHeaderDataExW header() const {
        tHeaderDataExW out{};
        check(api.read(handle, &out) == 0, "read WCX entry header");
        return out;
    }
    int process(int op, WCHAR* path = nullptr, WCHAR* name = nullptr) const {
        return api.process(handle, op, path, name);
    }
    void skip() const { check(process(PK_SKIP) == 0, "skip one WCX entry"); }
    void after_config_file() const {
        const auto group = header();
        check(std::wstring_view(group.FileName) == L"Config" && (group.FileAttr & FILE_ATTRIBUTE_DIRECTORY), "Config directory");
        skip();
        const auto file = header();
        check(std::wstring_view(file.FileName) == L"Config\\А.bin" && file.UnpSize == 10 && file.UnpSizeHigh == 0,
              "Unicode file header and unpacked size");
    }
};
int cancelled = 0;
int WINAPI cancel(WCHAR* path, int n) {
    if (!path || n <= 0) return 1;
    if (std::wstring_view(path) == L"Config\\А.bin") cancelled += n;
    return 0;
}
int WINAPI cancel_output(WCHAR*, int n) { return n > 0 ? 0 : 1; }
int WINAPI cancel_probe(WCHAR*, int n) { return n == 0 ? 0 : 1; }
int indexing_polls = 0;
int WINAPI cancel_indexing(WCHAR*, int) { return ++indexing_polls < 2; }
std::string load(const fs::path& path) {
    std::ifstream file(path, std::ios::binary);
    check(bool(file), "read extracted bytes");
    return {std::istreambuf_iterator<char>(file), {}};
}
fixture::Bytes configuration(bool wide, const char* saved_entry = "added", bool empty_saved = false, bool collision = false) {
    auto out = fixture::prefix();
    const auto version = fixture::cf_version(wide);
    const auto add = [&](bool first, std::string_view name, std::string_view bytes) {
        fixture::record_start(out, first, name, static_cast<unsigned>(bytes.size()));
        fixture::byte_value(out, 0x9a, bytes);
    };
    fixture::folder_start(out, "Config");
    add(true, "root", "old-config-root-data");
    out.push_back(0x20);
    add(false, "version", {reinterpret_cast<const char*>(version.data()), version.size()});
    out.push_back(0x20);
    add(false, "versions", "config-versions-data");
    out.push_back(0x20);
    add(false, "common", "shared-config-payload");
    fixture::folder_end(out);
    if (saved_entry || empty_saved) {
        fixture::folder_start(out, "ConfigSave");
        if (empty_saved) out.push_back(0x20);
        else {
            add(true, "root", "new-config-root-data");
            out.push_back(0x20);
            add(false, saved_entry, "added-config-payload");
            fixture::folder_end(out);
        }
    }
    if (collision) {
        fixture::folder_start(out, "cOnFiG.Cf");
        add(true, "ordinary", "raw-file");
        fixture::folder_end(out);
    }
    fixture::users(out);
    return out;
}
std::uint64_t unpacked(const tHeaderDataExW& h) {
    return static_cast<std::uint64_t>(h.UnpSize) | (static_cast<std::uint64_t>(h.UnpSizeHigh) << 32);
}
std::uint64_t virtual_progress = 0;
int WINAPI saved_progress(WCHAR* path, int n) {
    if (!path || std::wstring_view(path) != L"ConfigSave.cf" || n <= 0) return 0;
    virtual_progress += static_cast<unsigned>(n);
    return 1;
}
int WINAPI cancel_saved(WCHAR* path, int n) { (void)saved_progress(path, n); return 0; }
void virtual_cf_cases(const Api& api, const fs::path& base) {
    const auto sample = base / L"virtual-fixture.dt";
    const auto staged = base / L"virtual-output.cf";
    const auto catalog = [&](bool expect_base, bool expect_saved, bool expect_raw_saved) {
        Archive run(api, sample, PK_OM_LIST);
        bool config = false, config_save = false, raw = false, raw_saved = false;
        tHeaderDataExW h{};
        int status;
        while ((status = api.read(run.handle, &h)) == 0) {
            const std::wstring_view name(h.FileName);
            const bool dir = (h.FileAttr & FILE_ATTRIBUTE_DIRECTORY) != 0;
            if (name == L"Config\\root") raw = !dir;
            if (name == L"ConfigSave\\root") raw_saved = !dir;
            if (name == L"Config.cf") config = !dir && unpacked(h) != 0;
            if (name == L"ConfigSave.cf") config_save = !dir && unpacked(h) != 0;
            run.skip();
        }
        check(status == E_END_ARCHIVE && config == expect_base && config_save == expect_saved && raw && raw_saved == expect_raw_saved,
              "root virtual files and raw config members appear independently");
    };
    fixture::save(sample, fixture::dt(configuration(true)));
    {
        const auto len = GetEnvironmentVariableW(L"TMP", nullptr, 0);
        std::wstring old_temp(len, L'\0');
        if (len) check(GetEnvironmentVariableW(L"TMP", old_temp.data(), len) == len - 1, "save virtual test TMP");
        struct Restore { const wchar_t* path; ~Restore() { SetEnvironmentVariableW(L"TMP", path); } } restore{len ? old_temp.c_str() : nullptr};
        check(SetEnvironmentVariableW(L"TMP", (base / L"no-temp-for-list").c_str()), "set invalid temporary folder");
        catalog(true, true, true);
    }
    const auto find = [&](Archive& run, std::wstring_view wanted) {
        for (;;) {
            const auto h = run.header();
            if (std::wstring_view(h.FileName) == wanted) return unpacked(h);
            run.skip();
        }
    };
    {
        Archive run(api, sample, PK_OM_EXTRACT);
        const auto extract = [&](std::wstring_view name) {
            const auto size = find(run, name);
            auto path = (base / name).wstring();
            check(run.process(PK_EXTRACT, nullptr, path.data()) == 0, "extract virtual CF");
            auto bytes = load(path);
            check(bytes.size() == size && bytes.find("shared-config-payload") != bytes.npos, "exact listed size and inherited data");
            return bytes;
        };
        const auto database = extract(L"Config.cf"), saved = extract(L"ConfigSave.cf");
        check(database.find("old-config-root-data") != database.npos && database.find("added-config-payload") == database.npos,
              "database configuration excludes saved changes");
        check(saved.find("new-config-root-data") != saved.npos && saved.find("old-config-root-data") == saved.npos &&
              saved.find("added-config-payload") != saved.npos, "saved configuration replaces and inserts entries");
    }
    {
        Archive run(api, sample, PK_OM_EXTRACT);
        const auto size = find(run, L"ConfigSave.cf");
        virtual_progress = 0;
        api.progress(run.handle, saved_progress);
        auto path = staged.wstring();
        check(run.process(PK_TEST, nullptr, path.data()) == 0 && !fs::exists(staged) && virtual_progress == size,
              "test virtual CF without writing and count virtual progress");
    }
    {
        fixture::save(staged, {'o','l','d'});
        Archive run(api, sample, PK_OM_EXTRACT);
        (void)find(run, L"ConfigSave.cf");
        virtual_progress = 0;
        api.progress(run.handle, cancel_saved);
        auto path = staged.wstring();
        check(run.process(PK_EXTRACT, nullptr, path.data()) == E_EABORTED && virtual_progress > 0 && load(staged) == "old",
              "cancel virtual extraction preserves the destination");
    }
    fixture::save(sample, fixture::dt(configuration(false, nullptr), '2'));
    catalog(true, false, false);
    fixture::save(sample, fixture::dt(configuration(false, nullptr, true)));
    catalog(true, false, false);
    fixture::save(sample, fixture::dt(configuration(true, "deleted")));
    catalog(true, false, true);
    fixture::save(sample, fixture::dt(configuration(true, "added", false, true)));
    catalog(false, true, true);
}
void cases(const Api& api, const fs::path& base) {
    const auto sample = base / L"выгрузка.other";
    const auto binary = fixture::dt(fixture::folders());
    fixture::save(sample, binary);
    auto fullname = sample.wstring();
    check(api.probe(fullname.data()), "probe_is_content_based");
    const auto other = base / L"fake.dt";
    fixture::save(other, {'P','K',3,4});
    auto invalid = other.wstring();
    check(!api.probe(invalid.data()), "not a DT despite extension");
    tOpenArchiveDataW info{};
    info.ArcName = invalid.data();
    check(!api.open(&info) && info.OpenResult == E_UNKNOWN_FORMAT, "wrong magic mapped to unknown format");
    const auto old = base / L"unsupported.dt";
    fixture::save(old, fixture::dt(fixture::folders(), '1'));
    auto previous = old.wstring();
    info.ArcName = previous.data();
    check(!api.probe(previous.data()) && !api.open(&info) && info.OpenResult == E_NOT_SUPPORTED, "unsupported version");
    {
        const auto len = GetEnvironmentVariableW(L"TMP", nullptr, 0);
        std::wstring old_temp(len, L'\0');
        if (len) check(GetEnvironmentVariableW(L"TMP", old_temp.data(), len) == len - 1, "save temporary path");
        struct Restore {
            const wchar_t* path;
            ~Restore() { SetEnvironmentVariableW(L"TMP", path); }
        } restore{len ? old_temp.c_str() : nullptr};
        check(SetEnvironmentVariableW(L"TMP", (base / L"does-not-exist").c_str()), "override temporary path");
        Archive list(api, sample, PK_OM_LIST);
        tHeaderDataExW out{};
        check(api.read(list.handle, &out) == 0, "catalog does not need a writable temporary directory");
    }
    const auto one = base / L"один.bin";
    const auto two = base / L"два.bin";
    const std::string wanted(fixture::expected_payload, fixture::expected_payload_size);
    {
        Archive list(api, sample, PK_OM_LIST), one_run(api, sample, PK_OM_EXTRACT);
        list.after_config_file();
        one_run.after_config_file();
        auto one_name = one.wstring();
        check(one_run.process(PK_EXTRACT, nullptr, one_name.data()) == 0 && load(one) == wanted, "full destination extraction");
        list.skip();
        check(std::wstring_view(list.header().FileName) == L"Files", "list_independent_handles");
        list.skip();
        const auto empty = list.header();
        check(std::wstring_view(empty.FileName) == L"Files\\B.bin" && empty.UnpSize == 0, "empty file header");
        list.skip();
        check(std::wstring_view(list.header().FileName) == L"CompatibilityMode", "virtual compatibility file follows raw records");
        list.skip();
        check(std::wstring_view(list.header().FileName) == L"Users", "empty Users section exposes its dump");
        list.skip();
        tHeaderDataExW end{};
        check(api.read(list.handle, &end) == E_END_ARCHIVE, "end of catalog");
    }
    {
        Archive run(api, sample, PK_OM_EXTRACT);
        const auto directory = base / L"Config";
        auto dir = base.wstring();
        wchar_t config[] = L"Config";
        (void)run.header();
        check(run.process(PK_EXTRACT, dir.data(), config) == 0 && fs::is_directory(directory), "create group directory");
        auto name = two.filename().wstring();
        (void)run.header();
        check(run.process(PK_EXTRACT, dir.data(), name.data()) == 0 && load(two) == wanted, "directory and basename extraction");
    }
    {
        Archive run(api, sample, PK_OM_EXTRACT);
        run.after_config_file();
        auto path = (base / L"test-must-not-write").wstring();
        check(run.process(PK_TEST, nullptr, path.data()) == 0 && !fs::exists(path), "test does not write");
    }
    {
        Archive run(api, sample, PK_OM_EXTRACT);
        run.after_config_file();
        check(run.process(PK_EXTRACT, nullptr, fullname.data()) != 0, "cannot overwrite open source DT");
    }
    {
        fixture::save(two, {'o','l','d'});
        Archive run(api, sample, PK_OM_EXTRACT);
        run.after_config_file();
        api.progress(run.handle, cancel);
        auto path = two.wstring();
        check(run.process(PK_EXTRACT, nullptr, path.data()) == E_EABORTED && cancelled == 10 && load(two) == "old",
              "cancelled_extract_keeps_destination");
    }
    {
        const auto large = base / L"large-synthetic.dt";
        constexpr unsigned bytes = 2 * 1024 * 1024;
        auto tokens = fixture::prefix();
        fixture::folder_start(tokens, "Files");
        fixture::record_start(tokens, true, "large.bin", bytes);
        tokens.push_back(0x9c);
        fixture::le(tokens, bytes, 8);
        tokens.insert(tokens.end(), bytes, 'x');
        fixture::folder_end(tokens);
        fixture::users(tokens);
        fixture::save(large, fixture::dt(tokens));
        for (const auto mode : {PK_OM_LIST, PK_OM_EXTRACT}) {
            Archive run(api, large, mode);
            indexing_polls = 0;
            api.progress(run.handle, cancel_indexing);
            tHeaderDataExW out{};
            check(api.read(run.handle, &out) == E_EABORTED && indexing_polls == 2, "cancel during initial Folder scan");
            check(api.read(run.handle, &out) == E_EABORTED, "cancelled scan exposes no entries");
        }
    }
    {
        const auto malformed = base / L"malformed.dt";
        fixture::save(malformed, fixture::dt(fixture::folders(11)));
        Archive run(api, malformed, PK_OM_LIST);
        tHeaderDataExW out{};
        check(api.read(run.handle, &out) == E_BAD_ARCHIVE, "reject_bad_folder_before_listing");
        check(api.read(run.handle, &out) == E_BAD_ARCHIVE, "retain error after failed indexing");
    }
}
std::string ansi_path(const fs::path& path) {
    const auto cp = GetACP();
    BOOL replaced = FALSE;
    auto flag = cp == CP_UTF8 ? WC_ERR_INVALID_CHARS : WC_NO_BEST_FIT_CHARS;
    auto replacement = cp == CP_UTF8 ? nullptr : &replaced;
    auto size = WideCharToMultiByte(cp, flag, path.c_str(), -1, nullptr, 0, nullptr, replacement);
    if (!size || replaced) return {};
    std::string result(static_cast<std::size_t>(size), '\0');
    if (!WideCharToMultiByte(cp, flag, path.c_str(), -1, result.data(), size, nullptr, replacement) || replaced) return {};
    result.pop_back();
    return result;
}
const std::wstring extension_saved_path = L"Foo.5d4d0c6b-e806-11f1-a2e0-4ccc6afdec91Save.cfe";
int WINAPI cfe_progress(WCHAR* path, int bytes) {
    if (!path || std::wstring_view(path) != extension_saved_path || bytes <= 0) return 0;
    virtual_progress += static_cast<unsigned>(bytes);
    return 1;
}
int WINAPI cancel_cfe(WCHAR* path, int bytes) { (void)cfe_progress(path, bytes); return 0; }
void virtual_cfe_cases(const Api& api, const fs::path& base) {
    using namespace fixture;
    const auto sample = base / L"virtual-cfe.dt", staged = base / L"cfe-output.bin";
    const std::string id1 = "5d4d0c6b-e806-11f1-a2e0-4ccc6afdec91", id2 = "44293082-d41a-4a24-bc60-d1d7609c6c37";
    const Bytes active_data{'a','c','t','i','v','e','-','p','a','y','l','o','a','d'}, saved_data{'s','a','v','e','d','-','p','a','y','l','o','a','d'};
    const auto active = compressed(manifest_text({{cfe_root, active_data}}));
    const auto saved = compressed(manifest_text({{cfe_root, saved_data}}));
    auto id3 = ext_guid1, id4 = ext_guid1;
    id3[0] += 1; id4[0] += 2;
    std::u16string long_name;
    for (int i = 0; i < 120; ++i) long_name += u"\U0001f601";
    const std::wstring long_path = std::wstring(long_name.begin(), long_name.end()) + L".cfe";
    auto tokens = prefix();
    cas_folder(tokens, "Config", {{"root", {'x'}}, {"version", cf_version(false)}, {"versions", {'y'}}});
    cas_folder(tokens, "ConfigCAS", {{hex(sha1(active_data)), active_data}, {hex(sha1(active)), active}});
    cas_folder(tokens, "ConfigCASSave", {{id1 + "__configinfo", saved}, {id2 + "__configinfo", saved},
               {id1 + "__" + cfe_root, saved_data}, {id2 + "__" + cfe_root, saved_data}});
    cas_folder(tokens, "Foo.cfe", {{"raw", {'q'}}});
    auto broken = tokens;
    byte_value(broken, 0xfa, "UsersSpr");
    broken.push_back(0xff);
    registry_tail(tokens, {{ext_guid1, u"Foo", sha1(active)}, {ext_guid2, u"FooSave", sha1(active)},
                           {id3, u"Расширение1", sha1(active)}, {id4, long_name, sha1(active)}});
    save(sample, fixture::dt(tokens));
    const auto list = [&] {
        Archive run(api, sample, PK_OM_LIST);
        std::map<std::wstring, std::uint64_t> names;
        tHeaderDataExW h{};
        int status;
        while ((status = api.read(run.handle, &h)) == 0) {
            names.emplace(h.FileName, unpacked(h));
            run.skip();
        }
        check(status == E_END_ARCHIVE, "CFE Unicode catalog ends normally");
        return names;
    };
    {
        const auto n = GetEnvironmentVariableW(L"TMP", nullptr, 0);
        std::wstring old(n, L'\0');
        if (n) check(GetEnvironmentVariableW(L"TMP", old.data(), n) == n - 1, "read temp path");
        struct Restore { const wchar_t* path; ~Restore() { SetEnvironmentVariableW(L"TMP", path); } } restore{n ? old.c_str() : nullptr};
        check(SetEnvironmentVariableW(L"TMP", (base / L"missing-temp").c_str()), "set unavailable temp path");
        const auto names = list();
        check(names.count(L"Config.cf") && names.count(L"ConfigCAS") && names.count(L"ConfigCASSave") && names.count(L"Foo.cfe\\raw"),
              "CFE keeps original paths and Config.cf");
        for (const auto& path : {std::wstring(L"Foo.5d4d0c6b-e806-11f1-a2e0-4ccc6afdec91.cfe"),
                std::wstring(L"FooSave.cfe"), extension_saved_path, std::wstring(L"FooSaveSave.cfe"),
                std::wstring(L"Расширение1.cfe"), long_path})
            check(names.count(path) && names.at(path) > 0, "active and saved CFE in root with correct collision priority");
    }
    const auto find = [&](Archive& run, std::wstring_view wanted) {
        for (;;) {
            const auto h = run.header();
            if (std::wstring_view(h.FileName) == wanted) return unpacked(h);
            run.skip();
        }
    };
    {
        Archive run(api, sample, PK_OM_EXTRACT);
        const auto size = find(run, extension_saved_path);
        auto path = staged.wstring();
        check(run.process(PK_EXTRACT, nullptr, path.data()) == 0, "extract synthesized saved CFE");
        const auto bytes = load(staged);
        check(bytes.size() == size && bytes.find("saved-payload") != bytes.npos && bytes.find("active-payload") == bytes.npos,
              "save export size and selected content");
    }
    {
        Archive run(api, sample, PK_OM_EXTRACT);
        const auto size = find(run, extension_saved_path);
        virtual_progress = 0;
        api.progress(run.handle, cfe_progress);
        check(run.process(PK_TEST) == 0 && virtual_progress == size, "test synthesized CFE through WCX");
    }
    {
        Archive run(api, sample, PK_OM_EXTRACT);
        (void)find(run, extension_saved_path);
        save(staged, {'o','l','d'});
        virtual_progress = 0;
        api.progress(run.handle, cancel_cfe);
        auto path = staged.wstring();
        check(run.process(PK_EXTRACT, nullptr, path.data()) == E_EABORTED && virtual_progress && load(staged) == "old",
              "cancelled CFE extraction preserves destination");
    }
    const auto legacy = api.module.get<decltype(&ReadHeader)>("ReadHeader");
    const auto long_ansi = ansi_path(long_path);
    if (long_ansi.empty() || long_ansi.size() >= sizeof(tHeaderData::FileName)) {
        {
            Archive run(api, sample, PK_OM_LIST);
            (void)find(run, long_path);
            tHeaderData h{};
            check(legacy(run.handle, &h) == E_SMALL_BUF && std::wstring_view(run.header().FileName) == long_path,
                  "narrow retry does not advance a pending Unicode CFE");
        }
        {
            Archive run(api, sample, PK_OM_LIST);
            bool found_ascii = false;
            tHeaderData h{};
            int status;
            while ((status = legacy(run.handle, &h)) == 0) {
                found_ascii |= std::string_view(h.FileName) == "FooSave.cfe";
                run.skip();
            }
            check(status == E_END_ARCHIVE && found_ascii, "classic ANSI enumeration skips unrepresentable CFE only");
        }
    }
    save(sample, fixture::dt(broken));
    const auto raw = list();
    check(raw.count(L"ConfigCAS") && raw.count(L"ConfigCASSave") && raw.count(L"Config.cf") && !raw.count(L"FooSave.cfe"),
          "bad optional registry does not hide raw or CF entries");
}
void virtual_users_cases(const Api& api, const std::filesystem::path& base) {
    using namespace fixture;
    const auto sample = base / L"virtual-users.dt";
    const auto staged = base / L"users-output.csv";
    dt::UserRow first;
    first.id = u"5D4D0C6B-E806-11F1-A2E0-4CCC6AFDEC91";
    first.name = u"Администратор";
    dt::UserRow second;
    second.id = u"44293082-D41A-4A24-BC60-D1D7609C6C37";
    second.name = u"ОтправкаСерверныхОповещений";
    second.descr = u"Заметка";
    for (auto* row : {&first, &second}) {
        row->changed = 639022433310000;
        row->roles_id = 3;
        row->show = true;
        row->data = "757365722D626C6F62";  // The fixture's "user-blob" DATA, not XOR-masked.
    }
    const std::vector<dt::UserRow> rows{first, second};
    const auto expected = dt::users_csv(rows);

    const auto list = [&] {
        Archive run(api, sample, PK_OM_LIST);
        std::map<std::wstring, std::pair<std::uint64_t, bool>> names;  // size, is_directory
        tHeaderDataExW h{};
        int status;
        while ((status = api.read(run.handle, &h)) == 0) {
            names.emplace(h.FileName, std::make_pair(unpacked(h), (h.FileAttr & FILE_ATTRIBUTE_DIRECTORY) != 0));
            run.skip();
        }
        check(status == E_END_ARCHIVE, "Users CSV catalog ends normally");
        return names;
    };
    const auto find = [&](Archive& run, std::wstring_view wanted) {
        for (;;) {
            const auto h = run.header();
            if (std::wstring_view(h.FileName) == wanted) return unpacked(h);
            run.skip();
        }
    };
    const auto build = [&](const std::vector<std::tuple<Guid, std::u16string, std::u16string>>& users) {
        auto tokens = prefix();
        cas_folder(tokens, "Config", {{"root", {'x'}}});
        users_section(tokens, "Users", users);
        save(sample, fixture::dt(tokens));
    };

    build({{ext_guid1, u"Администратор", u""}, {ext_guid2, u"ОтправкаСерверныхОповещений", u"Заметка"}});
    {
        const auto names = list();
        check(names.count(L"Users.csv") && !names.at(L"Users.csv").second && names.at(L"Users.csv").first == expected.size(),
              "Users.csv appears as a file with the exact CSV size");
    }
    {
        Archive run(api, sample, PK_OM_EXTRACT);
        check(find(run, L"Users.csv") == expected.size(), "Users.csv extract size");
        auto path = staged.wstring();
        check(run.process(PK_EXTRACT, nullptr, path.data()) == 0, "extract Users.csv");
        check(load(staged) == expected, "Users.csv bytes match users_csv exactly");
    }
    build({});
    check(list().count(L"Users") && !list().count(L"Users.csv"), "empty Users section yields a dump but no CSV");
    {
        auto tokens = prefix();
        cas_folder(tokens, "Config", {{"root", {'x'}}, {"version", cf_version(true)}, {"versions", {'y'}}});
        byte_value(tokens, 0xfa, "Users"); tokens.push_back(0xff);
        save(sample, fixture::dt(tokens));
        const auto names = list();
        check(names.count(L"Config") && names.at(L"Config").second && names.count(L"Config.cf") &&
              !names.at(L"Config.cf").second, "broken Users keeps raw Config and Config.cf");
        check(!names.count(L"Users.csv") && !names.count(L"Users"), "broken Users yields neither export");
    }
    {
        auto tokens = prefix();
        folder_start(tokens, "Users.csv");
        record_start(tokens, true, "x", 1); byte_value(tokens, 0x9a, "x"); folder_end(tokens);
        users_section(tokens, "Users", {{ext_guid1, u"admin", u""}});
        save(sample, fixture::dt(tokens));
        const auto names = list();
        check(names.count(L"Users.csv") && names.at(L"Users.csv").second && names.count(L"Users.csv\\x"),
              "raw Users.csv group is a directory that wins over the virtual file");
    }
}
int ansi_progress_bytes = 0;
int WINAPI legacy_progress(char* member, int bytes) {
    if (member && std::string_view(member) == "Files\\item.txt") ansi_progress_bytes += bytes;
    return 1;
}
void legacy_cases(const Api& api, const fs::path& base) {
    auto open = api.module.get<decltype(&OpenArchive)>("OpenArchive");
    auto read = api.module.get<decltype(&ReadHeader)>("ReadHeader");
    auto read_ex = api.module.get<decltype(&ReadHeaderEx)>("ReadHeaderEx");
    auto process = api.module.get<decltype(&ProcessFile)>("ProcessFile");
    auto set_volume = api.module.get<decltype(&SetChangeVolProc)>("SetChangeVolProc");
    auto set_progress = api.module.get<decltype(&SetProcessDataProc)>("SetProcessDataProc");
    auto probe = api.module.get<decltype(&CanYouHandleThisFile)>("CanYouHandleThisFile");
    const auto sample = base / L"legacy.dt";
    const auto output = base / L"legacy-output.txt";
    auto archive_name = ansi_path(sample), dest_name = ansi_path(output);
    if (archive_name.empty() || dest_name.empty()) {
        std::cout << "Legacy operations skipped: test root is outside the system code page\n";
        return;
    }
    auto tokens = fixture::prefix();
    fixture::folder_start(tokens, "Files");
    fixture::record_start(tokens, true, "item.txt", 3);
    fixture::byte_value(tokens, 0x9a, "abc");
    fixture::folder_end(tokens);
    fixture::users(tokens);
    fixture::save(sample, fixture::dt(tokens));
    check(probe(archive_name.data()), "ANSI archive probe");
    tOpenArchiveData in{};
    in.ArcName = archive_name.data();
    in.OpenMode = PK_OM_EXTRACT;
    const auto h = open(&in);
    check(h && in.OpenResult == 0, "ANSI archive open");
    struct Close { const Api& api; HANDLE h; ~Close() { api.close(h); } } close{api, h};
    set_volume(h, nullptr);
    ansi_progress_bytes = 0;
    set_progress(h, legacy_progress);
    tHeaderData dir{};
    check(read(h, &dir) == 0 && std::string_view(dir.FileName) == "Files" && (dir.FileAttr & FILE_ATTRIBUTE_DIRECTORY),
          "ANSI classic header");
    check(process(h, PK_SKIP, nullptr, nullptr) == 0, "ANSI skip");
    tHeaderDataEx file{};
    check(read_ex(h, &file) == 0 && std::string_view(file.FileName) == "Files\\item.txt" && file.UnpSize == 3 && !file.UnpSizeHigh,
          "ANSI extended header");
    check(process(h, PK_EXTRACT, nullptr, dest_name.data()) == 0 && load(output) == "abc" && ansi_progress_bytes == 3,
          "ANSI extraction and progress callback");
    check(read(h, &dir) == 0 && std::string_view(dir.FileName) == "CompatibilityMode" && dir.UnpSize == 3,
          "ANSI classic header for the virtual compatibility file");
    check(process(h, PK_SKIP, nullptr, nullptr) == 0, "ANSI skip virtual compatibility file");
    check(read(h, &dir) == 0 && std::string_view(dir.FileName) == "Users", "ANSI sees the empty section dump");
    check(process(h, PK_SKIP, nullptr, nullptr) == 0, "ANSI skip virtual Users file");
    check(read(h, &dir) == E_END_ARCHIVE, "ANSI end of catalog");
}
void legacy_catalog_size_limit() {
    constexpr std::uint64_t large = 0x80000000ULL;
    const std::vector<Item> items{{L"Config.cf", false, 0, large, 0},
                                  {L"ConfigSave.cf", false, 0, large + 1, 1},
                                  {L"Files\\raw", false, 0, 1},
                                  {L"Config\\large-raw", false, 1, large}};
    check(header_item_index<tHeaderData>(items, 0, false) == 2, "legacy clients skip only unrepresentable virtual CFs");
    check(header_item_index<tHeaderDataEx>(items, 0, false) == 0 && header_item_index<tHeaderDataExW>(items, 0, false) == 0,
          "extended clients retain large CF entries on both architectures");
    check(header_item_index<tHeaderData>(items, 1, true) == 1, "a repeated header call does not skip a pending item");
    check(header_item_index<tHeaderData>(items, 3, false) == 3, "does not change existing behavior for oversized raw entries");
    check(header_item_index<tHeaderData>({items[0], items[1]}, 0, false) == 2, "trailing large CFs advance to end of archive");
}
void real_count(const Api& api, const fs::path& path, std::size_t expected, bool expect_saved = false, bool expect_users = false) {
    Archive list(api, path, PK_OM_LIST);
    std::size_t raw = 0;
    bool config = false, saved = false, users = false, compatibility = false;
    std::map<std::wstring, std::uint64_t> extensions;
    for (;;) {
        tHeaderDataExW out{};
        const auto status = api.read(list.handle, &out);
        if (status == E_END_ARCHIVE) break;
        if (status != 0) throw std::runtime_error("real sample ReadHeaderExW error: " + std::to_string(status));
        if ((out.FileAttr & FILE_ATTRIBUTE_DIRECTORY) == 0) {
            const std::wstring_view name(out.FileName);
            if (name == L"Config.cf") config = unpacked(out) > 0;
            else if (name.find(L'\\') == name.npos && name.size() > 4 && name.substr(name.size() - 4) == L".cfe")
                extensions.emplace(name, unpacked(out));
            else if (name == L"ConfigSave.cf") saved = unpacked(out) > 0;
            else if (name == L"Users.csv" || name == L"UsersSpr.csv") users = unpacked(out) > 0;
            else if (name == L"CompatibilityMode") compatibility = unpacked(out) > 0;
            else if (name != L"Users" && name != L"UsersSpr" && name != L"Params\\users.usr.csv") ++raw;
        }
        list.skip();
    }
    check(raw == expected && config && saved == expect_saved && users == expect_users && compatibility,
          "real sample WCX raw count and virtual CF, CSV, and CompatibilityMode entries");
    if (expect_saved) {
        check(extensions.size() == 4 && extensions.at(L"Расширение1.cfe") > 0 && extensions.at(L"Расширение1Save.cfe") == 7760 &&
              extensions.at(L"Расширение2.cfe") == 6283 && extensions.at(L"ФормированиеТестовыхДанных.cfe") == 132922,
              "real sample WCX extension names and reference sizes");
    } else check(extensions.empty(), "sample without CAS has no extension files");
    std::cout << "WCX catalog verified: " << raw << " raw records, " << (saved ? 2 : 1) << " virtual CF and "
              << extensions.size() << " virtual CFE entries\n";
}
void compressed_entry_cases(const Api& api, const fs::path& base) {
    const std::string text = "\xef\xbb\xbf{2,1,}";
    const fixture::Bytes plain(text.begin(), text.end());
    const auto packed = fixture::deflate_stored(plain);
    auto tokens = fixture::prefix();
    fixture::folder_start(tokens, "Params");
    fixture::record_start(tokens, true, "ea13a2c9.si", static_cast<unsigned>(packed.size()));
    tokens.push_back(0x9a);
    tokens.push_back(static_cast<std::uint8_t>(packed.size()));
    tokens.insert(tokens.end(), packed.begin(), packed.end());
    tokens.push_back(0x20);
    fixture::record_start(tokens, false, "plain.inf", 3);
    fixture::byte_value(tokens, 0x9a, "abc");
    tokens.push_back(0x20);
    fixture::record_start(tokens, false, "empty.si", 2);
    tokens.insert(tokens.end(), {0x9a, 2, 0x03, 0x00});
    fixture::folder_end(tokens);
    fixture::users(tokens);
    const auto sample = base / L"compressed.dt";
    fixture::save(sample, fixture::dt(tokens));
    const auto file = base / L"ea13a2c9.si";
    {
        Archive run(api, sample, PK_OM_EXTRACT);
        const auto group = run.header();
        check(std::wstring_view(group.FileName) == L"Params" && (group.FileAttr & FILE_ATTRIBUTE_DIRECTORY),
              "Params directory");
        run.skip();
        const auto header = run.header();
        check(std::wstring_view(header.FileName) == L"Params\\ea13a2c9.si" && unpacked(header) == packed.size(),
              "compressed header keeps stored size");
        auto path = file.wstring();
        check(run.process(PK_EXTRACT, nullptr, path.data()) == 0 && load(file) == text, "compressed entry is inflated");
        const auto plain_header = run.header();
        check(std::wstring_view(plain_header.FileName) == L"Params\\plain.inf" && unpacked(plain_header) == 3,
              "plain header keeps its size");
        auto plain_path = (base / L"plain.inf").wstring();
        check(run.process(PK_EXTRACT, nullptr, plain_path.data()) == 0 && load(base / L"plain.inf") == "abc",
              "plain entry stays raw");
        const auto empty_header = run.header();
        check(std::wstring_view(empty_header.FileName) == L"Params\\empty.si" && unpacked(empty_header) == 2,
              "compressed-empty header keeps stored size");
        auto empty_path = (base / L"empty.si").wstring();
        check(run.process(PK_EXTRACT, nullptr, empty_path.data()) == 0 && load(base / L"empty.si").empty(),
              "compressed-empty entry extracts nothing");
    }
    {
        Archive run(api, sample, PK_OM_EXTRACT);
        (void)run.header();
        run.skip();
        (void)run.header();
        auto path = (base / L"must-not-write.si").wstring();
        check(run.process(PK_TEST, nullptr, path.data()) == 0 && !fs::exists(base / L"must-not-write.si"),
              "compressed test does not write");
    }
    {
        fixture::save(file, {'o', 'l', 'd'});
        Archive run(api, sample, PK_OM_EXTRACT);
        (void)run.header();
        run.skip();
        (void)run.header();
        api.progress(run.handle, cancel_output);
        auto path = file.wstring();
        check(run.process(PK_EXTRACT, nullptr, path.data()) == E_EABORTED && load(file) == "old",
              "cancelled decompression keeps destination");
    }
    {
        fixture::save(file, {'o', 'l', 'd'});
        Archive run(api, sample, PK_OM_EXTRACT);
        (void)run.header();
        run.skip();
        (void)run.header();
        api.progress(run.handle, cancel_probe);
        auto path = file.wstring();
        check(run.process(PK_EXTRACT, nullptr, path.data()) == E_EABORTED && load(file) == "old",
              "cancelled probe keeps destination");
    }
    {
        auto broken = packed;
        broken.pop_back();
        auto t = fixture::prefix();
        fixture::folder_start(t, "Params");
        fixture::record_start(t, true, "broken.si", static_cast<unsigned>(broken.size()));
        t.push_back(0x9a);
        t.push_back(static_cast<std::uint8_t>(broken.size()));
        t.insert(t.end(), broken.begin(), broken.end());
        fixture::folder_end(t);
        fixture::users(t);
        const auto broken_sample = base / L"broken.dt";
        fixture::save(broken_sample, fixture::dt(t));
        Archive run(api, broken_sample, PK_OM_EXTRACT);
        (void)run.header();
        run.skip();
        (void)run.header();
        auto path = (base / L"broken.si").wstring();
        const std::string expected_raw(reinterpret_cast<const char*>(broken.data()), broken.size());
        check(run.process(PK_EXTRACT, nullptr, path.data()) == 0 && load(base / L"broken.si") == expected_raw,
              "incomplete stream is extracted raw");
    }
}
void real_compressed_sample(const Api& api, const fs::path& path) {
    fixture::TempDir dir;
    const auto dest = dir.path / L"ea13a2c9.si";
    Archive run(api, path, PK_OM_EXTRACT);
    for (;;) {
        tHeaderDataExW out{};
        const auto status = api.read(run.handle, &out);
        if (status == E_END_ARCHIVE) throw std::runtime_error("sample .si not found");
        if (status != 0) throw std::runtime_error("sample ReadHeaderExW error: " + std::to_string(status));
        if (std::wstring_view(out.FileName) == L"Params\\ea13a2c9-0c2f-40fa-b855-710387e3271d.si") {
            check(unpacked(out) == 10094, "sample .si stored size");
            auto name = dest.wstring();
            check(run.process(PK_EXTRACT, nullptr, name.data()) == 0, "extract sample .si");
            const auto data = load(dest);
            check(data.size() == 59127 && data.rfind("\xef\xbb\xbf{2,1,", 0) == 0, "sample .si is inflated");
            return;
        }
        run.skip();
    }
}
fixture::Bytes xor_masked(const fixture::Bytes& text, const fixture::Bytes& mask) {
    fixture::Bytes out;
    out.push_back(static_cast<std::uint8_t>(mask.size()));
    out.insert(out.end(), mask.begin(), mask.end());
    for (std::size_t i = 0; i < text.size(); ++i) out.push_back(static_cast<std::uint8_t>(text[i] ^ mask[i % mask.size()]));
    return out;
}
void masked_entry_cases(const Api& api, const fs::path& base) {
    const std::string text = "\xef\xbb\xbf{1,0}";
    const fixture::Bytes plain(text.begin(), text.end());
    const auto packed = xor_masked(plain, {0x10, 0x20, 0x30});
    auto tokens = fixture::prefix();
    fixture::folder_start(tokens, "Params");
    fixture::record_start(tokens, true, "users.usr", static_cast<unsigned>(packed.size()));
    tokens.push_back(0x9a);
    tokens.push_back(static_cast<std::uint8_t>(packed.size()));
    tokens.insert(tokens.end(), packed.begin(), packed.end());
    fixture::folder_end(tokens);
    fixture::users(tokens);
    const auto sample = base / L"masked.dt";
    fixture::save(sample, fixture::dt(tokens));
    const auto file = base / L"users.usr";
    {
        Archive run(api, sample, PK_OM_EXTRACT);
        const auto group = run.header();
        check(std::wstring_view(group.FileName) == L"Params" && (group.FileAttr & FILE_ATTRIBUTE_DIRECTORY),
              "masked Params directory");
        run.skip();
        const auto header = run.header();
        check(std::wstring_view(header.FileName) == L"Params\\users.usr" && unpacked(header) == packed.size(),
              "masked header keeps stored size");
        auto path = file.wstring();
        check(run.process(PK_EXTRACT, nullptr, path.data()) == 0 && load(file) == text, "masked entry is decoded");
    }
    {
        Archive run(api, sample, PK_OM_EXTRACT);
        (void)run.header();
        run.skip();
        (void)run.header();
        auto path = (base / L"masked-test.usr").wstring();
        check(run.process(PK_TEST, nullptr, path.data()) == 0 && !fs::exists(base / L"masked-test.usr"),
              "masked test does not write");
    }
}
void user_export_cases(const Api& api, const fs::path& base) {
    using namespace fixture;
    const auto sample = base / L"user-exports.dt";
    const std::string usr_row = "{11111111-1111-1111-1111-111111111111,\"File user\",\"\",\"\",0,{0},0,1,1,,0,0,\"file-hash1\",\"file-hash2\"}";
    const std::string table_row = "{22222222-2222-2222-2222-222222222222,\"Table user\",\"\",\"\",0,{0},0,0,1,,0,0,\"table-hash1\",\"table-hash2\"}";
    const auto mask = [](const std::string& text) { return xor_masked(Bytes(text.begin(), text.end()), {42, 127, 19}); };
    const std::string usr_text = "\xef\xbb\xbf{1," + usr_row + ",1,1}";
    const auto usr = mask(usr_text);
    const auto table = mask("\xef\xbb\xbf" + table_row);
    const auto build = [&](bool spr, const Bytes& contents, std::string shadow = {}, bool root_shadow = false) {
        auto tokens = prefix();
        Records params;
        if (!contents.empty()) params.push_back({"users.usr", contents});
        if (!shadow.empty()) params.push_back({std::move(shadow), {'x'}});
        if (!params.empty()) cas_folder(tokens, "Params", params);
        if (root_shadow) cas_folder(tokens, "uSeRs", {{"original", {'x'}}});
        if (params.empty() && !root_shadow) cas_folder(tokens, "Files", {{"x", {'x'}}});
        byte_value(tokens, 0xfa, spr ? "UsersSpr" : "Users");
        tokens.push_back(0xc1);
        user_row(tokens, true, ext_guid2, u"Table user", u"", {reinterpret_cast<const char*>(table.data()), table.size()});
        tokens.insert(tokens.end(), {0x20,0x20});
        save(sample, fixture::dt(tokens));
    };
    const auto list = [&] {
        Archive run(api, sample, PK_OM_LIST);
        std::map<std::wstring, tHeaderDataExW> names;
        tHeaderDataExW h{};
        int status;
        while ((status = api.read(run.handle, &h)) == 0) {
            check(names.emplace(h.FileName, h).second, "no duplicate members");
            run.skip();
        }
        check(status == E_END_ARCHIVE, "user exports catalog ends normally");
        return names;
    };
    const auto process = [&](std::wstring_view wanted, int action, std::size_t expected_size, bool transformed_raw = false) {
        Archive run(api, sample, PK_OM_EXTRACT);
        for (;;) {
            const auto h = run.header();
            if (h.FileName != wanted) { run.skip(); continue; }
            check(unpacked(h) == expected_size, "list and extraction report the same virtual size");
            const auto dest = base / ("user-output-" + std::to_string(action) + ".txt");
            auto path = dest.wstring();
            check(run.process(action, nullptr, path.data()) == 0, "process user export");
            if (action == PK_TEST) {
                check(!fs::exists(dest), "PK_TEST does not write the export");
                return std::string{};
            }
            auto bytes = load(dest);
            check(transformed_raw || bytes.size() == expected_size, "virtual output matches advertised length");
            return bytes;
        }
    };
    for (const bool spr : {false, true}) {
        build(spr, usr);
        const auto files = list();
        const auto raw = spr ? L"UsersSpr" : L"Users";
        const auto csv = spr ? L"UsersSpr.csv" : L"Users.csv";
        check(files.count(raw) && files.count(csv) && files.count(L"Params\\users.usr.csv"), "all user exports are listed");
        const auto user_dump = process(raw, PK_EXTRACT, static_cast<std::size_t>(unpacked(files.at(raw))));
        check(user_dump.find(",1,{0," + table_row + "}") != std::string::npos, "dump uses decoded DATA as an unquoted group");
        const auto table_csv = process(csv, PK_EXTRACT, static_cast<std::size_t>(unpacked(files.at(csv))));
        check(table_csv.find("Table user") != std::string::npos && table_csv.find("File user") == std::string::npos &&
              table_csv.find(spr ? ",Data,EAuth,AdmRole,UssPrh,RoleGuids,LanguageId," : ",Data,RoleGuids,LanguageId,") != std::string::npos &&
              table_csv.find(",table-hash1,table-hash2,") != std::string::npos, "table CSV remains independent from .usr");
        const auto n = static_cast<std::size_t>(unpacked(files.at(L"Params\\users.usr.csv")));
        const auto usr_csv = process(L"Params\\users.usr.csv", PK_EXTRACT, n);
        check(usr_csv.find("File user") != std::string::npos && usr_csv.find("Table user") == std::string::npos &&
              usr_csv.find(",file-hash1,file-hash2,") != std::string::npos && usr_csv.find("\"\"file-hash1\"\"") != std::string::npos,
              ".usr CSV has its own row, raw Data and separate hashes");
        process(L"Params\\users.usr.csv", PK_TEST, n);
        check(process(L"Params\\users.usr", PK_EXTRACT, usr.size(), true) == usr_text, "original .usr extraction is unchanged");
    }
    for (const auto& contents : {Bytes{}, Bytes{'x'}, Bytes(1024 * 1024 + 1, 0)}) {
        build(false, contents);
        const auto files = list();
        check(!files.count(L"Params\\users.usr.csv") && files.count(L"Users.csv") && files.count(L"Users") &&
              (contents.empty() || files.count(L"Params\\users.usr")), "optional .usr failure does not hide other entries");
    }
    for (const auto shadow : {"USERS.USR.CSV", "USERS.USR.CSV/child"}) {
        build(false, usr, shadow, true);
        const auto files = list();
        check(!files.count(L"Params\\users.usr.csv") && files.count(L"Params\\USERS.USR.CSV") &&
              !files.count(L"Users") && files.count(L"uSeRs\\original") && files.count(L"Users.csv"),
              "existing files and directories win case-insensitive collisions independently");
    }
}
void real_users_csv(const Api& api, const fs::path& path, bool spr, const std::vector<std::string_view>& needles) {
    fixture::TempDir dir;
    const auto dest = dir.path / L"users.csv";
    Archive run(api, path, PK_OM_EXTRACT);
    for (;;) {
        tHeaderDataExW out{};
        const auto status = api.read(run.handle, &out);
        if (status == E_END_ARCHIVE) throw std::runtime_error("sample Users CSV not found");
        if (status != 0) throw std::runtime_error("sample ReadHeaderExW error: " + std::to_string(status));
        if (std::wstring_view(out.FileName) == (spr ? L"UsersSpr.csv" : L"Users.csv")) {
            auto name = dest.wstring();
            check(run.process(PK_EXTRACT, nullptr, name.data()) == 0, "extract sample Users CSV");
            const auto data = load(dest);
            const std::string header = spr
                ? "Id,Name,Descr,OsName,Changed,RolesId,Show,Data,EAuth,AdmRole,UssPrh,RoleGuids,LanguageId,"
                : "Id,Name,Descr,OsName,Changed,RolesId,Show,Data,RoleGuids,LanguageId,";
            check(data.rfind("\xef\xbb\xbf" + header, 0) == 0, "sample Users CSV header");
            check(data.size() == unpacked(out), "sample Users CSV matches its advertised size");
            for (const auto needle : needles)
                check(data.find(needle) != std::string::npos, "sample Users CSV column and decoded DATA");
            return;
        }
        run.skip();
    }
}
void real_masked_sample(const Api& api, const fs::path& path) {
    fixture::TempDir dir;
    const auto dest = dir.path / L"users.usr";
    Archive run(api, path, PK_OM_EXTRACT);
    for (;;) {
        tHeaderDataExW out{};
        const auto status = api.read(run.handle, &out);
        if (status == E_END_ARCHIVE) throw std::runtime_error("sample users.usr not found");
        if (status != 0) throw std::runtime_error("sample ReadHeaderExW error: " + std::to_string(status));
        if (std::wstring_view(out.FileName) == L"Params\\users.usr") {
            check(unpacked(out) == 483, "sample users.usr stored size");
            auto name = dest.wstring();
            check(run.process(PK_EXTRACT, nullptr, name.data()) == 0, "extract sample users.usr");
            const auto data = load(dest);
            check(data.size() == 458 && data.rfind("\xef\xbb\xbf{1,", 0) == 0 && data.back() == '}',
                  "sample users.usr is decoded");
            return;
        }
        run.skip();
    }
}
}
fixture::Bytes toggle_folders() {
    auto out = fixture::prefix();
    const auto file = [&](std::string_view group, std::string_view name) {
        fixture::folder_start(out, group);
        fixture::record_start(out, true, name, 3);
        fixture::byte_value(out, 0x9a, "xyz");
        fixture::folder_end(out);
    };
    file("Config", "a"); file("ConfigSave", "b"); file("ConfigCAS", "c");
    file("ConfigCASSave", "d"); file("Files", "e");
    fixture::users(out);
    return fixture::dt(out);
}

struct Ini {
    std::filesystem::path path;
    Ini(const std::filesystem::path& dir, std::string_view content) : path(dir / L"dtview.ini") {
        std::ofstream f(path, std::ios::binary | std::ios::trunc);
        f.write(content.data(), static_cast<std::streamsize>(content.size()));
        check(bool(f), "write toggle dtview.ini");
    }
    ~Ini() { std::error_code ec; std::filesystem::remove(path, ec); }
    Ini(const Ini&) = delete;
};

std::map<std::wstring, bool> catalog_names(const Api& api, const std::filesystem::path& sample) {
    Archive run(api, sample, PK_OM_LIST);
    std::map<std::wstring, bool> names;
    tHeaderDataExW h{};
    int status;
    while ((status = api.read(run.handle, &h)) == 0) {
        names.emplace(h.FileName, (h.FileAttr & FILE_ATTRIBUTE_DIRECTORY) != 0);
        run.skip();
    }
    check(status == E_END_ARCHIVE, "toggle catalog ends normally");
    return names;
}

void compatibility_mode_cases(const Api& api, const fs::path& base) {
    const auto sample = base / L"compatibility-mode.dt";
    auto destination = (base / L"compatibility-output").wstring();
    for (const char version : {'2', '3'}) {
        fixture::Bytes tokens;
        fixture::byte_value(tokens, 0x5a, "CompatibilityMode");
        if (version == '2') tokens.push_back(0x83);
        else {
            tokens.push_back(0x8f);
            fixture::le(tokens, 80504, 4);
        }
        fixture::folder_start(tokens, "Config");
        tokens.push_back(0x20);
        fixture::users(tokens);
        fixture::save(sample, fixture::dt(tokens, version));
        const auto names = catalog_names(api, sample);
        check(names.count(L"CompatibilityMode") && !names.at(L"CompatibilityMode"),
              "CompatibilityMode is listed as a root file even with no Folder records");

        const std::string_view expected = version == '2' ? "2\r\n" : "80504\r\n";
        Archive extract(api, sample, PK_OM_EXTRACT);
        const auto h = extract.header();
        check(std::wstring_view(h.FileName) == L"CompatibilityMode" && unpacked(h) == expected.size(),
              "CompatibilityMode header has the exact decimal text size");
        check(extract.process(PK_EXTRACT, nullptr, destination.data()) == 0 && load(destination) == expected,
              "CompatibilityMode extraction returns the original number as text");
    }
    auto tokens = fixture::prefix();
    fixture::folder_start(tokens, "compatibilitymode");
    fixture::record_start(tokens, true, "raw", 1);
    fixture::byte_value(tokens, 0x9a, "x");
    fixture::folder_end(tokens);
    fixture::users(tokens);
    fixture::save(sample, fixture::dt(tokens));
    const auto names = catalog_names(api, sample);
    check(names.count(L"compatibilitymode") && names.at(L"compatibilitymode") &&
          names.count(L"compatibilitymode\\raw") && !names.count(L"CompatibilityMode"),
          "a case-insensitive raw group collision wins over the virtual CompatibilityMode file");
}

void config_folders_toggle_cases(const Api& api, const std::filesystem::path& base,
                                 const std::filesystem::path& dll_dir) {
    const auto sample = base / L"toggle.dt";
    fixture::save(sample, toggle_folders());

    {
        Ini ini(dll_dir, "[General]\r\nShowConfigFolders=0\r\n");
        const auto names = catalog_names(api, sample);
        check(names.count(L"Config") == 0 && names.count(L"ConfigSave") == 0 &&
              names.count(L"ConfigCAS") == 0 && names.count(L"ConfigCASSave") == 0,
              "service folders hidden");
        check(names.count(L"Files\\e") && !names.at(L"Files\\e"), "ordinary group and file stay visible");
    }
    {
        Ini ini(dll_dir, "[General]\r\nShowConfigFolders=1\r\n");
        const auto names = catalog_names(api, sample);
        check(names.count(L"Config") && names.at(L"Config") && names.count(L"Files") && names.at(L"Files"),
              "service folders shown when enabled");
    }
    {
        Ini ini(dll_dir, "[General]\r\nShowConfigFolders=abc\r\n");
        const auto names = catalog_names(api, sample);
        check(names.count(L"Config") && names.at(L"Config"), "non-numeric value shows folders");
    }
    {
        fixture::save(sample, fixture::dt(configuration(true)));
        Ini ini(dll_dir, "[General]\r\nShowConfigFolders=0\r\n");
        const auto names = catalog_names(api, sample);
        check(names.count(L"Config") == 0 && names.count(L"ConfigSave") == 0 &&
              !names.count(L"Config\\root") && !names.count(L"ConfigSave\\root"),
              "raw config members hidden");
        check(names.count(L"Config.cf") && !names.at(L"Config.cf") &&
              names.count(L"ConfigSave.cf") && !names.at(L"ConfigSave.cf"),
              "virtual CFs remain when raw folders are hidden");
    }
}

void timestamp_unit_cases() {
    check(wcx::dos_from_dt(0) == 0, "zero DT timestamp has no DOS time");
    check(wcx::dos_from_dt(638397614460000ULL) == 0x58221883, "DT timestamp encodes to DOS date/time");
    check(wcx::dos_from_dt(11) == 0, "pre-epoch DT timestamp is unrepresentable");
    check(wcx::dos_from_dt(UINT64_MAX) == 0, "overflowing DT timestamp is rejected");

    SYSTEMTIME local_st{};
    local_st.wYear = 2024; local_st.wMonth = 1; local_st.wDay = 2; local_st.wHour = 3; local_st.wMinute = 4; local_st.wSecond = 6;
    SYSTEMTIME utc_st{};
    check(TzSpecificLocalTimeToSystemTime(nullptr, &local_st, &utc_st), "local wall clock to UTC");
    FILETIME utc{};
    check(SystemTimeToFileTime(&utc_st, &utc), "UTC to FILETIME");
    check(wcx::dos_from_filetime(utc) == wcx::dos_from_system_time(local_st),
          "archive FILETIME round-trips to local DOS time");
}
void timestamp_integration_cases(const Api& api, const fs::path& base) {
    using namespace fixture;
    const auto list_file_times = [&](const fs::path& sample) {
        Archive run(api, sample, PK_OM_LIST);
        std::map<std::wstring, std::uint32_t> times;
        tHeaderDataExW h{};
        int status;
        while ((status = api.read(run.handle, &h)) == 0) {
            times.emplace(h.FileName, static_cast<std::uint32_t>(h.FileTime));
            run.skip();
        }
        check(status == E_END_ARCHIVE, "timestamp catalog ends normally");
        return times;
    };
    {
        const auto sample = base / L"dated-record.dt";
        auto tokens = prefix();
        folder_start(tokens, "Files");
        record_start_64(tokens, true, "dated.bin", 3, 0, 638397614460000ULL, 0);
        byte_value(tokens, 0x9a, "xyz");
        folder_end(tokens);
        users(tokens);
        save(sample, fixture::dt(tokens));
        const auto times = list_file_times(sample);
        check(times.count(L"Files\\dated.bin") && times.at(L"Files\\dated.bin") == 0x58221883,
              "record modification time surfaces as DOS FileTime");
        check(times.count(L"Files") && times.at(L"Files") == 0, "synthesized directory has no date");
    }
    {
        const auto sample = base / L"dated-virtual.dt";
        save(sample, fixture::dt(configuration(true)));
        SYSTEMTIME local_st{};
        local_st.wYear = 2024; local_st.wMonth = 1; local_st.wDay = 2; local_st.wHour = 3; local_st.wMinute = 4; local_st.wSecond = 6;
        SYSTEMTIME utc_st{};
        check(TzSpecificLocalTimeToSystemTime(nullptr, &local_st, &utc_st), "local wall clock to UTC for archive");
        FILETIME utc{};
        check(SystemTimeToFileTime(&utc_st, &utc), "UTC FILETIME for archive");
        const HANDLE fh = CreateFileW(sample.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
        check(fh != INVALID_HANDLE_VALUE, "open archive to set last-write time");
        check(SetFileTime(fh, nullptr, nullptr, &utc), "set archive last-write time");
        CloseHandle(fh);
        const auto expected = wcx::dos_from_system_time(local_st);
        const auto times = list_file_times(sample);
        check(times.count(L"Config.cf") && times.at(L"Config.cf") == expected,
              "virtual CF uses the archive last-write time");
    }
}

int wmain(int argc, wchar_t** argv) {
    try {
        const bool users_spr_only = argc == 4 && std::wstring_view(argv[2]) == L"--users-spr";
        check(argc == 2 || argc == 4 || argc == 5,
              "WCX DLL path and optionally two or three sample paths, or --users-spr <sample>, required");
        const Api api(argv[1]);
        if (users_spr_only) {
            real_users_csv(api, argv[3], true, {});
        } else if (argc >= 4) {
            real_count(api, argv[2], 3042, false, true);
            real_users_csv(api, argv[2], false, {",2025-12-25 07:08:51,3,1,\"{91a77aa4-"});
            real_masked_sample(api, argv[2]);
            real_count(api, argv[3], 722);
            real_compressed_sample(api, argv[3]);
            if (argc == 5) {
                real_count(api, argv[4], 78987, true, true);
                real_users_csv(api, argv[4], true,
                               {",2026-01-15 09:55:02,123,1,\"{6e3ee1de-", ",1,,4294967296,"});
            }
        } else {
            fixture::TempDir root;
            const auto sandbox_dll = root.path / fs::path(argv[1]).filename();
            std::error_code ec;
            std::filesystem::copy_file(argv[1], sandbox_dll, ec);
            check(!ec, "copy WCX DLL into test sandbox");
            const Api sandbox(sandbox_dll.c_str());
            user_export_cases(sandbox, root.path);
            compatibility_mode_cases(sandbox, root.path);
            cases(sandbox, root.path);
            compressed_entry_cases(sandbox, root.path);
            masked_entry_cases(sandbox, root.path);
            virtual_cf_cases(sandbox, root.path);
            virtual_cfe_cases(sandbox, root.path);
            virtual_users_cases(sandbox, root.path);
            legacy_cases(sandbox, root.path);
            legacy_catalog_size_limit();
            timestamp_unit_cases();
            timestamp_integration_cases(sandbox, root.path);
            config_folders_toggle_cases(sandbox, root.path, root.path);
        }
        return 0;
    } catch (const std::exception& err) { std::cerr << err.what() << '\n'; return 1; }
}
