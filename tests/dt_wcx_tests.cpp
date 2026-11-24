#include "folder_fixture.hpp"
#include "wcx/sdk.hpp"
#include <cstring>
#include <iostream>
#include <iterator>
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
    if (path && std::wstring_view(path) == L"Config\\А.bin") cancelled += n;
    return 0;
}
int indexing_polls = 0;
int WINAPI cancel_indexing(WCHAR*, int) { return ++indexing_polls < 2; }
std::string load(const fs::path& path) {
    std::ifstream file(path, std::ios::binary);
    check(bool(file), "read extracted bytes");
    return {std::istreambuf_iterator<char>(file), {}};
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
    check(read(h, &dir) == E_END_ARCHIVE, "ANSI end of catalog");
}
void real_count(const Api& api, const fs::path& path, std::size_t expected) {
    Archive list(api, path, PK_OM_LIST);
    std::size_t files = 0;
    for (;;) {
        tHeaderDataExW out{};
        const auto status = api.read(list.handle, &out);
        if (status == E_END_ARCHIVE) break;
        if (status != 0) throw std::runtime_error("real sample ReadHeaderExW error: " + std::to_string(status));
        files += (out.FileAttr & FILE_ATTRIBUTE_DIRECTORY) == 0;
        list.skip();
    }
    check(files == expected, "real sample WCX file count");
    std::cout << "WCX catalog verified: " << files << " files\n";
}
}
int wmain(int argc, wchar_t** argv) {
    try {
        check(argc == 2 || argc == 4 || argc == 5, "WCX DLL path and optionally two or three sample paths required");
        const Api api(argv[1]);
        if (argc >= 4) {
            real_count(api, argv[2], 3042);
            real_count(api, argv[3], 722);
            if (argc == 5) real_count(api, argv[4], 78955);
        } else {
            fixture::TempDir root;
            cases(api, root.path);
            legacy_cases(api, root.path);
        }
        return 0;
    } catch (const std::exception& err) { std::cerr << err.what() << '\n'; return 1; }
}
