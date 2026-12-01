#include "wcx/catalog.hpp"
#include "wcx/timestamp.hpp"
#include "dt/extension_registry.hpp"
#include "dt/inflate.hpp"
#include "dt/xor_mask.hpp"
#include "dt/users.hpp"
#include "dt/user_record.hpp"
#include "windows/storage.hpp"
#include "wcx/settings.hpp"
#include <algorithm>
#include <iterator>
#include <memory>
#include <new>
#include <set>
#include <string_view>

namespace {
using namespace wcx;
namespace fs = std::filesystem;
struct Status { int code; };
int exception_status() noexcept {
    try { throw; }
    catch (const Status& err) { return err.code; }
    catch (const dt::Error& err) {
        switch (err.fault) {
        case dt::Fault::open: return E_EOPEN;
        case dt::Fault::read: return E_EREAD;
        case dt::Fault::unknown_format: return E_UNKNOWN_FORMAT;
        case dt::Fault::unsupported: return E_NOT_SUPPORTED;
        case dt::Fault::corrupt: return E_BAD_ARCHIVE;
        case dt::Fault::limit: return E_TOO_MANY_FILES;
        }
    }
    catch (const dtwin::Error& err) {
        switch (err.fault) {
        case dtwin::Fault::invalid_path: return E_BAD_ARCHIVE;
        case dtwin::Fault::create: return E_ECREATE;
        case dtwin::Fault::read: return E_EREAD;
        case dtwin::Fault::write: return E_EWRITE;
        }
    }
    catch (const std::bad_alloc&) { return E_NO_MEMORY; }
    catch (...) { return E_BAD_ARCHIVE; }
    return E_BAD_ARCHIVE;
}
bool supported(char version) noexcept {
    return version >= '1' && version <= '3' && dt::supported_versions()[static_cast<unsigned>(version - '1')];
}
std::wstring from_ansi(const char* text, int error) {
    if (!text) return {};
    const int n = MultiByteToWideChar(CP_ACP, MB_ERR_INVALID_CHARS, text, -1, nullptr, 0);
    if (!n) throw Status{error};
    std::wstring result(static_cast<std::size_t>(n), L'\0');
    if (!MultiByteToWideChar(CP_ACP, MB_ERR_INVALID_CHARS, text, -1, result.data(), n)) throw Status{error};
    result.pop_back();
    return result;
}
std::string to_ansi(const std::wstring& text) {
    const auto codepage = GetACP();
    const auto flags = codepage == CP_UTF8 ? WC_ERR_INVALID_CHARS : WC_NO_BEST_FIT_CHARS;
    BOOL replaced = FALSE;
    auto* indicator = codepage == CP_UTF8 ? nullptr : &replaced;
    const int n = WideCharToMultiByte(codepage, flags, text.c_str(), -1, nullptr, 0, nullptr, indicator);
    if (!n || replaced) throw Status{E_SMALL_BUF};
    std::string result(static_cast<std::size_t>(n), '\0');
    if (!WideCharToMultiByte(codepage, flags, text.c_str(), -1, result.data(), n, nullptr, indicator) || replaced)
        throw Status{E_SMALL_BUF};
    result.pop_back();
    return result;
}
struct ArchiveLock {
    const HANDLE handle;
    explicit ArchiveLock(const wchar_t* path) : handle(CreateFileW(path, GENERIC_READ, FILE_SHARE_READ,
        nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr)) {
        if (handle == INVALID_HANDLE_VALUE) throw Status{E_EOPEN};
    }
    ~ArchiveLock() { CloseHandle(handle); }
    ArchiveLock(const ArchiveLock&) = delete;
};
int compare_paths(std::wstring_view a, std::wstring_view b) noexcept {
    return CompareStringOrdinal(a.data(), static_cast<int>(a.size()), b.data(), static_cast<int>(b.size()), TRUE);
}
struct OrdinalLess {
    bool operator()(std::wstring_view a, std::wstring_view b) const noexcept { return compare_paths(a, b) == CSTR_LESS_THAN; }
};
using RootNames = std::set<std::wstring, OrdinalLess>;
bool ascii_iequal(std::u16string_view a, std::u16string_view lowercase) {
    return std::equal(a.begin(), a.end(), lowercase.begin(), lowercase.end(), [](char16_t left, char16_t right) {
        return (left >= u'A' && left <= u'Z' ? left + u'a' - u'A' : left) == right;
    });
}
std::optional<std::wstring> extension_name(const dt::ExtensionRow& row, bool saved, const RootNames& roots) {
    const std::wstring stem(row.name.begin(), row.name.end()), id(row.id.begin(), row.id.end());
    const auto* suffix = saved ? L"Save.cfe" : L".cfe";
    const auto available = [&](const std::wstring& path) {
        return dtwin::valid_member_component(path) && roots.count(path) == 0;
    };
    if (dtwin::valid_member_component(stem)) {
        auto name = stem + suffix;
        if (dtwin::valid_member_component(name)) {
            if (!roots.count(name)) return name;
            name = stem + L'.' + id + suffix;
            if (dtwin::valid_member_component(name)) return roots.count(name) ? std::nullopt : std::optional<std::wstring>(std::move(name));
        }
    }
    auto name = id + suffix;
    if (available(name)) return name;
    return std::nullopt;
}
struct Context {
    const int mode;
    ArchiveLock source_lock;
    dt::Reader reader;
    std::unique_ptr<dtwin::Spool> spool;
    std::vector<Item> items;
    std::vector<dt::CfPlan> virtual_plans;
    std::size_t cursor = 0;
    int failure = 0;
    bool indexed = false, pending = false;
    std::uint32_t archive_time = 0;
    tProcessDataProcW progress_w = nullptr;
    tProcessDataProc progress_a = nullptr;

    Context(const wchar_t* path, int open_mode) : mode(open_mode), source_lock(path), reader(path) {
        if (!supported(reader.version())) throw Status{E_NOT_SUPPORTED};
        FILETIME last_write{};
        if (GetFileTime(source_lock.handle, nullptr, nullptr, &last_write))
            archive_time = dos_from_filetime(last_write);
    }
    void notify(std::wstring* name, int bytes) const {
        if (progress_w) {
            if (!progress_w(name ? name->data() : nullptr, bytes)) throw Status{E_EABORTED};
        } else if (progress_a) {
            std::string narrow;
            if (name) {
                try { narrow = to_ansi(*name); }
                catch (const Status&) { /* The SDK allows a null name when unavailable. */ }
            }
            if (!progress_a(narrow.empty() ? nullptr : narrow.data(), bytes)) throw Status{E_EABORTED};
        }
    }
    void check_scan_cancel() const {
        // Passing zero bytes checks for abort without advancing extraction progress.
        notify(nullptr, 0);
    }
    void index() {
        if (indexed) return;
        if (progress_w || progress_a) reader.set_checkpoint([this, until_check = 0U]() mutable {
            if (until_check == 0) {
                check_scan_cancel();
                until_check = 15;
            } else {
                --until_check;
            }
        });
        std::unique_ptr<dtwin::Spool> store;
        dt::Sink sink;
        if (mode == PK_OM_EXTRACT) {
            store = std::make_unique<dtwin::Spool>();
            sink = [&store](const auto* data, auto n){ store->append(data, n); };
        }
        dt::CasCollector cas;
        dt::FolderBoundary boundary{};
        std::int64_t compatibility_mode{};
        std::optional<std::size_t> usr_index;
        std::string usr_payload;
        const auto files = dt::scan_folders(reader, sink, {
            [&](const dt::Entry& entry, std::size_t i) -> dt::Sink {
                if (!usr_index && entry.size && entry.size <= dt::max_users_usr_bytes &&
                    ascii_iequal(entry.group, u"params") && ascii_iequal(entry.name, u"users.usr")) {
                    usr_index = i;
                    usr_payload.reserve(static_cast<std::size_t>(entry.size));
                    return [&](const auto* bytes, auto count) {
                        usr_payload.append(reinterpret_cast<const char*>(bytes), count);
                    };
                }
                return cas.begin(entry, i);
            }, [&] { cas.end(); }
        }, &boundary, &compatibility_mode);
        check_scan_cancel();
        auto names = dtwin::member_paths(files);
        std::wstring usr_csv_name;
        if (usr_index) {
            const auto& original = names[*usr_index];
            usr_csv_name = original.substr(0, original.find(L'\\') + 1) + L"users.usr.csv";
        }
        const bool show_config = show_config_folders();
        std::vector<Item> catalog;
        std::set<std::wstring> directories;
        catalog.reserve(files.size());
        for (std::size_t i = 0; i < files.size(); ++i) {
            if (i && i % 256 == 0) check_scan_cancel();
            if (!show_config && is_config_group(files[i].group)) continue;
            auto& path = names[i];
            for (auto slash = path.find(L'\\'); slash != std::wstring::npos; slash = path.find(L'\\', slash + 1)) {
                auto parent = path.substr(0, slash);
                if (directories.insert(parent).second) catalog.push_back({std::move(parent), true});
            }
            catalog.push_back({std::move(path), false, files[i].offset, files[i].size, std::nullopt, false,
                               std::string{}, dos_from_dt(files[i].modified)});
        }
        RootNames roots;
        for (const auto& item : catalog) if (item.path.find(L'\\') == item.path.npos) roots.insert(item.path);
        const auto add_text = [&](std::wstring name, std::string text, std::uint32_t file_time) {
            catalog.push_back({std::move(name), false, 0, static_cast<std::uint64_t>(text.size()),
                               std::nullopt, false, std::move(text), file_time});
        };
        if (roots.insert(L"CompatibilityMode").second)
            add_text(L"CompatibilityMode", std::to_string(compatibility_mode) + "\r\n", archive_time);
        if (usr_index && std::none_of(catalog.begin(), catalog.end(), [&](const Item& item) {
                return compare_paths(item.path, usr_csv_name) == CSTR_EQUAL;
            })) {
            if (auto csv = dt::users_usr_csv(usr_payload))
                add_text(std::move(usr_csv_name), std::move(*csv), dos_from_dt(files[*usr_index].modified));
        }
        const auto add_plan = [&](std::wstring name, dt::CfPlan plan, bool cfe = false) {
            roots.insert(name);
            catalog.push_back({std::move(name), false, 0, plan.size(), virtual_plans.size(), cfe, std::string{}, archive_time});
            virtual_plans.push_back(std::move(plan));
        };
        for (const bool saved : {false, true}) {
            check_scan_cancel();
            std::wstring name = saved ? L"ConfigSave.cf" : L"Config.cf";
            if (roots.count(name)) continue;
            if (const auto selected = dt::select_cf(files, saved)) {
                if (auto plan = dt::plan_cf(files, *selected)) add_plan(std::move(name), std::move(*plan));
            }
        }
        const bool spr = boundary == dt::FolderBoundary::users_spr;
        const std::wstring dump_name = spr ? L"UsersSpr" : L"Users";
        std::optional<std::string> brace_dump;
        try {
            auto users = dt::read_users(reader, boundary, [this] { check_scan_cancel(); },
                                        roots.count(dump_name) ? nullptr : &brace_dump);
            if (brace_dump && roots.insert(dump_name).second)
                add_text(dump_name, std::move(*brace_dump), archive_time);
            const std::wstring csv_name = spr ? L"UsersSpr.csv" : L"Users.csv";
            if (!users.empty() && roots.insert(csv_name).second)
                add_text(csv_name, dt::users_csv(users, spr), archive_time);
        } catch (const dt::Error&) { /* Malformed Users: no exports; the tail after it is also hidden. */ }
        std::vector<dt::ExtensionRow> extensions;
        if (std::any_of(files.begin(), files.end(), [](const auto& e) { return e.group == u"ConfigCAS"; })) {
            try { extensions = dt::read_extension_registry(reader, boundary, [this] { check_scan_cancel(); }); }
            catch (const dt::Error&) { /* Unsupported optional tail must not hide Folder entries or CFs. */ }
        }
        reader.set_checkpoint({});
        const auto original_items = catalog.size(), original_plans = virtual_plans.size();
        std::size_t remaining_work = 200000, remaining_records = 100000, remaining_units = 4 * 1024 * 1024;
        const auto add_extensions = [&](bool saved) {
            for (const auto& extension : extensions) {
                check_scan_cancel();
                auto name = extension_name(extension, saved, roots);
                if (!name) continue;
                std::optional<dt::CfSelection> selected;
                try { selected = dt::select_cfe(files, cas, extension, saved, &remaining_work); }
                catch (const dt::Error& error) {
                    if (error.fault == dt::Fault::limit) return false;
                    throw;
                }
                if (!selected) continue;
                std::size_t units = 0;
                for (const auto& internal : selected->names) units += internal.size();
                if (selected->indices.size() > remaining_records || units > remaining_units) return false;
                if (auto plan = dt::plan_cf(files, *selected)) {
                    add_plan(std::move(*name), std::move(*plan), true);
                    remaining_records -= selected->indices.size();
                    remaining_units -= units;
                }
            }
            return true;
        };
        if (!add_extensions(false) || !add_extensions(true)) {
            // Don't expose only the subset encountered before exhaustion of the optional CFE budget.
            catalog.resize(original_items);
            virtual_plans.erase(virtual_plans.begin() + original_plans, virtual_plans.end());
        }
        check_scan_cancel();
        spool = std::move(store);
        items = std::move(catalog);
        indexed = true;
    }
    int fail(int error) noexcept {
        pending = false;
        reader.set_checkpoint({});
        spool.reset();
        failure = error;
        return error;
    }
};
Context* context(HANDLE h) noexcept {
    return h != INVALID_HANDLE_VALUE ? static_cast<Context*>(h) : nullptr;
}
template<class Char, std::size_t N>
void copy_name(Char (&dest)[N], const std::basic_string<Char>& name) {
    if (name.size() >= N) throw Status{E_SMALL_BUF};
    std::copy(name.begin(), name.end(), dest);
    dest[name.size()] = {};
}
template<class Header, class Char>
void common_header(Header& out, const Item& item, const std::basic_string<Char>& name) {
    copy_name(out.FileName, name);
    out.ArcName[0] = {};
    out.PackSize = 0;  // No independent packed stream for the entry.
    out.Flags = out.HostOS = out.FileCRC = out.UnpVer = out.Method = 0;
    out.FileTime = static_cast<int>(item.file_time);
    out.FileAttr = item.directory ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_ARCHIVE;
    out.CmtSize = out.CmtState = 0;
}
template<class Header, class Char>
void extended_header(Header& out, const Item& item, const std::basic_string<Char>& name) {
    common_header(out, item, name);
    out.PackSizeHigh = 0;
    out.UnpSize = static_cast<unsigned>(item.size);
    out.UnpSizeHigh = static_cast<unsigned>(item.size >> 32);
    std::fill(std::begin(out.Reserved), std::end(out.Reserved), '\0');
}
void header(tHeaderDataExW& out, const Item& item) { extended_header(out, item, item.path); }
void header(tHeaderDataEx& out, const Item& item) { extended_header(out, item, to_ansi(item.path)); }
void header(tHeaderData& out, const Item& item) {
    if (!fits_classic_header(item)) throw Status{E_SMALL_BUF};
    common_header(out, item, to_ansi(item.path));
    out.UnpSize = static_cast<int>(item.size);
}
template<class Header>
int read_header(HANDLE h, Header* out) noexcept {
    auto* ctx = context(h);
    if (!ctx) return E_BAD_ARCHIVE;
    if (ctx->failure) return ctx->failure;
    if (!out) return E_SMALL_BUF;
    try {
        ctx->index();
        for (;;) {
            ctx->cursor = header_item_index<Header>(ctx->items, ctx->cursor, ctx->pending);
            if (ctx->cursor == ctx->items.size()) return E_END_ARCHIVE;
            const auto& item = ctx->items[ctx->cursor];
            if constexpr (std::is_same_v<Header, tHeaderData>) {
                // An extended header may already have exposed this item to the caller.
                if (oversized_virtual_item(item)) return E_SMALL_BUF;
            }
            try {
                header(*out, item);
            } catch (const Status& error) {
                if (!item.is_cfe || error.code != E_SMALL_BUF) throw;
                if (ctx->pending) return E_SMALL_BUF;
                ++ctx->cursor;  // An ANSI name may not fit or round-trip; leave original entries unchanged.
                continue;
            }
            ctx->pending = true;
            return 0;
        }
    } catch (...) { return ctx->fail(exception_status()); }
}
fs::path target(const WCHAR* dir, const WCHAR* name) {
    try { return dtwin::destination(dir, name); }
    catch (const dtwin::Error&) { throw Status{E_ECREATE}; }
}
int process(Context& ctx, int op, const WCHAR* dir, const WCHAR* name) {
    if (ctx.failure) return ctx.failure;
    if (!ctx.pending) return E_BAD_ARCHIVE;
    if (op != PK_SKIP && op != PK_TEST && op != PK_EXTRACT) return E_NOT_SUPPORTED;
    if (ctx.mode == PK_OM_LIST && op != PK_SKIP) return E_NOT_SUPPORTED;
    const auto& item = ctx.items[ctx.cursor];
    if (op == PK_EXTRACT && item.directory) {
        dtwin::create_directory(target(dir, name));
    } else if (op != PK_SKIP && !item.directory) {
        std::unique_ptr<dtwin::Output> output;
        if (op == PK_EXTRACT) output = std::make_unique<dtwin::Output>(target(dir, name));
        auto progress_name = item.path;
        const dt::Sink sink = [&](const auto* data, auto n) {
            if (output) output->append(data, n);
            ctx.notify(&progress_name, static_cast<int>(n));
        };
        if (item.plan_index) {
            dt::write_cf(ctx.virtual_plans[*item.plan_index], [&](auto offset, auto length, const dt::Sink& copy) {
                ctx.spool->copy(offset, length, copy);
            }, sink);
        } else if (!item.in_memory.empty()) {
            sink(reinterpret_cast<const std::uint8_t*>(item.in_memory.data()), item.in_memory.size());
        } else {
            const dt::InflateRead read = [&](std::uint64_t offset, std::uint64_t length, const dt::Sink& copy) {
                ctx.spool->copy(offset, length, [&](const auto* data, auto n) {
                    ctx.check_scan_cancel();
                    copy(data, n);
                });
            };
            const dt::InflateRead counted = [&](std::uint64_t offset, std::uint64_t length, const dt::Sink& copy) {
                ctx.spool->copy(offset, length, [&](const auto* data, auto n) {
                    copy(data, n);
                    ctx.notify(&progress_name, static_cast<int>(n));
                });
            };
            const dt::Sink write = [&](const auto* data, auto n) { if (output) output->append(data, n); };
            if (dt::is_raw_deflate(read, item.offset, item.size)) {
                dt::inflate_raw(counted, item.offset, item.size, write);
            } else if (dt::is_xor_masked(read, item.offset, item.size)) {
                dt::unmask_xor(counted, item.offset, item.size, write);
            } else {
                ctx.spool->copy(item.offset, item.size, sink);
            }
        }
        if (!item.size) ctx.notify(&progress_name, 0);
        if (output) output->commit();
    }
    ctx.pending = false;
    ++ctx.cursor;
    return 0;
}
}

extern "C" {
HANDLE WINAPI OpenArchiveW(wcx::tOpenArchiveDataW* input) noexcept {
    if (!input) return nullptr;
    input->CmtSize = input->CmtState = 0;
    try {
        if (!input->ArcName || !*input->ArcName) throw Status{wcx::E_EOPEN};
        if (input->OpenMode != wcx::PK_OM_LIST && input->OpenMode != wcx::PK_OM_EXTRACT) throw Status{wcx::E_NOT_SUPPORTED};
        auto archive = std::make_unique<Context>(input->ArcName, input->OpenMode);
        input->OpenResult = 0;
        return archive.release();
    } catch (...) { input->OpenResult = exception_status(); return nullptr; }
}
int WINAPI ReadHeaderExW(HANDLE h, wcx::tHeaderDataExW* out) noexcept { return read_header(h, out); }
int WINAPI ProcessFileW(HANDLE h, int operation, WCHAR* dir, WCHAR* name) noexcept {
    auto* ctx = context(h);
    if (!ctx) return wcx::E_BAD_ARCHIVE;
    try { return process(*ctx, operation, dir, name); }
    catch (...) { return ctx->fail(exception_status()); }
}
int WINAPI CloseArchive(HANDLE h) noexcept { delete context(h); return 0; }
void WINAPI SetChangeVolProcW(HANDLE, wcx::tChangeVolProcW) noexcept {}  // DT is single-volume.
void WINAPI SetProcessDataProcW(HANDLE h, wcx::tProcessDataProcW cb) noexcept {
    if (auto* ctx = context(h)) ctx->progress_w = cb;
}
int WINAPI GetPackerCaps() noexcept { return wcx::PK_CAPS_BY_CONTENT; }
BOOL WINAPI CanYouHandleThisFileW(WCHAR* path) noexcept {
    if (!path || !*path) return FALSE;
    try {
        const auto version = dt::probe(path);
        return version && supported(*version) ? TRUE : FALSE;
    } catch (...) { return FALSE; }
}
HANDLE WINAPI OpenArchive(wcx::tOpenArchiveData* input) noexcept {
    if (!input) return nullptr;
    input->CmtSize = input->CmtState = 0;
    try {
        auto path = from_ansi(input->ArcName, wcx::E_EOPEN);
        wcx::tOpenArchiveDataW wide{};
        wide.ArcName = path.data();
        wide.OpenMode = input->OpenMode;
        const auto archive = OpenArchiveW(&wide);
        input->OpenResult = wide.OpenResult;
        return archive;
    } catch (...) { input->OpenResult = exception_status(); return nullptr; }
}
int WINAPI ReadHeader(HANDLE h, wcx::tHeaderData* out) noexcept { return read_header(h, out); }
int WINAPI ReadHeaderEx(HANDLE h, wcx::tHeaderDataEx* out) noexcept { return read_header(h, out); }
int WINAPI ProcessFile(HANDLE h, int operation, char* dir, char* name) noexcept {
    if (operation != wcx::PK_EXTRACT) return ProcessFileW(h, operation, nullptr, nullptr);
    try {
        auto wide_dir = from_ansi(dir, wcx::E_ECREATE);
        auto wide_name = from_ansi(name, wcx::E_ECREATE);
        return ProcessFileW(h, operation, dir ? wide_dir.data() : nullptr, name ? wide_name.data() : nullptr);
    } catch (...) {
        if (auto* ctx = context(h)) return ctx->fail(exception_status());
        return wcx::E_BAD_ARCHIVE;
    }
}
void WINAPI SetChangeVolProc(HANDLE, wcx::tChangeVolProc) noexcept {}
void WINAPI SetProcessDataProc(HANDLE h, wcx::tProcessDataProc cb) noexcept {
    if (auto* ctx = context(h)) ctx->progress_a = cb;
}
BOOL WINAPI CanYouHandleThisFile(char* path) noexcept {
    try {
        auto wide = from_ansi(path, wcx::E_EOPEN);
        return CanYouHandleThisFileW(wide.data());
    } catch (...) { return FALSE; }
}
}
