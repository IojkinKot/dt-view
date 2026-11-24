#include "wcx/sdk.hpp"
#include "windows/storage.hpp"
#include <algorithm>
#include <iterator>
#include <limits>
#include <memory>
#include <new>
#include <set>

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
struct Item {
    std::wstring path;
    bool directory;
    std::uint64_t offset = 0, size = 0;
};
struct Context {
    const int mode;
    ArchiveLock source_lock;
    dt::Reader reader;
    std::unique_ptr<dtwin::Spool> spool;
    std::vector<Item> items;
    std::size_t cursor = 0;
    int failure = 0;
    bool indexed = false, pending = false;
    tProcessDataProcW progress_w = nullptr;
    tProcessDataProc progress_a = nullptr;

    Context(const wchar_t* path, int open_mode) : mode(open_mode), source_lock(path), reader(path) {
        if (!supported(reader.version())) throw Status{E_NOT_SUPPORTED};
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
        const auto files = dt::scan_folders(reader, sink);
        reader.set_checkpoint({});
        check_scan_cancel();
        auto names = dtwin::member_paths(files);
        std::vector<Item> catalog;
        std::set<std::wstring> directories;
        catalog.reserve(files.size());
        for (std::size_t i = 0; i < files.size(); ++i) {
            if (i && i % 256 == 0) check_scan_cancel();
            auto& path = names[i];
            for (auto slash = path.find(L'\\'); slash != std::wstring::npos; slash = path.find(L'\\', slash + 1)) {
                auto parent = path.substr(0, slash);
                if (directories.insert(parent).second) catalog.push_back({std::move(parent), true});
            }
            catalog.push_back({std::move(path), false, files[i].offset, files[i].size});
        }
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
    out.Flags = out.HostOS = out.FileCRC = out.FileTime = out.UnpVer = out.Method = 0;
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
    if (item.size > static_cast<std::uint64_t>((std::numeric_limits<int>::max)())) throw Status{E_SMALL_BUF};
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
        if (ctx->cursor == ctx->items.size()) return E_END_ARCHIVE;
        header(*out, ctx->items[ctx->cursor]);
        ctx->pending = true;
        return 0;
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
        ctx.spool->copy(item.offset, item.size, [&](const auto* data, auto n) {
            if (output) output->append(data, n);
            ctx.notify(&progress_name, static_cast<int>(n));
        });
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
