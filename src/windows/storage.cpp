#include "windows/storage.hpp"
#include <windows.h>
#include <aclapi.h>
#include <algorithm>
#include <atomic>
#include <cstring>
#include <limits>
#include <new>
#include <utility>

namespace dtwin {
namespace {
namespace fs = std::filesystem;
constexpr DWORD chunk_size = 65536;

class Handle {
public:
    explicit Handle(HANDLE value) noexcept : value_(value) {}
    ~Handle() { close(); }
    Handle(Handle&& other) noexcept : value_(std::exchange(other.value_, INVALID_HANDLE_VALUE)) {}
    Handle& operator=(Handle&&) = delete;
    Handle(const Handle&) = delete;
    HANDLE get() const noexcept { return value_; }
    explicit operator bool() const noexcept { return value_ != INVALID_HANDLE_VALUE; }
    void close() noexcept {
        if (*this) CloseHandle(std::exchange(value_, INVALID_HANDLE_VALUE));
    }
private:
    HANDLE value_;
};
std::wstring extended(const fs::path& valid) {
    return L"\\\\?\\" + valid.native();
}
std::vector<Handle> lock_parents(const fs::path& normalized_parent) {
    auto current = normalized_parent.root_path();
    const auto type = GetDriveTypeW(current.c_str());
    if (type != DRIVE_FIXED && type != DRIVE_REMOVABLE && type != DRIVE_RAMDISK)
        throw Error(Fault::create, "destination must be on a local drive");
    std::vector<Handle> locks;
    const auto lock = [&](const fs::path& directory) {
        // Keep each path component alive and prevent reparse changes while using children.
        Handle h(CreateFileW(extended(directory).c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ, nullptr,
            OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
        BY_HANDLE_FILE_INFORMATION info{};
        if (!h || !GetFileInformationByHandle(h.get(), &info) ||
            (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
            (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0)
            throw Error(Fault::create, "cannot use destination parent directory");
        locks.push_back(std::move(h));
    };
    lock(current);
    for (const auto& part : normalized_parent.relative_path()) {
        if (part.empty()) continue;
        current /= part;
        lock(current);
    }
    return locks;
}
Handle new_temp(const fs::path& dir, DWORD flags, DWORD extra_access = 0) {
    static std::atomic<unsigned long> sequence{0};
    LARGE_INTEGER clock{};
    QueryPerformanceCounter(&clock);
    for (unsigned attempt = 0; attempt < 128; ++attempt) {
        const auto name = L".dtview-" + std::to_wstring(GetCurrentProcessId()) + L"-" +
                          std::to_wstring(clock.QuadPart) + L"-" + std::to_wstring(sequence++) + L".tmp";
        auto path = extended(dir / name);
        Handle file(CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE | DELETE | extra_access,
            0, nullptr, CREATE_NEW, flags, nullptr));
        if (file) return file;
        const auto error = GetLastError();
        if (error != ERROR_FILE_EXISTS && error != ERROR_ALREADY_EXISTS) break;
    }
    throw Error(Fault::create, "cannot create a temporary file");
}
Handle new_spool() {
    std::wstring buffer(32768, L'\0');
    const auto count = GetTempPathW(static_cast<DWORD>(buffer.size()), buffer.data());
    if (!count || count >= buffer.size()) throw Error(Fault::create, "cannot locate user temporary directory");
    try {
        // The placeholder is only for validation; it is never opened or created.
        auto dir = destination(buffer.c_str(), L"placeholder").parent_path();
        auto locks = lock_parents(dir);
        return new_temp(dir, FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE);
    } catch (const Error& err) {
        if (err.fault != Fault::invalid_path) throw;
        throw Error(Fault::create, "invalid user temporary directory");
    }
}
void preserve_destination_dacl(HANDLE output, const std::wstring& target) {
    DWORD flags = 0;
    if (!GetVolumeInformationByHandleW(output, nullptr, 0, nullptr, nullptr, &flags, nullptr, 0))
        throw Error(Fault::write, "cannot determine destination ACL support");
    if (!(flags & FILE_PERSISTENT_ACLS)) return;

    Handle existing(CreateFileW(target.c_str(), READ_CONTROL | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr));
    if (!existing) {
        if (GetLastError() == ERROR_FILE_NOT_FOUND) return;
        throw Error(Fault::write, "cannot read existing destination permissions");
    }
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(existing.get(), &info) ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)))
        throw Error(Fault::write, "destination is not an ordinary file");

    using Descriptor = std::unique_ptr<void, decltype(&LocalFree)>;
    PSECURITY_DESCRIPTOR source = nullptr;
    PSID owner = nullptr;
    PACL acl = nullptr;
    if (GetSecurityInfo(existing.get(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | OWNER_SECURITY_INFORMATION,
                        &owner, nullptr, &acl, nullptr, &source) != ERROR_SUCCESS)
        throw Error(Fault::write, "cannot read destination DACL");
    const Descriptor old(source, &LocalFree);
    PSECURITY_DESCRIPTOR staging = nullptr;
    PSID staging_owner = nullptr;
    if (GetSecurityInfo(output, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
                        &staging_owner, nullptr, nullptr, nullptr, &staging) != ERROR_SUCCESS)
        throw Error(Fault::write, "cannot read temporary file owner");
    const Descriptor staged(staging, &LocalFree);
    // The same ACL can grant different rights to a different owner.
    if (!owner || !staging_owner || !EqualSid(owner, staging_owner))
        throw Error(Fault::write, "cannot preserve destination ownership");
    SECURITY_DESCRIPTOR_CONTROL control{};
    DWORD revision = 0;
    if (!GetSecurityDescriptorControl(old.get(), &control, &revision))
        throw Error(Fault::write, "cannot read destination DACL inheritance");
    const SECURITY_INFORMATION protection = (control & SE_DACL_PROTECTED)
        ? PROTECTED_DACL_SECURITY_INFORMATION : UNPROTECTED_DACL_SECURITY_INFORMATION;
    if (SetSecurityInfo(output, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | protection,
                        nullptr, nullptr, acl, nullptr) != ERROR_SUCCESS)
        throw Error(Fault::write, "cannot preserve destination DACL");
}
void seek(HANDLE h, std::uint64_t bytes, Fault fail) {
    if (bytes > static_cast<std::uint64_t>((std::numeric_limits<LONGLONG>::max)()))
        throw Error(fail, "temporary file offset out of range");
    LARGE_INTEGER pos{};
    pos.QuadPart = static_cast<LONGLONG>(bytes);
    if (!SetFilePointerEx(h, pos, nullptr, FILE_BEGIN)) throw Error(fail, "cannot seek temporary file");
}
void write_all(HANDLE h, const std::uint8_t* data, std::size_t size) {
    while (size) {
        const auto n = static_cast<DWORD>((std::min)(size, static_cast<std::size_t>(chunk_size)));
        DWORD wrote = 0;
        if (!WriteFile(h, data, n, &wrote, nullptr) || wrote != n) throw Error(Fault::write, "cannot write temporary file");
        data += n;
        size -= n;
    }
}
}

void create_directory(const fs::path& path) {
    const auto target = destination(nullptr, path.c_str());
    const auto parents = lock_parents(target.parent_path());
    if (CreateDirectoryW(extended(target).c_str(), nullptr)) return;
    if (GetLastError() != ERROR_ALREADY_EXISTS) throw Error(Fault::create, "cannot create output directory");
    // Never treat an existing link or ordinary file as a directory.
    const auto existing = lock_parents(target);
}

struct Spool::Impl {
    Handle file{new_spool()};
    std::uint64_t size{};
};
Spool::Spool() : impl_(std::make_unique<Impl>()) {}
Spool::~Spool() = default;
std::uint64_t Spool::size() const noexcept { return impl_->size; }
void Spool::append(const std::uint8_t* data, std::size_t count) {
    if (count > static_cast<std::uint64_t>((std::numeric_limits<LONGLONG>::max)()) - impl_->size)
        throw Error(Fault::write, "temporary file size out of range");
    seek(impl_->file.get(), impl_->size, Fault::write);
    write_all(impl_->file.get(), data, count);
    impl_->size += count;
}
void Spool::copy(std::uint64_t offset, std::uint64_t length, const dt::Sink& sink) const {
    if (offset > impl_->size || length > impl_->size - offset) throw Error(Fault::read, "invalid spool range");
    if (!length) return;
    seek(impl_->file.get(), offset, Fault::read);
    std::array<std::uint8_t, chunk_size> buffer;
    while (length) {
        const auto n = static_cast<DWORD>((std::min)(length, static_cast<std::uint64_t>(buffer.size())));
        DWORD got = 0;
        if (!ReadFile(impl_->file.get(), buffer.data(), n, &got, nullptr) || got != n)
            throw Error(Fault::read, "cannot read spool data");
        if (sink) sink(buffer.data(), got);
        length -= got;
    }
}

struct Output::Impl {
    const fs::path path;
    const std::vector<Handle> parents;
    Handle file;
    bool committed = false;
    explicit Impl(const fs::path& p) : path(destination(nullptr, p.c_str())), parents(lock_parents(path.parent_path())),
        file(new_temp(path.parent_path(), FILE_ATTRIBUTE_NORMAL, WRITE_DAC)) {}
    ~Impl() {
        if (file && !committed) {
            FILE_DISPOSITION_INFO disposition{TRUE};
            SetFileInformationByHandle(file.get(), FileDispositionInfo, &disposition, sizeof(disposition));
        }
    }
};
Output::Output(const fs::path& path) : impl_(std::make_unique<Impl>(path)) {}
Output::~Output() = default;
void Output::append(const std::uint8_t* data, std::size_t count) {
    if (impl_->committed) throw Error(Fault::write, "output already committed");
    write_all(impl_->file.get(), data, count);
}
void Output::commit() {
    if (impl_->committed || !FlushFileBuffers(impl_->file.get())) throw Error(Fault::write, "cannot flush output file");
    const auto target = extended(impl_->path);
    preserve_destination_dacl(impl_->file.get(), target);
    const auto name_bytes = target.size() * sizeof(wchar_t);
    const auto size = sizeof(FILE_RENAME_INFO) + name_bytes;
    auto storage = std::make_unique<std::uint8_t[]>(size);
    auto* info = new (storage.get()) FILE_RENAME_INFO{};
    info->ReplaceIfExists = TRUE;
    info->FileNameLength = static_cast<DWORD>(name_bytes);
    std::memcpy(info->FileName, target.data(), name_bytes);
    if (!SetFileInformationByHandle(impl_->file.get(), FileRenameInfo, info, static_cast<DWORD>(size)))
        throw Error(Fault::write, "cannot commit output file");
    impl_->committed = true;
    impl_->file.close();
}
}
