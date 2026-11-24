#include "windows/paths.hpp"
#include <windows.h>
#include <algorithm>
#include <map>
#include <string_view>

namespace dtwin {
namespace {
using View = std::wstring_view;
[[noreturn]] void invalid(const char* why) { throw Error(Fault::invalid_path, why); }

int windows_compare(View left, View right) noexcept {
    return CompareStringOrdinal(left.data(), static_cast<int>(left.size()),
                                right.data(), static_cast<int>(right.size()), TRUE);
}
struct CaseLess {
    bool operator()(const std::wstring& left, const std::wstring& right) const noexcept {
        return windows_compare(left, right) == CSTR_LESS_THAN;
    }
};

bool device_name(View value) {
    auto base = value.substr(0, value.find(L'.'));
    while (!base.empty() && base.back() == L' ') base.remove_suffix(1);
    if (base.empty()) return false;
    for (View reserved : {L"CON", L"PRN", L"AUX", L"NUL", L"CLOCK$", L"CONIN$", L"CONOUT$"}) {
        if (windows_compare(base, reserved) == CSTR_EQUAL) return true;
    }
    if (base.size() != 4) return false;
    const auto digit = base.back();
    if ((digit < L'0' || digit > L'9') && digit != L'¹' && digit != L'²' && digit != L'³') return false;
    const auto prefix = base.substr(0, 3);
    return windows_compare(prefix, L"COM") == CSTR_EQUAL || windows_compare(prefix, L"LPT") == CSTR_EQUAL;
}
void component(View value) {
    if (value.empty() || value.size() > 255 || value.back() == L'.' || value.back() == L' ')
        invalid("invalid Windows path component");
    constexpr View reserved = L"<>:\"/\\|?*";
    for (std::size_t i = 0; i < value.size(); ++i) {
        const auto c = value[i];
        if (c < 32 || reserved.find(c) != View::npos) invalid("reserved Windows path character");
        if (c >= 0xd800 && c <= 0xdbff) {
            if (++i == value.size() || value[i] < 0xdc00 || value[i] > 0xdfff) invalid("invalid UTF-16 path");
        } else if (c >= 0xdc00 && c <= 0xdfff) {
            invalid("invalid UTF-16 path");
        }
    }
    if (device_name(value)) invalid("reserved Windows device name");
}

void absolute_path(std::wstring& path, bool directory) {
    const auto letter = path.empty() ? L'\0' : path[0];
    if (path.size() < 3 || path.size() > 32760 || !((letter >= L'A' && letter <= L'Z') || (letter >= L'a' && letter <= L'z')) || path[1] != L':')
        invalid("expected an absolute drive path");
    std::replace(path.begin(), path.end(), L'/', L'\\');
    if (path[2] != L'\\') invalid("expected an absolute drive path");
    if (directory && path.size() > 3 && path.back() == L'\\') path.pop_back();
    if (path.size() == 3 && directory) return;
    const View view(path);
    std::size_t start = 3;
    for (;;) {
        const auto end = view.find(L'\\', start);
        component(view.substr(start, end == View::npos ? end : end - start));
        if (end == View::npos) return;
        start = end + 1;
    }
}
}

std::vector<std::wstring> member_paths(const std::vector<dt::Entry>& entries) {
    constexpr std::size_t max_nodes = 200000, max_path_units = 8 * 1024 * 1024;
    std::map<std::wstring, bool, CaseLess> nodes;  // Value is true for directories.
    std::size_t path_units = 0;
    const auto insert = [&](const std::wstring& path, bool directory) {
        if (path.size() >= 1024) invalid("WCX path buffer size exceeded");
        const auto [at, inserted] = nodes.emplace(path, directory);
        if (!inserted && (!directory || !at->second || at->first != path))
            invalid("conflicting archive member paths");
        if (inserted) {
            path_units += path.size();
            if (nodes.size() > max_nodes || path_units > max_path_units)
                invalid("expanded catalog path limit exceeded");
        }
    };
    std::vector<std::wstring> result;
    result.reserve(entries.size());
    for (const auto& entry : entries) {
        std::wstring path(entry.group.begin(), entry.group.end());
        component(path);
        insert(path, true);
        const std::wstring name(entry.name.begin(), entry.name.end());
        const View view(name);
        std::size_t start = 0;
        for (;;) {
            const auto end = view.find(L'/', start);
            const auto part = view.substr(start, end == View::npos ? end : end - start);
            component(part);
            path += L'\\';
            path.append(part);
            insert(path, end != View::npos);
            if (end == View::npos) break;
            start = end + 1;
        }
        result.push_back(std::move(path));
    }
    return result;
}

bool valid_member_component(std::wstring_view name) {
    try { component(name); }
    catch (const Error&) { return false; }
    return true;
}

std::filesystem::path destination(const wchar_t* dir, const wchar_t* name) {
    if (!name || !*name) invalid("missing destination file name");
    if (!dir) {
        std::wstring full(name);
        absolute_path(full, false);
        return full;
    }
    component(name);
    std::wstring full(dir);
    absolute_path(full, true);
    if (full.back() != L'\\') full += L'\\';
    full += name;
    if (full.size() > 32760) invalid("destination path too long");
    return full;
}
}
