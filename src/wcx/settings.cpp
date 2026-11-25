#include "wcx/settings.hpp"
#include <windows.h>
#include <cwchar>
#include <string>

namespace wcx {
namespace {
std::wstring module_directory() {
    HMODULE module = nullptr;
    static const int anchor = 0;  // Address inside this module's image.
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                            reinterpret_cast<LPCWSTR>(&anchor), &module) || !module)
        return {};
    std::wstring path(MAX_PATH, L'\0');
    for (;;) {
        const auto length = GetModuleFileNameW(module, path.data(), static_cast<DWORD>(path.size()));
        if (!length) return {};
        if (length < path.size()) { path.resize(length); break; }
        path.resize(path.size() * 2);
    }
    const auto slash = path.find_last_of(L'\\');
    if (slash == std::wstring::npos) return {};
    path.resize(slash);
    return path;
}
}
bool show_config_folders() {
    const auto directory = module_directory();
    if (directory.empty()) return true;  // Keep the historical, visible layout on failure.
    wchar_t value[32];
    GetPrivateProfileStringW(L"General", L"ShowConfigFolders", L"1", value, 32, (directory + L"\\dtview.ini").c_str());
    return std::wstring_view(value) != L"0";
}
bool is_config_group(std::u16string_view group) {
    return group == u"Config" || group == u"ConfigCAS" || group == u"ConfigSave" || group == u"ConfigCASSave";
}
}
