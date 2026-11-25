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
    wchar_t path[MAX_PATH];
    const auto length = GetModuleFileNameW(module, path, MAX_PATH);
    if (!length || length >= MAX_PATH) return {};
    if (auto* slash = std::wcsrchr(path, L'\\')) *slash = L'\0';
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
