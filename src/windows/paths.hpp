#pragma once
#include "dt/folder.hpp"

namespace dtwin {
enum class Fault { invalid_path, create, read, write };
class Error final : public std::runtime_error {
public:
    Error(Fault fault, const char* message) : std::runtime_error(message), fault(fault) {}
    const Fault fault;
};
std::vector<std::wstring> member_paths(const std::vector<dt::Entry>& entries);
std::filesystem::path destination(const wchar_t* dir, const wchar_t* name);
}
