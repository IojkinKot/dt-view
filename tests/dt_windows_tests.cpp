#include "dt_fixture.hpp"
#include "windows/paths.hpp"
#include "windows/storage.hpp"
#include <aclapi.h>
#include <sddl.h>
#include <cstring>
#include <iostream>
#include <memory>
#include <iterator>

using fixture::check;
namespace fs = std::filesystem;
namespace {
std::string load(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    check(bool(in), "read test file");
    return {std::istreambuf_iterator<char>(in), {}};
}
template<class Fn> void rejects(dtwin::Fault want, Fn fn, const char* what) {
    try { fn(); }
    catch (const dtwin::Error& e) { check(e.fault == want, what); return; }
    throw std::runtime_error(what);
}
void test_paths(const fs::path& base) {
    const auto paths = dtwin::member_paths({{u"Config",u"файл.bin",0,0},{u"Files",u"sub/item.bin",0,0}});
    check(paths == std::vector<std::wstring>{L"Config\\файл.bin", L"Files\\sub\\item.bin"}, "Unicode and nested paths");
    for (auto name : {u"CON.txt", u"com¹.dat", u"test.", u"test ", u"/abs", u"sub//item", u"sub/../item", u"sub/./item", u"sub\\item", u"item:stream", u""}) {
        rejects(dtwin::Fault::invalid_path, [&]{ dtwin::member_paths({{u"Files",name,0,0}}); }, "reject unsafe member name");
    }
    rejects(dtwin::Fault::invalid_path, []{ dtwin::member_paths({{u"Sub/Group",u"item",0,0}}); }, "group is a single component");
    for (auto entries : {std::vector<dt::Entry>{{u"Files",u"item",0,0},{u"Files",u"ITEM",0,0}},
                         std::vector<dt::Entry>{{u"Files",u"dir/item",0,0},{u"Files",u"dir",0,0}},
                         std::vector<dt::Entry>{{u"Files",u"dir",0,0},{u"Files",u"dir/item",0,0}},
                         std::vector<dt::Entry>{{u"Files",u"Dir/a",0,0},{u"Files",u"dir/b",0,0}},
                         std::vector<dt::Entry>{{u"Files",u"a",0,0},{u"FILES",u"b",0,0}}}) {
        rejects(dtwin::Fault::invalid_path, [&]{ dtwin::member_paths(entries); }, "reject colliding member paths");
    }
    const auto full = base / L"путь.bin";
    check(dtwin::destination(nullptr, full.c_str()) == full, "host passes full destination");
    const auto dir = base.wstring() + L"\\";
    check(dtwin::destination(dir.c_str(), L"путь.bin") == full, "host passes directory and basename");
    rejects(dtwin::Fault::invalid_path, [&]{ dtwin::destination(dir.c_str(), L"..\\file"); }, "reject relative traversal");
    rejects(dtwin::Fault::invalid_path, [&]{ dtwin::destination(nullptr, L"C:relative"); }, "reject drive-relative path");
    rejects(dtwin::Fault::invalid_path, [&]{ dtwin::destination(nullptr, L"\\\\?\\C:\\file"); }, "reject device namespace");
}
void test_catalog_budget(const fs::path&) {
    std::vector<dt::Entry> entries;
    for (unsigned i = 0; i < 6000; ++i) {
        const auto id = std::to_string(i);
        std::u16string name(id.begin(), id.end());
        name.append(160, u'p');
        for (unsigned depth = 0; depth < 8; ++depth) name += u"/subdir01";
        name += u"/file";
        entries.push_back({u"Files", std::move(name), 0, 0});
    }
    rejects(dtwin::Fault::invalid_path, [&]{ dtwin::member_paths(entries); }, "bound generated directory path memory");
}
void test_spool() {
    dtwin::Spool spool;
    const std::uint8_t data[] = {'a','b','c','d','e','f'};
    spool.append(data, sizeof(data));
    check(spool.size() == 6, "track spool size");
    std::string contents;
    spool.copy(2, 3, [&](const auto* p, auto n){ contents.append(reinterpret_cast<const char*>(p), n); });
    check(contents == "cde", "spool_copies_only_selected_range");
    spool.copy(6, 0, [](const auto*, auto){ throw std::runtime_error("empty range emitted data"); });
    rejects(dtwin::Fault::read, [&]{ spool.copy(6, 1, [](const auto*, auto){}); }, "bounds of spool range");
    spool.append(data, 1);
    spool.copy(6, 1, [&](const auto* p, auto n){ check(n == 1 && *p == 'a', "append resumes at end after copy"); });
}
void test_output(const fs::path& base) {
    const auto path = base / L"извлечённый.bin";
    fixture::save(path, {'o','l','d'});
    const std::uint8_t replacement[] = {'n','e','w'};
    {
        dtwin::Output pending(path);
        pending.append(replacement, sizeof(replacement));
        check(load(path) == "old", "old file visible before commit");
    }
    check(load(path) == "old", "failed_output_keeps_original");
    check(std::distance(fs::directory_iterator(base), fs::directory_iterator{}) == 1, "cleanup abandoned sibling");
    {
        dtwin::Output output(path);
        output.append(replacement, sizeof(replacement));
        output.commit();
    }
    check(load(path) == "new", "committed_output_replaces_original");
    check(std::distance(fs::directory_iterator(base), fs::directory_iterator{}) == 1, "rename leaves only final file");
    const auto link = base / L"linked";
    std::error_code error;
    fs::create_directory_symlink(base, link, error);
    if (!error) {
        rejects(dtwin::Fault::create, [&]{ dtwin::Output output(link / L"unwanted"); }, "reject reparse-point parent");
        check(!fs::exists(base / L"unwanted"), "no redirected output");
    } else {
        std::cout << "Directory symlink test skipped: Windows did not grant creation rights\n";
    }
}
void test_protected_dacl(const fs::path& base) {
    auto path = (base / L"protected.bin").wstring();
    DWORD fs_flags = 0;
    check(GetVolumeInformationW(base.root_path().c_str(), nullptr, 0, nullptr, nullptr, &fs_flags, nullptr, 0) != FALSE,
          "query test volume flags");
    if (!(fs_flags & FILE_PERSISTENT_ACLS)) {
        std::cout << "DACL test skipped: test volume does not store ACLs\n";
        return;
    }
    fixture::save(path, {'o','l','d'});
    using Descriptor = std::unique_ptr<void, decltype(&LocalFree)>;
    PSECURITY_DESCRIPTOR raw = nullptr;
    check(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;FA;;;OW)", SDDL_REVISION_1, &raw, nullptr) != FALSE,
          "construct protected test DACL for file owner");
    Descriptor expected(raw, &LocalFree);
    check(SetFileSecurityW(path.c_str(), DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, expected.get()) != FALSE,
          "set protected DACL on synthetic destination");
    const auto assert_dacl = [&](const char* message) {
        PACL acl = nullptr;
        PSECURITY_DESCRIPTOR sd = nullptr;
        check(GetNamedSecurityInfoW(path.data(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr, &acl, nullptr, &sd) == ERROR_SUCCESS,
              "read protected destination DACL");
        Descriptor actual(sd, &LocalFree);
        SECURITY_DESCRIPTOR_CONTROL control{};
        DWORD revision{};
        BOOL present{}, defaulted{};
        PACL wanted = nullptr;
        check(GetSecurityDescriptorDacl(expected.get(), &present, &wanted, &defaulted) && present && wanted, "get test DACL");
        check(GetSecurityDescriptorControl(actual.get(), &control, &revision) && (control & SE_DACL_PROTECTED) &&
              acl && acl->AceCount == wanted->AceCount, message);
        void* old_entry = nullptr;
        void* new_entry = nullptr;
        check(GetAce(wanted, 0, &old_entry) && GetAce(acl, 0, &new_entry), "read access-control entries");
        const auto* header = static_cast<const ACE_HEADER*>(old_entry);
        check(header->AceSize == static_cast<const ACE_HEADER*>(new_entry)->AceSize &&
              std::memcmp(old_entry, new_entry, header->AceSize) == 0, message);
    };
    assert_dacl("test setup DACL");
    dtwin::Output out(path);
    const std::uint8_t data[] = {'n','e','w'};
    out.append(data, sizeof(data));
    out.commit();
    check(load(path) == "new", "updated protected destination bytes");
    assert_dacl("replacement preserves protected destination DACL");
}
}
int main() {
    try {
        fixture::TempDir dir;
        int fails = 0;
        using Case = void (*)(const fs::path&);
        for (Case test : {test_paths, test_catalog_budget, +[](const fs::path&) { test_spool(); }, test_output, test_protected_dacl}) {
            try { test(dir.path); }
            catch (const std::exception& err) { ++fails; std::cerr << err.what() << '\n'; }
        }
        return fails != 0;
    } catch (const std::exception& err) { std::cerr << err.what() << '\n'; return 1; }
}
