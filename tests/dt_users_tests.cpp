#include "dt/users.hpp"
#include "registry_fixture.hpp"
#include <iostream>

namespace {
using namespace fixture;
using namespace dt;

std::vector<UserRow> read_users_section(const std::filesystem::path& file, const Bytes& tail,
                                        FolderBoundary* out_boundary = nullptr) {
    auto bytes = prefix();
    cas_folder(bytes, "Config", {{"root", {'x'}}});
    bytes.insert(bytes.end(), tail.begin(), tail.end());
    save(file, fixture::dt(bytes));
    dt::Reader reader(file);
    dt::FolderBoundary boundary{};
    const auto entries = dt::scan_folders(reader, {}, {}, &boundary);
    check(entries.size() == 1, "Folder output stops before Users");
    if (out_boundary) *out_boundary = boundary;
    return dt::read_users(reader, boundary);
}

void reads_rows_and_decodes_guid(const std::filesystem::path& file) {
    Bytes tail;
    users_section(tail, "Users", {{ext_guid1, u"Администратор", u""},
                                  {ext_guid2, u"ОтправкаСерверныхОповещений", u"Заметка"}});
    const auto rows = read_users_section(file, tail);
    check(rows.size() == 2, "read exactly the two user rows");
    check(rows[0].id == u"5D4D0C6B-E806-11F1-A2E0-4CCC6AFDEC91" && rows[0].name == u"Администратор" && rows[0].descr.empty(),
          "first user id, name and empty descr decoded");
    check(rows[1].id == u"44293082-D41A-4A24-BC60-D1D7609C6C37" && rows[1].name == u"ОтправкаСерверныхОповещений" &&
          rows[1].descr == u"Заметка", "second user id, name and descr decoded");
}

void reads_empty_fields_and_empty_section(const std::filesystem::path& file) {
    Bytes tail;
    users_section(tail, "Users", {{ext_guid1, u"", u""}, {ext_guid2, u"Second", u"Desc"}});
    const auto rows = read_users_section(file, tail);
    check(rows.size() == 2 && rows[0].name.empty() && rows[0].descr.empty() &&
          rows[1].name == u"Second" && rows[1].descr == u"Desc",
          "empty name/descr yield empty fields and the following row still parses");
    tail.clear();
    users_section(tail, "Users", {});
    check(read_users_section(file, tail).empty(), "empty Users section yields no rows");
}

void accepts_users_and_users_spr(const std::filesystem::path& file) {
    Bytes tail;
    dt::FolderBoundary boundary{};
    users_section(tail, "UsersSpr", {{ext_guid1, u"N", u"D"}});
    const auto spr = read_users_section(file, tail, &boundary);
    check(boundary == dt::FolderBoundary::users_spr && spr.size() == 1 && spr[0].name == u"N",
          "UsersSpr boundary and rows are accepted");
    tail.clear();
    users_section(tail, "Users", {{ext_guid1, u"N", u"D"}});
    check(read_users_section(file, tail, &boundary).size() == 1 && boundary == dt::FolderBoundary::users,
          "Users boundary and rows are accepted");
}

void serializes_csv(const std::filesystem::path&) {
    const std::vector<UserRow> rows{{u"5D4D0C6B-E806-11F1-A2E0-4CCC6AFDEC91", u"Администратор", u""}};
    const std::string expected = "\xEF\xBB\xBF" "Id,Name,Descr\r\n"
        "5D4D0C6B-E806-11F1-A2E0-4CCC6AFDEC91,"
        "\xD0\x90\xD0\xB4\xD0\xBC\xD0\xB8\xD0\xBD\xD0\xB8\xD1\x81\xD1\x82\xD1\x80\xD0\xB0\xD1\x82\xD0\xBE\xD1\x80"
        ",\r\n";
    check(users_csv(rows) == expected, "csv bom, header and utf-8 row");
    const std::vector<UserRow> escaping{{u"ID", u"a,b\"c", u"x\ny"}};
    check(users_csv(escaping) == "\xEF\xBB\xBF" "Id,Name,Descr\r\n" "ID,\"a,b\"\"c\",\"x\ny\"\r\n",
          "csv quotes fields containing comma, quote or newline");
}

void rejects_malformed_section(const std::filesystem::path& file) {
    Bytes tail;
    byte_value(tail, 0xfa, "Users");
    tail.push_back(0xff);
    bool failed = false;
    try { (void)read_users_section(file, tail); }
    catch (const dt::Error& err) { failed = err.fault == dt::Fault::unsupported; }
    check(failed, "malformed Users section reports an unsupported framing token");
}
}

int wmain() {
    try {
        fixture::TempDir dir;
        const auto path = dir.path / L"users.dt";
        reads_rows_and_decodes_guid(path);
        reads_empty_fields_and_empty_section(path);
        accepts_users_and_users_spr(path);
        serializes_csv(path);
        rejects_malformed_section(path);
        return 0;
    } catch (const std::exception& error) { std::cerr << error.what() << '\n'; return 1; }
}
