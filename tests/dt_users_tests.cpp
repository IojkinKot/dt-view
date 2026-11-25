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

void reads_wide_spr_rows(const std::filesystem::path& file) {
    Bytes tail;
    byte_value(tail, 0xfa, "UsersSpr");
    tail.push_back(0xc1);
    // One row in the wider UsersSpr layout: the blob column closes with 0xa2
    // (not 0x20) and three more columns follow it.
    tail.push_back(0xc2);
    tail.push_back(0x95);
    tail.insert(tail.end(), ext_guid1.begin(), ext_guid1.end());
    tail.push_back(0x82); text16(tail, u"ЛукинаЛП (продавец)");   // Name
    tail.push_back(0x82); text16(tail, u"Лукина Лидия Петровна"); // Descr
    tail.push_back(0x81);                          // col4 NULL
    tail.insert(tail.end(), {0x82, 0x91}); le(tail, 123, 8);  // col5
    tail.insert(tail.end(), {0x82, 0x8b}); le(tail, 123, 1);  // col6 (0x8b is a 1-byte number)
    tail.insert(tail.end(), {0x82, 0x82});          // col7
    tail.insert(tail.end(), {0x82, 0xc1});          // col8 blob open
    byte_value(tail, 0x9a, "wide-blob");
    tail.push_back(0xa2);                           // col8 blob close (0xa2)
    tail.insert(tail.end(), {0x82, 0x82});          // col9
    tail.push_back(0x81);                           // col10 NULL
    tail.insert(tail.end(), {0x82, 0x91}); le(tail, 789, 8);  // col11
    tail.push_back(0x20);                           // row close
    tail.push_back(0x20);                           // section close
    const auto rows = read_users_section(file, tail);
    check(rows.size() == 1 && rows[0].id == u"5D4D0C6B-E806-11F1-A2E0-4CCC6AFDEC91" &&
          rows[0].name == u"ЛукинаЛП (продавец)" && rows[0].descr == u"Лукина Лидия Петровна",
          "wider UsersSpr layout with extra columns and 0xa2 blob close is decoded");
}

void reads_byte_string_names(const std::filesystem::path& file) {
    Bytes tail;
    byte_value(tail, 0xfa, "Users");
    tail.push_back(0xc1);
    tail.push_back(0xc2);
    tail.push_back(0x95);
    tail.insert(tail.end(), ext_guid1.begin(), ext_guid1.end());
    tail.push_back(0x82); byte_value(tail, 0x9a, "admin");     // Name as UTF-8 byte string
    tail.push_back(0x82); byte_value(tail, 0x9a, "EDIEvents"); // Descr as UTF-8 byte string
    tail.push_back(0x81);                                      // col4 NULL
    tail.insert(tail.end(), {0x82, 0x91}); le(tail, 1, 8);     // col5
    tail.insert(tail.end(), {0x82, 0x8b}); le(tail, 1, 1);     // col6
    tail.insert(tail.end(), {0x82, 0x82});                     // col7
    tail.insert(tail.end(), {0x82, 0xc1}); byte_value(tail, 0x9a, "x"); tail.push_back(0x20);  // col8 blob
    tail.push_back(0x20);  // row close
    tail.push_back(0x20);  // section close
    const auto rows = read_users_section(file, tail);
    check(rows.size() == 1 && rows[0].name == u"admin" && rows[0].descr == u"EDIEvents",
          "byte-string Name/Descr are decoded as UTF-8");
}

void rejects_huge_name_blob(const std::filesystem::path& file) {
    Bytes tail;
    byte_value(tail, 0xfa, "Users");
    tail.push_back(0xc1);
    tail.push_back(0xc2);
    tail.push_back(0x95);
    tail.insert(tail.end(), ext_guid1.begin(), ext_guid1.end());
    tail.push_back(0x82); tail.push_back(0x9c); le(tail, 0x4000000000000000ULL, 8);  // huge Name byte string
    bool failed = false;
    try { (void)read_users_section(file, tail); }
    catch (const dt::Error& err) { failed = err.fault == dt::Fault::limit; }
    check(failed, "huge byte-string Name reports a limit instead of allocating");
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
        reads_wide_spr_rows(path);
        reads_byte_string_names(path);
        rejects_huge_name_blob(path);
        return 0;
    } catch (const std::exception& error) { std::cerr << error.what() << '\n'; return 1; }
}
