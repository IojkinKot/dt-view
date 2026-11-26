#include "dt/users.hpp"
#include "registry_fixture.hpp"
#include <iostream>

namespace {
using namespace fixture;
using namespace dt;

constexpr std::int64_t sample_changed = 639022433310000;  // 2025-12-25 07:08:51.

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

Bytes masked(std::string_view text, std::initializer_list<std::uint8_t> mask) {
    Bytes out;
    out.push_back(static_cast<std::uint8_t>(mask.size()));
    out.insert(out.end(), mask.begin(), mask.end());
    std::size_t i = 0;
    for (const auto c : text)
        out.push_back(static_cast<std::uint8_t>(c) ^ *(mask.begin() + static_cast<std::ptrdiff_t>(i++ % mask.size())));
    return out;
}

void reads_rows_and_decodes_guid(const std::filesystem::path& file) {
    Bytes tail;
    users_section(tail, "Users", {{ext_guid1, u"Администратор", u""},
                                  {ext_guid2, u"ОтправкаСерверныхОповещений", u"Заметка"}});
    const auto rows = read_users_section(file, tail);
    check(rows.size() == 2, "read exactly the two user rows");
    check(rows[0].id == u"5D4D0C6B-E806-11F1-A2E0-4CCC6AFDEC91" && rows[0].name == u"Администратор" &&
          rows[0].descr.empty(), "first user id, name and empty descr decoded");
    check(rows[1].id == u"44293082-D41A-4A24-BC60-D1D7609C6C37" && rows[1].name == u"ОтправкаСерверныхОповещений" &&
          rows[1].descr == u"Заметка", "second user id, name and descr decoded");
    check(rows[0].os_name.empty() && rows[0].changed == sample_changed && rows[0].roles_id == 3 &&
          rows[0].show == true && rows[0].data == "757365722D626C6F62",
          "remaining columns decoded; non-masked DATA is kept as hex");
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
    UserRow row;
    row.id = u"5D4D0C6B-E806-11F1-A2E0-4CCC6AFDEC91";
    row.name = u"Администратор";
    row.os_name = u"WIN10";
    row.changed = sample_changed;
    row.roles_id = 3;
    row.show = true;
    row.data = "{a,b\r\n\"x\"}";
    const std::string expected = "\xEF\xBB\xBF" "Id,Name,Descr,OsName,Changed,RolesId,Show,Data\r\n"
        "5D4D0C6B-E806-11F1-A2E0-4CCC6AFDEC91,"
        "\xD0\x90\xD0\xB4\xD0\xBC\xD0\xB8\xD0\xBD\xD0\xB8\xD1\x81\xD1\x82\xD1\x80\xD0\xB0\xD1\x82\xD0\xBE\xD1\x80"
        ",,WIN10,2025-12-25 07:08:51,3,1,\"{a,b\r\n\"\"x\"\"}\"\r\n";
    check(users_csv({row}) == expected, "csv bom, full users header and decoded values");

    const std::vector<UserRow> escaping{UserRow{u"ID", u"a,b\"c", u"x\ny"}};
    check(users_csv(escaping) == "\xEF\xBB\xBF" "Id,Name,Descr,OsName,Changed,RolesId,Show,Data\r\n"
          "ID,\"a,b\"\"c\",\"x\ny\",,,,,\r\n",
          "csv quotes fields containing comma, quote or newline");
}

void serializes_spr_csv(const std::filesystem::path&) {
    const std::vector<UserRow> rows{UserRow{u"ID"}};
    check(users_csv(rows, true) == "\xEF\xBB\xBF"
          "Id,Name,Descr,OsName,Changed,RolesId,Show,Data,EAuth,AdmRole,UssPrh\r\n" "ID,,,,,,,,,,\r\n",
          "UsersSpr csv adds the three extra empty columns");
    UserRow spr;
    spr.id = u"ID";
    spr.eauth = false;
    spr.adm_role = true;
    spr.uss_prh = 4294967296;
    check(users_csv({spr}, true).find(",0,1,4294967296\r\n") != std::string::npos,
          "UsersSpr booleans and USSPRH are written as 0/1 and a number");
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
    tail.push_back(0x81);                          // col4 OSNAME NULL
    tail.insert(tail.end(), {0x82, 0x91}); le(tail, sample_changed, 8);  // col5 CHANGED
    tail.insert(tail.end(), {0x82, 0x8b}); le(tail, 123, 1);  // col6 ROLESID
    tail.insert(tail.end(), {0x82, 0x82});          // col7 SHOW
    tail.insert(tail.end(), {0x82, 0xc1});          // col8 DATA blob open
    byte_value(tail, 0x9a, "wide-blob");
    tail.push_back(0xa2);                           // col8 blob close (0xa2)
    tail.insert(tail.end(), {0x82, 0x82});          // col9 EAUTH
    tail.push_back(0x81);                           // col10 ADMROLE NULL
    tail.insert(tail.end(), {0x82, 0x91}); le(tail, 789, 8);  // col11 USSPRH
    tail.push_back(0x20);                           // row close
    tail.push_back(0x20);                           // section close
    const auto rows = read_users_section(file, tail);
    check(rows.size() == 1 && rows[0].id == u"5D4D0C6B-E806-11F1-A2E0-4CCC6AFDEC91" &&
          rows[0].name == u"ЛукинаЛП (продавец)" && rows[0].descr == u"Лукина Лидия Петровна",
          "wider UsersSpr layout with extra columns and 0xa2 blob close is decoded");
    check(rows[0].changed == sample_changed && rows[0].roles_id == 123 && rows[0].show == true &&
          rows[0].eauth == true && !rows[0].adm_role && rows[0].uss_prh == 789 &&
          rows[0].data == "776964652D626C6F62",
          "UsersSpr extra columns and hex DATA are decoded");
}

void reads_direct_uss_prh(const std::filesystem::path& file) {
    Bytes tail;
    byte_value(tail, 0xfa, "UsersSpr");
    tail.push_back(0xc1);
    tail.push_back(0xc2);
    tail.push_back(0x95);
    tail.insert(tail.end(), ext_guid1.begin(), ext_guid1.end());
    tail.push_back(0x82); text16(tail, u"admin");
    tail.push_back(0x81);                           // DESCR NULL
    tail.push_back(0x81);                           // OSNAME NULL
    tail.insert(tail.end(), {0x82, 0x91}); le(tail, sample_changed, 8);
    tail.insert(tail.end(), {0x82, 0x85});          // ROLESID 4
    tail.insert(tail.end(), {0x82, 0x82});          // SHOW
    tail.insert(tail.end(), {0x82, 0xc1}); byte_value(tail, 0x9a, "x"); tail.push_back(0xa2);
    tail.insert(tail.end(), {0x82, 0x82});          // EAUTH
    tail.insert(tail.end(), {0x82, 0x82});          // ADMROLE
    tail.insert(tail.end(), {0x91}); le(tail, 4294967296ULL, 8);  // USSPRH without a marker
    tail.push_back(0x20);
    tail.push_back(0x20);
    const auto rows = read_users_section(file, tail);
    check(rows.size() == 1 && rows[0].eauth == true && rows[0].adm_role == true &&
          rows[0].uss_prh == 4294967296,
          "a USSPRH value without a presence marker is still decoded");
}

void decodes_masked_data(const std::filesystem::path& file) {
    const std::string_view text = "\xEF\xBB\xBF" "{\"id\":1}";
    const auto payload = masked(text, {0x11, 0x22, 0x33});
    Bytes tail;
    byte_value(tail, 0xfa, "Users");
    tail.push_back(0xc1);
    tail.push_back(0xc2);
    tail.push_back(0x95);
    tail.insert(tail.end(), ext_guid1.begin(), ext_guid1.end());
    tail.push_back(0x82); text16(tail, u"admin");
    tail.push_back(0x81);                           // DESCR NULL
    tail.push_back(0x81);                           // OSNAME NULL
    tail.insert(tail.end(), {0x82, 0x91}); le(tail, sample_changed, 8);
    tail.insert(tail.end(), {0x82, 0x84});          // ROLESID 3
    tail.insert(tail.end(), {0x82, 0x82});          // SHOW
    tail.insert(tail.end(), {0x82, 0xc1});
    byte_value(tail, 0x9a, {reinterpret_cast<const char*>(payload.data()), payload.size()});
    tail.push_back(0xa2);
    tail.push_back(0x20);
    tail.push_back(0x20);
    const auto rows = read_users_section(file, tail);
    check(rows.size() == 1 && rows[0].data == "{\"id\":1}",
          "XOR-masked DATA is decoded and its UTF-8 BOM is stripped");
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
    tail.push_back(0x81);                                      // OSNAME NULL
    tail.insert(tail.end(), {0x82, 0x91}); le(tail, sample_changed, 8);  // CHANGED
    tail.insert(tail.end(), {0x82, 0x8b}); le(tail, 1, 1);     // ROLESID
    tail.insert(tail.end(), {0x82, 0x82});                     // SHOW
    tail.insert(tail.end(), {0x82, 0xc1}); byte_value(tail, 0x9a, "x"); tail.push_back(0x20);  // DATA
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
        serializes_spr_csv(path);
        rejects_malformed_section(path);
        reads_wide_spr_rows(path);
        reads_direct_uss_prh(path);
        decodes_masked_data(path);
        reads_byte_string_names(path);
        rejects_huge_name_blob(path);
        return 0;
    } catch (const std::exception& error) { std::cerr << error.what() << '\n'; return 1; }
}
