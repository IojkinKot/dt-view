#include "dt/users.hpp"
#include "registry_fixture.hpp"
#include <iostream>

namespace {
using namespace fixture;
using namespace dt;

constexpr std::int64_t sample_changed = 639022433310000;  // 2025-12-25 07:08:51.

std::vector<UserRow> read_users_section(const std::filesystem::path& file, const Bytes& tail,
                                        FolderBoundary* out_boundary = nullptr,
                                        std::optional<std::string>* dump = nullptr, bool check_next = false) {
    auto bytes = prefix();
    cas_folder(bytes, "Config", {{"root", {'x'}}});
    bytes.insert(bytes.end(), tail.begin(), tail.end());
    save(file, fixture::dt(bytes));
    dt::Reader reader(file);
    dt::FolderBoundary boundary{};
    const auto entries = dt::scan_folders(reader, {}, {}, &boundary);
    check(entries.size() == 1, "Folder output stops before Users");
    if (out_boundary) *out_boundary = boundary;
    auto rows = dt::read_users(reader, boundary, {}, dump);
    if (check_next) {
        const auto token = reader.next();
        std::string name;
        check(token && (token->flags | token->opcode) == 0xfa, "reader stays at next section header");
        reader.read_blob(std::get<BlobLength>(token->value).bytes, [&](const auto* data, auto n) {
            name.append(reinterpret_cast<const char*>(data), n);
        });
        check(name == "PasswordPolicies", "next section name is unchanged");
    }
    return rows;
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

constexpr char data_columns[] =
    ",RoleGuids,LanguageId,Auth1C,AuthOs,PasswordHash13,PasswordHash14,LaunchMode,AuthOpenId,"
    "DangerousActionProtection,AuthOpenIdConnect,PasswordRecoveryForbidden,Email,AuthAccessToken,"
    "PasswordHash32,AuthQrCode,AuthEmail,AssignmentRequirementKey,AuthAllowed,AuthAllowedFrom,AuthAllowedUntil\r\n";

void serializes_csv(const std::filesystem::path&) {
    UserRow row;
    row.id = u"5D4D0C6B-E806-11F1-A2E0-4CCC6AFDEC91";
    row.name = u"Администратор";
    row.os_name = u"WIN10";
    row.changed = sample_changed;
    row.roles_id = 3;
    row.show = true;
    row.data = "{a,b\r\n\"x\"}";
    const auto header = std::string("\xEF\xBB\xBF" "Id,Name,Descr,OsName,Changed,RolesId,Show,Data") + data_columns;
    const auto empty_more = std::string(20, ',') + "\r\n";
    const std::string expected = header +
        "5D4D0C6B-E806-11F1-A2E0-4CCC6AFDEC91,Администратор"
        ",,WIN10,2025-12-25 07:08:51,3,1,\"{a,b\r\n\"\"x\"\"}\"" + empty_more;
    check(users_csv({row}) == expected, "csv keeps invalid Data and appends the full empty projection");

    const std::vector<UserRow> escaping{UserRow{u"ID", u"a,b\"c", u"x\ny"}};
    check(users_csv(escaping) == header + "ID,\"a,b\"\"c\",\"x\ny\",,,,," + empty_more,
          "csv quotes fields containing comma, quote or newline");

    row.name = u"Table name";
    row.data = "{11111111-1111-1111-1111-111111111111,\"Data name\",\"\",\"Desc\",0,{0},0,1,0,,1,0,\"hash-a\",\"hash-b\"}";
    const auto projected = users_csv({row});
    check(projected.find(",Table name,,WIN10,2025-12-25 07:08:51,3,1,") != std::string::npos &&
          projected.find(",,,1,1,hash-a,hash-b,") != std::string::npos,
          "table values and projected DATA fields have independent sources");
}

void serializes_spr_csv(const std::filesystem::path&) {
    const auto header = std::string("\xEF\xBB\xBF"
        "Id,Name,Descr,OsName,Changed,RolesId,Show,Data,EAuth,AdmRole,UssPrh") + data_columns;
    check(users_csv({UserRow{u"ID"}}, true) == header + "ID" + std::string(30, ',') + "\r\n",
          "UsersSpr appends DATA columns after UssPrh even when DATA is absent");

    UserRow spr;
    spr.id = u"ID";
    spr.eauth = false;
    spr.adm_role = true;
    spr.uss_prh = 4294967296;
    spr.data = "{11111111-1111-1111-1111-111111111111,\"Data name\",\"\",\"Desc\",0,{0},0,1,0,,1,0,\"hash-a\",\"hash-b\"}";
    check(users_csv({spr}, true) == header +
          "ID,,,,,,,\"{11111111-1111-1111-1111-111111111111,\"\"Data name\"\",\"\"\"\",\"\"Desc\"\",0,{0},0,1,0,,1,0,\"\"hash-a\"\",\"\"hash-b\"\"}\""
          ",0,1,4294967296,,,1,1,hash-a,hash-b" + std::string(14, ',') + "\r\n",
          "UsersSpr keeps table fields and raw Data before the projected values");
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

Bytes dump_fixture(std::string_view section) {
    Bytes tail;
    byte_value(tail, 0xfa, section);
    tail.insert(tail.end(), {0xc1, 0xc2, 0x95});
    tail.insert(tail.end(), ext_guid1.begin(), ext_guid1.end());
    tail.push_back(0x82); byte_value(tail, 0x9a, "Test");
    tail.push_back(0x82); text16(tail, u"A\"B");
    tail.insert(tail.end(), {0x81, 0x82, 0x91}); le(tail, 639317123560000, 8);
    tail.insert(tail.end(), {0x82,0x82,0x82,0x81,0x82});  // RolesId=1, Show=0, DATA present.
    return tail;
}

void dumps_users_tokens(const std::filesystem::path& file) {
    auto tail = dump_fixture("Users");
    const auto data = masked("\xef\xbb\xbf{11111111-1111-1111-1111-111111111111,\"Test\"}", {7, 17});
    const std::string_view bytes(reinterpret_cast<const char*>(data.data()), data.size());
    tail.push_back(0xc1);
    byte_value(tail, 0x9a, bytes.substr(0, 9));
    byte_value(tail, 0x9a, bytes.substr(9));
    tail.insert(tail.end(), {0x20,0x20,0x20});
    std::optional<std::string> dump;
    read_users_section(file, tail, nullptr, &dump);
    check(dump == "\xef\xbb\xbf{\"Users\",{0,{1,5D4D0C6B-E806-11F1-A2E0-4CCC6AFDEC91,1,\"Test\",1,\"A\"\"B\",0,"
          "1,639317123560000,1,1,1,0,1,{0,{11111111-1111-1111-1111-111111111111,\"Test\"}}}}}\r\n",
          "literal section framing and decoded nested DATA");

    tail = dump_fixture("Users");
    byte_value(tail, 0x9a, bytes);
    tail.insert(tail.end(), {0x20,0x20});
    read_users_section(file, tail, nullptr, &dump);
    check(dump && dump->find(",1,{11111111-1111-1111-1111-111111111111,\"Test\"}}}}\r\n") != std::string::npos,
          "direct DATA blob keeps its framing and expands in place");

    tail.pop_back();
    bool corrupt = false;
    try { read_users_section(file, tail, nullptr, &dump); }
    catch (const dt::Error&) { corrupt = true; }
    check(corrupt && !dump, "truncated section does not publish an incomplete or stale dump");
}

void dumps_users_spr_compound_close(const std::filesystem::path& file) {
    auto tail = dump_fixture("UsersSpr");
    tail.push_back(0xc1);
    byte_value(tail, 0x9a, "wide-blob");
    tail.insert(tail.end(), {0xa2,0x82,0x82,0x81,0x91}); le(tail, 4294967296ULL, 8);
    tail.insert(tail.end(), {0x20,0x20});
    byte_value(tail, 0xfa, "PasswordPolicies");
    std::optional<std::string> dump;
    const auto rows = read_users_section(file, tail, nullptr, &dump, true);
    check(rows.size() == 1 && rows[0].uss_prh == 4294967296LL && dump &&
          dump->rfind("\xef\xbb\xbf{\"UsersSpr\",{0,", 0) == 0 &&
          dump->find("1,{0,776964652D626C6F62},1,1,1,0,4294967296}}}\r\n") != std::string::npos,
          "compound close, binary payload and unmarked numeric token retain their exact order");
}

void dumps_decoded_data_after_inner_marker(const std::filesystem::path& file) {
    auto tail = dump_fixture("UsersSpr");
    const auto data = masked("\xef\xbb\xbf{11111111-1111-1111-1111-111111111111,\"Test\"}", {7, 17});
    const std::string_view bytes(reinterpret_cast<const char*>(data.data()), data.size());
    tail.insert(tail.end(), {0xc1,0x82});  // A scalar marker precedes the payload in the same container.
    byte_value(tail, 0x9a, bytes.substr(0, 9));
    byte_value(tail, 0x9a, bytes.substr(9));
    tail.insert(tail.end(), {0xa2,0x82,0x82,0x81,0x91}); le(tail, 4294967296ULL, 8);
    tail.insert(tail.end(), {0x20,0x20});
    std::optional<std::string> dump;
    const auto rows = read_users_section(file, tail, nullptr, &dump);
    check(rows.size() == 1 && rows[0].data == "{11111111-1111-1111-1111-111111111111,\"Test\"}" && dump &&
          dump->find("1,{0,1,{11111111-1111-1111-1111-111111111111,\"Test\"}},1,1,1,0,4294967296") != std::string::npos,
          "DATA decoding retains the inner marker and compound close");
}

void dumps_empty_and_bounds_optional_output(const std::filesystem::path& file) {
    Bytes tail;
    users_section(tail, "Users", {});
    std::optional<std::string> dump;
    check(read_users_section(file, tail, nullptr, &dump).empty() && dump == "\xef\xbb\xbf{\"Users\",{0}}\r\n",
          "an empty section still has a brace dump");

    tail = dump_fixture("UsersSpr");
    tail.back() = 0x81;  // Null DATA.
    tail.insert(tail.end(), {0x81,0x81,0x81,0x9c});
    constexpr std::size_t extra = 33 * 1024 * 1024;
    le(tail, extra, 8);
    tail.insert(tail.end(), extra, 0x5a);  // An opaque trailing field that renders as >64 MiB of hex.
    tail.insert(tail.end(), {0x20,0x20});
    check(read_users_section(file, tail, nullptr, &dump).size() == 1 && !dump,
          "overflow suppresses the optional dump, not the table row");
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
        dumps_users_tokens(path);
        dumps_users_spr_compound_close(path);
        dumps_decoded_data_after_inner_marker(path);
        dumps_empty_and_bounds_optional_output(path);
        reads_byte_string_names(path);
        rejects_huge_name_blob(path);
        return 0;
    } catch (const std::exception& error) { std::cerr << error.what() << '\n'; return 1; }
}
