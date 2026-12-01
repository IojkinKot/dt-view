#include "dt/user_record.hpp"
#include "dt_fixture.hpp"
#include <array>
#include <iostream>
#include <psapi.h>

namespace {
using fixture::check;
constexpr auto id = "11111111-1111-1111-1111-111111111111";
constexpr auto role1 = "22222222-2222-2222-2222-222222222222";
constexpr auto role2 = "33333333-3333-3333-3333-333333333333";
constexpr auto lang = "44444444-4444-4444-4444-444444444444";
constexpr std::string_view bom = "\xef\xbb\xbf";

std::string record(std::size_t width, bool os) {
    const std::array<std::string, 41> fields{
        id, "\"Test, \"\"Example\"\"\"", "\"\"", "\"First\r\nSecond\"", "0", std::string("{2,") + role1 + ',' + role2 + '}',
        lang, "1", "0", os ? "484f53545c55534552" : "", "0", "0", "\"hash-a\"", "\"hash-b\"", "2", "171",
        "20261201085916", "0", "1", "{0}", "0", "{0}", "1", "1", "0", "\"test@example.invalid\"", "1", "0", "\"\"",
        "20261201055739", "1", "\"hash-c\"", "0", "\"opaque\"", "1", "0", "1", "\"123\"", "1", "20260101000000", "20260131000000"};
    std::string row = "{";
    for (std::size_t i = 0; i < width; ++i) {
        if (i) row += ',';
        row += fields[i];
    }
    return row + '}';
}
std::string envelope(std::string_view contents) { return std::string(bom) + "{1," + std::string(contents) + ",1,1}"; }
std::string mask(std::string_view text) {
    const unsigned char key[] = {42, 127, 19};
    std::string result{"\x03\x2a\x7f\x13"};
    for (std::size_t i = 0; i < text.size(); ++i)
        result += static_cast<char>(static_cast<unsigned char>(text[i]) ^ key[i % 3]);
    return result;
}

void usr_projects_full_record() {
    const auto csv = dt::users_usr_csv(envelope(record(41, true) + ",1," + record(41, false)));
    check(csv.has_value(), "valid .usr produces a CSV");
    check(csv->rfind("\xef\xbb\xbf" "Id,Name,Descr,OsName,Changed,RolesId,Show,Data,"
          "RoleGuids,LanguageId,Auth1C,AuthOs,PasswordHash13,PasswordHash14,LaunchMode,AuthOpenId,"
          "DangerousActionProtection,AuthOpenIdConnect,PasswordRecoveryForbidden,Email,AuthAccessToken,"
          "PasswordHash32,AuthQrCode,AuthEmail,AssignmentRequirementKey,AuthAllowed,AuthAllowedFrom,AuthAllowedUntil\r\n", 0) == 0,
          "complete and stable CSV header");
    check(csv->find(",\"Test, \"\"Example\"\"\",\"First\r\nSecond\",\\\\HOST\\USER,2026-12-01 08:59:16,171,0,\"{") != std::string::npos &&
          csv->find(",\"First\r\nSecond\",,2026-12-01 08:59:16,171,0,\"{") != std::string::npos,
          "quoted text and optional OS name are projected correctly");
    check(csv->find(",\"\"opaque\"\",") != std::string::npos, "unknown position is retained in Data");
    const auto suffix = std::string("}\",") + role1 + ';' + role2 + ',' + lang +
        ",1,0,hash-a,hash-b,2,1,0,1,0,test@example.invalid,1,hash-c,1,1,123,1,2026-01-01 00:00:00,2026-01-31 00:00:00\r\n";
    const auto first = csv->find(suffix);
    check(first != std::string::npos && csv->find(suffix, first + suffix.size()) != std::string::npos,
          "each row has the projected roles, flags, hashes, key and dates");
}
void usr_accepts_legacy_and_masked() {
    for (const auto width : {14U, 31U, 37U}) {
        const auto plain = envelope(record(width, false));
        const auto csv = dt::users_usr_csv(plain);
        check(csv && csv == dt::users_usr_csv(mask(plain)) && csv->find(",hash-a,hash-b,") != std::string::npos,
              "historical record widths and masked payload use the same schema");
        check(csv->find(",hash-c,") != std::string::npos || width < 32, "newer rows retain the third hash");
    }
}
void projects_known_fields_without_allocating_for_unknown_slots() {
    auto data = record(41, false);
    data.pop_back();
    data.append(4 * 1024 * 1024, ',');
    data += '}';
    const auto peak_commit = [] {
        PROCESS_MEMORY_COUNTERS counters{};
        check(K32GetProcessMemoryInfo(GetCurrentProcess(), &counters, sizeof(counters)) != 0, "read peak commit");
        return counters.PeakPagefileUsage;
    };
    const auto before = peak_commit();
    std::string fields;
    dt::append_user_data_fields(fields, data);
    check(fields.find(",hash-a,hash-b,") != std::string::npos, "a large unknown tail does not obscure known fields");
    check(peak_commit() - before < 24 * 1024 * 1024, "projection avoids allocating per unknown position");
}
void usr_rejects_bad_input() {
    for (const auto& invalid : {std::string(bom) + "{1,0}", std::string(bom) + "{1,{oops},1}",
                                envelope(record(41, false)) + "!", envelope(std::string("{\xff}")),
                                std::string(dt::max_users_usr_bytes + 1, 'a'), envelope(std::string(40, '{'))})
        check(!dt::users_usr_csv(invalid), "unrecognized or oversized data generates no CSV");
    check(dt::valid_user_brace_text("{0,{1,\"x\"\"y\"},,0}") && !dt::valid_user_brace_text("{0,\"unclosed}"),
          "brace validator distinguishes complete text from malformed text");
}
}

int wmain() {
    try {
        projects_known_fields_without_allocating_for_unknown_slots();
        usr_projects_full_record();
        usr_accepts_legacy_and_masked();
        usr_rejects_bad_input();
        return 0;
    } catch (const std::exception& e) { std::cerr << e.what() << '\n'; return 1; }
}
