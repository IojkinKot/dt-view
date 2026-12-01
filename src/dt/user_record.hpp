#pragma once
#include <cstddef>
#include <optional>
#include <string>
#include <string_view>

namespace dt {
inline constexpr std::size_t max_users_usr_bytes = 1024 * 1024;
std::optional<std::string> users_usr_csv(std::string_view payload);
bool valid_user_brace_text(std::string_view text);
void append_csv_field(std::string& csv, std::string_view field);
void append_user_data_header(std::string& csv);
void append_user_data_fields(std::string& csv, std::string_view data);
}
