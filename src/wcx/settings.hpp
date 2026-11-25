#pragma once
#include <string_view>

namespace wcx {
// Reads [General] ShowConfigFolders from dtview.ini next to this module.
// Only an explicit "0" hides; missing file, missing key, or any other value shows.
bool show_config_folders();
// True for the four raw configuration-storage groups hidden by ShowConfigFolders=0.
bool is_config_group(std::u16string_view group);
}
