#pragma once
#include "dt/cfe.hpp"

namespace dt {
// Called at the end of Folder with no pending value. The reader is not reused after this optional traversal.
std::vector<ExtensionRow> read_extension_registry(Reader& reader, FolderBoundary boundary,
                                                   const std::function<void()>& checkpoint = {});
}
