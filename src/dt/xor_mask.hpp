#pragma once
#include "dt/inflate.hpp"
#include <cstdint>

namespace dt {
// The same bounded range reader used by the Deflate probe.
using MaskRead = InflateRead;

// True when [offset, offset+length) is one XOR-masked 1C text value:
// a length byte, the mask, then masked UTF-8 text that starts with a BOM
// and '{' and ends with '}'.
bool is_xor_masked(const MaskRead& read, std::uint64_t offset, std::uint64_t length);

// Writes the decoded bytes. Requires a masked range; throws
// Error(Fault::corrupt) otherwise.
void unmask_xor(const MaskRead& read, std::uint64_t offset, std::uint64_t length, const Sink& sink);
}
