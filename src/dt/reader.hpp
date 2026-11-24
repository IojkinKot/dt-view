#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <variant>

namespace dt {
enum class Fault { open, read, unknown_format, unsupported, corrupt, limit };
class Error final : public std::runtime_error {
public:
    Error(Fault fault, const char* message) : std::runtime_error(message), fault(fault) {}
    const Fault fault;
};
struct BlobLength { std::uint64_t bytes; };
struct Token {
    std::uint8_t flags, opcode;
    std::variant<std::monostate, std::int64_t, std::u16string,
                 std::array<std::uint8_t, 16>, BlobLength> value;
};
using Sink = std::function<void(const std::uint8_t*, std::size_t)>;
std::optional<char> probe(const std::filesystem::path& path);
class Reader {
public:
    explicit Reader(const std::filesystem::path& path);
    ~Reader();
    Reader(const Reader&) = delete;
    Reader& operator=(const Reader&) = delete;
    char version() const noexcept;
    // Skipping text uses the declared UTF-16 length without allocating a string.
    std::optional<Token> next(bool materialize_text = true);
    void read_blob(std::uint64_t length, const Sink& sink);
    // Optional checkpoint before each Deflate refill; it may throw to cancel the read.
    void set_checkpoint(std::function<void()> checkpoint) noexcept;
    // The optional limit counts inflated bytes consumed from the current token boundary.
    void set_byte_budget(std::optional<std::uint64_t> bytes) noexcept;
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
}
