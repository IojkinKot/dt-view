#include "dt/reader.hpp"
#include <zlib.h>
#include <algorithm>
#include <fstream>
#include <limits>
#include <new>
#include <string_view>

namespace dt {
namespace {
constexpr std::string_view magic = "1CIBDmpF";
constexpr std::size_t chunk = 65536;
constexpr std::uint64_t max_string = 65536;

bool known_version(char version) noexcept { return version >= '1' && version <= '3'; }
char header(std::ifstream& file) {
    if (!file.is_open()) throw Error(Fault::open, "cannot open DT archive");
    std::array<char, 9> bytes{};
    file.read(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    if (file.bad()) throw Error(Fault::read, "cannot read DT header");
    if (file.gcount() < 8 || std::string_view(bytes.data(), 8) != magic)
        throw Error(Fault::unknown_format, "DT magic does not match");
    if (file.gcount() != 9) throw Error(Fault::corrupt, "truncated DT header");
    if (!known_version(bytes[8])) throw Error(Fault::unsupported, "unknown DT version");
    return bytes[8];
}
std::int64_t signed_bits(std::uint64_t bits) noexcept {
    constexpr auto max = static_cast<std::uint64_t>((std::numeric_limits<std::int64_t>::max)());
    if (bits <= max) return static_cast<std::int64_t>(bits);
    return -1 - static_cast<std::int64_t>((std::numeric_limits<std::uint64_t>::max)() - bits);
}
}

struct Reader::Impl {
    explicit Impl(const std::filesystem::path& path) : file(path, std::ios::binary), version(header(file)) {
        const auto status = inflateInit2(&stream, -MAX_WBITS);
        if (status == Z_MEM_ERROR) throw std::bad_alloc();
        if (status != Z_OK) throw Error(Fault::read, "cannot initialize raw Deflate reader");
    }
    ~Impl() { inflateEnd(&stream); }

    bool ready() {
        while (pos == count) {
            // The consumer may have reached its section boundary using buffered bytes.
            if (inflate_failed) throw Error(Fault::corrupt, "damaged or truncated raw Deflate stream");
            if (ended) return false;
            if (checkpoint) checkpoint();
            if (!stream.avail_in && !file.eof()) {
                file.read(reinterpret_cast<char*>(in.data()), static_cast<std::streamsize>(in.size()));
                if (file.bad() || (file.fail() && !file.eof())) throw Error(Fault::read, "cannot read compressed DT data");
                stream.next_in = in.data();
                stream.avail_in = static_cast<uInt>(file.gcount());
            }
            const auto before = stream.avail_in;
            stream.next_out = out.data();
            stream.avail_out = static_cast<uInt>(out.size());
            const auto status = inflate(&stream, Z_NO_FLUSH);
            pos = 0;
            count = out.size() - stream.avail_out;
            if (status == Z_STREAM_END) ended = true;
            else if (status == Z_MEM_ERROR) throw std::bad_alloc();
            else if ((status != Z_OK && status != Z_BUF_ERROR) || (count == 0 && stream.avail_in == before))
                inflate_failed = true;
        }
        return true;
    }
    void require_bytes() {
        if (!ready()) throw Error(Fault::corrupt, "truncated DT value");
    }
    void check_budget(std::uint64_t bytes) const {
        if (budget && bytes > *budget) throw Error(Fault::limit, "DT inflated-byte budget exceeded");
    }
    void consume_budget(std::uint64_t bytes) {
        check_budget(bytes);
        if (budget) *budget -= bytes;
    }
    std::uint8_t byte() { consume_budget(1); require_bytes(); return out[pos++]; }
    void skip(std::uint64_t bytes) {
        consume_budget(bytes);
        while (bytes != 0) {
            require_bytes();
            const auto n = static_cast<std::size_t>((std::min)(bytes, static_cast<std::uint64_t>(count - pos)));
            pos += n;
            bytes -= n;
        }
    }
    std::uint64_t number(unsigned bytes) {
        std::uint64_t result = 0;
        for (unsigned i = 0; i < bytes; ++i) result |= static_cast<std::uint64_t>(byte()) << (i * 8);
        return result;
    }
    std::uint64_t length(unsigned variant) {
        constexpr unsigned widths[] = {1, 2, 8};
        const auto value = number(widths[variant]);
        if (variant == 2 && (value >> 63) != 0) throw Error(Fault::corrupt, "negative length");
        return value;
    }

    std::ifstream file;
    const char version;
    z_stream stream{};
    std::array<std::uint8_t, chunk> in, out;
    std::size_t pos = 0, count = 0;
    bool ended = false, inflate_failed = false;
    std::optional<std::uint64_t> pending, budget;
    std::function<void()> checkpoint;
};

std::optional<char> probe(const std::filesystem::path& path) {
    try {
        std::ifstream file(path, std::ios::binary);
        return header(file);
    } catch (const Error&) { return {}; }
}
Reader::Reader(const std::filesystem::path& path) : impl_(std::make_unique<Impl>(path)) {}
Reader::~Reader() = default;
char Reader::version() const noexcept { return impl_->version; }
void Reader::set_checkpoint(std::function<void()> checkpoint) noexcept {
    impl_->checkpoint = std::move(checkpoint);
}
void Reader::set_byte_budget(std::optional<std::uint64_t> bytes) noexcept {
    impl_->budget = bytes;
}

std::optional<Token> Reader::next(bool materialize_text) {
    auto& src = *impl_;
    if (src.pending) throw Error(Fault::corrupt, "previous blob has not been consumed");
    if (!src.ready()) return {};
    const auto tag = src.byte();
    const auto op = static_cast<std::uint8_t>(tag & 0x1f);
    Token token{static_cast<std::uint8_t>(tag & 0xe0), op, std::monostate{}};
    if (op >= 1 && op <= 10) {
        token.value = static_cast<std::int64_t>(op - 1);
    } else if (op >= 11 && op <= 16) {
        const auto n = static_cast<std::int64_t>(src.number(1U << ((op - 11) / 2)));
        token.value = op % 2 ? n : -n;
    } else if (op == 17) {
        token.value = signed_bits(src.number(8));
    } else if (op == 21) {
        std::array<std::uint8_t, 16> guid{};
        for (auto& b : guid) b = src.byte();
        token.value = guid;
    } else if (op >= 23 && op <= 25) {
        const auto length = src.length(op - 23);
        if (!materialize_text) {
            src.skip(length * 2);  // The length field is at most INT64_MAX.
            return token;
        }
        if (length > max_string) throw Error(Fault::limit, "DT string limit exceeded");
        src.check_budget(length * 2);
        std::u16string text;
        text.reserve(static_cast<std::size_t>(length));
        for (std::uint64_t i = 0; i < length; ++i) text.push_back(static_cast<char16_t>(src.number(2)));
        token.value = std::move(text);
    } else if (op >= 26 && op <= 28) {
        src.pending = src.length(op - 26);
        token.value = BlobLength{*src.pending};
    } else if (op != 0 && op != 22) {
        throw Error(Fault::unsupported, "unknown DT opcode");
    }
    return token;
}

void Reader::read_blob(std::uint64_t length, const Sink& sink) {
    auto& src = *impl_;
    if (!src.pending || *src.pending != length) throw Error(Fault::corrupt, "invalid requested blob length");
    src.consume_budget(length);
    while (*src.pending) {
        src.require_bytes();
        const auto n = static_cast<std::size_t>((std::min)(*src.pending, static_cast<std::uint64_t>(src.count - src.pos)));
        const auto* data = src.out.data() + src.pos;
        src.pos += n;
        *src.pending -= n;
        if (sink) sink(data, n);
    }
    src.pending.reset();
}
}
