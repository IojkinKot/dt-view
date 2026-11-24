#include "dt/cf.hpp"
#include "dt/cf_wide_prefix.hpp"
#include <windows.h>
#include <zlib.h>
#include <algorithm>
#include <charconv>
#include <cstring>
#include <limits>
#include <map>
#include <string_view>

namespace dt {
namespace {
struct VersionText {
    std::string_view text;
    void space() {
        const auto at = text.find_first_not_of(" \t\r\n");
        text.remove_prefix(at == text.npos ? text.size() : at);
    }
    bool take(char c) {
        space();
        if (text.empty() || text.front() != c) return false;
        text.remove_prefix(1);
        return true;
    }
    std::optional<unsigned> number() {
        space();
        unsigned value = 0;
        const auto result = std::from_chars(text.data(), text.data() + text.size(), value);
        if (result.ec != std::errc{}) return std::nullopt;
        text.remove_prefix(static_cast<std::size_t>(result.ptr - text.data()));
        return value;
    }
};
std::optional<CfFormat> cf_format(const Entry& version) {
    if (version.cf_version.empty() || version.cf_version.size() > max_cf_version || version.cf_version.size() != version.size)
        return std::nullopt;
    std::array<unsigned char, max_cf_version> output{};
    z_stream stream{};
    stream.next_in = const_cast<Bytef*>(version.cf_version.data());  // zlib does not modify input.
    stream.avail_in = static_cast<uInt>(version.cf_version.size());
    stream.next_out = output.data();
    stream.avail_out = static_cast<uInt>(output.size());
    if (inflateInit2(&stream, -MAX_WBITS) != Z_OK) return std::nullopt;
    const auto result = inflate(&stream, Z_FINISH);
    inflateEnd(&stream);
    if (result != Z_STREAM_END || stream.avail_in != 0) return std::nullopt;

    VersionText v{std::string_view(reinterpret_cast<const char*>(output.data()), stream.total_out)};
    constexpr std::string_view bom = "\xef\xbb\xbf";
    if (v.text.substr(0, bom.size()) == bom) v.text.remove_prefix(bom.size());
    if (!v.take('{') || !v.take('{') || v.number() != 216 || !v.take(',') || v.number() != 0)
        return std::nullopt;
    CfFormat format = CfFormat::classic;
    if (v.take(',')) {
        if (!v.take('{')) return std::nullopt;
        const auto compatibility = v.number();
        if (!compatibility || *compatibility < 80000 || *compatibility > 99999 ||
            !v.take(',') || v.number() != 0 || !v.take('}')) return std::nullopt;
        if (*compatibility >= 80316) format = CfFormat::wide;
    }
    if (!v.take('}') || !v.take('}')) return std::nullopt;
    v.space();
    return v.text.empty() ? std::optional<CfFormat>(format) : std::nullopt;
}
struct NameLess {
    bool operator()(const std::wstring& a, const std::wstring& b) const noexcept {
        const auto compare = CompareStringOrdinal(a.c_str(), static_cast<int>(a.size()),
                                                  b.c_str(), static_cast<int>(b.size()), TRUE);
        return compare == 0 ? a < b : compare == CSTR_LESS_THAN;
    }
};
bool projection_name(std::u16string_view name) {
    if (name.empty() || name.size() >= 1024 || name.find(u'\0') != name.npos ||
        name.find_first_of(u"/\\") != name.npos) return false;
    std::u16string lower(name);
    for (auto& c : lower) if (c >= u'A' && c <= u'Z') c = static_cast<char16_t>(c + (u'a' - u'A'));
    const auto size = lower.size();
    return lower != u"deleted" && lower != u"dynamicallyupdated" &&
           lower.find(u"_dynupdate") == lower.npos && (size < 4 || lower.compare(size - 4, 4, u".new") != 0);
}
}

std::optional<CfSelection> select_cf(const std::vector<Entry>& entries, bool saved) {
    struct Choice {
        std::size_t source;
        bool saved = false;
        std::optional<std::size_t> base_entry{};
    };
    using Index = std::map<std::wstring, Choice, NameLess>;
    Index config, changes;
    for (std::size_t i = 0; i < entries.size(); ++i) {
        const auto& e = entries[i];
        auto* index = e.group == u"Config" ? &config : (saved && e.group == u"ConfigSave" ? &changes : nullptr);
        if (!index) continue;
        if (!projection_name(e.name) || e.cf_flags < 0 || e.cf_flags > (std::numeric_limits<std::uint32_t>::max)() ||
            !index->emplace(std::wstring(e.name.begin(), e.name.end()), Choice{i}).second) return std::nullopt;
    }
    if (config.empty() || (saved && changes.empty())) return std::nullopt;
    for (const auto& item : changes) {
        const auto base = config.find(item.first);
        Choice replacement{item.second.source, true};
        if (base != config.end()) replacement.base_entry = base->second.source;
        config.insert_or_assign(item.first, replacement);
    }
    for (const auto* key : {L"root", L"version", L"versions"}) {
        const auto it = config.find(key);
        if (it == config.end() || entries[it->second.source].size == 0) return std::nullopt;
        const auto& name = entries[it->second.source].name;
        if (std::wstring(name.begin(), name.end()) != key) return std::nullopt;
    }
    const auto format = cf_format(entries[config.find(L"version")->second.source]);
    if (!format) return std::nullopt;
    CfSelection selected{*format, {}};
    selected.indices.reserve(config.size());
    for (const auto& item : config) {
        const auto& choice = item.second;
        if (*format == CfFormat::wide && choice.saved)
            selected.saved_first.push_back({selected.indices.size(), choice.base_entry});
        selected.indices.push_back(choice.source);
    }
    if (selected.saved_first.size() > 2 &&
        entries[selected.indices[selected.saved_first.front().toc_row]].name != u"version") {
        // In the observed 1C saved layout, version follows the first saved
        // entry rather than its TOC position. Keep the other saved rows in order.
        const auto second = selected.saved_first.begin() + 1;
        const auto last = selected.saved_first.end();
        const auto version = std::find_if(second, last, [&](const auto& row) {
            return entries[selected.indices[row.toc_row]].name == u"version";
        });
        if (version != last) std::rotate(second, version, version + 1);
    }
    return selected;
}

namespace {
constexpr std::uint64_t page = 512;
struct Layout {
    unsigned width;
    std::uint64_t toc_page_size, end, prefix_size;
    bool paged_toc;
    bool wide() const { return width == 8; }
    unsigned file_header_size() const { return width + 12; }
    unsigned block_header_size() const { return 6 * width + 7; }
    unsigned toc_row_size() const { return 3 * width; }
    std::uint64_t toc_size(std::size_t count) const { return std::uint64_t{toc_row_size()} * count; }
    std::uint64_t toc_capacity(std::size_t count) const {
        return paged_toc ? toc_page_size : (std::max)(toc_size(count), toc_page_size);
    }
};
Layout layout(CfFormat format) {
    if (format == CfFormat::wide) return {8, 65536, UINT64_MAX, sizeof(detail::cf_wide_prefix), true};
    return {4, 512, 0x7fffffff, 0, format == CfFormat::extension};
}
std::uint64_t attribute_size(std::u16string_view name) { return 24 + 2ULL * name.size(); }
std::uint8_t* little(std::uint8_t* out, std::uint64_t value, unsigned width) {
    while (width--) { *out++ = static_cast<std::uint8_t>(value); value >>= 8; }
    return out;
}
std::uint8_t* hex(std::uint8_t* out, std::uint64_t value, const Layout& f) {
    const auto digits = 2 * f.width;
    const char* hex_digits = f.wide() ? "0123456789ABCDEF" : "0123456789abcdef";
    for (unsigned i = digits; i > 0; --i) {
        out[i - 1] = static_cast<std::uint8_t>(hex_digits[value & 15]);
        value >>= 4;
    }
    return out + digits;
}
class BufferedSink {
public:
    explicit BufferedSink(const Sink& sink) : sink_(sink) {}
    void write(const std::uint8_t* data, std::size_t size) {
        while (size != 0) {
            const auto chunk = (std::min)(size, bytes_.size() - used_);
            std::memcpy(bytes_.data() + used_, data, chunk);
            used_ += chunk;
            data += chunk;
            size -= chunk;
            if (used_ == bytes_.size()) flush();
        }
    }
    void zeros(std::uint64_t count) {
        static constexpr std::array<std::uint8_t, 4096> padding{};
        while (count != 0) {
            const auto chunk = static_cast<std::size_t>((std::min)(count, std::uint64_t{padding.size()}));
            write(padding.data(), chunk);
            count -= chunk;
        }
    }
    void flush() {
        if (used_ != 0) sink_(bytes_.data(), used_);
        used_ = 0;
    }
private:
    const Sink& sink_;
    std::array<std::uint8_t, 65536> bytes_;
    std::size_t used_ = 0;
};
void block_header(BufferedSink& out, const Layout& f, std::uint64_t size, std::uint64_t cap, std::uint64_t next) {
    std::array<std::uint8_t, 55> bytes;
    auto* p = bytes.data();
    *p++ = '\r'; *p++ = '\n';
    p = hex(p, size, f); *p++ = ' ';
    p = hex(p, cap, f); *p++ = ' ';
    p = hex(p, next, f); *p++ = ' ';
    *p++ = '\r'; *p++ = '\n';
    out.write(bytes.data(), static_cast<std::size_t>(p - bytes.data()));
}
}

std::optional<CfPlan> plan_cf(const std::vector<Entry>& entries, const CfSelection& selection) {
    const auto count = selection.indices.size();
    if (count == 0 || count > UINT32_MAX || (!selection.names.empty() && selection.names.size() != count))
        return std::nullopt;
    const auto f = layout(selection.format);
    CfPlan plan;
    plan.format_ = selection.format;
    plan.items_.reserve(count);
    plan.toc_order_.resize(count, count);
    std::uint64_t pos = f.file_header_size();
    const auto max_body = f.wide() ? static_cast<std::uint64_t>(INT64_MAX) - f.prefix_size : f.end - 1;
    const auto toc_capacity = f.toc_capacity(count);
    const auto advance = [&](std::uint64_t size) {
        if (f.block_header_size() > max_body - pos || size > max_body - pos - f.block_header_size()) return false;
        pos += f.block_header_size() + size;
        return true;
    };
    const auto add_toc_page = [&] {
        const auto offset = pos;
        if (!advance(toc_capacity)) return false;
        plan.toc_pages_.push_back(offset);
        return true;
    };
    if (!add_toc_page()) return std::nullopt;
    const auto add_item = [&](std::size_t toc_row, std::optional<std::size_t> base_entry) {
        if (toc_row >= count || plan.toc_order_[toc_row] != count) return false;
        const auto index = selection.indices[toc_row];
        const auto dates_index = base_entry.value_or(index);
        if (index >= entries.size() || dates_index >= entries.size()) return false;
        const auto& entry = entries[index];
        const auto& dates = entries[dates_index];
        const auto& name = selection.names.empty() ? entry.name : selection.names[toc_row];
        if (name.size() >= 1024 || entry.size > UINT64_MAX - entry.offset ||
            entry.cf_flags < 0 || entry.cf_flags > UINT32_MAX) return false;
        const auto offset = pos;
        if (!advance(attribute_size(name))) return false;
        // Allocate the continuation between attributes and data once the number
        // of physical entries written extends beyond the existing TOC pages.
        if (f.toc_size(plan.items_.size() + 1) > toc_capacity * plan.toc_pages_.size() && !add_toc_page())
            return false;
        const auto data = pos;
        if (!advance((std::max)(page, entry.size))) return false;
        plan.toc_order_[toc_row] = plan.items_.size();
        plan.items_.push_back({name, entry.offset, entry.size, dates.created, dates.modified,
                              static_cast<std::uint32_t>(entry.cf_flags), offset, data});
        return true;
    };
    for (const auto& saved : selection.saved_first) {
        if (!add_item(saved.toc_row, saved.base_entry)) return std::nullopt;
    }
    for (std::size_t row = 0; row < count; ++row) {
        if (plan.toc_order_[row] == count && !add_item(row, {})) return std::nullopt;
    }
    plan.size_ = f.prefix_size + pos;
    return plan;
}

void write_cf(const CfPlan& plan, const CfRead& read, const Sink& sink) {
    const auto f = layout(plan.format_);
    BufferedSink out(sink);
    if (f.prefix_size != 0) out.write(detail::cf_wide_prefix, sizeof(detail::cf_wide_prefix));

    std::array<std::uint8_t, 24> words;
    auto* p = little(words.data(), f.end, f.width);
    p = little(p, page, 4);
    p = little(p, plan.items_.size(), 4);
    p = little(p, 0, 4);
    out.write(words.data(), static_cast<std::size_t>(p - words.data()));

    const auto count = plan.items_.size();
    const auto toc_size = f.toc_size(count), toc_capacity = f.toc_capacity(count);
    const auto row_size = f.toc_row_size();
    std::uint64_t toc_pos = 0;
    std::size_t next_page = 0;
    const auto write_toc_page = [&] {
        const auto next = next_page + 1 < plan.toc_pages_.size() ? plan.toc_pages_[next_page + 1] : f.end;
        block_header(out, f, next_page == 0 ? toc_size : 0, toc_capacity, next);
        ++next_page;
        const auto used = (std::min)(toc_capacity, toc_size - toc_pos);
        auto left = used;
        while (left != 0) {
            const auto toc_row = static_cast<std::size_t>(toc_pos / row_size);
            const auto& item = plan.items_[plan.toc_order_[toc_row]];
            const auto in_row = static_cast<unsigned>(toc_pos % row_size);
            auto* row = little(words.data(), item.attributes, f.width);
            row = little(row, item.data, f.width);
            little(row, f.end, f.width);
            const auto n = static_cast<unsigned>((std::min)(left, std::uint64_t{row_size - in_row}));
            out.write(words.data() + in_row, n);
            toc_pos += n;
            left -= n;
        }
        out.zeros(toc_capacity - used);
    };
    write_toc_page();

    // Keep the writer sequential: all offsets were resolved when building the plan.
    std::array<std::uint8_t, 24 + 2 * 1024> description;
    const Sink data_sink = [&](const auto* data, auto size) { out.write(data, size); };
    for (const auto& item : plan.items_) {
        const auto attributes = attribute_size(item.name);
        block_header(out, f, attributes, attributes, f.end);
        p = little(description.data(), item.created, 8);
        p = little(p, item.modified, 8);
        p = little(p, item.flags, 4);
        for (const auto c : item.name) p = little(p, c, 2);
        p = little(p, 0, 4);
        out.write(description.data(), static_cast<std::size_t>(p - description.data()));
        if (next_page < plan.toc_pages_.size() && plan.toc_pages_[next_page] < item.data) write_toc_page();
        const auto capacity = (std::max)(page, item.size);
        block_header(out, f, item.size, capacity, f.end);
        if (item.size != 0) read(item.source, item.size, data_sink);
        out.zeros(capacity - item.size);
    }
    out.flush();
}
}
