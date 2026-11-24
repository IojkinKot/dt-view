#include "dt/cf.hpp"
#include "folder_fixture.hpp"
#include <charconv>
#include <iostream>

using fixture::check;
namespace {
dt::Entry entry(std::u16string group, std::u16string name) {
    dt::Entry result{};
    result.group = std::move(group);
    result.name = std::move(name);
    result.size = 1;
    return result;
}
dt::Entry version(std::u16string group, bool wide) {
    auto result = entry(std::move(group), u"version");
    result.cf_version = fixture::cf_version(wide);
    result.size = result.cf_version.size();
    return result;
}
void selects_cf_configuration() {
    using V = std::vector<std::size_t>;
    const std::vector<dt::Entry> base = {entry(u"Config", u"root"), version(u"Config", false),
        entry(u"Config", u"versions"), entry(u"Config", u"a"), entry(u"Config", u"b")};
    const auto classic = dt::select_cf(base, false);
    check(classic && classic->format == dt::CfFormat::classic && classic->indices == V{3, 4, 0, 1, 2}, "base CF uses classic format and original entries");
    check(!dt::select_cf(base, true), "absent/empty saved group has no CF");
    auto overlay = base;
    overlay.push_back(entry(u"ConfigSave", u"A"));
    overlay.push_back(entry(u"ConfigSave", u"c"));
    overlay.push_back(version(u"ConfigSave", true));
    const auto saved = dt::select_cf(overlay, true);
    check(saved && saved->format == dt::CfFormat::wide && saved->indices == V{5, 4, 6, 0, 7, 2},
          "saved CF inherits, replaces case-insensitively, adds and selects effective version");
    check(dt::select_cf(overlay, false)->indices == classic->indices, "saved group does not affect base CF");

    for (auto name : {u"deleted", u"DynamicallyUpdated", u"object.new", u"object_dynupdate_x", u"a/b", u"a\\b", u"A"}) {
        auto invalid = overlay;
        invalid.push_back(entry(u"ConfigSave", name));
        check(!dt::select_cf(invalid, true) && dt::select_cf(invalid, false), "unsupported saved group does not hide base CF");
    }
    auto invalid = base;
    invalid[1].cf_version.back() ^= 1;
    invalid[1].cf_version.push_back(0);
    check(!dt::select_cf(invalid, false), "reject incomplete or trailing version stream");
    invalid = base;
    invalid[0].size = 0;
    check(!dt::select_cf(invalid, false), "empty root is not a configuration");
    invalid = base;
    invalid.push_back(entry(u"Config", u"DynamicallyUpdated"));
    check(!dt::select_cf(invalid, false), "base with dynamic updates is not a supported projection");
    check(!dt::select_cf({entry(u"Config", u"sample.bin")}, false), "raw-only folders do not imply a CF");
}
std::uint64_t le_at(std::string_view bytes, std::size_t offset, unsigned width) {
    const auto value = bytes.substr(offset, width);
    check(value.size() == width, "truncated CF scalar");
    std::uint64_t n = 0;
    for (auto it = value.rbegin(); it != value.rend(); ++it) n = (n << 8) | static_cast<unsigned char>(*it);
    return n;
}
struct Block {
    std::size_t capacity;
    std::string_view contents;
    std::uint64_t size, next;
};
Block block_at(std::string_view bytes, std::size_t offset, unsigned digits, std::uint64_t end,
               std::optional<std::size_t> toc_remaining = {}) {
    auto text = bytes.substr(offset);
    const auto number = [&](std::size_t at) {
        const auto field = text.substr(at, digits);
        std::uint64_t result = 0;
        const auto parsed = std::from_chars(field.data(), field.data() + field.size(), result, 16);
        check(field.size() == digits && parsed.ec == std::errc{} && parsed.ptr == field.data() + field.size(), "CF block fields are hexadecimal");
        return result;
    };
    check(text.substr(0, 2) == "\r\n" && text.substr(2 + 3 * digits + 2, 3) == " \r\n", "CF block framing");
    const auto size = number(2), capacity = number(3 + digits), next = number(4 + 2 * digits);
    const auto start = 7 + 3 * digits;
    check(capacity <= text.size() - start && (toc_remaining || (size <= capacity && next == end)),
          "CF block has valid capacity and terminator");
    const auto take = toc_remaining ? (std::min)(std::uint64_t{*toc_remaining}, capacity) : size;
    const auto area = text.substr(start, static_cast<std::size_t>(capacity));
    check(area.substr(static_cast<std::size_t>(take)).find_first_not_of('\0') == area.npos, "zero-filled CF padding");
    return {static_cast<std::size_t>(capacity), area.substr(0, static_cast<std::size_t>(take)), size, next};
}
void writes_classic_and_wide_cf() {
    const std::string source = "ABC!";
    for (auto format : {dt::CfFormat::classic, dt::CfFormat::wide}) {
        const bool wide = format == dt::CfFormat::wide;
        auto a = entry(u"Config", u"å.one");
        a.created = 0x1122334455667788ULL;
        a.modified = 0x789abcdefULL;
        a.cf_flags = 0x76543210;
        a.offset = 1;
        a.size = 2;
        auto b = entry(u"Config", u"empty");
        b.size = 0;
        std::vector<dt::Entry> entries{a, b};
        dt::CfSelection selection{format, {0, 1}};
        // Includes boundaries that split a TOC record and one exactly between two records.
        const std::size_t count = wide ? 8193 : 44;
        while (entries.size() < count) {
            selection.indices.push_back(entries.size());
            const auto suffix = std::to_string(entries.size());
            entries.push_back(entry(u"Config", u"record" + std::u16string(suffix.begin(), suffix.end())));
            entries.back().offset = 3;
        }
        const auto plan = dt::plan_cf(entries, selection);
        check(plan.has_value(), "small CF is representable");
        std::string bytes;
        dt::write_cf(*plan, [&](std::uint64_t offset, std::uint64_t length, const dt::Sink& sink) {
            check(length > 0 && offset <= source.size() && length <= source.size() - offset, "reads only exact source ranges");
            sink(reinterpret_cast<const std::uint8_t*>(source.data()) + static_cast<std::size_t>(offset), static_cast<std::size_t>(length));
        }, [&](const auto* data, std::size_t length) { bytes.append(reinterpret_cast<const char*>(data), length); });
        check(bytes.size() == plan->size(), "CF emitted and listed sizes agree");
        check(le_at(bytes, 0, 4) == 0x7fffffff, "file starts with a classic container");
        const auto body = std::string_view(bytes).substr(wide ? 4953 : 0);
        const unsigned w = wide ? 8 : 4, digits = w * 2;
        const std::uint64_t end = wide ? UINT64_MAX : 0x7fffffff;
        check(le_at(body, 0, w) == end && le_at(body, w, 4) == 512 && le_at(body, w + 4, 4) == count,
              "container header has page size and count");
        constexpr std::size_t wide_page = 65536, wide_header = 55;
        const auto toc_size = 3 * w * count;
        const auto page_count = wide ? 4U : 1U;
        std::string toc;
        std::vector<std::size_t> toc_offsets;
        std::size_t at = w + 12;
        for (unsigned i = 0; i < page_count; ++i) {
            toc_offsets.push_back(at);
            const auto block = block_at(body, at, digits, end, toc_size - toc.size());
            check(block.capacity == (wide ? wide_page : toc_size), "64-bit TOC uses fixed 64 KiB pages");
            check(block.size == (i == 0 ? toc_size : 0), "only the first TOC page declares the total size");
            if (wide) check(body.substr(at, wide_header).find_first_of("abcdef") == body.npos, "64-bit TOC headers use uppercase hex");
            toc.append(block.contents);
            if (i + 1 == page_count) check(block.next == end, "TOC ends at the last page");
            else {
                check(block.next > at && block.next < body.size(), "TOC links to a later page");
                at = static_cast<std::size_t>(block.next);
            }
        }
        check(toc.size() == toc_size, "complete TOC");
        for (std::size_t i = 0; i < count; ++i) {
            const auto row = std::string_view(toc).substr(i * 3 * w, 3 * w);
            const auto a_off = static_cast<std::size_t>(le_at(row, 0, w)), d_off = static_cast<std::size_t>(le_at(row, w, w));
            check(le_at(row, 2 * w, w) == end, "TOC sentinel has the right width");
            const auto attributes = block_at(body, a_off, digits, end);
            const auto desc = attributes.contents;
            const auto data = block_at(body, d_off, digits, end).contents;
            if (wide) {
                const auto after_attributes = a_off + wide_header + attributes.capacity;
                const auto next_page = i == 2730 ? 1U : i == 5461 ? 2U : i == 8192 ? 3U : 0U;
                if (next_page) check(toc_offsets[next_page] == after_attributes, "TOC continuation placed between attributes and data");
                check(d_off == after_attributes + (next_page ? wide_header + wide_page : 0), "no unplanned gaps before record data");
                check(body.substr(a_off, wide_header).find_first_of("abcdef") == body.npos &&
                      body.substr(d_off, wide_header).find_first_of("abcdef") == body.npos,
                      "64-bit block headers use uppercase hex");
            }
            const auto& wanted = entries[i];
            check(le_at(desc, 0, 8) == wanted.created && le_at(desc, 8, 8) == wanted.modified &&
                le_at(desc, 16, 4) == static_cast<std::uint64_t>(wanted.cf_flags), "CF attributes preserve DT metadata");
            for (std::size_t k = 0; k < wanted.name.size(); ++k)
                check(le_at(desc, 20 + k * 2, 2) == wanted.name[k], "CF name uses UTF-16LE");
            check(le_at(desc, 20 + wanted.name.size() * 2, 4) == 0, "CF name terminator");
            check(data == (i == 0 ? "BC" : i == 1 ? "" : "!"), "CF raw payload uses relative data offset");
        }
    }
    auto big = entry(u"Config", u"big");
    big.size = 0x7fffffffULL - 1024;
    check(dt::plan_cf({big}, {dt::CfFormat::classic, {0}}).has_value(), "classic layout just below address limit");
    big.size = 0x7fffffffULL;
    check(!dt::plan_cf({big}, {dt::CfFormat::classic, {0}}) && dt::plan_cf({big}, {dt::CfFormat::wide, {0}}),
          "classic cannot represent a layout that crosses its 31-bit boundary");
    big.offset = UINT64_MAX;
    check(!dt::plan_cf({big}, {dt::CfFormat::wide, {0}}), "reject source range overflow");
}
void saved_cf_preserves_base_dates_and_separates_toc_order() {
    std::vector<dt::Entry> entries{entry(u"Config", u"b"), entry(u"Config", u"k"), entry(u"Config", u"root"),
        version(u"Config", true), entry(u"Config", u"versions"), entry(u"ConfigSave", u"a"),
        entry(u"ConfigSave", u"k"), entry(u"ConfigSave", u"root"), version(u"ConfigSave", true)};
    std::string source;
    for (std::size_t i = 0; i < entries.size(); ++i) {
        auto& item = entries[i];
        item.offset = source.size();
        item.created = 10 + i;
        item.modified = 100 + i;
        if (item.cf_version.empty()) source.push_back(static_cast<char>('0' + i));
        else source.append(reinterpret_cast<const char*>(item.cf_version.data()), item.cf_version.size());
    }
    const auto chosen = dt::select_cf(entries, true);
    check(chosen.has_value(), "select saved configuration");
    const auto plan = dt::plan_cf(entries, *chosen);
    check(plan.has_value(), "plan saved configuration");
    std::string bytes;
    dt::write_cf(*plan, [&](auto offset, auto length, const dt::Sink& sink) {
        check(offset <= source.size() && length <= source.size() - offset, "saved CF source range");
        sink(reinterpret_cast<const std::uint8_t*>(source.data()) + static_cast<std::size_t>(offset), static_cast<std::size_t>(length));
    }, [&](const auto* data, auto n) { bytes.append(reinterpret_cast<const char*>(data), n); });
    check(plan->size() == bytes.size(), "saved CF advertised size");
    const auto body = std::string_view(bytes).substr(4953);
    const std::size_t payload_indices[] = {5, 0, 6, 7, 8, 4};  // a, b, k, root, version, versions
    const std::size_t date_indices[] = {5, 0, 1, 2, 3, 4};
    const auto toc = block_at(body, 20, 16, UINT64_MAX, sizeof(payload_indices) / sizeof(payload_indices[0]) * 24).contents;
    std::array<std::size_t, 6> offsets{};
    for (std::size_t i = 0; i < offsets.size(); ++i) {
        const auto& payload = entries[payload_indices[i]];
        const auto& dates = entries[date_indices[i]];
        offsets[i] = static_cast<std::size_t>(le_at(toc, i * 24, 8));
        const auto attr = block_at(body, offsets[i], 16, UINT64_MAX).contents;
        const auto data = block_at(body, static_cast<std::size_t>(le_at(toc, i * 24 + 8, 8)), 16, UINT64_MAX).contents;
        check(attr.size() == 24 + 2 * payload.name.size(), "saved TOC entry has expected name length");
        for (std::size_t j = 0; j < payload.name.size(); ++j)
            check(le_at(attr, 20 + 2 * j, 2) == payload.name[j], "saved TOC remains sorted by name");
        check(le_at(attr, 0, 8) == dates.created && le_at(attr, 8, 8) == dates.modified,
              "saved replacement retains the base dates; new entry keeps its own dates");
        check(data == std::string_view(source).substr(static_cast<std::size_t>(payload.offset), static_cast<std::size_t>(payload.size)),
              "dates do not replace the selected saved payload");
    }
    check(offsets[0] < offsets[4] && offsets[4] < offsets[2] && offsets[2] < offsets[3] &&
          offsets[3] < offsets[1] && offsets[1] < offsets[5],
          "saved records come first physically, with version immediately after the first saved record");
}
void writes_extension_container() {
    std::vector<dt::Entry> entries;
    dt::CfSelection selected{dt::CfFormat::extension, {}};
    for (std::size_t i = 0; i < 51; ++i) {
        entries.push_back(entry(u"ConfigCAS", u"hash"));
        entries.back().offset = i;
        entries.back().created = 123 + i;
        selected.indices.push_back(i);
        const auto number = std::to_string(100 + i);
        selected.names.push_back(u"record" + std::u16string(number.begin(), number.end()));
    }
    selected.saved_first.push_back({50, std::nullopt});
    const auto plan = dt::plan_cf(entries, selected);
    check(plan.has_value(), "build CFE plan with separate source and output names");
    std::string bytes;
    dt::write_cf(*plan, [&](auto offset, auto size, const dt::Sink& sink) {
        check(size == 1 && offset < 51, "CFE reads only the planned original range");
        const auto value = static_cast<std::uint8_t>(offset);
        sink(&value, 1);
    }, [&](const auto* p, auto n) { bytes.append(reinterpret_cast<const char*>(p), n); });
    constexpr auto end = 0x7fffffff;
    check(bytes.size() == plan->size() && le_at(bytes, 0, 4) == end && le_at(bytes, 8, 4) == 51,
          "exact CFE size and classic header at file start");
    const auto first = block_at(bytes, 16, 8, end, 612);
    check(first.size == 612 && first.capacity == 512 && first.next != end, "CFE TOC has a fixed 512-byte page");
    const auto second = block_at(bytes, static_cast<std::size_t>(first.next), 8, end, 100);
    check(second.size == 0 && second.capacity == 512 && second.next == end, "CFE TOC continuation completes split row");
    auto toc = std::string(first.contents);
    toc.append(second.contents);
    for (std::size_t row = 0; row < 51; ++row) {
        const auto at = row * 12;
        const auto a = static_cast<std::size_t>(le_at(toc, at, 4)), d = static_cast<std::size_t>(le_at(toc, at + 4, 4));
        const auto attributes = block_at(bytes, a, 8, end);
        check(le_at(toc, at + 8, 4) == end && le_at(attributes.contents, 0, 8) == 123 + row,
              "CFE keeps source dates and classic TOC sentinel");
        for (std::size_t i = 0; i < selected.names[row].size(); ++i)
            check(le_at(attributes.contents, 20 + i * 2, 2) == selected.names[row][i], "CFE writes manifest names, not CAS keys");
        check(block_at(bytes, d, 8, end).contents == std::string(1, static_cast<char>(row)), "CFE TOC points to the right payload");
        if (row == 41) check(first.next == a + 31 + attributes.capacity && d == first.next + 31 + 512,
                             "CFE second TOC page splits attributes and data of the 43rd physical entry");
        if (row == 50) check(a == 16 + 31 + 512, "CFE places the explicit physical prefix first");
    }
    selected.names.pop_back();
    check(!dt::plan_cf(entries, selected), "reject incomplete output-name mapping");
}
}
int wmain() {
    try {
        selects_cf_configuration(); writes_classic_and_wide_cf();
        saved_cf_preserves_base_dates_and_separates_toc_order(); writes_extension_container(); return 0;
    }
    catch (const std::exception& err) { std::cerr << err.what() << '\n'; return 1; }
}
