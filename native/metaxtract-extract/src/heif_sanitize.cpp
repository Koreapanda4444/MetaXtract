#include "heif_sanitize.hpp"
#include "image_selective.hpp"
#include "sanitized_digest.hpp"

#include <array>
#include <map>
#include <set>

namespace metaxtract::native::formats {
namespace {
using Bytes = std::vector<std::uint8_t>;
using View = std::span<const std::uint8_t>;
[[noreturn]] void bad(const std::string& message, std::uint64_t at = 0) {
    throw Failure{ParseStatus::Malformed, message, at};
}
[[noreturn]] void unsupported(const std::string& message) {
    throw Failure{ParseStatus::Unsupported, message, 0};
}
void require(View bytes, std::uint64_t at, std::uint64_t length) {
    if (at > bytes.size() || length > bytes.size() - at) { bad("HEIF rewrite range escapes its container", at); }
}
void append(Bytes& bytes, View value) { bytes.insert(bytes.end(), value.begin(), value.end()); }
void put(Bytes& bytes, std::uint64_t value, unsigned width) {
    for (unsigned index = 0; index < width; ++index) {
        bytes.push_back(static_cast<std::uint8_t>(value >> (8U * (width - index - 1))));
    }
}
void text(Bytes& bytes, std::string_view value) {
    bytes.insert(bytes.end(), value.begin(), value.end());
}
Bytes box(std::string_view kind, View body) {
    Bytes bytes;
    if (body.size() > UINT32_MAX - 8) { unsupported("HEIF rewrite output box exceeds 32-bit size"); }
    put(bytes, body.size() + 8, 4); text(bytes, kind); append(bytes, body); return bytes;
}
struct Atom final { std::string type; View raw, body; std::uint64_t body_offset; };
std::vector<Atom> boxes(View bytes, Reader& reader, std::uint64_t base = 0) {
    std::vector<Atom> result;
    for (std::uint64_t at = 0; at < bytes.size();) {
        reader.entry(); reader.checkpoint(); require(bytes, at, 8);
        auto length = integer(bytes, static_cast<std::size_t>(at), 4); std::uint64_t header = 8;
        if (length == 1) { require(bytes, at, 16); length = integer(bytes, static_cast<std::size_t>(at + 8), 8); header = 16; }
        else if (length == 0) { length = bytes.size() - at; }
        const std::string kind(bytes.begin() + static_cast<std::ptrdiff_t>(at + 4), bytes.begin() + static_cast<std::ptrdiff_t>(at + 8));
        if (kind == "uuid") { header += 16; }
        if (length < header) { bad("HEIF rewrite box smaller than header", base + at); }
        require(bytes, at, length);
        if (!reader.context.budget().reserve_allocation(160)) { throw Failure{ParseStatus::Internal, "HEIF rewrite box-table budget", base + at}; }
        result.push_back({kind, bytes.subspan(static_cast<std::size_t>(at), static_cast<std::size_t>(length)),
            bytes.subspan(static_cast<std::size_t>(at + header), static_cast<std::size_t>(length - header)), base + at + header});
        at += length;
    }
    return result;
}
struct Cursor final {
    View bytes; std::uint64_t at = 0;
    std::uint64_t number(unsigned width) {
        if (width > 8) { bad("HEIF integer width exceeds 64 bits", at); }
        require(bytes, at, width); const auto value = integer(bytes, static_cast<std::size_t>(at), width); at += width; return value;
    }
    std::string string() {
        const auto first = at;
        while (at < bytes.size() && bytes[static_cast<std::size_t>(at)] != 0) { ++at; }
        if (at == bytes.size()) { bad("HEIF item string has no terminator", at); }
        const std::string value(bytes.begin() + static_cast<std::ptrdiff_t>(first), bytes.begin() + static_cast<std::ptrdiff_t>(at)); ++at; return value;
    }
    void done() const { if (at != bytes.size()) { bad("HEIF rewrite table contains unexplained trailing bytes", at); } }
};
struct Extent final { std::uint64_t at, length; };
struct Association final { std::uint16_t index; bool essential; };
struct Item final {
    std::uint32_t id = 0; std::string type, mime, encoding;
    View info; bool located = false; bool kept = true;
    std::uint16_t method = 0; std::uint64_t base = 0;
    std::vector<Extent> extents;
    std::vector<Association> associations;
    Bytes replacement;
    bool rewritten = false;
    bool metadata() const { return type == "Exif" || (type == "mime" && (mime == "application/rdf+xml" || mime == "application/xml")); }
};
struct Reference final { std::string kind; std::uint32_t from; std::vector<std::uint32_t> to; };
struct Graph final {
    View source, ftyp, handler; std::map<std::uint32_t, Item> items;
    std::vector<Atom> properties; std::vector<Reference> references;
    std::vector<Extent> data_ranges; std::uint64_t idat_offset = 0, idat_length = 0;
    std::uint32_t primary = 0; bool avif = false; bool credentials = false;
};
void fullbox_zero(View body, unsigned max_version, std::string_view name, std::uint32_t allowed_flags = 0) {
    require(body, 0, 4);
    if (body[0] > max_version || (integer(body, 1, 3) & ~static_cast<std::uint64_t>(allowed_flags)) != 0) {
        unsupported("Unsupported HEIF rewrite " + std::string(name) + " version or flags");
    }
}
void infos(Graph& graph, const Atom& atom, Reader& reader) {
    fullbox_zero(atom.body, 1, "iinf"); Cursor c{atom.body, 4};
    const auto count = c.number(atom.body[0] == 0 ? 2 : 4);
    const auto entries = boxes(atom.body.subspan(static_cast<std::size_t>(c.at)), reader, atom.body_offset + c.at);
    if (entries.size() != count) { bad("HEIF item-info count differs from entries"); }
    for (const auto& entry : entries) {
        if (entry.type != "infe") { unsupported("Unrecognized HEIF item-info child"); }
        fullbox_zero(entry.body, 3, "infe", 1);
        if (entry.body[0] < 2) { unsupported("HEIF rewriting requires typed item-info version 2 or 3"); }
        Cursor value{entry.body, 4}; const auto id = static_cast<std::uint32_t>(value.number(entry.body[0] == 3 ? 4 : 2));
        if (id == 0 || graph.items.contains(id)) { bad("Duplicate or zero HEIF item identifier"); }
        if (value.number(2) != 0) { unsupported("Protected HEIF items cannot be rewritten"); }
        const auto kind = value.number(4); std::string type;
        for (unsigned i = 0; i < 4; ++i) { type += static_cast<char>(kind >> (8U * (3 - i))); }
        static_cast<void>(value.string()); Item item; item.id = id; item.type = type; item.info = entry.raw;
        if (type == "mime") { item.mime = value.string(); if (value.at < value.bytes.size()) { item.encoding = value.string(); } }
        else if (type == "uri ") { unsupported("External HEIF item URI cannot be rewritten"); }
        value.done();
        if (type != "hvc1" && type != "av01" && type != "grid" && !item.metadata()) {
            unsupported("Unsupported HEIF item type for lossless rewriting: " + type);
        }
        if (!item.encoding.empty()) { unsupported("Encoded HEIF metadata item cannot be rewritten"); }
        if (!reader.context.budget().reserve_allocation(1024)) { throw Failure{ParseStatus::Internal, "HEIF item model budget", 0}; }
        graph.items.emplace(id, std::move(item));
    }
}
void locations(Graph& graph, const Atom& atom, Reader& reader) {
    fullbox_zero(atom.body, 2, "iloc"); Cursor c{atom.body, 4}; const auto widths = c.number(1), second = c.number(1);
    const auto offset_width = static_cast<unsigned>(widths >> 4U), length_width = static_cast<unsigned>(widths & 15U);
    const auto base_width = static_cast<unsigned>(second >> 4U), index_width = atom.body[0] == 0 ? 0U : static_cast<unsigned>(second & 15U);
    if (offset_width > 8 || length_width > 8 || base_width > 8 || index_width > 8 || length_width == 0) {
        unsupported("HEIF rewriting requires explicit bounded extent lengths");
    }
    const auto count = c.number(atom.body[0] < 2 ? 2 : 4);
    for (std::uint64_t i = 0; i < count; ++i) {
        reader.entry(); const auto id = static_cast<std::uint32_t>(c.number(atom.body[0] < 2 ? 2 : 4));
        if (!graph.items.contains(id)) { bad("HEIF location references missing item"); }
        auto& item = graph.items.at(id); if (item.located) { bad("Duplicate HEIF item location"); } item.located = true;
        if (atom.body[0] != 0) { const auto method = c.number(2); if ((method & ~15U) != 0 || method > 1) { unsupported("HEIF construction method is outside 0/1"); } item.method = static_cast<std::uint16_t>(method); }
        if (c.number(2) != 0) { unsupported("External HEIF data references cannot be rewritten"); }
        item.base = c.number(base_width); const auto extents = c.number(2);
        if (extents == 0) { bad("HEIF item has no extents"); }
        for (std::uint64_t j = 0; j < extents; ++j) {
            reader.entry(); if (index_width != 0 && c.number(index_width) != 0) { unsupported("HEIF extent index has unsupported meaning"); }
            const auto offset = c.number(offset_width), length = c.number(length_width);
            if (length == 0 || offset > UINT64_MAX - item.base) { bad("HEIF extent is empty or overflows"); }
            if (!reader.context.budget().reserve_allocation(32)) { throw Failure{ParseStatus::Internal, "HEIF extent model budget", 0}; }
            item.extents.push_back({item.base + offset, length});
        }
    }
    c.done();
}
void associations(Graph& graph, const Atom& atom, Reader& reader) {
    fullbox_zero(atom.body, 1, "ipma", 1); Cursor c{atom.body, 4}; const auto count = c.number(4);
    const bool wide = (atom.body[3] & 1U) != 0; std::set<std::uint32_t> seen;
    for (std::uint64_t i = 0; i < count; ++i) {
        reader.entry(); const auto id = static_cast<std::uint32_t>(c.number(atom.body[0] == 0 ? 2 : 4));
        if (!graph.items.contains(id) || !seen.insert(id).second) { bad("HEIF property association references missing or repeated item"); }
        const auto count_properties = c.number(1); auto& item = graph.items.at(id);
        for (std::uint64_t j = 0; j < count_properties; ++j) {
            reader.entry(); const auto value = c.number(wide ? 2 : 1);
            const auto index = static_cast<std::uint16_t>(value & (wide ? 0x7fffU : 0x7fU));
            if (index > graph.properties.size() || (index == 0 && value != 0)) { bad("HEIF property index outside its table"); }
            if (!reader.context.budget().reserve_allocation(16)) { throw Failure{ParseStatus::Internal, "HEIF association model budget", 0}; }
            item.associations.push_back({index, (value & (wide ? 0x8000U : 0x80U)) != 0});
        }
    }
    c.done();
}
void references(Graph& graph, const Atom& atom, Reader& reader) {
    fullbox_zero(atom.body, 1, "iref");
    for (const auto& relation : boxes(atom.body.subspan(4), reader, atom.body_offset + 4)) {
        const std::set<std::string> allowed{"cdsc", "dimg", "auxl", "thmb", "prem"};
        if (!allowed.contains(relation.type)) { unsupported("Unsupported HEIF item-reference relationship: " + relation.type); }
        Cursor c{relation.body}; Reference ref{relation.type, static_cast<std::uint32_t>(c.number(atom.body[0] == 0 ? 2 : 4)), {}};
        const auto count = c.number(2); if (count == 0) { bad("Empty HEIF item-reference relationship"); }
        for (std::uint64_t i = 0; i < count; ++i) { reader.entry(); ref.to.push_back(static_cast<std::uint32_t>(c.number(atom.body[0] == 0 ? 2 : 4))); }
        c.done(); graph.references.push_back(std::move(ref));
    }
}
void property_check(const Atom& property, bool essential) {
    const auto& kind = property.type; const auto bytes = property.body;
    const std::set<std::string> supported{"ispe", "pixi", "hvcC", "av1C", "colr", "irot", "imir", "clap", "pasp", "auxC", "clli", "mdcv", "cclv"};
    if (!supported.contains(kind)) { if (essential) { unsupported("Unknown essential HEIF image property: " + kind); } return; }
    if (kind == "ispe") { fullbox_zero(bytes, 0, "ispe"); if (bytes.size() != 12 || integer(bytes, 4, 4) == 0 || integer(bytes, 8, 4) == 0) { bad("Invalid HEIF image dimensions"); } }
    else if (kind == "pixi") { fullbox_zero(bytes, 0, "pixi"); require(bytes, 4, 1); if (bytes[4] == 0 || bytes.size() != 5U + bytes[4]) { bad("Invalid HEIF pixel property"); } }
    else if (kind == "hvcC") { if (bytes.size() < 23 || bytes[0] != 1) { bad("Invalid HEVC codec configuration"); } }
    else if (kind == "av1C") { if (bytes.size() < 4 || bytes[0] != 0x81) { bad("Invalid AV1 codec configuration"); } }
    else if (kind == "irot" || kind == "imir") { if (bytes.size() != 1 || bytes[0] > (kind == "irot" ? 3 : 1)) { bad("Invalid HEIF image transform"); } }
    else if (kind == "clap") { if (bytes.size() != 32) { bad("Invalid HEIF clean-aperture property"); } }
    else if (kind == "pasp") { if (bytes.size() != 8 || integer(bytes, 4, 4) == 0 || integer(bytes, 0, 4) == 0) { bad("Invalid HEIF pixel aspect ratio"); } }
    else if (kind == "colr") { require(bytes, 0, 4); if (starts(bytes, "nclx")) { if (bytes.size() != 11) { bad("Invalid HEIF nclx color property"); } } else if (!starts(bytes, "prof") && !starts(bytes, "rICC")) { unsupported("Unsupported HEIF color description"); } }
    else if (kind == "auxC") {
        fullbox_zero(bytes, 0, "auxC"); Cursor c{bytes, 4}; const auto type = c.string();
        const std::set<std::string> accepted{"urn:mpeg:mpegB:cicp:systems:auxiliary:alpha", "urn:mpeg:mpegB:cicp:systems:auxiliary:depth", "urn:mpeg:hevc:2015:auxid:1", "urn:mpeg:hevc:2015:auxid:2"};
        if (!accepted.contains(type)) { unsupported("Unsupported HEIF auxiliary type; gain-map rendering cannot be verified"); }
    }
}
Bytes payload(const Graph& graph, const Item& item, Reader& reader) {
    if (item.rewritten) { return item.replacement; }
    std::uint64_t length = 0;
    for (const auto& extent : item.extents) { if (extent.length > UINT64_MAX - length) { bad("HEIF joined extent length overflow"); } length += extent.length; }
    if (!reader.context.budget().check_member_size(length) || !reader.context.budget().reserve_allocation(length)) {
        throw Failure{ParseStatus::Internal, "HEIF joined-item working budget", 0};
    }
    Bytes bytes; bytes.reserve(static_cast<std::size_t>(length));
    for (const auto& extent : item.extents) { reader.checkpoint(); append(bytes, graph.source.subspan(static_cast<std::size_t>(extent.at), static_cast<std::size_t>(extent.length))); }
    return bytes;
}
Graph parse(View bytes, Reader& reader) {
    if (!reader.context.budget().check_depth(3)) { throw Failure{ParseStatus::Internal, "HEIF rewrite container depth budget", 0}; }
    Graph graph; graph.source = bytes; Atom meta{}; bool has_meta = false;
    for (const auto& atom : boxes(bytes, reader)) {
        if (atom.type == "ftyp") {
            if (!graph.ftyp.empty() || atom.body.size() < 8 || atom.body.size() % 4 != 0) { bad("Missing or repeated HEIF file type"); }
            bool recognized = false;
            for (std::size_t at = 0; at < atom.body.size(); at += 4) {
                if (at == 4) { continue; } const auto brand = atom.body.subspan(at, 4);
                if (starts(brand, "avis") || starts(brand, "msf1") || starts(brand, "hevc") || starts(brand, "hevx")) { unsupported("HEIF image sequences cannot be rewritten"); }
                graph.avif = graph.avif || starts(brand, "avif");
                recognized = recognized || starts(brand, "avif") || starts(brand, "heic") || starts(brand, "heix") || starts(brand, "mif1");
            }
            if (!recognized) { unsupported("Unrecognized static HEIF file brand"); } graph.ftyp = atom.raw;
        } else if (atom.type == "meta") {
            if (has_meta) { bad("Multiple HEIF metadata roots"); } fullbox_zero(atom.body, 0, "meta"); meta = atom; has_meta = true;
        } else if (atom.type == "mdat") { graph.data_ranges.push_back({atom.body_offset, atom.body.size()}); }
        else if (atom.type == "free" || atom.type == "skip") {}
        else if (atom.type == "jumb" || atom.type == "uuid") { unsupported("HEIF authenticity or UUID box cannot be safely relocated"); }
        else { unsupported("Unknown HEIF top-level box cannot be safely relocated: " + atom.type); }
    }
    if (graph.ftyp.empty() || !has_meta) { bad("Static HEIF file type or item metadata missing"); }
    auto children = boxes(meta.body.subspan(4), reader, meta.body_offset + 4); std::map<std::string, Atom> table;
    for (const auto& child : children) {
        const std::set<std::string> allowed{"hdlr", "pitm", "iinf", "iloc", "iprp", "iref", "idat", "dinf"};
        if (!allowed.contains(child.type)) { unsupported("Unknown HEIF metadata box cannot be safely relocated: " + child.type); }
        if (!table.emplace(child.type, child).second) { bad("Duplicate HEIF metadata table: " + child.type); }
    }
    for (const auto& required : {"pitm", "iinf", "iloc", "iprp"}) { if (!table.contains(required)) { bad("Missing HEIF rewrite table: " + std::string(required)); } }
    if (table.contains("hdlr")) { const auto& handler = table.at("hdlr"); fullbox_zero(handler.body, 0, "hdlr"); require(handler.body, 0, 24); if (!starts(handler.body, "pict", 8)) { unsupported("HEIF metadata handler is not pict"); } graph.handler = handler.raw; }
    if (table.contains("dinf")) {
        const auto ds = boxes(table.at("dinf").body, reader); if (ds.size() != 1 || ds[0].type != "dref") { unsupported("Unsupported HEIF data information"); }
        fullbox_zero(ds[0].body, 0, "dref"); require(ds[0].body, 4, 4); auto entries = boxes(ds[0].body.subspan(8), reader);
        if (integer(ds[0].body, 4, 4) != 1 || entries.size() != 1 || entries[0].type != "url " || entries[0].body.size() != 4 || integer(entries[0].body, 0, 4) != 1) { unsupported("External HEIF data references cannot be rewritten"); }
    }
    infos(graph, table.at("iinf"), reader); locations(graph, table.at("iloc"), reader);
    const auto& pitm = table.at("pitm"); fullbox_zero(pitm.body, 1, "pitm"); Cursor p{pitm.body, 4}; graph.primary = static_cast<std::uint32_t>(p.number(pitm.body[0] == 0 ? 2 : 4)); p.done();
    if (!graph.items.contains(graph.primary) || graph.items.at(graph.primary).metadata()) { bad("HEIF primary item missing or not an image"); }
    if (table.contains("idat")) { const auto& data = table.at("idat"); graph.idat_offset = data.body_offset; graph.idat_length = data.body.size(); graph.data_ranges.push_back({data.body_offset, data.body.size()}); }
    std::map<std::string, Atom> iprp;
    for (const auto& child : boxes(table.at("iprp").body, reader)) {
        if (child.type != "ipco" && child.type != "ipma") { unsupported("Unknown HEIF item-property container"); }
        if (!iprp.emplace(child.type, child).second) { unsupported("Multiple HEIF property tables require unsupported index interpretation"); }
    }
    if (!iprp.contains("ipco") || !iprp.contains("ipma")) { bad("Missing HEIF property table or associations"); }
    graph.properties = boxes(iprp.at("ipco").body, reader); if (graph.properties.size() > 32767) { unsupported("HEIF property table exceeds writable index range"); }
    associations(graph, iprp.at("ipma"), reader); if (table.contains("iref")) { references(graph, table.at("iref"), reader); }
    for (auto& [id, item] : graph.items) {
        static_cast<void>(id); reader.entry();
        if (!item.located) { bad("HEIF item has no item-location entry"); }
        for (auto& extent : item.extents) {
            if (item.method == 1) {
                if (extent.at > graph.idat_length || extent.length > graph.idat_length - extent.at) { bad("HEIF extent escapes idat"); }
                extent.at += graph.idat_offset;
            }
            require(bytes, extent.at, extent.length); bool contained = false;
            for (const auto& data : graph.data_ranges) { if (extent.at >= data.at && extent.at - data.at <= data.length && extent.length <= data.length - (extent.at - data.at)) { contained = true; break; } }
            if (!contained) { bad("HEIF extent is outside local image-data boxes"); }
        }
        bool spatial = false, codec = item.type == "grid";
        for (const auto& association : item.associations) {
            if (association.index == 0) { continue; } const auto& property = graph.properties[association.index - 1]; property_check(property, association.essential);
            spatial = spatial || property.type == "ispe"; codec = codec || (item.type == "av01" && property.type == "av1C") || (item.type == "hvc1" && property.type == "hvcC");
        }
        if (!item.metadata() && (!spatial || !codec)) { bad("HEIF image lacks spatial extent or codec configuration"); }
    }
    for (const auto& [id, item] : graph.items) {
        if (!item.metadata()) { continue; }
        for (const auto& extent : item.extents) { for (const auto& [other_id, other] : graph.items) { for (const auto& other_extent : other.extents) {
            if (id == other_id && &extent == &other_extent) { continue; }
            if (extent.at < other_extent.at + other_extent.length && other_extent.at < extent.at + extent.length) { bad("HEIF metadata extent overlaps another protected or metadata extent"); }
        } } }
    }
    for (const auto& ref : graph.references) {
        if (!graph.items.contains(ref.from)) { bad("HEIF reference has missing source item"); }
        for (const auto target : ref.to) {
            if (!graph.items.contains(target)) { bad("HEIF reference has missing target item"); }
            const auto& from = graph.items.at(ref.from); const auto& to = graph.items.at(target);
            if (ref.kind == "cdsc") { if (!from.metadata() || to.metadata()) { unsupported("HEIF content-description relationship is not metadata-to-image"); } }
            else if (from.metadata() || to.metadata()) { unsupported("HEIF rendering relationship references metadata"); }
            if (ref.kind == "dimg" && (from.type != "grid" || (to.type != "hvc1" && to.type != "av01"))) { unsupported("HEIF derived image graph is not a grid of local coded images"); }
        }
    }
    for (const auto& [id, item] : graph.items) {
        if (item.type != "grid") { continue; } const auto grid = payload(graph, item, reader);
        if (grid.size() < 4 || grid[0] != 0 || grid[1] > 1 || grid.size() != (grid[1] == 0 ? 8U : 12U)) { bad("Invalid HEIF grid descriptor"); }
        std::size_t tiles = 0; for (const auto& ref : graph.references) { if (ref.from == id && ref.kind == "dimg") { tiles += ref.to.size(); } }
        if (tiles != (static_cast<std::size_t>(grid[2]) + 1) * (static_cast<std::size_t>(grid[3]) + 1)) { bad("HEIF grid descriptor and tile references differ"); }
    }
    return graph;
}
std::string protected_digest(const Graph& graph, Reader& reader) {
    SanitizedSha256 hash;
    const auto add = [&](View bytes) { std::array<std::uint8_t, 8> length{}; for (unsigned i = 0; i < 8; ++i) { length[i] = static_cast<std::uint8_t>(bytes.size() >> (8U * (7 - i))); } hash.update(length.data(), length.size()); hash.update(bytes.data(), bytes.size()); };
    const auto number = [&](std::uint64_t value) { std::array<std::uint8_t, 8> bytes{}; for (unsigned i = 0; i < 8; ++i) { bytes[i] = static_cast<std::uint8_t>(value >> (8U * (7 - i))); } add(bytes); };
    add(graph.ftyp); add(graph.handler); number(graph.primary);
    for (const auto& [id, item] : graph.items) {
        if (item.metadata()) { continue; } reader.checkpoint(); number(id); add(item.info);
        for (const auto& association : item.associations) { number(association.index); number(association.essential); if (association.index != 0) { add(graph.properties[association.index - 1].raw); } }
        number(item.associations.size()); const auto bytes = payload(graph, item, reader); add(bytes);
    }
    for (const auto& ref : graph.references) {
        if (ref.kind == "cdsc") { continue; } add(View(reinterpret_cast<const std::uint8_t*>(ref.kind.data()), ref.kind.size())); number(ref.from); number(ref.to.size()); for (const auto id : ref.to) { number(id); }
    }
    return hash.finish();
}
Bytes write(const Graph& graph, Reader& reader) {
    std::size_t count = 0; for (const auto& [id, item] : graph.items) { static_cast<void>(id); if (item.kept) { ++count; } }
    Bytes info{1, 0, 0, 0}; put(info, count, 4);
    for (const auto& [id, item] : graph.items) { static_cast<void>(id); if (item.kept) { append(info, item.info); } }
    Bytes pitm{1, 0, 0, 0}; put(pitm, graph.primary, 4);
    Bytes ipco; for (const auto& property : graph.properties) { append(ipco, property.raw); }
    Bytes ipma{1, 0, 0, 1}; put(ipma, count, 4);
    for (const auto& [id, item] : graph.items) {
        if (!item.kept) { continue; } put(ipma, id, 4); put(ipma, item.associations.size(), 1);
        for (const auto& association : item.associations) { put(ipma, association.index | (association.essential ? 0x8000U : 0U), 2); }
    }
    Bytes iprp; append(iprp, box("ipco", ipco)); append(iprp, box("ipma", ipma));
    Bytes refs{1, 0, 0, 0};
    for (const auto& ref : graph.references) {
        if (!graph.items.at(ref.from).kept) { continue; } Bytes body; put(body, ref.from, 4); std::size_t targets = 0;
        for (const auto id : ref.to) { if (graph.items.at(id).kept) { ++targets; } }
        if (targets == 0) { continue; } put(body, targets, 2); for (const auto id : ref.to) { if (graph.items.at(id).kept) { put(body, id, 4); } }
        append(refs, box(ref.kind, body));
    }
    const auto iloc = [&](std::uint64_t first) {
        Bytes body{2, 0, 0, 0, 0x88, 0}; put(body, count, 4); auto offset = first;
        for (const auto& [id, item] : graph.items) {
            if (!item.kept) { continue; } put(body, id, 4); put(body, 0, 2); put(body, 0, 2); put(body, item.rewritten ? 1 : item.extents.size(), 2);
            if (item.rewritten) { put(body, offset, 8); put(body, item.replacement.size(), 8); offset += item.replacement.size(); }
            else { for (const auto& extent : item.extents) { put(body, offset, 8); put(body, extent.length, 8); offset += extent.length; } }
        }
        return box("iloc", body);
    };
    const auto meta = [&](std::uint64_t first) {
        Bytes body(4, 0); append(body, graph.handler); append(body, box("pitm", pitm)); append(body, box("iinf", info)); append(body, iloc(first)); append(body, box("iprp", iprp));
        if (refs.size() > 4) { append(body, box("iref", refs)); } return box("meta", body);
    };
    auto root = meta(0); const auto start = graph.ftyp.size() + root.size() + 8; root = meta(start);
    Bytes data;
    for (const auto& [id, item] : graph.items) { static_cast<void>(id); if (item.kept) { const auto bytes = payload(graph, item, reader); append(data, bytes); } }
    if (!reader.context.budget().reserve_allocation(graph.ftyp.size() + root.size() + data.size() + 8)) { throw Failure{ParseStatus::Internal, "HEIF output budget", 0}; }
    Bytes output; append(output, graph.ftyp); append(output, root); append(output, box("mdat", data)); return output;
}
}
bool is_heif(View bytes) {
    return bytes.size() >= 16 && starts(bytes, "ftyp", 4) && (starts(bytes, "avif", 8) || starts(bytes, "heic", 8) || starts(bytes, "heix", 8) || starts(bytes, "mif1", 8));
}
HeifSanitized sanitize_heif(Reader& reader, View bytes, std::uint32_t mask) {
    if (mask == 0 || mask > 8) { unsupported("Invalid image policy mask for HEIF rewrite"); }
    if (bytes.size() > UINT64_MAX / 8 || !reader.context.budget().reserve_allocation(bytes.size() * 8)) {
        throw Failure{ParseStatus::Internal, "HEIF rewrite staging allocation budget", 0};
    }
    auto graph = parse(bytes, reader); HeifSanitized result; result.format = graph.avif ? "avif" : "heif"; result.rendering_before_sha256 = protected_digest(graph, reader);
    for (auto& [id, item] : graph.items) {
        if (!item.metadata()) { continue; } auto original = payload(graph, item, reader); Bytes changed;
        if (item.type == "Exif") {
            require(original, 0, 4); const auto skip = integer(original, 0, 4); require(original, 4, skip);
            const auto tiff = selective_exif(View(original).subspan(static_cast<std::size_t>(4 + skip)), reader, mask);
            if (!tiff.empty()) { changed.assign(original.begin(), original.begin() + static_cast<std::ptrdiff_t>(4 + skip)); append(changed, tiff); }
        } else if (mask != 8) { changed = selective_xmp(original, reader, mask); }
        if (changed.empty()) { item.kept = false; ++result.removed; }
        else if (changed != original) { item.rewritten = true; item.replacement = std::move(changed); ++result.removed; }
        static_cast<void>(id);
    }
    result.bytes = write(graph, reader); const auto checked = parse(result.bytes, reader);
    result.rendering_after_sha256 = protected_digest(checked, reader);
    if (result.rendering_before_sha256 != result.rendering_after_sha256) { throw Failure{ParseStatus::Internal, "HEIF protected item payload or rendering graph changed", 0}; }
    // Reapply the requested policy: an output is publishable only when independent
    // metadata parsing produces a fixed point, including all supported duplicate XMP fields.
    for (const auto& [id, item] : checked.items) {
        if (!item.metadata()) { continue; } const auto contents = payload(checked, item, reader); Bytes sanitized;
        if (item.type == "Exif") {
            require(contents, 0, 4); const auto skip = integer(contents, 0, 4); require(contents, 4, skip);
            const auto tiff = selective_exif(View(contents).subspan(static_cast<std::size_t>(4 + skip)), reader, mask);
            if (!tiff.empty()) { sanitized.assign(contents.begin(), contents.begin() + static_cast<std::ptrdiff_t>(4 + skip)); append(sanitized, tiff); }
        } else if (mask != 8) { sanitized = selective_xmp(contents, reader, mask); }
        if (sanitized != contents) { throw Failure{ParseStatus::Internal, "HEIF output metadata does not satisfy selected policy", id}; }
    }
    return result;
}
}
