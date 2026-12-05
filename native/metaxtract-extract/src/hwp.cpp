#include "hwp.hpp"
#include "ole.hpp"
#include "text.hpp"
#include "xml.hpp"
#include "zip.hpp"

#include <charconv>
#include <array>
#include <cstdlib>
#include <zlib.h>
#include <optional>

// 본 제품은 한글과컴퓨터의 한글 문서 파일(.hwp) 공개 문서를 참고하여 개발하였습니다.
// Hancom HWP Document File Formats 5.0 rev.1.3 §§3.2, 4.1, 4.2.
namespace metaxtract::native::formats {
namespace {
constexpr std::string_view cfb_signature("\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", 8);
constexpr std::string_view opf_uri = "http://www.idpf.org/2007/opf/";
constexpr std::string_view version_uri = "http://www.hancom.co.kr/hwpml/2011/version";
constexpr std::string_view manifest_uri = "urn:oasis:names:tc:opendocument:xmlns:manifest:1.0";

ParseStatus merge_status(const ParseStatus before, const ParseStatus after) {
    return after == ParseStatus::Malformed || before == ParseStatus::Complete ? after : before;
}
void state_text(Reader& reader, const std::string& packet, const std::string& key, const std::string& value) {
    reader.decoded(key, ValueKind::Text, value, packet);
}
void charge(Reader& reader, const std::uint64_t size) {
    if (!reader.context.budget().reserve_allocation(size)) { throw Failure{ParseStatus::Internal, "HWP metadata allocation budget exceeded", reader.base}; }
}
void text16(Reader& reader, const std::string& key, const std::uint64_t at, const std::uint64_t length) {
    const auto bytes = reader.read(at, length);
    const auto decoded = decode_text(reader, bytes, "utf-16le");
    if (!decoded.valid) { throw Failure{ParseStatus::Malformed, "Invalid HWP UTF-16LE metadata", reader.base + at}; }
    reader.put(key, ValueKind::Text, decoded.value, at, bytes, "UTF-16LE");
}
std::string counted16(Reader& reader, const std::string& key, std::uint64_t& at) {
    reader.require(at, 2);
    const auto count = integer(reader.read(at, 2), 0, 2, true);
    reader.number(key + "_characters", at, 2, true); at += 2;
    const auto bytes = reader.read(at, count * 2);
    const auto decoded = decode_text(reader, bytes, "utf-16le");
    if (!decoded.valid) { throw Failure{ParseStatus::Malformed, "Invalid HWP UTF-16LE link or extension", reader.base + at}; }
    reader.put(key, ValueKind::Text, decoded.value, at, bytes, "UTF-16LE"); at += count * 2;
    return decoded.value;
}
std::optional<std::uint16_t> binary_id(const std::string_view path) {
    const auto slash = path.find_last_of('/'); const auto name = path.substr(slash == std::string_view::npos ? 0 : slash + 1);
    if (!name.starts_with("BIN") || name.size() < 7 || (name.size() > 7 && name[7] != '.' && !name.substr(7).starts_with("_2e"))) { return {}; }
    unsigned id = 0;
    const auto parsed = std::from_chars(name.data() + 3, name.data() + 7, id, 16);
    if (parsed.ec != std::errc{} || parsed.ptr != name.data() + 7 || id > 65535) { return {}; }
    return static_cast<std::uint16_t>(id);
}
ParseStatus nested(Reader& reader, const std::vector<std::uint8_t>& bytes, const std::string& packet, const std::uint32_t depth) {
    if (starts(bytes, cfb_signature)) { return inspect_compound(reader, depth + 1); }
    if (starts(bytes, cfb_signature, 4)) {
        const auto length = integer(bytes, 0, 4, true); reader.number("ole_wrapper_length", 0, 4, true);
        if (length != bytes.size() - 4) { throw Failure{ParseStatus::Malformed, "HWP embedded OLE wrapper length is invalid", reader.base}; }
        auto object = reader.window(4, length, reader.group + ".ole");
        return inspect_compound(object, depth + 1);
    }
    if (starts(bytes, "PK\3\4")) {
        const auto status = inspect_hwpx(reader, depth + 1);
        if (status != ParseStatus::Unsupported) { return status; }
    }
    state_text(reader, packet, "embedded_content_state", "raw_binary_retained");
    return ParseStatus::Complete;
}
void records(Reader& reader, const std::string& packet, HwpState& state, const bool doc_info, const std::uint32_t nesting) {
    std::uint64_t at = 0, count = 0; unsigned previous_level = 0;
    while (at < reader.size) {
        reader.entry(); reader.checkpoint(); reader.require(at, 4);
        const auto header = integer(reader.read(at, 4), 0, 4, true);
        const auto tag = header & 0x3ffU; const auto level = static_cast<unsigned>((header >> 10U) & 0x3ffU);
        auto length = header >> 20U; const auto start = at; at += 4;
        if (length == 0xfffU) { reader.require(at, 4); length = integer(reader.read(at, 4), 0, 4, true); at += 4; }
        reader.require(at, length);
        if (!reader.context.budget().check_depth(nesting + level)) { throw Failure{ParseStatus::Internal, "HWP record nesting budget exceeded", reader.base + start}; }
        if ((count == 0 && level != 0) || level > previous_level + 1U) { throw Failure{ParseStatus::Malformed, "HWP record hierarchy skips a level", reader.base + start}; }
        previous_level = level;
        auto field = reader.window(at, length, reader.group + ".record" + std::to_string(count++));
        field.derived("tag_id", tag); field.derived("level", level); field.derived("record_size", length);
        field.put("record_payload", ValueKind::Bytes, "", 0, field.read(0, length), "binary", tag, true);
        auto header_reader = reader.window(start, at - start, field.group);
        header_reader.put("record_header", ValueKind::Bytes, "", 0, header_reader.read(0, header_reader.size), "binary");
        if (doc_info && tag == 16) {
            field.require(0, 26);
            if (state.properties) { throw Failure{ParseStatus::Malformed, "Duplicate HWP document properties records", field.base}; }
            state.properties = true;
            state.section_count = static_cast<std::uint32_t>(integer(field.read(0, 2), 0, 2, true));
            const char* keys[] = {"section_count", "page_start_number", "footnote_start_number", "endnote_start_number", "picture_start_number", "table_start_number", "equation_start_number"};
            for (unsigned index = 0; index < 7; ++index) { field.number(keys[index], index * 2, 2, true); }
            field.number("caret_list_id", 14, 4, true); field.number("caret_paragraph_id", 18, 4, true); field.number("caret_character_position", 22, 4, true);
        } else if (doc_info && tag == 18) {
            field.require(0, 2); const auto flags = static_cast<std::uint16_t>(integer(field.read(0, 2), 0, 2, true));
            field.number("binary_flags", 0, 2, true); const auto type = flags & 15U;
            field.derived("binary_type", type); field.derived("binary_compression", (flags >> 4U) & 3U); field.derived("binary_access_state", (flags >> 8U) & 3U);
            std::uint64_t cursor = 2;
            if (type == 0) {
                static_cast<void>(counted16(field, "absolute_link", cursor)); static_cast<void>(counted16(field, "relative_link", cursor));
                field.derived("external_link", 1);
            } else if (type == 1 || type == 2) {
                field.require(cursor, 2); const auto id = static_cast<std::uint16_t>(integer(field.read(cursor, 2), 0, 2, true));
                field.number("binary_id", cursor, 2, true); cursor += 2; charge(reader, 96);
                if (!state.binary_flags.emplace(id, flags).second) { throw Failure{ParseStatus::Malformed, "Duplicate HWP BinData identifier", field.base}; }
                if (type == 1) { static_cast<void>(counted16(field, "binary_extension", cursor)); }
            } else { state_text(field, packet, "record_state", "unknown_binary_type_raw_retained"); }
        } else if (doc_info && tag == 19) {
            field.require(0, 3); field.number("font_flags", 0, 1); std::uint64_t cursor = 1;
            static_cast<void>(counted16(field, "font_name", cursor));
        } else {
            state_text(field, packet, "record_state", "raw_record_retained");
        }
        at += length;
    }
    reader.derived("record_count", count);
    if (count == 0) { throw Failure{ParseStatus::Malformed, "HWP record stream is empty", reader.base}; }
}
voidpf hwp_zalloc(voidpf opaque, const uInt count, const uInt width) {
    auto& budget = *static_cast<ParserBudget*>(opaque);
    const auto size = static_cast<std::uint64_t>(count) * width;
    return size <= std::numeric_limits<std::size_t>::max() && budget.reserve_allocation(size) ? std::calloc(count, width) : nullptr;
}
void hwp_zfree(voidpf, voidpf data) { std::free(data); }
std::vector<std::uint8_t> decompress(Reader& reader, const std::vector<std::uint8_t>& bytes) {
    z_stream stream{}; stream.zalloc = hwp_zalloc; stream.zfree = hwp_zfree; stream.opaque = &reader.context.budget();
    if (inflateInit2(&stream, -15) != Z_OK) { throw Failure{ParseStatus::Internal, "HWP inflater initialization failed", reader.base}; }
    const auto cleanup = std::unique_ptr<z_stream, decltype([](z_stream* value) { inflateEnd(value); })>(&stream);
    std::array<std::uint8_t, 16384> output{}; std::vector<std::uint8_t> decoded; std::size_t fed = 0;
    while (true) {
        reader.checkpoint();
        if (stream.avail_in == 0 && fed < bytes.size()) {
            const auto amount = std::min<std::size_t>(65536, bytes.size() - fed);
            stream.next_in = const_cast<Bytef*>(bytes.data() + fed); stream.avail_in = static_cast<uInt>(amount); fed += amount;
        }
        stream.next_out = output.data(); stream.avail_out = static_cast<uInt>(output.size());
        const auto result = inflate(&stream, Z_NO_FLUSH); const auto produced = output.size() - stream.avail_out;
        const auto size = decoded.size() + produced;
        if (!reader.context.budget().check_member_size(size) || !reader.context.budget().check_expansion(size, bytes.size()) ||
            !reader.context.budget().consume_decoded(produced) || !reader.context.budget().reserve_allocation(produced * 2)) {
            throw Failure{ParseStatus::Internal, "HWP decoded stream exceeds shared policy", reader.base};
        }
        decoded.insert(decoded.end(), output.begin(), output.begin() + static_cast<std::ptrdiff_t>(produced));
        if (result == Z_STREAM_END) {
            if (stream.avail_in != 0 || fed != bytes.size()) { throw Failure{ParseStatus::Malformed, "HWP deflate stream has trailing bytes", reader.base}; }
            return decoded;
        }
        if (result != Z_OK || (produced == 0 && stream.avail_in == 0 && fed == bytes.size())) { throw Failure{ParseStatus::Malformed, "HWP deflate stream is invalid or truncated", reader.base}; }
    }
}
}

bool inspect_hwp_header(Reader& reader, const std::string& packet, HwpState& state) {
    const auto bytes = reader.read(0, reader.size);
    if (!starts(bytes, "HWP Document File")) { return false; }
    state.recognized = true;
    state_text(reader, packet, "document_family", "HWP");
    reader.put("file_header_payload", ValueKind::Bytes, "", 0, bytes, "binary");
    if (bytes.size() != 256 || !std::all_of(bytes.begin() + 17, bytes.begin() + 32, [](const auto byte) { return byte == 0; })) {
        throw Failure{ParseStatus::Malformed, "HWP FileHeader signature or 256-byte size is invalid", reader.base};
    }
    state.header_valid = true;
    state.version = static_cast<std::uint32_t>(integer(bytes, 32, 4, true)); state.flags = static_cast<std::uint32_t>(integer(bytes, 36, 4, true));
    state.supported = (state.version >> 16U) == 0x0500U;
    state.protected_content = (state.flags & (2U | 4U | 16U | 256U | 1024U)) != 0;
    reader.number("file_version", 32, 4, true); reader.number("file_flags", 36, 4, true);
    reader.number("license_flags", 40, 4, true); reader.number("encryption_version", 44, 4, true); reader.number("license_country", 48, 1);
    state_text(reader, packet, "format_version", std::to_string(bytes[35]) + "." + std::to_string(bytes[34]) + "." + std::to_string(bytes[33]) + "." + std::to_string(bytes[32]));
    const char* keys[] = {"compressed", "password_required", "distribution_document", "scripts_declared", "drm_document", "xml_template_declared", "history_declared", "signature_declared", "certificate_encrypted", "signature_spare_declared", "certificate_drm", "ccl_license_declared", "mobile_optimized", "privacy_protected", "tracked_changes_declared", "kogl_license_declared", "video_declared", "toc_declared"};
    for (unsigned bit = 0; bit < 18; ++bit) { reader.derived(keys[bit], (state.flags >> bit) & 1U); }
    reader.derived("unknown_flag_bits", state.flags & 0xfffc0000U);
    state_text(reader, packet, "content_state", !state.supported ? "unsupported_version" : state.protected_content ? "protected_unsupported" : "metadata_records_supported");
    if ((state.flags & (128U | 512U)) != 0) { state_text(reader, packet, "signature_verification", "not_performed"); }
    return true;
}

ParseStatus inspect_hwp_stream(Reader& input, const std::string& path, const std::string& packet, HwpState& state, const std::uint32_t depth) {
    if (!state.recognized || path == "/FileHeader") { return ParseStatus::Complete; }
    auto reader = input; reader.group += ".hwp";
    state_text(reader, packet, "hwp_stream_path", path);
    const bool doc_info = path == "/DocInfo";
    const bool section = path.starts_with("/BodyText/Section") || path.starts_with("/ViewText/Section");
    if (section) {
        const auto suffix = std::string_view(path).substr(path.find_last_of('/') + 8);
        if (suffix.empty() || !std::all_of(suffix.begin(), suffix.end(), [](const char c) { return c >= '0' && c <= '9'; })) {
            throw Failure{ParseStatus::Malformed, "HWP section stream name has no canonical numeric index", reader.base};
        }
    }
    if (doc_info) { state.doc_info = true; }
    if (section) { charge(reader, path.size() * 4 + 128); state.sections.insert(path); }
    if (!state.supported || state.protected_content || path.starts_with("/DocHistory/")) {
        state_text(reader, packet, "stream_state", !state.supported ? "unsupported_version_raw_retained" : "protected_raw_retained");
        return ParseStatus::Unsupported;
    }
    const auto bytes = reader.read(0, reader.size);
    if (doc_info || section) {
        const auto decoded = (state.flags & 1U) ? decompress(reader, bytes) : bytes;
        Reader stream(reader.context, decoded, reader.group, packet + "/hwp-decoded");
        stream.decoded("decoded_stream_payload", ValueKind::DecodedBytes, {decoded.begin(), decoded.end()}, packet + "/hwp-decoded", 3, "binary");
        records(stream, packet + "/hwp-decoded", state, doc_info, depth);
    } else if (path == "/PrvText") {
        text16(reader, "preview_text", 0, reader.size);
    } else if (path.starts_with("/BinData/")) {
        const auto id = binary_id(path); bool compressed = (state.flags & 1U) != 0;
        if (id) {
            reader.derived("binary_id", *id); charge(reader, 64); state.binary_members.insert(*id);
            const auto item = state.binary_flags.find(*id);
            if (item == state.binary_flags.end()) { state_text(reader, packet, "binary_state", "unreferenced_raw_retained"); return ParseStatus::Complete; }
            const auto mode = (item->second >> 4U) & 3U;
            if (mode == 3) { state_text(reader, packet, "binary_state", "unsupported_compression_declaration"); return ParseStatus::Unsupported; }
            if (mode != 0) { compressed = mode == 1; }
        } else { state_text(reader, packet, "binary_state", "unrecognized_member_name_raw_retained"); return ParseStatus::Complete; }
        const auto decoded = compressed ? decompress(reader, bytes) : bytes;
        Reader binary(reader.context, decoded, reader.group + ".binary", packet + "/hwp-binary");
        binary.decoded("binary_payload", ValueKind::DecodedBytes, {decoded.begin(), decoded.end()}, packet + "/hwp-binary", 3, "binary");
        return nested(binary, decoded, packet, depth);
    }
    return ParseStatus::Complete;
}

ParseStatus finish_hwp(Reader& reader, const HwpState& state) {
    if (!state.recognized) { return ParseStatus::Complete; }
    if (state.header_valid) { state_text(reader, "hwp", "validated_document_family", "HWP"); }
    auto result = state.supported && !state.protected_content ? ParseStatus::Complete : ParseStatus::Unsupported;
    if (!state.doc_info || state.sections.empty()) { reader.diagnostic("hwp_missing_stream", "HWP requires DocInfo and at least one section stream", 0); result = ParseStatus::Malformed; }
    if (state.supported && !state.protected_content) {
        if (!state.properties || state.section_count != state.sections.size()) { reader.diagnostic("hwp_section_count", "HWP document properties and actual section stream count disagree", 0); result = ParseStatus::Malformed; }
        for (std::uint32_t index = 0; index < state.section_count; ++index) {
            if (!state.sections.contains("/BodyText/Section" + std::to_string(index))) {
                reader.diagnostic("hwp_missing_section", "HWP BodyText section indices are not contiguous from zero", 0); result = ParseStatus::Malformed; break;
            }
        }
        for (const auto& [id, flags] : state.binary_flags) {
            static_cast<void>(flags);
            if (!state.binary_members.contains(id)) { reader.diagnostic("hwp_missing_binary", "HWP BinData reference has no matching stream: " + std::to_string(id), 0); result = ParseStatus::Malformed; }
        }
    }
    reader.derived("hwp_section_stream_count", state.sections.size()); reader.derived("hwp_binary_reference_count", state.binary_flags.size());
    return result;
}

namespace {
struct HwpxState final {
    std::map<std::string, std::string> items;
    std::set<std::string> spine;
    std::set<std::string> binary_refs;
    std::set<std::string> encrypted;
    bool version = false;
    bool package = false;
    bool header = false;
    bool container = false;
    bool section = false;
    bool unsupported_version = false;
    std::uint64_t section_count = 0;
    std::optional<std::uint64_t> declared_sections;
};
std::string expanded(const pugi::xml_node node) { return expanded_xml_name(node, node.name()); }
std::string expanded(const std::string_view uri, const std::string_view local) { return "{" + std::string(uri) + "}" + std::string(local); }
bool uri_link(const std::string_view value) { return value.find(':') != std::string_view::npos || value.starts_with("//"); }
void parse_xml(Reader& reader, const std::vector<std::uint8_t>& bytes, pugi::xml_document& document) {
    const auto parsed = document.load_buffer(bytes.data(), bytes.size(), pugi::parse_full, pugi::encoding_auto);
    if (!parsed || !document.document_element()) { throw Failure{ParseStatus::Malformed, "HWPX member contains invalid XML", reader.base}; }
}
void encrypted_manifest(Reader& reader, const std::vector<std::uint8_t>& bytes, HwpxState& state) {
    XmlBudgetScope scope(reader.context.budget()); pugi::xml_document doc; parse_xml(reader, bytes, doc);
    if (expanded(doc.document_element()) != expanded(manifest_uri, "manifest")) { throw Failure{ParseStatus::Malformed, "HWPX encryption manifest has an unexpected namespace", reader.base}; }
    auto node = doc.document_element(); std::uint32_t depth = 1;
    while (node) {
        reader.entry(); reader.checkpoint();
        if (!reader.context.budget().check_depth(depth)) { throw Failure{ParseStatus::Internal, "HWPX manifest depth budget exceeded", reader.base}; }
        if (expanded(node) == expanded(manifest_uri, "file-entry")) {
            std::string path;
            for (const auto attr : node.attributes()) {
                if (expanded_xml_name(node, attr.name(), true) == expanded(manifest_uri, "full-path")) { path = attr.value(); }
            }
            for (const auto child : node.children()) {
                if (expanded(child) == expanded(manifest_uri, "encryption-data")) {
                    if (path.empty() || unsafe_member_name(path) || !valid_xml_string(path)) { throw Failure{ParseStatus::Malformed, "HWPX encrypted member path is invalid", reader.base}; }
                    charge(reader, path.size() * 4 + 128); state.encrypted.insert(path);
                }
            }
        }
        if (node.first_child()) { node = node.first_child(); ++depth; }
        else { while (node && !node.next_sibling()) { node = node.parent(); if (depth > 1) { --depth; } } if (node) { node = node.next_sibling(); } }
    }
}
void hwpx_xml(Reader& reader, const std::vector<std::uint8_t>& bytes, const std::string& name, const std::string& packet,
               HwpxState& state, const std::set<std::string>& names, const std::uint32_t nesting) {
    XmlBudgetScope scope(reader.context.budget()); pugi::xml_document doc; parse_xml(reader, bytes, doc);
    const auto root = doc.document_element(); const auto root_name = expanded(root);
    if (name == "version.xml") {
        if (root_name != expanded(version_uri, "HCFVersion")) {
            state.unsupported_version = true;
            state_text(reader, packet, "version_state", "unsupported_version_namespace_raw_retained");
        } else {
            state.version = true;
            const std::string major = root.attribute("major").value(), minor = root.attribute("minor").value(), xml = root.attribute("xmlVersion").value();
            state.unsupported_version = major != "5" || minor != "0" || (xml != "1.0" && xml != "1.1" && xml != "1.2" && xml != "1.3" && xml != "1.4" && xml != "1.5");
            state_text(reader, packet, "format_version", major + "." + minor + "." + root.attribute("micro").value() + "." + root.attribute("buildNumber").value());
            state_text(reader, packet, "xml_format_version", xml);
            state_text(reader, packet, "application", root.attribute("application").value());
            state_text(reader, packet, "application_version", root.attribute("appVersion").value());
            state_text(reader, packet, "version_state", state.unsupported_version ? "unsupported_version_raw_retained" : "supported_metadata_subset");
        }
    } else if (name == "Contents/content.hpf") {
        if (root_name != expanded(opf_uri, "package")) { throw Failure{ParseStatus::Malformed, "HWPX content.hpf is not an OPF package", reader.base}; }
        state.package = true;
    } else if (name == "META-INF/container.xml") {
        if (root_name != "{urn:oasis:names:tc:opendocument:xmlns:container}container") { throw Failure{ParseStatus::Malformed, "HWPX container.xml has an unexpected root namespace", reader.base}; }
    } else if (name == "Contents/header.xml") {
        if (root_name != "{http://www.hancom.co.kr/hwpml/2011/head}head") { throw Failure{ParseStatus::Unsupported, "HWPX header namespace is outside the supported 2011 metadata subset", reader.base}; }
        state.header = true;
        const std::string count = root.attribute("secCnt").value(); std::uint64_t sections = 0;
        const auto parsed = std::from_chars(count.data(), count.data() + count.size(), sections);
        if (count.empty() || parsed.ec != std::errc{} || parsed.ptr != count.data() + count.size()) { throw Failure{ParseStatus::Malformed, "HWPX header section count is invalid", reader.base}; }
        state.declared_sections = sections; reader.derived("declared_section_count", sections);
    } else if (name.starts_with("Contents/section") && name.ends_with(".xml")) {
        if (root_name != "{http://www.hancom.co.kr/hwpml/2011/section}sec") { throw Failure{ParseStatus::Unsupported, "HWPX section namespace is outside the supported 2011 metadata subset", reader.base}; }
        state.section = true; ++state.section_count;
    }
    auto node = doc.first_child(); std::uint32_t depth = nesting; std::uint64_t sequence = 0;
    while (node) {
        reader.entry(); reader.checkpoint();
        if (!reader.context.budget().check_depth(depth)) { throw Failure{ParseStatus::Internal, "HWPX XML nesting budget exceeded", reader.base}; }
        if (!valid_xml_string(node.name()) || !valid_xml_string(node.value())) { throw Failure{ParseStatus::Malformed, "HWPX XML has invalid Unicode", reader.base}; }
        auto field = reader; field.group += ".xml" + std::to_string(sequence++);
        const auto element = expanded(node);
        if (node.type() == pugi::node_element) {
            state_text(field, packet, "element", element);
            for (const auto attr : node.attributes()) {
                field.entry();
                if (!valid_xml_string(attr.name()) || !valid_xml_string(attr.value())) { throw Failure{ParseStatus::Malformed, "HWPX XML has an invalid attribute", reader.base}; }
                state_text(field, packet, expanded_xml_name(node, attr.name(), true), attr.value());
                if (std::string_view(attr.name()) == "binaryItemIDRef") { charge(reader, std::string_view(attr.value()).size() * 4 + 128); state.binary_refs.insert(attr.value()); }
            }
            if (name == "Contents/content.hpf" && element == expanded(opf_uri, "item")) {
                const std::string id = node.attribute("id").value(), href = node.attribute("href").value();
                if (id.empty() || href.empty()) { throw Failure{ParseStatus::Malformed, "HWPX manifest item has no id or href", reader.base}; }
                charge(reader, 4 * (id.size() + href.size()) + 256);
                if (!state.items.emplace(id, href).second) { throw Failure{ParseStatus::Malformed, "HWPX manifest has duplicate item identifiers", reader.base}; }
                state_text(field, packet, "package_link", href); field.derived("external_link", uri_link(href) ? 1 : 0);
                if (!uri_link(href) && (unsafe_member_name(href) || !names.contains(href))) { throw Failure{ParseStatus::Malformed, "HWPX manifest links to an unsafe or missing package member: " + href, reader.base}; }
            } else if (name == "Contents/content.hpf" && element == expanded(opf_uri, "itemref")) {
                const std::string id = node.attribute("idref").value(); charge(reader, id.size() * 4 + 128); state.spine.insert(id);
                state_text(field, packet, "spine_idref", id);
            } else if (name == "META-INF/container.xml" && element == "{urn:oasis:names:tc:opendocument:xmlns:container}rootfile") {
                const std::string path = node.attribute("full-path").value();
                state_text(field, packet, "container_link", path);
                if (unsafe_member_name(path) || !names.contains(path)) { throw Failure{ParseStatus::Malformed, "HWPX container points to a missing or unsafe package member", reader.base}; }
                state.container = state.container || path == "Contents/content.hpf";
            }
            if (name == "Contents/content.hpf" && node.parent() && expanded(node.parent()) == expanded(opf_uri, "metadata")) {
                const std::string key = element == expanded(opf_uri, "meta") ? node.attribute("name").value() : std::string(node.name());
                state_text(field, packet, "property_name", key); state_text(field, packet, "property_value", node.child_value());
            }
        } else if (node.type() == pugi::node_pcdata || node.type() == pugi::node_cdata) {
            if (!name.starts_with("Contents/section")) { state_text(field, packet, "text", node.value()); }
        } else if (node.type() == pugi::node_doctype) { field.diagnostic("doctype", "DTD retained; external entities are never fetched", 0); }
        if (node.first_child()) { node = node.first_child(); ++depth; }
        else { while (node && !node.next_sibling()) { node = node.parent(); if (depth > nesting) { --depth; } } if (node) { node = node.next_sibling(); } }
    }
}
}

ParseStatus inspect_hwpx(Reader& reader, const std::uint32_t depth) {
    if (!reader.context.budget().check_depth(depth)) { throw Failure{ParseStatus::Internal, "HWPX container nesting budget exceeded", reader.base}; }
    const auto header = reader.read(0, std::min<std::uint64_t>(reader.size, 4));
    if (!starts(header, "PK")) { return ParseStatus::Unsupported; }
    const auto entries = zip_directory(reader);
    const auto mime = std::find_if(entries.begin(), entries.end(), [](const auto& item) { return item.name == "mimetype"; });
    if (mime == entries.end()) { return ParseStatus::Unsupported; }
    const auto mime_bytes = zip_payload(reader, *mime);
    if (std::string_view(reinterpret_cast<const char*>(mime_bytes.data()), mime_bytes.size()) != "application/hwp+zip") { return ParseStatus::Unsupported; }
    state_text(reader, "hwpx", "document_family", "HWPX");
    auto status = ParseStatus::Complete; HwpxState state; std::set<std::string> names;
    if (mime->compression != 0 || mime->local_offset != 0) { reader.diagnostic("mimetype_layout", "HWPX mimetype must be the first uncompressed package member", mime->local_offset); }
    for (const auto& item : entries) {
        reader.entry(); charge(reader, item.name.size() * 4 + 128);
        if (!names.insert(item.name).second || unsafe_member_name(item.name)) { reader.diagnostic("ambiguous_member", "HWPX contains duplicate or unsafe package member names", item.central_offset); status = ParseStatus::Malformed; }
    }
    std::map<std::uint64_t, std::vector<std::uint8_t>> cache;
    for (const auto& item : entries) {
        if (item.name != "META-INF/manifest.xml") { continue; }
        try {
            auto bytes = zip_payload(reader, item); encrypted_manifest(reader, bytes, state); charge(reader, 128); cache.emplace(item.index, std::move(bytes));
        } catch (const Failure& error) {
            reader.diagnostic("manifest_failure", error.message, item.data_offset);
            if (reader.context.budget().status() != BudgetStatus::Ok) { throw; }
            status = merge_status(status, error.status);
        }
    }
    std::uint64_t embedded = 0, scripts = 0;
    for (const auto& item : entries) {
        reader.checkpoint(); const auto packet = "hwpx.entry" + std::to_string(item.index) + "/" + path_component(item.name);
        Reader part(reader.context, std::span<const std::uint8_t>{}, reader.group + ".part" + std::to_string(item.index), packet);
        state_text(part, packet, "part_name", item.name); part.derived("zip_compression_method", item.compression);
        if (item.name.starts_with("Scripts/")) { ++scripts; }
        if (item.name.starts_with("BinData/")) { ++embedded; }
        if (state.encrypted.contains(item.name) || (item.flags & 0x2041U) != 0) {
            auto raw = reader.window(item.data_offset, item.compressed_size, part.group);
            raw.put("encrypted_payload", ValueKind::Bytes, "", 0, raw.read(0, raw.size), "binary");
            state_text(part, packet, "content_state", "encrypted_unsupported"); part.derived("password_required", 1);
            status = merge_status(status, ParseStatus::Unsupported); continue;
        }
        try {
            auto raw = reader.window(item.data_offset, item.compressed_size, part.group);
            raw.put("encoded_part_payload", ValueKind::Bytes, "", 0, raw.read(0, raw.size), "binary");
            const auto cached = cache.find(item.index);
            const auto bytes = cached == cache.end() ? zip_payload(reader, item) : std::move(cached->second);
            Reader decoded(reader.context, bytes, part.group, packet);
            decoded.decoded("part_payload", ValueKind::DecodedBytes, {bytes.begin(), bytes.end()}, packet, 3, "binary"); decoded.derived("crc_verified", 1);
            if (item.name.ends_with(".xml") || item.name.ends_with(".hpf") || item.name.ends_with(".rdf")) {
                hwpx_xml(decoded, bytes, item.name, packet, state, names, depth);
            } else if (item.name.starts_with("BinData/")) { status = merge_status(status, nested(decoded, bytes, packet, depth)); }
            else if (item.name == "Preview/PrvText.txt") {
                const auto text = decode_text(decoded, bytes, "utf-8");
                if (text.valid) { state_text(decoded, packet, "preview_text", text.value); }
                else { decoded.diagnostic("preview_encoding", "Invalid UTF-8 preview retained as raw bytes", 0); status = merge_status(status, ParseStatus::Malformed); }
            }
        } catch (const Failure& error) {
            part.diagnostic("part_failure", item.name + ": " + error.message, 0);
            if (reader.context.budget().status() != BudgetStatus::Ok) { throw; }
            status = merge_status(status, error.status);
        }
    }
    for (const auto& id : state.spine) { if (!state.items.contains(id)) { reader.diagnostic("missing_spine_item", "HWPX spine references an unknown manifest identifier", 0); status = ParseStatus::Malformed; } }
    for (const auto& id : state.binary_refs) { if (!id.empty() && !state.items.contains(id)) { reader.diagnostic("missing_binary_item", "HWPX content references an unknown binary identifier", 0); status = ParseStatus::Malformed; } }
    for (const auto& name : state.encrypted) { if (!names.contains(name)) { reader.diagnostic("missing_encrypted_member", "HWPX encryption manifest references a missing package member", 0); status = ParseStatus::Malformed; } }
    const auto opaque = [&](const std::string& name) { return state.encrypted.contains(name) || std::any_of(entries.begin(), entries.end(), [&](const auto& item) { return item.name == name && (item.flags & 0x2041U) != 0; }); };
    if (!names.contains("version.xml") || !names.contains("Contents/content.hpf") || !names.contains("Contents/header.xml") || !names.contains("Contents/section0.xml") || !names.contains("META-INF/container.xml")) {
        reader.diagnostic("missing_required_member", "HWPX package lacks a required version, content, header, section0, or container member", 0); status = ParseStatus::Malformed;
    }
    if ((!state.version && !opaque("version.xml")) || (!state.package && !opaque("Contents/content.hpf")) || (!state.container && !opaque("META-INF/container.xml"))) {
        if (status == ParseStatus::Complete) { status = ParseStatus::Malformed; }
    }
    if (state.declared_sections && !opaque("Contents/header.xml") && *state.declared_sections != state.section_count && state.encrypted.empty()) {
        reader.diagnostic("section_count_mismatch", "HWPX header section count disagrees with decoded section members", 0); status = ParseStatus::Malformed;
    }
    if (state.unsupported_version) { status = merge_status(status, ParseStatus::Unsupported); }
    if (state.version && state.package && state.container && state.header && state.section) { state_text(reader, "hwpx", "validated_document_family", "HWPX"); }
    reader.derived("section_part_count", state.section_count); reader.derived("embedded_part_count", embedded); reader.derived("script_part_count", scripts);
    reader.derived("encrypted_part_count", state.encrypted.size());
    state_text(reader, "hwpx", "content_state", status == ParseStatus::Complete ? "metadata_subset_complete" : status == ParseStatus::Unsupported ? "unsupported_or_protected" : "corrupt_or_incomplete");
    return status;
}
}

namespace metaxtract::native {
namespace {
class HwpxParser final : public Parser {
    const ParserCapability& capability() const noexcept override {
        static const ParserCapability capability{"document.hwpx", "HWPX and OWPML package metadata", "1", Extract | EnumerateChildren, {"hwpx", "owpml"}};
        return capability;
    }
    ParseStatus run(ParserContext& context) const override {
        formats::Reader reader(context, 0, context.source_size(), "document.hwpx");
        try { return formats::inspect_hwpx(reader); }
        catch (const formats::Failure& error) { reader.diagnostic("failure", error.message, error.offset >= reader.base ? error.offset - reader.base : 0); return error.status; }
    }
};
}
std::unique_ptr<Parser> document_hwpx_parser() { return std::make_unique<HwpxParser>(); }
}
