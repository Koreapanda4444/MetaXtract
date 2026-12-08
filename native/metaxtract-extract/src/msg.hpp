#pragma once

#include "ole.hpp"

#include <bit>
#include <cmath>
#include <map>
#include <set>

namespace metaxtract::native::formats {
// MS-OXMSG 18.0 §§2.1, 2.2 and 2.4. Values are interpreted only after the
// enclosing CFB reader has validated allocation chains and directory ownership.
struct MsgStream final {
    std::string storage, name, packet;
    std::vector<std::uint8_t> bytes;
};
struct MsgState final {
    std::vector<MsgStream> streams;
    std::map<std::string, std::string> storages;
};
}
#include "msg_embedded.hpp"
namespace metaxtract::native::formats {
inline std::string msg_tag(const std::uint32_t tag) {
    std::ostringstream text;
    text << "__substg1.0_" << std::uppercase << std::hex << std::setw(8) << std::setfill('0') << tag;
    return text.str();
}
inline const MsgStream* msg_find(const MsgState& state, const std::string& storage, const std::string& name) {
    const MsgStream* result = nullptr;
    for (const auto& stream : state.streams) {
        if (stream.storage == storage && stream.name == name) {
            if (result != nullptr) { throw Failure{ParseStatus::Malformed, "Duplicate MSG property stream", 0}; }
            result = &stream;
        }
    }
    return result;
}
inline std::string msg_label(const std::uint16_t id) {
    switch (id) {
    case 0x001a: return "message_class";
    case 0x0037: return "header.subject";
    case 0x0039: return "submitted_filetime";
    case 0x007d: return "transport_headers";
    case 0x0c1a: return "sender_display_name";
    case 0x0c1e: return "sender_address_type";
    case 0x0c1f: return "header.from";
    case 0x0e02: return "display_bcc";
    case 0x0e03: return "display_cc";
    case 0x0e04: return "display_to";
    case 0x0e06: return "delivered_filetime";
    case 0x0e07: return "message_flags";
    case 0x0e08: return "declared_message_size";
    case 0x0e20: return "declared_attachment_size";
    case 0x0c15: return "recipient_type";
    case 0x1000: return "body_text";
    case 0x1009: return "compressed_rtf_bytes";
    case 0x1013: return "html_bytes";
    case 0x1035: return "header.message-id";
    case 0x3001: return "display_name";
    case 0x3002: return "address_type";
    case 0x3003: return "recipient_address";
    case 0x3007: return "created_filetime";
    case 0x3008: return "last_saved_filetime";
    case 0x3701: return "attachment_bytes";
    case 0x3704: return "attachment_short_filename";
    case 0x3705: return "attachment_method";
    case 0x3707: return "attachment_filename";
    case 0x370e: return "attachment_media_type";
    case 0x3fde: return "internet_code_page";
    case 0x3ffd: return "message_code_page";
    case 0x39fe: return "smtp_address";
    case 0x5d01: return "sender_smtp_address";
    default: return hex_key(id);
    }
}
inline void msg_text(Reader& field, const std::span<const std::uint8_t> bytes, const std::uint16_t type,
                     const std::uint32_t page, const std::string& key, const std::string& packet, const bool terminated) {
    auto content = bytes;
    if (terminated) {
        const auto length = type == 0x001f ? 2U : 1U;
        if (bytes.size() < length || (length == 2 && bytes.size() % 2 != 0) || bytes.back() != 0 ||
            (length == 2 && bytes[bytes.size() - 2] != 0)) {
            throw Failure{ParseStatus::Malformed, "MSG string is missing its declared terminator", 0};
        }
        content = bytes.first(bytes.size() - length);
    }
    if (!terminated && !content.empty() && content.back() == 0) {
        if (type == 0x001f && content.size() >= 2 && content[content.size() - 2] == 0) { content = content.first(content.size() - 2); }
        else if (type == 0x001e) { content = content.first(content.size() - 1); }
    }
    if (type == 0x001e && page == 0) {
        field.diagnostic("unknown_code_page", "String8 bytes retained; no message/internet code page was declared", 0);
        throw Failure{ParseStatus::Unsupported, "MSG String8 requires a declared code page", 0};
    }
    const auto text = decode_text(field, content, type == 0x001f ? "utf-16le" : std::to_string(page));
    observe_text_decoding(field, text, key, packet);
    if (!text.supported) { throw Failure{ParseStatus::Unsupported, "Unsupported MSG String8 code page; bytes retained", 0}; }
    if (!text.valid) { throw Failure{ParseStatus::Malformed, "Invalid MSG string encoding; bytes retained", 0}; }
    field.decoded(key, ValueKind::Text, text.value, packet);
}
inline void msg_scalar(Reader& field, const std::span<const std::uint8_t> data, const std::uint16_t type,
                       const std::string& label, const std::string& packet) {
    unsigned width = 0;
    switch (type) {
    case 0x0002: case 0x000b: width = 2; break;
    case 0x0003: case 0x0004: case 0x000a: width = 4; break;
    case 0x0005: case 0x0006: case 0x0007: case 0x0014: case 0x0040: width = 8; break;
    default: throw Failure{ParseStatus::Unsupported, "MSG property type remains raw", 0};
    }
    if (data.size() < width) { throw Failure{ParseStatus::Malformed, "MSG fixed property value is truncated", 0}; }
    const auto value = integer(data, 0, width, true);
    if (type == 0x000b && value > 1) { throw Failure{ParseStatus::Malformed, "Invalid MAPI boolean value", 0}; }
    if (type == 0x0004 || type == 0x0005 || type == 0x0007) {
        const auto number = width == 4 ? static_cast<double>(std::bit_cast<float>(static_cast<std::uint32_t>(value))) : std::bit_cast<double>(value);
        if (!std::isfinite(number)) { throw Failure{ParseStatus::Malformed, "Non-finite MAPI number", 0}; }
        std::ostringstream text; text << std::setprecision(17) << number;
        field.decoded(label, ValueKind::Float, text.str(), packet, 3, type == 7 ? "OLE_DATE_days" : "IEEE754");
    } else if (type == 0x0002 || type == 0x0003 || type == 0x0014 || type == 0x0006) {
        auto signed_value = std::bit_cast<std::int64_t>(value);
        if (width < 8 && (value & (std::uint64_t{1} << (width * 8 - 1))) != 0) {
            signed_value = std::bit_cast<std::int64_t>(value | (~std::uint64_t{0} << (width * 8)));
        }
        field.decoded(label, ValueKind::Signed, std::to_string(signed_value), packet, 3, type == 6 ? "currency_1e4" : "");
    } else {
        field.decoded(label, ValueKind::Unsigned, std::to_string(value), packet, 3, type == 0x0040 ? "FILETIME_100ns" : "");
    }
}
inline void msg_named(Reader& reader, const MsgState& state, const std::string& root) {
    const auto storage = root + "/" + path_component("__nameid_version1.0");
    const auto* entries = msg_find(state, storage, "__substg1.0_00030102");
    if (entries == nullptr) { return; }
    const auto* guids = msg_find(state, storage, "__substg1.0_00020102");
    const auto* strings = msg_find(state, storage, "__substg1.0_00040102");
    if (entries->bytes.size() % 8 != 0) { throw Failure{ParseStatus::Malformed, "MSG named-property entry stream is truncated", 0}; }
    std::set<std::uint16_t> ids;
    for (std::size_t at = 0; at < entries->bytes.size(); at += 8) {
        reader.entry(); reader.checkpoint();
        const auto name = integer(entries->bytes, at, 4, true);
        const auto kind_guid = integer(entries->bytes, at + 4, 2, true);
        const auto index = static_cast<std::uint16_t>(integer(entries->bytes, at + 6, 2, true));
        if (index > 0x7fff || !ids.insert(index).second) { throw Failure{ParseStatus::Malformed, "MSG named-property ID is duplicated or out of range", 0}; }
        auto field = Reader(reader.context, std::span<const std::uint8_t>{}, reader.group + ".named" + std::to_string(index), entries->packet);
        field.derived("property_id", 0x8000U + index);
        const auto guid = kind_guid >> 1U;
        field.derived("guid_index", guid);
        if (guid == 0) { throw Failure{ParseStatus::Malformed, "Invalid MSG named-property GUID index", 0}; }
        if (guid >= 3) {
            const auto offset = (guid - 3) * 16;
            if (guids == nullptr || offset > guids->bytes.size() || 16 > guids->bytes.size() - offset) {
                throw Failure{ParseStatus::Malformed, "MSG named-property GUID index escapes its stream", 0};
            }
            field.decoded("property_set_guid", ValueKind::DecodedBytes, {guids->bytes.begin() + static_cast<std::ptrdiff_t>(offset), guids->bytes.begin() + static_cast<std::ptrdiff_t>(offset + 16)}, guids->packet, 3, "GUID");
        } else { field.decoded("property_set", ValueKind::Text, guid == 1 ? "PS_MAPI" : "PS_PUBLIC_STRINGS", entries->packet); }
        if ((kind_guid & 1U) == 0) { field.derived("named_property_lid", name); }
        else {
            if (strings == nullptr || name > strings->bytes.size() || 4 > strings->bytes.size() - name) {
                throw Failure{ParseStatus::Malformed, "MSG named-property string offset escapes its stream", 0};
            }
            const auto length = integer(strings->bytes, static_cast<std::size_t>(name), 4, true);
            if (length % 2 != 0 || length > strings->bytes.size() - name - 4) { throw Failure{ParseStatus::Malformed, "MSG named-property string length is invalid", 0}; }
            msg_text(field, std::span(strings->bytes).subspan(static_cast<std::size_t>(name + 4), static_cast<std::size_t>(length)), 0x001f, 1200, "named_property_name", strings->packet, false);
        }
    }
}
inline ParseStatus inspect_msg(Reader& source, const MsgState& state) {
    bool recognized = false;
    ParseStatus status = ParseStatus::Complete;
    std::uint64_t messages = 0, recipients = 0, attachments = 0;
    for (const auto& properties : state.streams) {
        if (properties.name != "__properties_version1.0") { continue; }
        const auto root = properties.storage;
        const auto storage = state.storages.find(root);
        const bool recipient = storage != state.storages.end() && storage->second.starts_with("__recip_version1.0_#");
        const bool attachment = storage != state.storages.end() && storage->second.starts_with("__attach_version1.0_#");
        const bool embedded = storage != state.storages.end() && storage->second == "__substg1.0_3701000D";
        const bool message = root.empty() || embedded;
        if (!message && !recipient && !attachment) { continue; }
        recognized = true;
        const auto group = source.group + ".msg." + (message ? "message" + std::to_string(messages++) : recipient ? "recipient" + std::to_string(recipients++) : "attachment" + std::to_string(attachments++));
        Reader field(source.context, std::span<const std::uint8_t>{}, group, properties.packet);
        field.decoded("storage_path", ValueKind::Text, root.empty() ? "/" : root, properties.packet);
        field.decoded("virtual_source_id", ValueKind::Text, properties.packet, properties.packet);
        const std::size_t header = message ? (embedded ? 24U : 32U) : 8U;
        if (properties.bytes.size() < header || (properties.bytes.size() - header) % 16 != 0) {
            field.diagnostic("property_table", "MSG property stream header or entry length is invalid", 0);
            status = ParseStatus::Malformed; continue;
        }
        std::uint32_t page = 0;
        std::uint64_t attachment_method = 0;
        for (std::size_t at = header; at < properties.bytes.size(); at += 16) {
            const auto tag = integer(properties.bytes, at, 4, true);
            if (tag == 0x3ffd0003U || (page == 0 && tag == 0x3fde0003U)) { page = static_cast<std::uint32_t>(integer(properties.bytes, at + 8, 4, true)); }
            if (tag == 0x37050003U) { attachment_method = integer(properties.bytes, at + 8, 4, true); }
        }
        // Recipients/attachments inherit only the containing message's declared page.
        if (page == 0 && !message) {
            const auto slash = root.rfind('/');
            const auto parent = slash == std::string::npos ? std::string{} : root.substr(0, slash);
            if (const auto* owner = msg_find(state, parent, "__properties_version1.0")) {
                const std::size_t owner_header = parent.empty() ? 32U : 24U;
                if (owner->bytes.size() >= owner_header && (owner->bytes.size() - owner_header) % 16 == 0) {
                    for (auto at = owner_header; at < owner->bytes.size(); at += 16) {
                        const auto tag = integer(owner->bytes, at, 4, true);
                        if (tag == 0x3ffd0003U || (page == 0 && tag == 0x3fde0003U)) { page = static_cast<std::uint32_t>(integer(owner->bytes, at + 8, 4, true)); }
                    }
                }
            }
        }
        bool mail_class = !message;
        if (message) {
            for (std::size_t at = header; at < properties.bytes.size(); at += 16) {
                const auto tag = static_cast<std::uint32_t>(integer(properties.bytes, at, 4, true));
                if (tag != 0x001a001fU && tag != 0x001a001eU) { continue; }
                if (const auto* stream = msg_find(state, root, msg_tag(tag))) {
                    auto content = std::span(stream->bytes);
                    if (!content.empty() && content.back() == 0) {
                        if (tag == 0x001a001eU) { content = content.first(content.size() - 1); }
                        else if (content.size() >= 2 && content[content.size() - 2] == 0) { content = content.first(content.size() - 2); }
                    }
                    const auto decoded = decode_text(field, content, tag == 0x001a001fU ? "utf-16le" : std::to_string(page));
                    mail_class = decoded.valid && decoded.supported && (decoded.value == "IPM.Note" || decoded.value.starts_with("IPM.Note."));
                }
            }
        }
        std::set<std::uint32_t> seen;
        for (std::size_t at = header; at < properties.bytes.size(); at += 16) {
            source.entry(); source.checkpoint();
            const auto tag = static_cast<std::uint32_t>(integer(properties.bytes, at, 4, true));
            const auto type = static_cast<std::uint16_t>(tag), id = static_cast<std::uint16_t>(tag >> 16U);
            auto property = Reader(source.context, std::span(properties.bytes).subspan(at, 16), group + ".property" + std::to_string((at - header) / 16), properties.packet);
            property.put("property_record", ValueKind::Bytes, "", 0, property.read(0, 16), "MAPI", tag, true);
            property.derived("property_id", id); property.derived("property_type", type);
            property.derived("property_flags", integer(properties.bytes, at + 4, 4, true));
            if (!seen.insert(tag).second) { property.diagnostic("duplicate_property", "Duplicate MAPI property retained as an alternative", 0); status = ParseStatus::Malformed; }
            auto label = msg_label(id);
            if (message && !mail_class && label.starts_with("header.")) { label = "unclassified_" + label.substr(7); }
            try {
                if (type == 0x001e || type == 0x001f || type == 0x0102 || type == 0x0048 || (type & 0x1000U) != 0) {
                    const auto* stream = msg_find(state, root, msg_tag(tag));
                    const auto declared = integer(properties.bytes, at + 8, 4, true);
                    if (stream == nullptr) {
                        // Zero-length binary values may omit their stream.
                        if (declared == 0 && type == 0x0102) { property.decoded(label, ValueKind::DecodedBytes, "", properties.packet, 3, "binary"); continue; }
                        throw Failure{ParseStatus::Malformed, "MSG variable property stream is missing", 0};
                    }
                    const auto terminator = type == 0x001f ? 2U : type == 0x001e ? 1U : 0U;
                    const bool legacy_terminated = terminator != 0 && stream->bytes.size() >= terminator && stream->bytes.back() == 0 &&
                        (terminator == 1 || stream->bytes[stream->bytes.size() - 2] == 0) && declared == stream->bytes.size();
                    if ((!legacy_terminated && stream->bytes.size() + terminator != declared) || (type == 0x0048 && declared != 16)) {
                        throw Failure{ParseStatus::Malformed, "MSG property length disagrees with its stream", 0};
                    }
                    if (legacy_terminated) { property.decoded("string_storage_variant", ValueKind::Text, "legacy_terminated_stream", stream->packet); }
                    if (type == 0x001e || type == 0x001f) {
                        if (stream->bytes.empty()) { throw Failure{ParseStatus::Malformed, "Zero-length MSG string stream", 0}; }
                        msg_text(property, stream->bytes, type, page, label, stream->packet, false);
                        // Common mail fields are also attached to a stable storage scope.
                        if (id == 0x001a) {
                            auto content = std::span(stream->bytes);
                            if (!content.empty() && content.back() == 0) {
                                if (type == 0x001e) { content = content.first(content.size() - 1); }
                                else if (content.size() >= 2 && content[content.size() - 2] == 0) { content = content.first(content.size() - 2); }
                            }
                            const auto decoded = decode_text(property, content, type == 0x001f ? "utf-16le" : std::to_string(page));
                            mail_class = decoded.valid && (decoded.value == "IPM.Note" || decoded.value.starts_with("IPM.Note."));
                        }
                    } else if ((type & 0x1000U) != 0) {
                        const auto base = static_cast<std::uint16_t>(type & ~0x1000U);
                        const unsigned width = base == 2 ? 2U : base == 3 || base == 4 ? 4U : base == 5 || base == 6 || base == 7 || base == 0x14 || base == 0x40 ? 8U : base == 0x48 ? 16U : base == 0x1e || base == 0x1f ? 4U : base == 0x102 ? 8U : 0U;
                        if (width == 0) { throw Failure{ParseStatus::Unsupported, "Unknown MAPI multi-value type; raw stream retained", 0}; }
                        if (stream->bytes.size() % width != 0) { throw Failure{ParseStatus::Malformed, "MAPI multi-value stream has a truncated element", 0}; }
                        property.derived("value_count", stream->bytes.size() / width);
                        for (std::size_t offset = 0; offset < stream->bytes.size(); offset += width) {
                            property.entry(); property.checkpoint();
                            if (base == 0x1e || base == 0x1f || base == 0x102) {
                                std::ostringstream suffix; suffix << '-' << std::uppercase << std::hex << std::setw(8) << std::setfill('0') << offset / width;
                                const auto* element = msg_find(state, root, msg_tag(tag) + suffix.str());
                                const auto length = integer(stream->bytes, offset, 4, true);
                                if (element == nullptr || element->bytes.size() != length) { throw Failure{ParseStatus::Malformed, "MAPI multi-value element length/stream mismatch", 0}; }
                                if (base == 0x102) { property.decoded(label, ValueKind::DecodedBytes, {element->bytes.begin(), element->bytes.end()}, element->packet, 3, "binary"); }
                                else { msg_text(property, element->bytes, base, page, label, element->packet, true); }
                            } else if (base == 0x48) { property.decoded(label, ValueKind::DecodedBytes, {stream->bytes.begin() + static_cast<std::ptrdiff_t>(offset), stream->bytes.begin() + static_cast<std::ptrdiff_t>(offset + width)}, stream->packet, 3, "GUID"); }
                            else { msg_scalar(property, std::span(stream->bytes).subspan(offset, width), base, label, stream->packet); }
                        }
                    } else {
                        property.decoded(label, ValueKind::DecodedBytes, {stream->bytes.begin(), stream->bytes.end()}, stream->packet, 3, type == 0x48 ? "GUID" : "binary");
                        if (id == 0x1009) { property.decoded("rtf_interpretation", ValueKind::Text, "compressed_rtf_not_decoded", stream->packet); }
                        if (id == 0x3701 && attachment && attachment_method == 1) {
                            // Filename remains a claim; storage identity disambiguates duplicates.
                            auto child = Reader(source.context, std::span<const std::uint8_t>{}, group, stream->packet);
                            for (const auto filename_id : {std::uint32_t{0x3707001f}, std::uint32_t{0x3704001f}, std::uint32_t{0x3707001e}, std::uint32_t{0x3704001e}}) {
                                if (const auto* filename = msg_find(state, root, msg_tag(filename_id))) {
                                    msg_text(child, filename->bytes, static_cast<std::uint16_t>(filename_id), page, "attachment_filename", filename->packet, false); break;
                                }
                            }
                            child.decoded("attachment_payload", ValueKind::DecodedBytes, {stream->bytes.begin(), stream->bytes.end()}, stream->packet, 3, "binary");
                        }
                    }
                } else if (type == 0x000d) {
                    property.decoded("object_property", ValueKind::Text, "embedded_storage", properties.packet);
                    if (id == 0x3701 && attachment && attachment_method == 5) {
                        const auto embedded_path = root + "/" + path_component(msg_tag(tag));
                        if (msg_find(state, embedded_path, "__properties_version1.0") == nullptr) { throw Failure{ParseStatus::Malformed, "Embedded MSG property storage is missing", 0}; }
                        property.decoded("embedded_message_source", ValueKind::Text, embedded_path, properties.packet);
                        const auto exported = msg_embedded_copy(property, state, embedded_path);
                        auto child = Reader(source.context, std::span<const std::uint8_t>{}, group, properties.packet + "/embedded");
                        bool named = false;
                        for (const auto filename_id : {std::uint32_t{0x3707001f}, std::uint32_t{0x3704001f}, std::uint32_t{0x3707001e}, std::uint32_t{0x3704001e}}) {
                            if (const auto* filename = msg_find(state, root, msg_tag(filename_id))) {
                                msg_text(child, filename->bytes, static_cast<std::uint16_t>(filename_id), page, "attachment_filename", filename->packet, false); named = true; break;
                            }
                        }
                        if (!named) { child.decoded("attachment_filename", ValueKind::Text, "embedded-message.msg", properties.packet); }
                        child.decoded("attachment_payload", ValueKind::DecodedBytes, {exported.begin(), exported.end()}, properties.packet + "/embedded", 3, "binary");
                    }
                } else if (type == 0x0001) { property.decoded("property_value_state", ValueKind::Text, "explicit_null", properties.packet); }
                else { msg_scalar(property, std::span(properties.bytes).subspan(at + 8, 8), type, label, properties.packet); }
            } catch (const Failure& error) {
                property.diagnostic("property_failure", error.message, 0);
                if (source.context.budget().status() != BudgetStatus::Ok) { throw; }
                if (error.status == ParseStatus::Malformed || status == ParseStatus::Complete) { status = error.status; }
            }
        }
        if (message) {
            field.decoded("object_kind", ValueKind::Text, mail_class ? "mail_message" : "unsupported_msg_object", properties.packet);
            if (!mail_class && status == ParseStatus::Complete) { status = ParseStatus::Unsupported; }
            try { msg_named(field, state, root); }
            catch (const Failure& error) { field.diagnostic("named_property_failure", error.message, 0); if (source.context.budget().status() != BudgetStatus::Ok) { throw; } status = error.status; }
        }
    }
    if (recognized) { source.derived("msg_message_count", messages); source.derived("msg_recipient_count", recipients); source.derived("msg_attachment_count", attachments); }
    return status;
}
}
