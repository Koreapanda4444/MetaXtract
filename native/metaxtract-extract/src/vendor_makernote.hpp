#pragma once

#include "format.hpp"

namespace metaxtract::native::formats {
namespace vendor_note {

struct Field {
    std::uint64_t tag;
    const char* key;
    unsigned type;
};

// Offsets in Canon/Sony IFDs address the enclosing TIFF; Fujifilm addresses
// its own MakerNote. The Reader retains the original TIFF/packet provenance.
struct Directory {
    Reader source;
    std::uint64_t begin;
    std::uint64_t length;
    std::uint64_t table;
    bool little;

    bool contains(std::uint64_t at, std::uint64_t size) const {
        return at >= begin && at - begin <= length && size <= length - (at - begin);
    }

    void require(std::uint64_t at, std::uint64_t size) const {
        if (!contains(at, size)) {
            throw Failure{ParseStatus::Malformed, "MakerNote range escapes the retained note", source.base + std::min(at, source.size)};
        }
    }

    void emit(std::uint64_t tag, const std::string& key, ValueKind kind,
              std::string value, std::uint64_t at, std::uint64_t size,
              const std::string& encoding = "") const {
        require(at, size);
        source.put(key, kind, std::move(value), at, source.read(at, size), encoding, tag, true);
    }
};

inline unsigned width(std::uint64_t type) {
    switch (type) {
        case 1: case 2: case 6: case 7: return 1;
        case 3: case 8: return 2;
        case 4: case 9: case 11: case 13: return 4;
        case 5: case 10: case 12: return 8;
        default: return 0;
    }
}

inline void short_field(const Directory& note, std::uint64_t tag,
                        const char* key, std::uint64_t at) {
    note.require(at, 2);
    note.emit(tag, key, ValueKind::Unsigned,
        std::to_string(integer(note.source.read(at, 2), 0, 2, note.little)), at, 2);
}

inline void canon_array(const Directory& note, std::uint64_t tag,
                        std::uint64_t at, std::uint64_t count) {
    if (!count || integer(note.source.read(at, 2), 0, 2, note.little) != count * 2) {
        note.source.diagnostic("canon_array_length", "Canon setting array length is unverified; raw array retained", at);
        return;
    }
    if (tag == 1) {
        constexpr std::pair<unsigned, const char*> fields[] = {
            {1, "macro_mode_code"}, {3, "quality_code"}, {4, "flash_mode_code"},
            {5, "drive_mode_code"}, {7, "focus_mode_code"}, {13, "contrast_code"},
            {14, "saturation_code"}, {15, "sharpness_code"}, {16, "iso_setting_code"},
            {17, "metering_mode_code"}, {20, "exposure_mode_code"}, {22, "lens_type_code"},
        };
        for (const auto& [index, key] : fields) {
            if (index < count) { short_field(note, tag, key, at + index * 2); }
        }
        // These three values express lens endpoints in an explicitly declared unit.
        // No code-to-model lens dictionary or ambiguous model inference is used.
        if (count > 25) {
            const auto unit = integer(note.source.read(at + 50, 2), 0, 2, note.little);
            if (unit) {
                for (const auto& [index, key] : {std::pair{23U, "lens_max_focal_length_mm"}, {24U, "lens_min_focal_length_mm"}}) {
                    const auto value = integer(note.source.read(at + index * 2, 2), 0, 2, note.little);
                    if (value) {
                        note.emit(tag, key, ValueKind::Rational, std::to_string(value) + '/' + std::to_string(unit), at + 46, 6);
                    }
                }
            }
        }
    } else if (tag == 4 && count > 7) {
        short_field(note, tag, "white_balance_code", at + 14);
    }
}

inline void inspect(const Directory& note, std::span<const Field> supported,
                    bool canon = false) {
    note.require(note.table, 2);
    const auto count = integer(note.source.read(note.table, 2), 0, 2, note.little);
    note.require(note.table + 2, count * 12);
    bool malformed_value = false;
    for (std::uint64_t index = 0; index < count; ++index) {
        note.source.entry(); note.source.checkpoint();
        const auto entry_at = note.table + 2 + index * 12;
        const auto entry = note.source.read(entry_at, 12);
        const auto tag = integer(entry, 0, 2, note.little);
        const auto type = integer(entry, 2, 2, note.little);
        const auto quantity = integer(entry, 4, 4, note.little);
        const auto unit = width(type);
        if (!unit) {
            note.emit(tag, hex_key(tag), ValueKind::Bytes, "", entry_at, 12);
            note.source.diagnostic("vendor_unknown_type", "Unknown MakerNote type; complete IFD entry retained", entry_at);
            continue;
        }
        const auto length = quantity * unit; // A uint32 count times at most eight.
        const auto at = length <= 4 ? entry_at + 8 : integer(entry, 8, 4, note.little);
        if (!note.contains(at, length)) {
            note.emit(tag, hex_key(tag), ValueKind::Bytes, "", entry_at, 12);
            note.source.diagnostic("vendor_value_range", "MakerNote value escapes the retained note; IFD entry retained", entry_at);
            malformed_value = true;
            continue;
        }
        // Retain every tag, including known tags, before attempting interpretation.
        note.emit(tag, hex_key(tag), ValueKind::Bytes, "", at, length);
        const auto field = std::find_if(supported.begin(), supported.end(), [&](const auto& value) { return value.tag == tag; });
        if (field == supported.end()) { continue; }
        if (field->type != type || quantity == 0) {
            note.source.diagnostic("vendor_field_type", "MakerNote field type/count outside the verified contract; raw value retained", entry_at);
            continue;
        }
        if (type == 2) {
            auto bytes = note.source.read(at, length);
            std::string value(bytes.begin(), bytes.end());
            const auto terminator = value.find('\0');
            if (terminator != std::string::npos) { value.resize(terminator); }
            if (!std::all_of(value.begin(), value.end(), [](unsigned char c) { return c >= 32 && c < 127; })) {
                note.source.diagnostic("vendor_ascii", "MakerNote text is not verified ASCII; raw bytes retained", at);
                continue;
            }
            note.source.put(field->key, ValueKind::Text, std::move(value), at, std::move(bytes), "ASCII", tag, true);
        } else if (type == 7 && quantity == 4 && std::string_view(field->key) == "format_version") {
            auto bytes = note.source.read(at, 4);
            if (std::all_of(bytes.begin(), bytes.end(), [](unsigned char c) { return c >= '0' && c <= '9'; })) {
                const std::string value(bytes.begin(), bytes.end());
                note.source.put(field->key, ValueKind::Text, value, at, std::move(bytes), "ASCII", tag, true);
            }
        } else if ((type == 3 || type == 4) && quantity == 1) {
            const auto value = integer(note.source.read(at, unit), 0, unit, note.little);
            note.emit(tag, field->key, ValueKind::Unsigned, std::to_string(value), at, unit);
        } else if (type == 9 && quantity == 1) {
            const auto bits = integer(note.source.read(at, 4), 0, 4, note.little);
            note.emit(tag, field->key, ValueKind::Signed, std::to_string(static_cast<std::int32_t>(bits)), at, 4);
        } else if ((type == 5 || type == 10) && quantity == 1) {
            const auto bytes = note.source.read(at, 8);
            const auto a = integer(bytes, 0, 4, note.little);
            const auto b = integer(bytes, 4, 4, note.little);
            if (b == 0) {
                note.source.diagnostic("vendor_zero_denominator", "MakerNote rational has a zero denominator; raw value retained", at);
                malformed_value = true;
            } else {
                const auto numerator = type == 10 ? static_cast<std::int64_t>(static_cast<std::int32_t>(a)) : static_cast<std::int64_t>(a);
                const auto denominator = type == 10 ? static_cast<std::int64_t>(static_cast<std::int32_t>(b)) : static_cast<std::int64_t>(b);
                note.emit(tag, field->key, ValueKind::Rational, std::to_string(numerator) + '/' + std::to_string(denominator), at, 8);
            }
        } else if (canon && type == 3 && (tag == 1 || tag == 4)) {
            canon_array(note, tag, at, quantity);
        } else {
            note.source.diagnostic("vendor_field_shape", "MakerNote field shape outside the verified contract; raw value retained", entry_at);
        }
    }
    if (malformed_value) { throw Failure{ParseStatus::Malformed, "Malformed MakerNote value; original IFD entries and earlier fields retained", note.source.base + note.table}; }
}

inline void canon(Reader& source, std::uint64_t at, std::uint64_t length, bool little) {
    constexpr Field fields[] = {
        {1, "camera_settings", 3}, {4, "shot_info", 3}, {6, "image_type", 2},
        {7, "firmware_version", 2}, {8, "image_number", 4}, {9, "owner_name", 2},
        {12, "body_serial_number", 4}, {16, "device_model_id", 4}, {0x95, "lens_model", 2},
    };
    auto reader = source.window(0, source.size, source.group + ".maker_note.canon");
    inspect({std::move(reader), at, length, at, little}, fields, true);
}

inline void sony(Reader& source, std::uint64_t at, std::uint64_t length, bool little) {
    constexpr Field fields[] = {
        {0x0102, "quality_code", 4}, {0x0104, "flash_exposure_compensation_ev", 10},
        {0x0105, "teleconverter_code", 4}, {0x0115, "white_balance_code", 4},
        {0x1000, "multi_burst_mode_code", 4}, {0x1001, "multi_burst_width", 4},
        {0x1002, "multi_burst_height", 4}, {0x2002, "rating", 4},
        {0x2004, "contrast_code", 9}, {0x2005, "saturation_code", 9},
        {0x2006, "sharpness_code", 9}, {0xb020, "color_mode", 2},
        {0xb021, "color_temperature_kelvin", 4}, {0xb023, "scene_mode_code", 4},
        {0xb025, "dynamic_range_optimizer_code", 4}, {0xb026, "image_stabilization_code", 4},
        {0xb027, "lens_type_code", 4}, {0xb040, "macro_mode_code", 3},
        {0xb041, "exposure_mode_code", 3}, {0xb042, "focus_mode_code", 3},
        {0xb043, "autofocus_mode_code", 3}, {0xb047, "jpeg_quality_code", 3},
        {0xb04b, "anti_blur_code", 3},
    };
    auto reader = source.window(0, source.size, source.group + ".maker_note.sony");
    inspect({std::move(reader), at, length, at + 12, little}, fields);
}

inline void fujifilm(Reader& source, std::uint64_t at, std::uint64_t length) {
    auto reader = source.window(at, length, source.group + ".maker_note.fujifilm");
    const auto header = reader.read(0, 12);
    const auto table = integer(header, 8, 4, true);
    Directory note{std::move(reader), 0, length, table, true};
    if (table < 12) { throw Failure{ParseStatus::Malformed, "Fujifilm IFD overlaps its MakerNote header", note.source.base + table}; }
    note.require(table, 2);
    const auto count = integer(note.source.read(table, 2), 0, 2, true);
    note.require(table + 2, count * 12);
    unsigned versions = 0;
    bool supported_version = false;
    for (std::uint64_t index = 0; index < count; ++index) {
        note.source.checkpoint();
        const auto entry = note.source.read(table + 2 + index * 12, 12);
        if (integer(entry, 0, 2, true) != 0) { continue; }
        ++versions;
        supported_version = integer(entry, 2, 2, true) == 7 && integer(entry, 4, 4, true) == 4 && starts(entry, "0130", 8);
    }
    constexpr Field fields[] = {
        {0, "format_version", 7}, {0x10, "body_serial_number", 2}, {0x1000, "quality", 2},
        {0x1001, "sharpness_code", 3}, {0x1002, "white_balance_code", 3},
        {0x1003, "saturation_code", 3}, {0x1010, "flash_mode_code", 3},
        {0x1011, "flash_exposure_compensation_ev", 10}, {0x1020, "macro_mode_code", 3},
        {0x1021, "focus_mode_code", 3}, {0x1030, "slow_sync_code", 3},
        {0x1031, "picture_mode_code", 3}, {0x1100, "auto_bracketing_code", 3},
        {0x1101, "sequence_number", 3}, {0x1210, "finepix_color_code", 3},
        {0x1300, "blur_warning_code", 3}, {0x1301, "focus_warning_code", 3},
        {0x1302, "exposure_warning_code", 3},
    };
    if (versions == 1 && supported_version) { inspect(note, fields); }
    else {
        note.source.diagnostic("fujifilm_version_unsupported", "Fujifilm MakerNote version outside verified 0130 contract; all tags retained raw", table);
        inspect(note, {});
    }
}

}
}
