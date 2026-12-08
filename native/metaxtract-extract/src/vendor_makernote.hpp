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

    void require(std::uint64_t at, std::uint64_t size) const {
        if (at < begin || at - begin > length || size > length - (at - begin)) {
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
        note.require(at, length);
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
        } else if ((type == 3 || type == 4) && quantity == 1) {
            const auto value = integer(note.source.read(at, unit), 0, unit, note.little);
            note.emit(tag, field->key, ValueKind::Unsigned, std::to_string(value), at, unit);
        } else if (canon && type == 3 && (tag == 1 || tag == 4)) {
            canon_array(note, tag, at, quantity);
        } else {
            note.source.diagnostic("vendor_field_shape", "MakerNote field shape outside the verified contract; raw value retained", entry_at);
        }
    }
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

}
}
