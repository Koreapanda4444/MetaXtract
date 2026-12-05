#pragma once

#include "format.hpp"

namespace metaxtract::native::formats {
struct TextResult final {
    bool supported = true;
    bool valid = true;
    std::string value;
    // An incomplete final sequence is distinct from an illegal sequence. No
    // partial or replacement-character text is exposed for either failure.
    bool truncated = false;
    std::size_t error_offset = 0;
    std::string_view encoding;
};
TextResult decode_text(Reader& reader, std::span<const std::uint8_t> bytes, std::string_view charset);
std::string_view canonical_charset(std::string_view charset);
std::string_view text_status(const TextResult& result);
void observe_text_decoding(Reader& reader, const TextResult& result, const std::string& prefix, const std::string& packet);
std::string ascii_lower(std::string_view text);
}
