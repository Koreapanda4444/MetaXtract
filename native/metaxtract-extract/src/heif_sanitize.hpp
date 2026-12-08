#pragma once
#include "format.hpp"

namespace metaxtract::native::formats {
struct HeifSanitized final {
    std::vector<std::uint8_t> bytes;
    std::string format;
    std::string rendering_before_sha256, rendering_after_sha256;
    std::uint64_t removed = 0;
    bool credentials = false;
};
bool is_heif(std::span<const std::uint8_t> bytes);
HeifSanitized sanitize_heif(Reader& reader, std::span<const std::uint8_t> bytes, std::uint32_t mask);
}
