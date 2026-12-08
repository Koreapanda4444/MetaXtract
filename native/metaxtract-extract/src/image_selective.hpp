#pragma once
#include "format.hpp"
namespace metaxtract::native::formats {
std::vector<std::uint8_t> rendering_exif(std::span<const std::uint8_t>, Reader&);
// Version 1: location=1, identity=2, dates=4, full non-rendering=8.
std::vector<std::uint8_t> selective_exif(std::span<const std::uint8_t>, Reader&, std::uint32_t);
std::vector<std::uint8_t> selective_xmp(std::span<const std::uint8_t>, Reader&, std::uint32_t);
std::vector<std::uint8_t> selective_photoshop(std::span<const std::uint8_t>, Reader&, std::uint32_t);
}
