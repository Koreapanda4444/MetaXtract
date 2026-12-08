#pragma once

#include "format.hpp"

namespace metaxtract::native::formats {
struct OfficeCryptoState final {
    std::vector<std::uint8_t> encryption_info;
    std::vector<std::uint8_t> encrypted_package;
};
ParseStatus inspect_office_encryption(Reader& source, OfficeCryptoState& state);
ParseStatus inspect_package(Reader& reader, bool preview = false);
}
