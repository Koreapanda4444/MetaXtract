#pragma once

#include "format.hpp"

namespace metaxtract::native::formats::protected_crypto {
using Bytes = std::vector<std::uint8_t>;
// Transient key/password/plaintext storage. No serialization or diagnostic overload.
struct Secret final : Bytes {
    using Bytes::Bytes;
    Secret() = default;
    Secret(const Bytes& value) : Bytes(value) {}
    Secret(Bytes&& value) noexcept : Bytes(std::move(value)) {}
    Secret(const Secret&) = default;
    Secret(Secret&&) noexcept = default;
    Secret& operator=(const Secret& other);
    void resize(std::size_t length, std::uint8_t pad = 0);
    Secret& operator=(Secret&& other) noexcept;
    ~Secret();
};
enum class Hash { Sha1, Sha512 };
Secret digest(Reader& source, Hash algorithm, std::span<const std::uint8_t> data);
Secret hmac(Reader& source, Hash algorithm, std::span<const std::uint8_t> key, std::span<const std::uint8_t> data);
Secret pbkdf2_sha1(Reader& source, std::string_view password, std::span<const std::uint8_t> salt, std::uint32_t rounds, std::size_t length);
Secret aes(Reader& source, std::span<const std::uint8_t> key, std::span<const std::uint8_t> data, std::span<const std::uint8_t> iv = {});
Secret winzip_ctr(Reader& source, std::span<const std::uint8_t> key, std::span<const std::uint8_t> data);
Secret utf16_password(Reader& source);
bool equal(std::span<const std::uint8_t> a, std::span<const std::uint8_t> b) noexcept;
void begin(Reader& source);
}
