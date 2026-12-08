#include "protected_crypto.hpp"
#include "text.hpp"

#include <qpdf/QPDFCryptoProvider.hh>
#include <array>
#include <bit>

namespace metaxtract::native::formats::protected_crypto {
namespace {
void wipe_bytes(std::span<std::uint8_t> data) noexcept {
    volatile std::uint8_t* pointer = data.data();
    for (std::size_t i = 0; i < data.size(); ++i) { pointer[i] = 0; }
}
// FIPS 180-4 sections 5, 6.1. The SHA-1 primitive is used only by legacy input
// formats whose algorithms prescribe it; it is never an evidence signature.
class Sha1 final {
    std::array<std::uint32_t, 5> state{0x67452301U, 0xefcdab89U, 0x98badcfeU, 0x10325476U, 0xc3d2e1f0U};
    std::array<std::uint8_t, 64> block{};
    std::size_t used = 0;
    std::uint64_t total = 0;
    void compress() {
        std::array<std::uint32_t, 80> w{};
        for (std::size_t i = 0; i < 16; ++i) {
            w[i] = (std::uint32_t{block[i * 4]} << 24U) | (std::uint32_t{block[i * 4 + 1]} << 16U) |
                (std::uint32_t{block[i * 4 + 2]} << 8U) | block[i * 4 + 3];
        }
        for (std::size_t i = 16; i < 80; ++i) { w[i] = std::rotl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1); }
        auto a = state[0], b = state[1], c = state[2], d = state[3], e = state[4];
        for (std::size_t i = 0; i < 80; ++i) {
            const auto f = i < 20 ? (b & c) | (~b & d) : i < 40 ? b ^ c ^ d : i < 60 ? (b & c) | (b & d) | (c & d) : b ^ c ^ d;
            const std::uint32_t k = i < 20 ? 0x5a827999U : i < 40 ? 0x6ed9eba1U : i < 60 ? 0x8f1bbcdcU : 0xca62c1d6U;
            const auto next = std::rotl(a, 5) + f + e + k + w[i];
            e = d; d = c; c = std::rotl(b, 30); b = a; a = next;
        }
        state[0] += a; state[1] += b; state[2] += c; state[3] += d; state[4] += e;
    }
public:
    ~Sha1() { wipe_bytes(block); wipe_bytes(std::span(reinterpret_cast<std::uint8_t*>(state.data()), sizeof(state))); }
    void update(std::span<const std::uint8_t> bytes) {
        total += bytes.size();
        while (!bytes.empty()) {
            const auto count = std::min(bytes.size(), block.size() - used);
            std::copy_n(bytes.begin(), count, block.begin() + static_cast<std::ptrdiff_t>(used));
            used += count; bytes = bytes.subspan(count);
            if (used == block.size()) { compress(); used = 0; }
        }
    }
    Secret finish() {
        const auto bits = total * 8U;
        const std::array<std::uint8_t, 1> marker{0x80}; update(marker);
        const std::array<std::uint8_t, 1> zero{0};
        while (used != 56) { update(zero); }
        std::array<std::uint8_t, 8> length{};
        for (unsigned i = 0; i < 8; ++i) { length[7 - i] = static_cast<std::uint8_t>(bits >> (i * 8U)); }
        update(length);
        Secret output(20);
        for (std::size_t i = 0; i < 20; ++i) { output[i] = static_cast<std::uint8_t>(state[i / 4] >> ((3 - i % 4) * 8U)); }
        return output;
    }
};
class Hasher final {
    Hash algorithm;
    Sha1 sha1;
    std::shared_ptr<QPDFCryptoImpl> provider;
public:
    explicit Hasher(Hash value) : algorithm(value) {
        if (algorithm == Hash::Sha512) { provider = QPDFCryptoProvider::getImpl("native"); provider->SHA2_init(512); }
    }
    void update(std::span<const std::uint8_t> data) {
        if (algorithm == Hash::Sha1) { sha1.update(data); }
        else { provider->SHA2_update(data.data(), data.size()); }
    }
    Secret finish() {
        if (algorithm == Hash::Sha1) { return sha1.finish(); }
        provider->SHA2_finalize(); auto bytes = provider->SHA2_digest();
        Secret output(bytes.begin(), bytes.end());
        wipe_bytes(std::span(reinterpret_cast<std::uint8_t*>(bytes.data()), bytes.size()));
        return output;
    }
};
}
Secret::~Secret() { wipe_bytes(*this); }
Secret& Secret::operator=(const Secret& other) {
    if (this != &other) { wipe_bytes(*this); Bytes::operator=(other); }
    return *this;
}
void Secret::resize(std::size_t length, std::uint8_t pad) {
    if (length < size()) { wipe_bytes(std::span(*this).subspan(length)); }
    Bytes::resize(length, pad);
}
Secret& Secret::operator=(Secret&& other) noexcept {
    if (this != &other) { wipe_bytes(*this); Bytes::operator=(std::move(other)); }
    return *this;
}
void begin(Reader& source) {
    source.checkpoint();
    if (!source.context.budget().reserve_allocation(65536)) { throw Failure{ParseStatus::AllocationFailure, "Protected-input crypto working memory exceeds policy", source.base}; }
}
bool equal(std::span<const std::uint8_t> a, std::span<const std::uint8_t> b) noexcept {
    if (a.size() != b.size()) { return false; }
    std::uint8_t difference = 0;
    for (std::size_t i = 0; i < a.size(); ++i) { difference |= a[i] ^ b[i]; }
    return difference == 0;
}
Secret digest(Reader& source, Hash algorithm, std::span<const std::uint8_t> data) {
    Hasher hasher(algorithm);
    for (std::size_t at = 0; at < data.size(); at += std::min<std::size_t>(65536, data.size() - at)) {
        source.checkpoint(); hasher.update(data.subspan(at, std::min<std::size_t>(65536, data.size() - at)));
    }
    return hasher.finish();
}
Secret hmac(Reader& source, Hash algorithm, std::span<const std::uint8_t> key, std::span<const std::uint8_t> data) {
    const std::size_t block_size = algorithm == Hash::Sha1 ? 64 : 128;
    Secret inner(block_size, 0x36), outer(block_size, 0x5c);
    Secret reduced;
    if (key.size() > block_size) { reduced = digest(source, algorithm, key); key = reduced; }
    for (std::size_t i = 0; i < key.size(); ++i) { inner[i] ^= key[i]; outer[i] ^= key[i]; }
    Hasher first(algorithm); first.update(inner);
    for (std::size_t at = 0; at < data.size(); at += std::min<std::size_t>(65536, data.size() - at)) {
        source.checkpoint(); first.update(data.subspan(at, std::min<std::size_t>(65536, data.size() - at)));
    }
    const auto result = first.finish(); Hasher last(algorithm); last.update(outer); last.update(result); return last.finish();
}
Secret pbkdf2_sha1(Reader& source, std::string_view password, std::span<const std::uint8_t> salt, std::uint32_t rounds, std::size_t length) {
    if (rounds == 0 || rounds > 1000000 || length > 128 || salt.size() > 64) { throw Failure{ParseStatus::Unsupported, "Protected-input KDF parameters exceed supported policy", source.base}; }
    const auto key = std::span(reinterpret_cast<const std::uint8_t*>(password.data()), password.size());
    Secret output; output.reserve(length);
    for (std::uint32_t index = 1; output.size() < length; ++index) {
        Secret block(salt.begin(), salt.end());
        for (int shift = 24; shift >= 0; shift -= 8) { block.push_back(static_cast<std::uint8_t>(index >> static_cast<unsigned>(shift))); }
        auto u = hmac(source, Hash::Sha1, key, block), t = u;
        for (std::uint32_t round = 1; round < rounds; ++round) {
            if ((round & 63U) == 0) { source.checkpoint(); }
            u = hmac(source, Hash::Sha1, key, u);
            for (std::size_t i = 0; i < t.size(); ++i) { t[i] ^= u[i]; }
        }
        const auto count = std::min(length - output.size(), t.size()); output.insert(output.end(), t.begin(), t.begin() + static_cast<std::ptrdiff_t>(count));
    }
    return output;
}
Secret aes(Reader& source, std::span<const std::uint8_t> key, std::span<const std::uint8_t> data, std::span<const std::uint8_t> iv) {
    if ((key.size() != 16 && key.size() != 32) || data.size() % 16 != 0 || (!iv.empty() && iv.size() != 16)) {
        throw Failure{ParseStatus::Malformed, "Invalid protected-input AES block/key/IV length", source.base};
    }
    if (!source.context.budget().reserve_allocation(data.size())) { throw Failure{ParseStatus::AllocationFailure, "Protected-input block output exceeds memory policy", source.base}; }
    Secret output(data.size()); std::array<std::uint8_t, 16> previous{};
    if (!iv.empty()) { std::copy(iv.begin(), iv.end(), previous.begin()); }
    auto provider = QPDFCryptoProvider::getImpl("native"); provider->rijndael_init(false, key.data(), key.size(), !iv.empty(), previous.data());
    for (std::size_t at = 0; at < data.size(); at += 16) {
        if ((at & 65535U) == 0) { source.checkpoint(); }
        std::array<std::uint8_t, 16> block{}; std::copy_n(data.begin() + static_cast<std::ptrdiff_t>(at), 16, block.begin());
        provider->rijndael_process(block.data(), output.data() + at);
    }
    provider->rijndael_finalize(); return output;
}
Secret winzip_ctr(Reader& source, std::span<const std::uint8_t> key, std::span<const std::uint8_t> data) {
    if (key.size() != 16 && key.size() != 32) { throw Failure{ParseStatus::Unsupported, "Unsupported ZIP AES key length", source.base}; }
    if (!source.context.budget().reserve_allocation(data.size())) { throw Failure{ParseStatus::AllocationFailure, "ZIP plaintext exceeds memory policy", source.base}; }
    Secret output(data.size()); std::array<std::uint8_t, 16> counter{}, mask{};
    auto provider = QPDFCryptoProvider::getImpl("native"); provider->rijndael_init(true, key.data(), key.size(), false, nullptr);
    for (std::size_t at = 0; at < data.size(); at += std::min<std::size_t>(16, data.size() - at)) {
        if ((at & 65535U) == 0) { source.checkpoint(); }
        for (std::size_t i = 0; i < counter.size(); ++i) { if (++counter[i] != 0) { break; } }
        provider->rijndael_process(counter.data(), mask.data());
        for (std::size_t i = 0; i < std::min<std::size_t>(16, data.size() - at); ++i) { output[at + i] = data[at + i] ^ mask[i]; }
    }
    provider->rijndael_finalize(); wipe_bytes(mask); return output;
}
Secret utf16_password(Reader& source) {
    const auto password = source.context.password();
    const auto data = std::span(reinterpret_cast<const std::uint8_t*>(password.data()), password.size());
    Secret output; output.reserve(data.size() * 2);
    const auto add = [&](std::uint32_t value) { output.push_back(static_cast<std::uint8_t>(value)); output.push_back(static_cast<std::uint8_t>(value >> 8U)); };
    for (std::size_t at = 0; at < data.size();) {
        const auto first = data[at++]; std::uint32_t point = first; unsigned count = 0;
        if (first >= 0xf0) { point = first & 7U; count = 3; }
        else if (first >= 0xe0) { point = first & 15U; count = 2; }
        else if (first >= 0xc0) { point = first & 31U; count = 1; }
        if ((first >= 0x80 && first < 0xc2) || first > 0xf4 || count > data.size() - at) {
            throw Failure{ParseStatus::Unsupported, "Office passwords must contain valid UTF-8", source.base};
        }
        for (unsigned i = 0; i < count; ++i) {
            if ((data[at] & 0xc0U) != 0x80U) { throw Failure{ParseStatus::Unsupported, "Office passwords must contain valid UTF-8", source.base}; }
            point = (point << 6U) | (data[at++] & 63U);
        }
        if ((count == 1 && point < 0x80) || (count == 2 && point < 0x800) || (count == 3 && point < 0x10000) ||
            (point >= 0xd800 && point <= 0xdfff) || point > 0x10ffff) {
            throw Failure{ParseStatus::Unsupported, "Office passwords must contain valid UTF-8", source.base};
        }
        if (point <= 0xffff) { add(point); }
        else { point -= 0x10000; add(0xd800U | (point >> 10U)); add(0xdc00U | (point & 0x3ffU)); }
    }
    return output;
}
}
