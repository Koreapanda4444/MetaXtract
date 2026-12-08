#include "office_crypto.hpp"
#include "protected_crypto.hpp"
#include "xml.hpp"
#include "zip.hpp"

#include <array>
#include <charconv>
#include <set>

namespace metaxtract::native::formats {
namespace {
namespace crypto = protected_crypto;
using crypto::Secret;
using crypto::Hash;
constexpr std::string_view encryption_namespace = "http://schemas.microsoft.com/office/2006/encryption";
constexpr std::string_view password_namespace = "http://schemas.microsoft.com/office/2006/keyEncryptor/password";
constexpr std::array<std::uint8_t, 8> verifier_key{0xfe,0xa7,0xd2,0x76,0x3b,0x4b,0x9e,0x79};
constexpr std::array<std::uint8_t, 8> verifier_hash_key{0xd7,0xaa,0x0f,0x6d,0x30,0x61,0x34,0x4e};
constexpr std::array<std::uint8_t, 8> encryption_key{0x14,0x6e,0x0b,0xe7,0xab,0xac,0xd0,0xd6};
constexpr std::array<std::uint8_t, 8> integrity_key{0x5f,0xb2,0xad,0x01,0x0c,0xb9,0xe1,0xf6};
constexpr std::array<std::uint8_t, 8> integrity_value{0xa0,0x67,0x7f,0x02,0xb2,0x2c,0x84,0x33};

[[noreturn]] void malformed(const char* message) { throw Failure{ParseStatus::Malformed, message, 0}; }
[[noreturn]] void unsupported(const char* message) { throw Failure{ParseStatus::Unsupported, message, 0}; }
Secret joined(std::span<const std::uint8_t> first, std::span<const std::uint8_t> second) {
    Secret result(first.begin(), first.end()); result.insert(result.end(), second.begin(), second.end()); return result;
}
std::array<std::uint8_t, 4> little(const std::uint32_t value) {
    return {static_cast<std::uint8_t>(value), static_cast<std::uint8_t>(value >> 8U), static_cast<std::uint8_t>(value >> 16U), static_cast<std::uint8_t>(value >> 24U)};
}
Secret password_hash(Reader& source, Hash hash, std::span<const std::uint8_t> salt, std::uint32_t rounds) {
    // A separate bounded work ceiling is checked before KDF execution; the same
    // ParserContext deadline is checked throughout every round and later stage.
    if (rounds > 1000000) { throw Failure{ParseStatus::CryptoWorkLimit, "Office KDF spin count exceeds the cryptographic work policy", source.base}; }
    auto password = crypto::utf16_password(source);
    auto value = crypto::digest(source, hash, joined(salt, password));
    for (std::uint32_t round = 0; round < rounds; ++round) {
        if ((round & 63U) == 0) { source.checkpoint(); }
        value = crypto::digest(source, hash, joined(little(round), value));
    }
    return value;
}
Secret resize(Secret value, std::size_t length, std::uint8_t pad = 0x36) { value.resize(length, pad); return value; }
Secret standard(Reader& source, std::span<const std::uint8_t> info, std::span<const std::uint8_t> package) {
    if (info.size() < 12) { malformed("Office Standard EncryptionInfo header is truncated"); }
    const auto flags = integer(info, 4, 4, true), header_size = integer(info, 8, 4, true);
    if (header_size < 32 || header_size > 4096 || header_size > info.size() - 12) { malformed("Office Standard encryption header length is invalid"); }
    const auto header = info.subspan(12, static_cast<std::size_t>(header_size));
    if (flags != 0x24 || integer(header, 0, 4, true) != 0x24 || integer(header, 4, 4, true) != 0 ||
        integer(header, 8, 4, true) != 0x660e || integer(header, 12, 4, true) != 0x8004 ||
        integer(header, 16, 4, true) != 128 || integer(header, 20, 4, true) != 0x18 ||
        integer(header, 24, 4, true) != 0 || integer(header, 28, 4, true) != 0) {
        unsupported("Office Standard input is not the supported CryptoAPI AES-128/SHA-1 combination");
    }
    const auto verifier = info.subspan(12 + static_cast<std::size_t>(header_size));
    if (verifier.size() != 72 || integer(verifier, 0, 4, true) != 16 || integer(verifier, 36, 4, true) != 20) {
        malformed("Office Standard salt/verifier/hash lengths are invalid");
    }
    auto hash = password_hash(source, Hash::Sha1, verifier.subspan(4, 16), 50000);
    hash = crypto::digest(source, Hash::Sha1, joined(hash, little(0)));
    Secret first(64, 0x36), second(64, 0x5c);
    for (std::size_t i = 0; i < hash.size(); ++i) { first[i] ^= hash[i]; second[i] ^= hash[i]; }
    auto key = crypto::digest(source, Hash::Sha1, first);
    const auto suffix = crypto::digest(source, Hash::Sha1, second);
    key.insert(key.end(), suffix.begin(), suffix.end()); key.resize(16);
    const auto plain_verifier = crypto::aes(source, key, verifier.subspan(20, 16));
    const auto expected = crypto::digest(source, Hash::Sha1, plain_verifier);
    const auto actual = crypto::aes(source, key, verifier.subspan(40, 32));
    if (!crypto::equal(expected, std::span(actual).first(20))) { malformed("Office password verification failed or encryption metadata is damaged"); }
    return crypto::aes(source, key, package.subspan(8));
}

std::uint32_t number(pugi::xml_node node, const char* name) {
    const std::string_view text = node.attribute(name).value(); std::uint32_t value = 0;
    const auto parsed = std::from_chars(text.data(), text.data() + text.size(), value);
    if (text.empty() || parsed.ec != std::errc{} || parsed.ptr != text.data() + text.size()) { malformed("Office Agile numeric parameter is invalid"); }
    return value;
}
Secret base64(pugi::xml_node node, const char* name, std::size_t maximum = 128) {
    const std::string_view text = node.attribute(name).value();
    if (text.empty() || text.size() > ((maximum + 2) / 3) * 4 || text.size() % 4 != 0) { malformed("Office Agile base64 length is invalid"); }
    Secret output;
    const auto digit = [](char value) -> int {
        if (value >= 'A' && value <= 'Z') { return value - 'A'; }
        if (value >= 'a' && value <= 'z') { return value - 'a' + 26; }
        if (value >= '0' && value <= '9') { return value - '0' + 52; }
        return value == '+' ? 62 : value == '/' ? 63 : -1;
    };
    for (std::size_t at = 0; at < text.size(); at += 4) {
        const auto a = digit(text[at]), b = digit(text[at + 1]);
        const auto c = text[at + 2] == '=' ? 0 : digit(text[at + 2]), d = text[at + 3] == '=' ? 0 : digit(text[at + 3]);
        const bool pad2 = text[at + 2] == '=', pad1 = text[at + 3] == '=';
        if (a < 0 || b < 0 || c < 0 || d < 0 || (pad2 && !pad1) || ((pad1 || pad2) && at + 4 != text.size()) ||
            (pad2 && (b & 15) != 0) || (!pad2 && pad1 && (c & 3) != 0)) { malformed("Office Agile base64 data is invalid"); }
        const auto value = (static_cast<unsigned>(a) << 18U) | (static_cast<unsigned>(b) << 12U) | (static_cast<unsigned>(c) << 6U) | static_cast<unsigned>(d);
        output.push_back(static_cast<std::uint8_t>(value >> 16U));
        if (!pad2) { output.push_back(static_cast<std::uint8_t>(value >> 8U)); }
        if (!pad1) { output.push_back(static_cast<std::uint8_t>(value)); }
    }
    if (output.size() > maximum) { malformed("Office Agile decoded parameter is oversized"); }
    return output;
}
struct Parameters final { Hash hash; std::size_t hash_size; std::size_t key_size; Secret salt; };
Parameters parameters(pugi::xml_node node) {
    const auto bits = number(node, "keyBits");
    const std::string_view hash_name = node.attribute("hashAlgorithm").value();
    const bool sha1 = bits == 128 && hash_name == "SHA1", sha512 = bits == 256 && hash_name == "SHA512";
    if ((!sha1 && !sha512) || std::string_view(node.attribute("cipherAlgorithm").value()) != "AES" ||
        std::string_view(node.attribute("cipherChaining").value()) != "ChainingModeCBC") {
        unsupported("Office Agile input is outside AES-128/SHA-1 or AES-256/SHA-512 CBC support");
    }
    if (number(node, "blockSize") != 16 || number(node, "saltSize") != 16 || number(node, "hashSize") != (sha1 ? 20U : 64U)) {
        malformed("Office Agile block/salt/hash declarations disagree with their algorithm");
    }
    auto salt = base64(node, "saltValue"); if (salt.size() != 16) { malformed("Office Agile salt length disagrees with saltSize"); }
    return {sha1 ? Hash::Sha1 : Hash::Sha512, sha1 ? 20U : 64U, bits / 8, std::move(salt)};
}
Secret iv(Reader& source, const Parameters& p, std::span<const std::uint8_t> block) {
    return resize(crypto::digest(source, p.hash, joined(p.salt, block)), 16);
}
[[maybe_unused]] Secret agile(Reader& source, std::span<const std::uint8_t> info, std::span<const std::uint8_t> package) {
    if (info.size() < 9 || integer(info, 4, 4, true) != 0x40 || info.size() > 1024 * 1024) { malformed("Office Agile EncryptionInfo flags or XML size is invalid"); }
    XmlBudgetScope scope(source.context.budget()); pugi::xml_document document;
    const auto parsed = document.load_buffer(info.data() + 8, info.size() - 8, pugi::parse_default | pugi::parse_doctype, pugi::encoding_utf8);
    const auto root = document.document_element();
    const auto expanded = [](pugi::xml_node node) { return expanded_xml_name(node, node.name()); };
    const auto name = [](std::string_view uri, const char* local) { return "{" + std::string(uri) + "}" + local; };
    if (!parsed || expanded(root) != name(encryption_namespace, "encryption")) { malformed("Office Agile encryption XML has an invalid root/namespace"); }
    pugi::xml_node key_data, integrity, password;
    for (auto node = document.first_child(); node; node = node.next_sibling()) { if (node.type() == pugi::node_doctype) { unsupported("Office Agile encryption XML DTDs are not interpreted"); } }
    for (const auto node : root.children()) {
        source.entry(); source.checkpoint();
        if (expanded(node) == name(encryption_namespace, "keyData")) {
            if (key_data) { malformed("Duplicate Office Agile keyData"); } key_data = node;
        } else if (expanded(node) == name(encryption_namespace, "dataIntegrity")) {
            if (integrity) { malformed("Duplicate Office Agile dataIntegrity"); } integrity = node;
        } else if (expanded(node) == name(encryption_namespace, "keyEncryptors")) {
            for (const auto encryptor : node.children()) {
                source.entry(); source.checkpoint();
                if (expanded(encryptor) != name(encryption_namespace, "keyEncryptor") || std::string_view(encryptor.attribute("uri").value()) != password_namespace) {
                    unsupported("Office Agile supports password key encryptors only");
                }
                for (const auto child : encryptor.children()) {
                    if (expanded(child) != name(password_namespace, "encryptedKey") || password) { malformed("Office Agile password key encryptor is missing or ambiguous"); }
                    password = child;
                }
            }
        } else if (node.type() == pugi::node_element) { unsupported("Unknown Office Agile encryption element"); }
    }
    if (!key_data || !integrity || !password) { malformed("Office Agile keyData, integrity, or password encryptor is missing"); }
    const auto data_parameters = parameters(key_data), password_parameters = parameters(password);
    const auto spin_count = number(password, "spinCount");
    if (spin_count > 1000000) { throw Failure{ParseStatus::CryptoWorkLimit, "Office KDF spin count exceeds the cryptographic work policy", source.base}; }
    const auto verifier_cipher = base64(password, "encryptedVerifierHashInput"), hash_cipher = base64(password, "encryptedVerifierHashValue"), key_cipher = base64(password, "encryptedKeyValue");
    const auto encrypted_hmac_key = base64(integrity, "encryptedHmacKey"), encrypted_hmac_value = base64(integrity, "encryptedHmacValue");
    if (verifier_cipher.size() != 16 || hash_cipher.size() != ((password_parameters.hash_size + 15) / 16) * 16 ||
        key_cipher.size() != ((data_parameters.key_size + 15) / 16) * 16 ||
        (encrypted_hmac_key.size() != 16 && encrypted_hmac_key.size() != ((data_parameters.hash_size + 15) / 16) * 16) ||
        encrypted_hmac_value.size() != ((data_parameters.hash_size + 15) / 16) * 16) {
        malformed("Office Agile encrypted verifier/key/integrity length is invalid");
    }
    const auto hash = password_hash(source, password_parameters.hash, password_parameters.salt, spin_count);
    const auto derive = [&](const auto& block) { return resize(crypto::digest(source, password_parameters.hash, joined(hash, block)), password_parameters.key_size); };
    const auto plain_verifier = crypto::aes(source, derive(verifier_key), verifier_cipher, password_parameters.salt);
    const auto actual = crypto::aes(source, derive(verifier_hash_key), hash_cipher, password_parameters.salt);
    const auto expected = crypto::digest(source, password_parameters.hash, plain_verifier);
    if (!crypto::equal(expected, std::span(actual).first(expected.size()))) { malformed("Office password verification failed or encryption metadata is damaged"); }
    auto key = crypto::aes(source, derive(encryption_key), key_cipher, password_parameters.salt); key.resize(data_parameters.key_size);
    auto hmac_key = crypto::aes(source, key, encrypted_hmac_key, iv(source, data_parameters, integrity_key)); hmac_key.resize(std::min(data_parameters.hash_size, encrypted_hmac_key.size()));
    const auto hmac_actual = crypto::aes(source, key, encrypted_hmac_value, iv(source, data_parameters, integrity_value));
    const auto hmac_expected = crypto::hmac(source, data_parameters.hash, hmac_key, package);
    if (!crypto::equal(hmac_expected, std::span(hmac_actual).first(data_parameters.hash_size))) {
        malformed("Office Agile package integrity verification failed; no decrypted package published");
    }
    Secret output;
    if (!source.context.budget().reserve_allocation(package.size() - 8)) { throw Failure{ParseStatus::AllocationFailure, "Office plaintext package exceeds memory policy", source.base}; }
    output.reserve(package.size() - 8);
    std::uint32_t segment = 0;
    for (std::size_t at = 8; at < package.size(); ++segment) {
        source.checkpoint(); const auto count = std::min<std::size_t>(4096, package.size() - at);
        const auto plain = crypto::aes(source, key, package.subspan(at, count), iv(source, data_parameters, little(segment)));
        output.insert(output.end(), plain.begin(), plain.end()); at += count;
    }
    return output;
}
}

ParseStatus inspect_office_encryption(Reader& source, OfficeCryptoState& state) {
    if (state.encryption_info.empty() && state.encrypted_package.empty()) { return ParseStatus::Complete; }
    Reader fields(source.context, std::span<const std::uint8_t>{}, "document.ole.encryption", "office.encrypted-package");
    fields.derived("encrypted", 1);
    if (state.encryption_info.empty() || state.encrypted_package.empty()) { malformed("Office encryption is missing a required root stream"); }
    if (source.context.password().data() == nullptr) { return ParseStatus::Unsupported; }
    crypto::begin(source);
    const auto info = std::span<const std::uint8_t>(state.encryption_info), package = std::span<const std::uint8_t>(state.encrypted_package);
    if (info.size() < 4 || package.size() < 8) { malformed("Office encryption streams are truncated"); }
    const auto length = integer(package, 0, 8, true);
    if (length > UINT64_MAX - 15 || ((length + 15) / 16) * 16 != package.size() - 8) { malformed("Office encrypted package length/padding declaration is invalid"); }
    if (!source.context.budget().check_member_size(length) || !source.context.budget().check_expansion(length, package.size()) ||
        !source.context.budget().consume_decoded(length)) { throw Failure{ParseStatus::Internal, "Office plaintext package exceeds resource policy", source.base}; }
    const auto major = integer(info, 0, 2, true), minor = integer(info, 2, 2, true);
    const bool is_agile = major == 4 && minor == 4;
    Secret plaintext;
    if (is_agile) { unsupported("Office Agile encryption is outside this parser version"); }
    else if ((major == 2 || major == 3 || major == 4) && minor == 2) { plaintext = standard(source, info, package); }
    else { unsupported("Office encryption version is not supported"); }
    if (plaintext.size() < length) { malformed("Office plaintext is shorter than its declared package"); }
    plaintext.resize(static_cast<std::size_t>(length));
    Reader decoded(source.context, plaintext, "document.package", "office.decrypted-package");
    // Standard encryption has no package authenticator. Validate every ZIP
    // member's CRC, including media/opaque parts the metadata parser does not
    // otherwise inspect; verification is not limited to selected XML fields.
    const auto members = zip_directory(decoded);
    std::set<std::string> names;
    bool content_types = false, relationships = false;
    for (const auto& member : members) {
        decoded.checkpoint();
        if (!source.context.budget().reserve_allocation(8 * (member.name.size() + 64))) {
            throw Failure{ParseStatus::AllocationFailure, "Office package member validation exceeds memory policy", source.base};
        }
        if (unsafe_member_name(member.name) || !names.insert(member.name).second) { malformed("Decrypted Office package contains an unsafe or duplicate member name"); }
        if ((member.flags & 1U) != 0) { unsupported("Individually encrypted members inside an Office package are not supported"); }
        content_types = content_types || member.name == "[Content_Types].xml";
        relationships = relationships || member.name == "_rels/.rels";
        static_cast<void>(zip_payload(decoded, member));
    }
    if (!content_types || !relationships) { malformed("Decrypted Office package is missing content types or root relationships"); }
    const auto parsed = inspect_package(decoded);
    if (parsed != ParseStatus::Complete) {
        fields.diagnostic("package_validation_failure", "Decrypted Office package did not pass normal ZIP/OPC validation", 0); return parsed;
    }
    fields.derived("password_required", 0);
    fields.decoded("decryption_verification", ValueKind::Text, is_agile ? "authenticated_package_hmac" : "password_verifier_and_package_checks_only", "office.encrypted-package");
    source.decoded("decrypted_package_payload", ValueKind::DecodedBytes, {plaintext.begin(), plaintext.end()}, "office.decrypted-package", 3, "binary");
    return ParseStatus::Complete;
}
}
