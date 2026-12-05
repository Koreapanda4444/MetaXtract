#include "text.hpp"
#include "korean_mapping.hpp"

#include <array>

namespace metaxtract::native::formats {
namespace {
void append_utf8(std::string& out, const std::uint32_t code) {
    if (code < 0x80) { out.push_back(static_cast<char>(code)); }
    else if (code < 0x800) {
        out.push_back(static_cast<char>(0xc0U | (code >> 6U)));
        out.push_back(static_cast<char>(0x80U | (code & 63U)));
    } else if (code < 0x10000) {
        out.push_back(static_cast<char>(0xe0U | (code >> 12U)));
        out.push_back(static_cast<char>(0x80U | ((code >> 6U) & 63U)));
        out.push_back(static_cast<char>(0x80U | (code & 63U)));
    } else {
        out.push_back(static_cast<char>(0xf0U | (code >> 18U)));
        out.push_back(static_cast<char>(0x80U | ((code >> 12U) & 63U)));
        out.push_back(static_cast<char>(0x80U | ((code >> 6U) & 63U)));
        out.push_back(static_cast<char>(0x80U | (code & 63U)));
    }
}
}

std::string ascii_lower(const std::string_view text) {
    std::string result(text);
    for (auto& c : result) {
        if (c >= 'A' && c <= 'Z') { c = static_cast<char>(c + ('a' - 'A')); }
    }
    return result;
}

std::string_view canonical_charset(const std::string_view charset) {
    auto name = ascii_lower(charset);
    const auto space = [](const char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; };
    while (!name.empty() && space(name.front())) { name.erase(name.begin()); }
    while (!name.empty() && space(name.back())) { name.pop_back(); }
    std::replace(name.begin(), name.end(), '_', '-');
    if (name == "utf-8" || name == "utf8" || name == "65001" || name == "cp65001") { return "UTF-8"; }
    if (name == "utf-16") { return "UTF-16"; }
    if (name == "utf-16le" || name == "1200" || name == "cp1200") { return "UTF-16LE"; }
    if (name == "utf-16be" || name == "1201" || name == "cp1201") { return "UTF-16BE"; }
    if (name == "ascii" || name == "us-ascii" || name == "20127") { return "US-ASCII"; }
    if (name == "iso-8859-1" || name == "latin1" || name == "latin-1" || name == "28591") { return "ISO-8859-1"; }
    if (name == "windows-1252" || name == "cp1252" || name == "1252") { return "windows-1252"; }
    // Microsoft names code page 949 ks_c_5601-1987. Keep this common MIME
    // compatibility label consistent with numeric 949; explicit EUC-KR stays
    // strict instead of silently accepting UHC extension bytes.
    if (name == "cp949" || name == "949" || name == "windows-949" || name == "windows949" ||
        name == "x-windows-949" || name == "ms949" || name == "ms-949" || name == "uhc" ||
        name == "ks-c-5601-1987" || name == "ks-c-5601-1989" || name == "ks-c-5601" ||
        name == "ksc-5601" || name == "ksc5601" || name == "ksc5601-1987" || name == "korean" ||
        name == "csksc56011987" || name == "iso-ir-149") { return "windows-949"; }
    if (name == "euc-kr" || name == "euckr" || name == "cseuckr" || name == "51949" || name == "cp51949") { return "EUC-KR"; }
    return {};
}

std::string_view text_status(const TextResult& result) {
    return !result.supported ? "unsupported" : result.valid ? "complete" : result.truncated ? "truncated" : "invalid";
}

void observe_text_decoding(Reader& reader, const TextResult& result, const std::string& prefix, const std::string& packet) {
    reader.decoded(prefix + "_decode_status", ValueKind::Text, std::string(text_status(result)), packet);
    if (!result.encoding.empty()) { reader.decoded(prefix + "_encoding", ValueKind::Text, std::string(result.encoding), packet); }
    if (result.supported && !result.valid) { reader.derived(prefix + "_error_offset", result.error_offset); }
}

TextResult decode_text(Reader& reader, const std::span<const std::uint8_t> bytes, const std::string_view charset) {
    const auto name = canonical_charset(charset);
    if (name.empty()) { return {false, true, {}, false, 0, {}}; }
    const bool utf8 = name == "UTF-8";
    const bool utf16 = name == "UTF-16" || name == "UTF-16LE" || name == "UTF-16BE";
    const bool ascii = name == "US-ASCII", cp1252 = name == "windows-1252";
    const bool korean = name == "windows-949" || name == "EUC-KR", strict_korean = name == "EUC-KR";
    if (bytes.size() > (std::numeric_limits<std::uint64_t>::max() - 64) / 4 ||
        !reader.context.budget().reserve_allocation(4 * bytes.size() + 64)) {
        throw Failure{ParseStatus::Internal, "Text allocation budget exceeded", reader.base};
    }
    TextResult result;
    result.encoding = name;
    result.value.reserve(bytes.size());
    const auto failure = [name](const std::size_t at, const bool truncated = false) {
        return TextResult{true, false, {}, truncated, at, name};
    };
    if (utf16) {
        bool little = name != "UTF-16BE";
        std::size_t at = 0;
        if (bytes.size() >= 2 && bytes[0] == 0xff && bytes[1] == 0xfe) { little = true; at = 2; }
        else if (bytes.size() >= 2 && bytes[0] == 0xfe && bytes[1] == 0xff) { little = false; at = 2; }
        else if (name == "UTF-16") { return failure(0, bytes.size() == 1 && (bytes[0] == 0xff || bytes[0] == 0xfe)); }
        while (at < bytes.size()) {
            reader.checkpoint();
            const auto start = at;
            if (bytes.size() - at < 2) { return failure(start, true); }
            auto code = static_cast<std::uint32_t>(integer(bytes, at, 2, little)); at += 2;
            if (code >= 0xd800 && code <= 0xdbff) {
                if (bytes.size() - at < 2) { return failure(start, true); }
                const auto low = static_cast<std::uint32_t>(integer(bytes, at, 2, little)); at += 2;
                if (low < 0xdc00 || low > 0xdfff) { return failure(start); }
                code = 0x10000U + ((code - 0xd800U) << 10U) + low - 0xdc00U;
            } else if (code >= 0xdc00 && code <= 0xdfff) { return failure(start); }
            append_utf8(result.value, code);
        }
        return result;
    }
    constexpr std::array<std::uint16_t, 32> mapping = {
        0x20ac,0,0x201a,0x0192,0x201e,0x2026,0x2020,0x2021,0x02c6,0x2030,0x0160,0x2039,0x0152,0,0x017d,0,
        0,0x2018,0x2019,0x201c,0x201d,0x2022,0x2013,0x2014,0x02dc,0x2122,0x0161,0x203a,0x0153,0,0x017e,0x0178};
    for (std::size_t at = 0; at < bytes.size();) {
        reader.checkpoint();
        const auto start = at;
        std::uint32_t code = bytes[at++];
        if (korean && code >= 0x80) {
            if (code < (strict_korean ? 0xa1U : 0x81U) || code > 0xfe) { return failure(start); }
            if (at == bytes.size()) { return failure(start, true); }
            const auto trail = bytes[at++];
            if (trail < (strict_korean ? 0xa1 : 0x41) || trail > 0xfe) { return failure(start); }
            code = korean_mapping[(code - 0x81U) * 190U + trail - 0x41U];
            if (code == 0) { return failure(start); }
        } else if (utf8 && code >= 0x80) {
            const auto lead = code;
            unsigned extra = 0; std::uint32_t minimum = 0;
            if (code >= 0xc2 && code <= 0xdf) { extra = 1; code &= 31U; minimum = 0x80; }
            else if (code >= 0xe0 && code <= 0xef) { extra = 2; code &= 15U; minimum = 0x800; }
            else if (code >= 0xf0 && code <= 0xf4) { extra = 3; code &= 7U; minimum = 0x10000; }
            else { return failure(start); }
            for (unsigned index = 0; index < extra; ++index) {
                if (at == bytes.size()) { return failure(start, true); }
                const auto byte = bytes[at++];
                if ((byte & 0xc0U) != 0x80U || (index == 0 &&
                    ((lead == 0xe0 && byte < 0xa0) || (lead == 0xed && byte >= 0xa0) ||
                     (lead == 0xf0 && byte < 0x90) || (lead == 0xf4 && byte >= 0x90)))) { return failure(start); }
                code = (code << 6U) | (byte & 63U);
            }
            if (code < minimum || code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff)) { return failure(start); }
        } else if (ascii && code >= 0x80) { return failure(start); }
        else if (cp1252 && code >= 0x80 && code < 0xa0) {
            code = mapping[code - 0x80];
            if (code == 0) { return failure(start); }
        }
        append_utf8(result.value, code);
    }
    return result;
}
}
