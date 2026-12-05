// Standalone decoder/MIME/property-set regression driver. No external codecs.
#include "../native/metaxtract-extract/src/ole.hpp"
#include "../native/metaxtract-extract/src/mime.hpp"
#include <iostream>
#include <memory>
#include <string>

namespace metaxtract::native { std::unique_ptr<Parser> email_mime_parser(); }
namespace {
using namespace metaxtract::native;
class Input final : public RandomAccessInput {
    std::vector<std::uint8_t> bytes_;
public:
    explicit Input(std::vector<std::uint8_t> value) : bytes_(std::move(value)) {}
    std::uint64_t size() const noexcept override { return bytes_.size(); }
    ReadChunk read_at(const std::uint64_t at, const std::uint32_t count) const noexcept override {
        if (at > bytes_.size()) { return {{}, ReadStatus::OutOfRange}; }
        try { return {{bytes_.begin() + static_cast<std::ptrdiff_t>(at), bytes_.begin() + static_cast<std::ptrdiff_t>(at + std::min<std::uint64_t>(count, bytes_.size() - at))}, ReadStatus::Ok}; }
        catch (...) { return {{}, ReadStatus::Internal}; }
    }
};
std::string hex(const std::string_view text) {
    constexpr char digits[] = "0123456789abcdef";
    std::string out;
    for (const auto c : text) { const auto b = static_cast<unsigned char>(c); out += digits[b >> 4U]; out += digits[b & 15U]; }
    return out;
}
std::vector<std::uint8_t> unhex(const std::string_view text) {
    std::vector<std::uint8_t> out;
    for (std::size_t at = 0; at < text.size(); at += 2) { out.push_back(static_cast<std::uint8_t>(std::stoul(std::string(text.substr(at, 2)), nullptr, 16))); }
    return out;
}
}
int main() {
    using namespace metaxtract::native;
    using namespace metaxtract::native::formats;
    const ResourceLimits limits{1ULL << 30U, 1ULL << 30U, 1ULL << 32U, 1ULL << 30U, 32, 1000000, 1000000, 30000};
    std::string line;
    while (std::getline(std::cin, line)) {
        const auto first = line.find('\t'), second = line.find('\t', first + 1);
        const auto mode = line.substr(0, first), charset = line.substr(first + 1, second - first - 1);
        auto bytes = unhex(std::string_view(line).substr(second + 1));
        const Input input(bytes);
        ParserContext context(input, limits);
        Reader reader(context, bytes, "test", "korean/test");
        if (mode == "TEXT") {
            const auto value = decode_text(reader, bytes, charset);
            std::cout << text_status(value) << '\t' << value.error_offset << '\t' << hex(value.value) << '\t' << value.encoding << '\n';
        } else {
            auto status = ParseStatus::Complete;
            try {
                if (mode == "EMAIL") { status = email_mime_parser()->run(context); }
                else { inspect_properties(reader, "korean/property"); }
            } catch (const Failure& error) { status = error.status; }
            std::cout << static_cast<unsigned>(status);
            for (const auto& value : context.take_values()) {
                const auto text = value.kind == ValueKind::Unsigned || value.kind == ValueKind::Signed ? value.value :
                    !value.encoded.empty() ? hex(std::string_view(reinterpret_cast<const char*>(value.encoded.data()), value.encoded.size())) : hex(value.value);
                std::cout << '\t' << value.key << '=' << text;
            }
            std::cout << '\n';
        }
    }
}
