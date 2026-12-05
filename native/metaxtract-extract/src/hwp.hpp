#pragma once

#include "format.hpp"
#include <map>
#include <set>

namespace metaxtract::native::formats {

// 본 제품은 한글과컴퓨터의 한글 문서 파일(.hwp) 공개 문서를 참고하여 개발하였습니다.
struct HwpState final {
    bool recognized = false;
    bool header_valid = false;
    bool supported = false;
    bool protected_content = false;
    bool doc_info = false;
    bool properties = false;
    std::uint32_t flags = 0;
    std::uint32_t version = 0;
    std::uint32_t section_count = 0;
    std::set<std::string> sections;
    std::map<std::uint16_t, std::uint16_t> binary_flags;
    std::set<std::uint16_t> binary_members;
};

bool inspect_hwp_header(Reader& reader, const std::string& packet, HwpState& state);
ParseStatus inspect_hwp_stream(Reader& reader, const std::string& path, const std::string& packet,
    HwpState& state, std::uint32_t depth);
ParseStatus finish_hwp(Reader& reader, const HwpState& state);
ParseStatus inspect_hwpx(Reader& reader, std::uint32_t depth = 1);

}
