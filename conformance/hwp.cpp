#include "hwp.hpp"
#include "ole.hpp"
#include <fstream>
#include <iostream>
#include <iterator>
using namespace metaxtract::native;
class Input final: public RandomAccessInput {
public:
 std::vector<std::uint8_t> bytes;
 explicit Input(const char* path) { std::ifstream file(path,std::ios::binary); bytes.assign(std::istreambuf_iterator<char>(file),{}); }
 std::uint64_t size() const noexcept override {return bytes.size();}
 ReadChunk read_at(std::uint64_t at,std::uint32_t length) const noexcept override { if(at>bytes.size()||length>bytes.size()-at)return {{},ReadStatus::OutOfRange};return {{bytes.begin()+at,bytes.begin()+at+length},ReadStatus::Ok};}
};
int main(int argc,char** argv) {
 if(argc<3) { return 2; }
 Input source(argv[2]);
 ResourceLimits limits{64ULL<<20,512ULL<<20,1024ULL<<20,1024ULL<<20,64,2000000,1000000,60000};
 for(int at=3;at+1<argc;at+=2) {
  const std::string key=argv[at]; const auto value=std::stoull(argv[at+1]);
  if(key=="member")limits.max_member_bytes=value;
  else if(key=="ratio")limits.max_expansion_ratio=value;
  else if(key=="depth")limits.max_container_depth=value;
  else if(key=="decoded")limits.max_decoded_bytes=value;
  else if(key=="allocation")limits.max_allocation_bytes=value;
  else if(key=="entries")limits.max_entries=value;
  else if(key=="observations")limits.max_observations=value;
 }
 ParserContext context(source,limits);formats::Reader reader(context,0,source.size(),argv[1]);
 ParseStatus status=ParseStatus::Complete;
 try { status=std::string(argv[1])=="hwp"?formats::inspect_compound(reader):formats::inspect_hwpx(reader); }
 catch(const formats::Failure& error){ std::cout<<"failure="<<error.message<<'\n';status=error.status; }
 const auto budget=static_cast<unsigned>(context.budget().status());
 std::cout<<"status="<<(budget?budget:static_cast<unsigned>(status))<<'\n';
 const char* hex="0123456789abcdef";
 for(const auto& field:context.take_values()) {
  std::cout<<field.key<<'\t';
  for(const unsigned char byte:field.value)std::cout<<hex[byte>>4U]<<hex[byte&15U];
  std::cout<<'\t'<<field.name_space<<'\t'<<field.encoded.size()<<'\t'<<field.stream_id<<'\n';
 }
 return 0;
}
