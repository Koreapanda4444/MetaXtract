#include "pdf.hpp"
#include <algorithm>
#include <charconv>
#include <optional>
#include <qpdf/QPDFExc.hh>

namespace metaxtract::native::formats::pdf {
namespace {
// This is a bounded CMap data parser, never a PostScript interpreter.
struct CMapError { std::string reason; };
struct Token { std::string value; bool hex = false; };
class Tokens {
    Reader& r_; std::string data_; std::size_t at_ = 0;
    static bool ws(unsigned char c) { return c == 0 || c == 9 || c == 10 || c == 12 || c == 13 || c == 32; }
public:
    Tokens(Reader& r, std::vector<std::uint8_t> bytes):r_(r),data_(bytes.begin(),bytes.end()){}
    Token next() {
        r_.entry(); r_.checkpoint();
        while (at_ < data_.size()) {
            if (ws(data_[at_])) { ++at_; continue; }
            if (data_[at_] == '%') { while (at_ < data_.size() && data_[at_] != '\n' && data_[at_] != '\r') { ++at_; } continue; }
            break;
        }
        if (at_ == data_.size()) { return {}; }
        const auto start = at_++; const auto c = data_[start];
        if (c == '<' && (at_ == data_.size() || data_[at_] != '<')) {
            std::string out; int high = -1;
            while (at_ < data_.size() && data_[at_] != '>') {
                const auto ch = static_cast<unsigned char>(data_[at_++]); if (ws(ch)) { continue; }
                const auto digit = ch >= '0' && ch <= '9' ? ch-'0' : ch >= 'A' && ch <= 'F' ? ch-'A'+10 : ch >= 'a' && ch <= 'f' ? ch-'a'+10 : -1;
                if (digit < 0 || out.size() >= 256) { throw CMapError{"malformed_hex_string"}; }
                if (high < 0) { high = digit; } else { out += static_cast<char>(high * 16 + digit); high = -1; }
            }
            if (at_ == data_.size() || high >= 0) { throw CMapError{"truncated_or_odd_hex_string"}; }
            ++at_; return {out,true};
        }
        if ((c == '<' || c == '>') && at_ < data_.size() && data_[at_] == c) { ++at_; return {data_.substr(start,2),false}; }
        if (c == '(') {
            unsigned level = 1;
            while (at_ < data_.size() && level) { auto ch=data_[at_++]; if(ch=='\\' && at_<data_.size()){++at_;}else if(ch=='('){++level;}else if(ch==')'){--level;} if(level>64){throw CMapError{"literal_nesting_limit"};} }
            if(level){throw CMapError{"truncated_literal"};} return {"(literal)",false};
        }
        if (c == '[' || c == ']') { return {std::string(1,c),false}; }
        while (at_ < data_.size() && !ws(data_[at_]) && std::string_view("<>[]()%").find(data_[at_]) == std::string_view::npos) { if(at_-start>256){throw CMapError{"token_limit"};} ++at_; }
        return {data_.substr(start,at_-start),false};
    }
};
std::uint32_t code(const std::string& s) { std::uint32_t n=0; for(unsigned char c:s){n=n*256+c;} return n; }
void utf8(std::string& out,std::uint32_t cp) {
    if(cp<=0x7f){out+=static_cast<char>(cp);}else if(cp<=0x7ff){out+=static_cast<char>(0xc0|(cp>>6));out+=static_cast<char>(0x80|(cp&63));}
    else if(cp<=0xffff){out+=static_cast<char>(0xe0|(cp>>12));out+=static_cast<char>(0x80|((cp>>6)&63));out+=static_cast<char>(0x80|(cp&63));}
    else{out+=static_cast<char>(0xf0|(cp>>18));out+=static_cast<char>(0x80|((cp>>12)&63));out+=static_cast<char>(0x80|((cp>>6)&63));out+=static_cast<char>(0x80|(cp&63));}
}
std::string unicode(const Token& token) {
    if(!token.hex || token.value.empty() || token.value.size()%2){throw CMapError{"invalid_utf16be_destination"};}
    std::string out;
    for(std::size_t at=0;at<token.value.size();at+=2){auto cp=code(token.value.substr(at,2));
        if(cp>=0xd800 && cp<=0xdbff){if(at+4>token.value.size()){throw CMapError{"unpaired_utf16_surrogate"};} const auto low=code(token.value.substr(at+2,2));if(low<0xdc00||low>0xdfff){throw CMapError{"unpaired_utf16_surrogate"};}cp=0x10000+((cp-0xd800)<<10)+(low-0xdc00);at+=2;}
        else if(cp>=0xdc00 && cp<=0xdfff){throw CMapError{"unpaired_utf16_surrogate"};}
        utf8(out,cp);
    }return out;
}
struct Range {
    unsigned width;std::uint32_t first,last;
    bool contains(const std::string& key) const {
        if(key.size()!=width){return false;}
        for(unsigned i=0;i<width;++i){const auto shift=8*(width-1-i);const auto v=static_cast<unsigned char>(key[i]);if(v<((first>>shift)&255)||v>((last>>shift)&255)){return false;}}return true;
    }
};
struct Mapping {
    std::vector<Range> spaces;
    std::map<std::string,std::string> values;
    std::string status="unsupported_font_without_tounicode", font, cmap, base;
    bool ascii=false;
    bool standard_encoding=false;
};
unsigned count_token(const Token& token) {
    unsigned n=0;const auto [end,err]=std::from_chars(token.value.data(),token.value.data()+token.value.size(),n);
    if(token.hex||err!=std::errc{}||end!=token.value.data()+token.value.size()||n>100){throw CMapError{"invalid_mapping_block_count"};}return n;
}
Range source_range(Token first,Token last) {
    if(!first.hex||!last.hex||first.value.empty()||first.value.size()>4||first.value.size()!=last.value.size()||code(first.value)>code(last.value)){throw CMapError{"invalid_source_range"};}
    return {static_cast<unsigned>(first.value.size()),code(first.value),code(last.value)};
}
void put_mapping(Reader& r,Mapping& m,const std::string& key,const Token& dest){
    if(m.spaces.empty()){throw CMapError{"mapping_before_codespace"};}
    if(m.values.size()>=65536&&!m.values.contains(key)){throw CMapError{"mapping_entry_limit"};}
    auto val=unicode(dest);if(!r.context.budget().reserve_allocation(key.size()+val.size()+96)){throw Failure{ParseStatus::Internal,"PDF CMap allocation limit exceeded",0};}
    // Adobe CMap mappings are ordered: a later definition supersedes an earlier one.
    m.values.insert_or_assign(key,std::move(val));
}
Mapping parse_cmap(Reader& r,std::vector<std::uint8_t> bytes,Mapping m){
    Tokens tokens(r,std::move(bytes)); Token previous;bool begin=false,end=false,type=false;
    for(auto token=tokens.next();!token.value.empty();token=tokens.next()){
        if(token.value=="usecmap"||token.value=="begincidchar"||token.value=="begincidrange"||token.value=="beginnotdefchar"||token.value=="beginnotdefrange"){throw CMapError{"unsupported_cmap_inheritance_or_mapping_operator"};}
        if(previous.value=="/CMapType"){type=!token.hex&&token.value=="2";if(!type){throw CMapError{"invalid_cmap_type"};}}
        if(token.value=="begincmap"){if(begin){throw CMapError{"duplicate_begincmap"};}begin=true;}
        if(token.value=="endcmap"){end=true;}
        if(token.value=="begincodespacerange"||token.value=="beginbfchar"||token.value=="beginbfrange"){
            if(!begin||end){throw CMapError{"mapping_outside_cmap"};}
            const auto n=count_token(previous);const auto block=token.value;
            for(unsigned i=0;i<n;++i){r.entry();auto first=tokens.next();auto second=tokens.next();
                if(block=="begincodespacerange"){if(m.spaces.size()>=256){throw CMapError{"codespace_limit"};}auto space=source_range(first,second);for(unsigned k=0;k<space.width;++k){if(((space.first>>(8*k))&255)>((space.last>>(8*k))&255)){throw CMapError{"invalid_codespace_byte_bounds"};}}m.spaces.push_back(space);}
                else if(block=="beginbfchar"){static_cast<void>(source_range(first,first));put_mapping(r,m,first.value,second);}
                else{const auto range=source_range(first,second);if((range.first>>8)!=(range.last>>8)){throw CMapError{"unsupported_multibyte_source_range"};}if(static_cast<std::uint64_t>(range.last)-range.first>65535){throw CMapError{"mapping_range_limit"};}auto dest=tokens.next();const bool array=dest.value=="["&&!dest.hex;
                    for(std::uint64_t source=range.first;source<=range.last;++source){std::string key(range.width,'\0');auto v=source;for(unsigned k=0;k<range.width;++k){key[range.width-1-k]=static_cast<char>(v&255);v>>=8;}
                        if(array){dest=tokens.next();}put_mapping(r,m,key,dest);
                        if(!array&&source<range.last){if(dest.value.empty()||static_cast<unsigned char>(dest.value.back())==255){throw CMapError{"bfrange_destination_overflow"};}dest.value.back()=static_cast<char>(static_cast<unsigned char>(dest.value.back())+1);}
                    }if(array&&tokens.next().value!="]"){throw CMapError{"bfrange_array_length_mismatch"};}
                }
            }
            const auto close=block=="begincodespacerange"?"endcodespacerange":block=="beginbfchar"?"endbfchar":"endbfrange";
            if(tokens.next().value!=close){throw CMapError{"mapping_block_length_mismatch"};}
        }
        if(!token.hex && token.value.front()!='/' && token.value!="(literal)" && token.value!="<<" && token.value!=">>" && token.value!="[" && token.value!="]"){
            static const std::set<std::string> supported{"begincmap","endcmap","begincodespacerange","beginbfchar","beginbfrange","findresource","begin","end","dict","def","currentdict","defineresource","pop","dup","CMapName"};
            const bool numeric=std::all_of(token.value.begin(),token.value.end(),[](unsigned char c){return (c>='0'&&c<='9')||c=='.'||c=='-'||c=='+';});
            if(!numeric&&!supported.contains(token.value)){throw CMapError{"unsupported_cmap_operator"};}
        }
        previous=token;
    }
    if(!begin||!end||!type||m.spaces.empty()){throw CMapError{"incomplete_cmap"};}
    for(std::size_t i=0;i<m.spaces.size();++i){for(std::size_t j=0;j<i;++j){auto a=m.spaces[i],b=m.spaces[j];if(a.width>b.width){std::swap(a,b);}bool overlap=true;for(unsigned k=0;k<a.width;++k){const auto sa=8*(a.width-1-k),sb=8*(b.width-1-k);if(((a.first>>sa)&255)>((b.last>>sb)&255)||((b.first>>sb)&255)>((a.last>>sa)&255)){overlap=false;break;}}if(overlap){throw CMapError{"overlapping_or_ambiguous_codespaces"};}}}
    for(const auto& [key,val]:m.values){static_cast<void>(val);if(std::none_of(m.spaces.begin(),m.spaces.end(),[&](const auto& s){return s.contains(key);})){throw CMapError{"mapping_outside_codespace"};}}
    m.status="verified_tounicode_utf16be";return m;
}
Mapping font_mapping(Reader& r,QPDFObjectHandle font){
    Mapping m;if(!font.isDictionary()){return m;}m.font=object_id(font);auto base=font.getKey("/BaseFont");if(base.isName()){m.base=base.getName();}
    auto cmap=font.getKey("/ToUnicode");if(!cmap.isNull()){
        m.cmap=object_id(cmap);if(!cmap.isStream()){m.status="invalid_tounicode_not_stream";return m;}
        if(!cmap.getDict().getKey("/UseCMap").isNull()){m.status="unsupported_tounicode_usecmap";return m;}
        std::vector<std::uint8_t> bytes;
        try { bytes=stream_bytes(r,cmap,true); }
        catch(const Failure& error){if(error.status!=ParseStatus::Malformed&&error.status!=ParseStatus::Unsupported){throw;}m.status="invalid_or_unsupported_tounicode_stream";return m;}
        catch(const QPDFExc&){m.status="invalid_tounicode_stream";return m;}
        if(bytes.size()>1024*1024){m.status="tounicode_stream_limit";return m;}
        value(r,"preview_cmap_bytes",ValueKind::DecodedBytes,std::string(bytes.begin(),bytes.end()),m.cmap);
        try{return parse_cmap(r,std::move(bytes),m);}catch(const CMapError& e){m.status=(e.reason.starts_with("unsupported_")?"unsupported_tounicode_":"invalid_tounicode_")+e.reason;return m;}
    }
    auto subtype=font.getKey("/Subtype"),encoding=font.getKey("/Encoding"),descriptor=font.getKey("/FontDescriptor");
    static const std::set<std::string> standard{"/Helvetica","/Helvetica-Bold","/Helvetica-Oblique","/Helvetica-BoldOblique","/Times-Roman","/Times-Bold","/Times-Italic","/Times-BoldItalic","/Courier","/Courier-Bold","/Courier-Oblique","/Courier-BoldOblique"};
    const bool embedded=descriptor.isDictionary()&&(!descriptor.getKey("/FontFile").isNull()||!descriptor.getKey("/FontFile2").isNull()||!descriptor.getKey("/FontFile3").isNull());
    if(subtype.isName()&&subtype.getName()=="/Type1"&&standard.contains(m.base)&&!embedded&&(encoding.isNull()||(encoding.isName()&&(encoding.getName()=="/WinAnsiEncoding"||encoding.getName()=="/MacRomanEncoding"||encoding.getName()=="/StandardEncoding")))){m.ascii=true;m.standard_encoding=encoding.isNull()||encoding.getName()=="/StandardEncoding";m.status="standard14_ascii";}
    return m;
}
class Text final:public QPDFObjectHandle::ParserCallbacks{
    Reader& r_;QPDFObjectHandle fonts_;std::string page_,content_,font_,text_;std::vector<QPDFObjectHandle> operands_;std::vector<std::string> saved_;std::map<std::string,Mapping> mappings_;bool inside_=false;unsigned runs_=0;
    void append(QPDFObjectHandle object){
        if(!object.isString()){return;}if(runs_>=4096){throw Failure{ParseStatus::Internal,"PDF preview text run limit exceeded",0};}
        const auto bytes=object.getStringValue();auto found=mappings_.find(font_);Mapping unknown;const auto& m=found==mappings_.end()?unknown:found->second;std::string decoded,reason=m.status;
        if(m.ascii){if(std::any_of(bytes.begin(),bytes.end(),[](unsigned char c){return c>=127||(c<32&&c!='\t'&&c!='\n'&&c!='\r');})){reason="unsupported_non_ascii_standard14_code";}else{for(unsigned char c:bytes){if(m.standard_encoding&&c==0x27){utf8(decoded,0x2019);}else if(m.standard_encoding&&c==0x60){utf8(decoded,0x2018);}else{decoded+=static_cast<char>(c);}}}}
        else if(m.status=="verified_tounicode_utf16be"){
            for(std::size_t at=0;at<bytes.size();){r_.checkpoint();bool matched=false;
                for(const auto& s:m.spaces){if(s.width>bytes.size()-at){continue;}auto key=bytes.substr(at,s.width);if(!s.contains(key)){continue;}matched=true;auto mapping=m.values.find(key);if(mapping==m.values.end()){reason="unmapped_character_code";break;}decoded+=mapping->second;at+=s.width;break;}
                if(!matched){reason="character_code_outside_codespace";break;}if(reason!=m.status){break;}if(decoded.size()>32768){reason="text_output_limit";break;}
            }
        }
        if(reason!=m.status||(!m.ascii&&m.status!="verified_tounicode_utf16be")){decoded.clear();}
        if(text_.size()+decoded.size()+1>32768){decoded.clear();reason="text_output_limit";}
        Reader run(r_.context,0,0,r_.group+".run"+std::to_string(runs_++));
        value(run,"preview_raw_codes",ValueKind::DecodedBytes,bytes,content_);value(run,"preview_mapping_status",ValueKind::Text,reason,content_);
        value(run,"preview_page_object",ValueKind::Text,page_,content_);value(run,"preview_content_object",ValueKind::Text,content_,content_);
        value(run,"preview_font_resource",ValueKind::Text,font_,content_);value(run,"preview_font_object",ValueKind::Text,m.font,content_);value(run,"preview_cmap_object",ValueKind::Text,m.cmap,content_);
        value(run,"preview_run_text",ValueKind::Text,decoded,content_);if(!r_.context.budget().reserve_allocation(decoded.size()+1)){throw Failure{ParseStatus::Internal,"PDF preview text allocation limit exceeded",0};}text_+=decoded;if(!decoded.empty()){text_+='\n';}
    }
public:
    Text(Reader& r,QPDFObjectHandle resources,std::string page):r_(r),fonts_(resources.isDictionary()?resources.getKey("/Font"):QPDFObjectHandle::newNull()),page_(std::move(page)){}
    void content(std::string id){content_=std::move(id);}
    void handleObject(QPDFObjectHandle object) override{
        r_.entry();r_.checkpoint();if(!object.isOperator()){if(operands_.size()>=64){throw Failure{ParseStatus::Malformed,"PDF preview operand limit exceeded",0};}operands_.push_back(object);return;}
        const auto op=object.getOperatorValue();if(op=="BT"){inside_=true;}else if(op=="ET"){inside_=false;}
        else if(op=="Tf"){font_.clear();if(operands_.size()==2&&operands_[0].isName()){font_=operands_[0].getName();if(!mappings_.contains(font_)){mappings_.emplace(font_,font_mapping(r_,fonts_.isDictionary()?fonts_.getKey(font_):QPDFObjectHandle::newNull()));}}}
        else if(op=="q"){if(saved_.size()>=64){throw Failure{ParseStatus::Malformed,"PDF preview graphics stack limit exceeded",0};}saved_.push_back(font_);}
        else if(op=="Q"&&!saved_.empty()){font_=saved_.back();saved_.pop_back();}
        else if(op=="Do"){value(r_,"preview_note",ValueKind::Text,"Form XObject text is not traversed; text preview may be partial",content_);}
        else if(inside_&&(op=="Tj"||op=="'"||op=="\""||op=="TJ")&&!operands_.empty()){auto v=operands_.back();if(v.isArray()){for(int i=0;i<v.getArrayNItems();++i){r_.entry();append(v.getArrayItem(i));}}else{append(v);}}
        operands_.clear();
    }
    void handleEOF() override{}
    void finish(){value(r_,"preview_text",ValueKind::Text,text_,page_);value(r_,"preview_note",ValueKind::Text,"Requested page only; verified ToUnicode/Standard-14 ASCII in content order. Original codes and mapping reasons retained; layout and form text are not reconstructed.",page_);}
};
}
void preview_page(Reader& r,QPDFObjectHandle page,QPDFObjectHandle resources){
    Text text(r,resources,object_id(page));auto contents=page.getKey("/Contents");
    const auto parse=[&](QPDFObjectHandle stream){if(!stream.isStream()){throw Failure{ParseStatus::Malformed,"PDF page content is not a stream",0};}text.content(object_id(stream));auto data=stream_bytes(r,stream,true);auto bounded=QPDFObjectHandle::newStream(stream.getOwningQPDF(),std::string(data.begin(),data.end()));QPDFObjectHandle::parseContentStream(bounded,&text);};
    if(contents.isArray()){for(int i=0;i<contents.getArrayNItems();++i){r.entry();parse(contents.getArrayItem(i));}}else if(!contents.isNull()){parse(contents);}text.finish();
}
}
