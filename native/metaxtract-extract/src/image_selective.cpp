#include "image_selective.hpp"
#include "xml.hpp"
#include <functional>
#include <map>
#include <set>
namespace metaxtract::native::formats {
namespace {
using Bytes=std::vector<std::uint8_t>;
void bound(std::span<const std::uint8_t> b,std::uint64_t p,std::uint64_t n){if(p>b.size()||n>b.size()-p){throw Failure{ParseStatus::Malformed,"Selective metadata range escapes its packet",p};}}
unsigned width(std::uint64_t type){switch(type){case 1:case 2:case 6:case 7:return 1;case 3:case 8:return 2;case 4:case 9:case 11:case 13:return 4;case 5:case 10:case 12:return 8;default:throw Failure{ParseStatus::Unsupported,"Unknown TIFF type cannot be safely rewritten",0};}}
bool target(std::uint16_t tag,std::uint32_t mask){
    if((mask&1U)&&tag==0x8825){return true;}
    if(mask&2U){switch(tag){case 0x013b:case 0x8298:case 0x9c9d:case 0xa430:case 0xa431:case 0xa435:return true;default:break;}}
    if(mask&4U){switch(tag){case 0x0132:case 0x9003:case 0x9004:case 0x9010:case 0x9011:case 0x9012:case 0x9290:case 0x9291:case 0x9292:return true;default:break;}}
    return false;
}
bool xml_target(const std::string& expanded,std::uint32_t mask){
    const auto end=expanded.find('}');if(end==std::string::npos){return false;}const auto ns=expanded.substr(1,end-1),name=expanded.substr(end+1);
    const bool exif=ns=="http://ns.adobe.com/exif/1.0/"||ns=="http://cipa.jp/exif/1.0/";
    const bool ex=ns=="http://cipa.jp/exif/1.0/"||ns=="http://ns.adobe.com/exif/1.0/aux/";
    const bool iptc=ns=="http://iptc.org/std/Iptc4xmpCore/1.0/xmlns/"||ns=="http://iptc.org/std/Iptc4xmpExt/2008-02-29/";
    const bool photoshop=ns=="http://ns.adobe.com/photoshop/1.0/";
    if(mask&1U){if(exif&&name.starts_with("GPS")){return true;}if((iptc||photoshop)&&(name=="Location"||name=="City"||name=="State"||name=="ProvinceState"||name=="Country"||name=="CountryCode"||name=="LocationCreated"||name=="LocationShown"||name=="Sublocation"||name=="WorldRegion")){return true;}}
    if(mask&2U){if((ns=="http://purl.org/dc/elements/1.1/"&&(name=="creator"||name=="rights"))||(ns=="http://ns.adobe.com/tiff/1.0/"&&(name=="Artist"||name=="Copyright"))||(photoshop&&name=="AuthorsPosition")||(iptc&&(name=="CreatorContactInfo"||name=="PersonInImage"||name=="PersonInImageWDetails"))||(ex&&(name=="SerialNumber"||name=="LensSerialNumber"||name=="CameraOwnerName"||name=="BodySerialNumber"||name=="OwnerName"))){return true;}}
    if(mask&4U){if((exif&&(name=="DateTimeOriginal"||name=="DateTimeDigitized"||name=="GPSDateStamp"||name=="GPSTimeStamp"||name.starts_with("SubSecTime")||name.starts_with("OffsetTime")))||(ns=="http://ns.adobe.com/tiff/1.0/"&&name=="DateTime")||(ns=="http://ns.adobe.com/xap/1.0/"&&(name=="CreateDate"||name=="ModifyDate"||name=="MetadataDate"))||(photoshop&&name=="DateCreated")||(iptc&&(name=="DateCreated"||name=="DigitalCreationDate"))){return true;}}
    return false;
}
struct XmlWriter final:pugi::xml_writer{Bytes bytes;void write(const void* data,std::size_t size)override{const auto* begin=static_cast<const std::uint8_t*>(data);bytes.insert(bytes.end(),begin,begin+size);}};
}
Bytes selective_exif(std::span<const std::uint8_t> bytes,Reader& r,std::uint32_t mask){
    bound(bytes,0,8);const bool le=starts(bytes,"II");if((!le&&!starts(bytes,"MM"))||integer(bytes,2,2,le)!=42){throw Failure{ParseStatus::Unsupported,"Selective EXIF requires classic TIFF",0};}
    if(mask==8){return rendering_exif(bytes,r);}
    Bytes out(bytes.begin(),bytes.end());
    struct Span{std::uint64_t start,length;bool removed;};std::vector<Span> spans;std::set<std::uint64_t> visited;
    const auto write=[&](std::uint64_t p,std::uint64_t n,unsigned size){for(unsigned i=0;i<size;++i){out[static_cast<std::size_t>(p+i)]=static_cast<std::uint8_t>(n>>(8U*(le?i:size-i-1)));}};
    std::function<void(std::uint64_t,bool,std::uint32_t,bool)> directory;
    directory=[&](std::uint64_t at,bool remove,std::uint32_t depth,bool gps){
        if(at==0){return;}r.entry();if(!r.context.budget().check_depth(depth)){throw Failure{ParseStatus::Internal,"Selective EXIF directory depth",at};}if(!visited.insert(at).second){throw Failure{ParseStatus::Malformed,"Selective EXIF directory alias or cycle",at};}
        bound(bytes,at,2);const auto count=integer(bytes,at,2,le);bound(bytes,at+2,count*12+4);spans.push_back({at,2+count*12+4,remove});std::vector<std::uint64_t> kept;
        for(std::uint64_t i=0;i<count;++i){r.entry();const auto p=at+2+i*12;const auto tag=static_cast<std::uint16_t>(integer(bytes,p,2,le));const auto type=integer(bytes,p+2,2,le);const auto n=integer(bytes,p+4,4,le);const auto size=n*width(type);const auto value=size<=4?p+8:integer(bytes,p+8,4,le);bound(bytes,value,size);const bool drop=remove||target(tag,mask)||(gps&&(mask&4U)&&(tag==7||tag==29));if(size>4){spans.push_back({value,size,drop});}
            if(!drop&&(tag==0x02bc||tag==0x83bb||tag==0x8649)){throw Failure{ParseStatus::Unsupported,"Embedded TIFF XMP/IPTC/Photoshop duplicates require a separate verified carrier rewrite",p};}
            if(tag==0x927c&&(mask&6U)){throw Failure{ParseStatus::Unsupported,"MakerNote may contain selected identity/date fields; preservation cannot be verified",p};}
            if(tag==0x8769||tag==0x8825||tag==0xa005||tag==0x014a){if(type!=4&&type!=13){throw Failure{ParseStatus::Malformed,"Invalid EXIF directory pointer type",p};}for(std::uint64_t q=0;q<n;++q){directory(integer(bytes,value+4*q,4,le),drop,depth+1,tag==0x8825);}}
            if(!drop){kept.push_back(p);}
        }
        const auto next=integer(bytes,at+2+count*12,4,le);if(next){directory(next,remove,depth+1,gps);}
        if(!remove){std::uint64_t cursor=at+2;for(const auto p:kept){std::copy_n(bytes.begin()+static_cast<std::ptrdiff_t>(p),12,out.begin()+static_cast<std::ptrdiff_t>(cursor));cursor+=12;}write(at,kept.size(),2);write(cursor,next,4);std::fill(out.begin()+static_cast<std::ptrdiff_t>(cursor+4),out.begin()+static_cast<std::ptrdiff_t>(at+2+count*12+4),0);}
    };
    directory(integer(bytes,4,4,le),false,1,false);
    for(const auto& a:spans){if(!a.removed){continue;}for(const auto& b:spans){if(!b.removed&&a.start<b.start+b.length&&b.start<a.start+a.length){throw Failure{ParseStatus::Unsupported,"Selected EXIF bytes overlap retained metadata",a.start};}}std::fill(out.begin()+static_cast<std::ptrdiff_t>(a.start),out.begin()+static_cast<std::ptrdiff_t>(a.start+a.length),0);}
    return out;
}
Bytes selective_xmp(std::span<const std::uint8_t> bytes,Reader& r,std::uint32_t mask){
    if(mask==8){return {};}
    XmlBudgetScope scope(r.context.budget());pugi::xml_document document;const auto parsed=document.load_buffer(bytes.data(),bytes.size(),pugi::parse_full,pugi::encoding_auto);if(!parsed){throw Failure{ParseStatus::Malformed,"Invalid XMP packet cannot be selectively rewritten",0};}
    bool changed=false;std::function<void(pugi::xml_node,std::uint32_t)> visit;
    visit=[&](pugi::xml_node node,std::uint32_t depth){r.entry();if(!r.context.budget().check_depth(depth)){throw Failure{ParseStatus::Internal,"Selective XMP depth",0};}if(node.type()==pugi::node_doctype){throw Failure{ParseStatus::Unsupported,"XMP DTD cannot be selectively rewritten",0};}
        for(auto attribute=node.first_attribute();attribute;){const auto next=attribute.next_attribute();if(xml_target(expanded_xml_name(node,attribute.name(),true),mask)){node.remove_attribute(attribute);changed=true;}attribute=next;}
        for(auto child=node.first_child();child;){const auto next=child.next_sibling();if(child.type()==pugi::node_element&&xml_target(expanded_xml_name(child,child.name()),mask)){node.remove_child(child);changed=true;}else{visit(child,depth+1);}child=next;}
    };visit(document,0);if(!changed){return {bytes.begin(),bytes.end()};}XmlWriter writer;document.save(writer,"",pugi::format_raw,pugi::encoding_utf8);return std::move(writer.bytes);
}
Bytes selective_photoshop(std::span<const std::uint8_t> bytes,Reader& r,std::uint32_t mask){
    if(!starts(bytes,std::string_view("Photoshop 3.0\0",14))){throw Failure{ParseStatus::Unsupported,"Unknown APP13 metadata cannot be selectively rewritten",0};}Bytes out(bytes.begin(),bytes.begin()+14);std::uint64_t at=14;
    const auto big=[&](Bytes& b,std::uint64_t value,unsigned n){for(unsigned i=0;i<n;++i){b.push_back(static_cast<std::uint8_t>(value>>(8U*(n-i-1))));}};
    while(at<bytes.size()){r.entry();bound(bytes,at,7);if(!starts(bytes,"8BIM",static_cast<std::size_t>(at))){throw Failure{ParseStatus::Malformed,"Invalid Photoshop resource signature",at};}const auto start=at;const auto id=integer(bytes,at+4,2);const auto namelen=bytes[static_cast<std::size_t>(at+6)];at+=6+((static_cast<std::uint64_t>(namelen)+2)&~1ULL);bound(bytes,at,4);const auto n=integer(bytes,at,4);at+=4;bound(bytes,at,n+(n%2));
        if(id==0x0404){Bytes iptc;std::uint64_t p=0;while(p<n){r.entry();if(n-p<5){throw Failure{ParseStatus::Malformed,"Truncated IPTC resource dataset",at+p};}bound(bytes,at+p,5);if(bytes[static_cast<std::size_t>(at+p)]!=0x1c){throw Failure{ParseStatus::Malformed,"Invalid IPTC dataset marker",at+p};}const auto rec=bytes[static_cast<std::size_t>(at+p+1)],tag=bytes[static_cast<std::size_t>(at+p+2)];const auto len=integer(bytes,at+p+3,2);if(len&0x8000U){throw Failure{ParseStatus::Unsupported,"Extended IPTC dataset cannot be selectively rewritten",at+p};}if(len>n-p-5){throw Failure{ParseStatus::Malformed,"IPTC dataset escapes resource",at+p};}bool drop=false;if(rec==2){drop=((mask&1U)&&(tag==90||tag==92||tag==95||tag==100||tag==101))||((mask&2U)&&(tag==80||tag==85||tag==110||tag==115||tag==116||tag==118))||((mask&4U)&&(tag==30||tag==35||tag==55||tag==60||tag==62||tag==63));}if(!drop){iptc.insert(iptc.end(),bytes.begin()+static_cast<std::ptrdiff_t>(at+p),bytes.begin()+static_cast<std::ptrdiff_t>(at+p+5+len));}p+=5+len;}
            out.insert(out.end(),bytes.begin()+static_cast<std::ptrdiff_t>(start),bytes.begin()+static_cast<std::ptrdiff_t>(at-4));big(out,iptc.size(),4);out.insert(out.end(),iptc.begin(),iptc.end());if(iptc.size()%2){out.push_back(0);}
        }else if(id==0x0424){const auto xml=selective_xmp(bytes.subspan(static_cast<std::size_t>(at),static_cast<std::size_t>(n)),r,mask);out.insert(out.end(),bytes.begin()+static_cast<std::ptrdiff_t>(start),bytes.begin()+static_cast<std::ptrdiff_t>(at-4));big(out,xml.size(),4);out.insert(out.end(),xml.begin(),xml.end());if(xml.size()%2){out.push_back(0);}}
        else if(id==0x0422||id==0x0423){throw Failure{ParseStatus::Unsupported,"Photoshop embedded EXIF requires a verified carrier-specific rewrite",at};}
        else{out.insert(out.end(),bytes.begin()+static_cast<std::ptrdiff_t>(start),bytes.begin()+static_cast<std::ptrdiff_t>(at+n+n%2));}at+=n+n%2;
    }return out;
}
}
