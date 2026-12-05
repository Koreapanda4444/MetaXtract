#include "pdf.hpp"
#include <qpdf/InputSource.hh>
#include <qpdf/QPDFExc.hh>
#include <memory>

namespace metaxtract::native::formats::pdf {
namespace {
// A prefix view is immutable and keeps all original object offsets unchanged.
class Prefix final:public InputSource{
    Reader& r_;std::uint64_t length_;qpdf_offset_t at_=0;const std::string name_="MetaXtract validated PDF revision prefix";
public:
    Prefix(Reader& r,std::uint64_t length):r_(r),length_(length){}
    const std::string& getName() const override{return name_;}
    qpdf_offset_t tell() override{return at_;}
    void seek(qpdf_offset_t n,int whence) override{r_.checkpoint();const auto base=whence==SEEK_SET?0:whence==SEEK_CUR?at_:whence==SEEK_END?static_cast<qpdf_offset_t>(length_):-1;if(base<0||(n<0&&n< -base)||(n>0&&n>INT64_MAX-base)){throw Failure{ParseStatus::OutOfRange,"Invalid historical PDF seek",0};}at_=base+n;}
    void rewind() override{at_=0;}
    void unreadCh(char) override{if(at_>0){--at_;}}
    std::size_t read(char* out,std::size_t n) override{r_.checkpoint();setLastOffset(at_);if(static_cast<std::uint64_t>(at_)>=length_){return 0;}const auto count=std::min<std::uint64_t>(n,length_-at_);std::uint64_t done=0;while(done<count){const auto part=r_.read(at_,std::min<std::uint64_t>(65536,count-done));std::memcpy(out+done,part.data(),part.size());at_+=part.size();done+=part.size();}return static_cast<std::size_t>(done);}
    qpdf_offset_t findAndSkipNextEOL() override{const auto last=getLastOffset();char c=0;while(read(&c,1)){if(c=='\r'||c=='\n'){const auto result=at_-1;while(read(&c,1)){if(c!='\r'&&c!='\n'){unreadCh(c);break;}}setLastOffset(last);return result;}}return at_;}
};
class Snapshot{
    Reader& r_;const std::map<std::uint64_t,XrefSlot>& slots_;unsigned fields_=0;std::set<QPDFObjGen> active_;
    void evidence(Reader& out,QPDFObjectHandle object){
        if(!object.isIndirect()){value(out,"history_object",ValueKind::Text,"direct_object",r_.group);return;}
        value(out,"history_object",ValueKind::Text,object_id(object),r_.group);const auto id=object.getObjGen();auto slot=slots_.find(id.getObj());
        if(slot==slots_.end()){value(out,"history_object_location_status",ValueKind::Text,"xref_slot_unavailable",r_.group);return;}
        number(out,"history_xref_type",slot->second.type,r_.group);
        if(slot->second.type==1){number(out,"history_object_offset",slot->second.offset,r_.group);number(out,"history_object_generation",slot->second.generation,r_.group);}
        else if(slot->second.type==2){number(out,"history_object_stream",slot->second.object_stream,r_.group);number(out,"history_object_index",slot->second.object_index,r_.group);auto parent=slots_.find(slot->second.object_stream);if(parent!=slots_.end()&&parent->second.type==1){number(out,"history_object_stream_offset",parent->second.offset,r_.group);}}
    }
public:
    Snapshot(Reader& r,const std::map<std::uint64_t,XrefSlot>& slots):r_(r),slots_(slots){}
    void field(const std::string& path,const std::string& type,const std::string& data,QPDFObjectHandle object){
        r_.entry();if(fields_>=4096){throw Failure{ParseStatus::Unsupported,"Historical metadata field limit (4096) reached",0};}
        Reader out(r_.context,0,0,r_.group+".field"+std::to_string(fields_++));
        value(out,"history_field_path",ValueKind::Text,path,r_.group);value(out,"history_field_type",ValueKind::Text,type,r_.group);value(out,"history_field_value",ValueKind::DecodedBytes,data,r_.group);evidence(out,object);
    }
    void tree(QPDFObjectHandle object,const std::string& path,QPDFObjectHandle owner,std::uint32_t level=0){
        r_.entry();depth(r_,level);if(object.isIndirect()){owner=object;if(!active_.insert(object.getObjGen()).second){throw Failure{ParseStatus::Malformed,"Historical metadata object cycle",0};}}
        if(object.isString()){field(path,"pdf_string_bytes",object.getStringValue(),owner);}
        else if(object.isName()){field(path,"pdf_name",object.getName(),owner);}
        else if(object.isNumber()||object.isBool()){field(path,object.getTypeName(),object.unparse(),owner);}
        else if(object.isNull()){field(path,"null","null",owner);}
        else if(object.isArray()){for(int i=0;i<object.getArrayNItems();++i){tree(object.getArrayItem(i),path+"["+std::to_string(i)+"]",owner,level+1);}}
        else if(object.isDictionary()){for(const auto& key:object.getKeys()){tree(object.getKey(key),path+"/"+path_component(key.substr(1)),owner,level+1);}}
        else{throw Failure{ParseStatus::Unsupported,"Unsupported historical metadata value",0};}
        if(object.isIndirect()){active_.erase(object.getObjGen());}
    }
    void packet(QPDFObjectHandle object,const std::string& path){auto data=stream_bytes(r_,object,true);field(path,"decoded_stream",std::string(data.begin(),data.end()),object);}
    void file(QPDFObjectHandle spec,const std::string& path){
        if(!spec.isDictionary()){throw Failure{ParseStatus::Malformed,"Historical attachment specification is invalid",0};}
        for(const auto* key:{"/F","/UF","/Desc","/AFRelationship"}){auto value=spec.getKey(key);if(!value.isNull()){tree(value,path+key,spec);}}
        auto ef=spec.getKey("/EF");if(ef.isNull()){field(path+"/data_status","status","external_file_not_opened",spec);return;}
        if(!ef.isDictionary()){throw Failure{ParseStatus::Malformed,"Historical attachment EF is invalid",0};}
        for(const auto& key:ef.getKeys()){auto stream=ef.getKey(key);if(!stream.isStream()){throw Failure{ParseStatus::Malformed,"Historical attachment data is not a stream",0};}packet(stream,path+"/EF"+key);auto dict=stream.getDict();for(const auto* field:{"/Subtype","/Params"}){auto val=dict.getKey(field);if(!val.isNull()){tree(val,path+"/EF"+key+field,stream);}}}
    }
    void names(QPDFObjectHandle node,std::uint32_t level=0){
        r_.entry();depth(r_,level);if(!node.isDictionary()){throw Failure{ParseStatus::Malformed,"Historical attachment name tree is invalid",0};}
        if(node.isIndirect()&&!active_.insert(node.getObjGen()).second){throw Failure{ParseStatus::Malformed,"Historical attachment name tree cycle",0};}
        auto pairs=node.getKey("/Names");if(!pairs.isNull()){if(!pairs.isArray()||pairs.getArrayNItems()%2){throw Failure{ParseStatus::Malformed,"Historical attachment name pairs are invalid",0};}
            std::set<std::string> unique;
            for(int i=0;i<pairs.getArrayNItems();i+=2){r_.entry();auto key=pairs.getArrayItem(i);if(!key.isString()){throw Failure{ParseStatus::Malformed,"Historical attachment name is not string",0};}auto path="attachments/names/"+path_component(key.getStringValue());if(!unique.insert(path).second){throw Failure{ParseStatus::Malformed,"Historical attachment names repeat",0};}file(pairs.getArrayItem(i+1),path);}}
        auto kids=node.getKey("/Kids");if(!kids.isNull()){if(!kids.isArray()){throw Failure{ParseStatus::Malformed,"Historical attachment Kids is invalid",0};}for(int i=0;i<kids.getArrayNItems();++i){names(kids.getArrayItem(i),level+1);}}
        if(node.isIndirect()){active_.erase(node.getObjGen());}
    }
    void associated(QPDFObjectHandle array,const std::string& prefix){if(array.isNull()){return;}if(!array.isArray()){throw Failure{ParseStatus::Malformed,"Historical associated files is not array",0};}for(int i=0;i<array.getArrayNItems();++i){r_.entry();file(array.getArrayItem(i),prefix+"/"+std::to_string(i));}}
};
}
void inspect_revisions(Reader& r,const History& history){
    value(r,"history_scope",ValueKind::Text,"Validated xref/Prev revision prefixes; Info raw values, catalog XMP decoded bytes, EmbeddedFiles and catalog AF. No edit times or author chronology inferred.","pdf.container");
    value(r,"history_chain_complete",ValueKind::Signed,history.complete?"1":"0","pdf.container");
    // Oldest to newest cumulative slots reproduce each historical object view.
    std::map<std::uint64_t,XrefSlot> slots;
    for(std::size_t reverse=history.revisions.size();reverse>0;--reverse){
        r.checkpoint();const auto index=reverse-1;const auto& revision=history.revisions[index];if(revision.linearized_supplement){continue;}for(const auto& [object,slot]:revision.slots){slots[object]=slot;}
        Reader out(r.context,0,r.size,"pdf.history.revision"+std::to_string(index));const auto id=out.group;
        number(out,"history_revision_index",index,id);number(out,"history_xref_offset",revision.offset,id);number(out,"history_eof_end",revision.eof_end,id);number(out,"history_eof_line_end",revision.eof_line_end,id);value(out,"history_xref_kind",ValueKind::Text,revision.stream?"stream":"table",id);
        value(out,"history_prefix_chain_complete",ValueKind::Signed,history.complete?"1":"0",id);
        if(!revision.eof_end){value(out,"history_snapshot_status",ValueKind::Text,"unavailable_unvalidated_revision_boundary",id);continue;}
        // Explicit raw xref evidence distinguishes addition/replacement/freeing, even for non-metadata objects.
        for(const auto& [object,slot]:revision.slots){if(!object){continue;}r.entry();Reader entry(r.context,0,0,id+".xref"+std::to_string(object));number(entry,"history_xref_object",object,id);number(entry,"history_xref_type",slot.type,id);number(entry,"history_object_offset",slot.offset,id);number(entry,"history_object_generation",slot.generation,id);if(slot.type==2){number(entry,"history_object_stream",slot.object_stream,id);number(entry,"history_object_index",slot.object_index,id);auto parent=slots.find(slot.object_stream);if(parent!=slots.end()&&parent->second.type==1){number(entry,"history_object_stream_offset",parent->second.offset,id);}}}
        try{
            QPDF document;document.setSuppressWarnings(true);document.setAttemptRecovery(false);
            document.processInputSource(std::make_shared<Prefix>(r,revision.eof_line_end?revision.eof_line_end:revision.eof_end),r.context.password().empty()?nullptr:r.context.password().data());
            Snapshot snapshot(out,slots);auto trailer=document.getTrailer(),catalog=document.getRoot();auto info=trailer.getKey("/Info");if(!info.isNull()){if(!info.isDictionary()){throw Failure{ParseStatus::Malformed,"Historical Info is not dictionary",0};}snapshot.tree(info,"info",info);}
            auto xmp=catalog.getKey("/Metadata");if(!xmp.isNull()){snapshot.packet(xmp,"xmp/packet");}
            auto names=catalog.getKey("/Names");if(names.isDictionary()){auto files=names.getKey("/EmbeddedFiles");if(!files.isNull()){snapshot.names(files);}}
            snapshot.associated(catalog.getKey("/AF"),"attachments/catalog_AF");
            if(revision.hybrid_conflict){value(out,"history_snapshot_status",ValueKind::Text,"partial_hybrid_xref_conflict",id);}else if(!document.getWarnings().empty()){value(out,"history_snapshot_status",ValueKind::Text,"partial_library_warning",id);}else{value(out,"history_snapshot_status",ValueKind::Text,"complete",id);}
        }catch(const QPDFExc& error){value(out,"history_snapshot_status",ValueKind::Text,error.getErrorCode()==qpdf_e_password?"unavailable_password":"partial_invalid_revision",id);}
        catch(const Failure& error){if(error.status!=ParseStatus::Unsupported&&error.status!=ParseStatus::Malformed){throw;}value(out,"history_snapshot_status",ValueKind::Text,"partial_unsupported_or_malformed_metadata",id);value(out,"history_snapshot_reason",ValueKind::Text,error.message,id);}
    }
}
}
