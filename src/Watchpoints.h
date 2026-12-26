#pragma once
#include "Rsp.h"

namespace exdi {
struct WatchSpec {
    uint32_t address=0;
    unsigned bytes=0;
    bool access=false;
    bool valid() const {
        return (bytes==1 || bytes==2 || bytes==4) && !(address&(bytes-1));
    }
    bool same(const WatchSpec& other) const {
        return address==other.address && bytes==other.bytes && access==other.access;
    }
    std::string packet(bool insert) const {
        return std::string(insert?"Z":"z")+(access?"4,":"2,")+rsp::hex(address)+","+rsp::hex(bytes);
    }
};

class Watchpoints {
    std::array<WatchSpec,4> active{};
public:
    unsigned available() const {
        unsigned count=0;
        for(const auto& w:active)if(!w.bytes)++count;
        return count;
    }
    bool armed() const {return available()!=active.size();}
    enum class Result { Ok, Invalid, Duplicate, Full, Rejected, Transport };
    Result change(rsp::Client& client,WatchSpec spec,bool insert) {
        if(!spec.valid())return Result::Invalid;
        WatchSpec* slot=nullptr;
        for(auto& w:active){
            if(w.same(spec)){
                if(insert)return Result::Duplicate;
                slot=&w;
                break;
            }
            if(insert && !w.bytes && !slot)slot=&w;
        }
        if(!slot)return insert?Result::Full:Result::Invalid;
        std::string reply;
        if(!client.request(spec.packet(insert),reply))return Result::Transport;
        if(reply!="OK")return Result::Rejected;
        *slot=insert?spec:WatchSpec{};
        return Result::Ok;
    }
    void clear(rsp::Client& client) {
        for(auto& w:active)if(w.bytes && client.ok())change(client,w,false);
    }
    bool hit(const std::string& stop,bool interrupted) const {
        if(!armed() || (stop.compare(0,3,"T05") && stop!="S05"))return false;
        // Some stubs identify the watched address. VirtualBox also sends
        // plain T05thread:... traps with no breakpoint ID.
        for(size_t i=3;i<stop.size();){
            const auto end=stop.find(';',i);
            const auto field=stop.substr(i,end-i);
            if(field.compare(0,8,"swbreak:")==0 || field.compare(0,8,"hwbreak:")==0)return false;
            if(field.compare(0,6,"watch:")==0 || field.compare(0,7,"awatch:")==0 ||
               field.compare(0,7,"rwatch:")==0){
                const auto start=field.find(':')+1;
                if(start==field.size())return false;
                uint64_t address=0;
                for(size_t j=start;j<field.size();++j){
                    int digit=rsp::nibble(field[j]);
                    if(digit<0 || address>0xfffffff)return false;
                    address=address*16+digit;
                }
                for(const auto& w:active)
                    if(w.bytes && address>=w.address && address-w.address<w.bytes)return true;
                return false;
            }
            if(end==std::string::npos)break;
            i=end+1;
        }
        return !interrupted;
    }
};

// DbgEng can program a hardware breakpoint by writing a complete x86 debug
// context instead of calling AddDataBreakpoint. Keep these host breakpoints
// separate from the guest OS's own debug registers.
struct DebugContext {
    std::array<uint32_t,4> address{};
    uint32_t dr6=0xffff0ff0u,dr7=0x400;
    bool decode(std::array<WatchSpec,4>& slots) const {
        slots={};
        for(unsigned i=0;i<4;++i){
            if(!((dr7>>(2*i))&3))continue;
            const auto field=(dr7>>(16+4*i))&15;
            const unsigned rw=field&3,len=field>>2;
            // x86 data writes or read/write. LEN=10 is 8 bytes on x64 only.
            if((rw!=1 && rw!=3) || len==2)return false;
            slots[i]={address[i],len+1,rw==3};
            if(!slots[i].valid())return false;
        }
        return true;
    }
};

class DebugWatches {
    using Slots=std::array<WatchSpec,4>;
    Slots direct{},context{},installed{};
    Watchpoints wire;
    DebugContext regs;
    static bool contains(const Slots& list,WatchSpec item){
        for(auto& slot:list)if(slot.same(item))return true;
        return false;
    }
    static bool add(Slots& list,WatchSpec item){
        if(!item.bytes || contains(list,item))return true;
        for(auto& slot:list)if(!slot.bytes){slot=item;return true;}
        return false;
    }
public:
    using Result=Watchpoints::Result;
private:
    Result sync(rsp::Client& client,const Slots& target){
        for(auto& w:installed)if(w.bytes && !contains(target,w)){
            auto result=wire.change(client,w,false);
            if(result!=Result::Ok)return result;
            w={};
        }
        for(auto& w:target)if(w.bytes && !contains(installed,w)){
            auto result=wire.change(client,w,true);
            if(result!=Result::Ok)return result;
            add(installed,w);
        }
        return Result::Ok;
    }
    Result apply(rsp::Client& client,const Slots& list,const Slots& dr){
        Slots target=list;
        for(auto& w:dr)if(!add(target,w))return Result::Full;
        const auto before=installed;
        auto result=sync(client,target);
        if(result!=Result::Ok && client.ok() && sync(client,before)!=Result::Ok)
            return Result::Transport;
        return result;
    }
public:
    const DebugContext& get() const {return regs;}
    bool armed() const {return wire.armed();}
    unsigned available() const {return wire.available();}
    Result change(rsp::Client& client,WatchSpec item,bool enable){
        if(!item.valid())return Result::Invalid;
        auto next=direct;
        if(enable){
            if(contains(next,item))return Result::Duplicate;
            if(!add(next,item))return Result::Full;
        }else{
            if(!contains(next,item))return Result::Invalid;
            for(auto& w:next)if(w.same(item))w={};
        }
        auto result=apply(client,next,context);
        if(result==Result::Ok)direct=next;
        return result;
    }
    Result set(rsp::Client& client,const DebugContext& next){
        Slots slots;
        if(!next.decode(slots))return Result::Invalid;
        auto result=apply(client,direct,slots);
        if(result==Result::Ok){regs=next;context=slots;}
        return result;
    }
    bool hit(const std::string& stop,bool interrupted){
        // A Ctrl+Break or ordinary step must not inherit a previous hit.
        regs.dr6&=~0xfu;
        if(!wire.hit(stop,interrupted))return false;
        // Don't guess a DR6 slot when a generic VirtualBox trap is ambiguous.
        const auto pos=stop.find("watch:");
        if(pos==std::string::npos && available()!=3)return true;
        const auto addr=pos==std::string::npos?0:std::strtoull(stop.c_str()+pos+6,nullptr,16);
        for(unsigned i=0;i<context.size();++i){
            const auto& w=context[i];
            if(w.bytes && (pos==std::string::npos || (addr>=w.address && addr-w.address<w.bytes)))
                regs.dr6|=1u<<i;
        }
        return true;
    }
    void clear(rsp::Client& client){
        if(sync(client,Slots{})==Result::Ok){context={};direct={};regs={};}
    }
};
}
