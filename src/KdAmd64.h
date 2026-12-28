#pragma once
#include "Rsp.h"
#include "KdVersion.h"
#include <algorithm>

// Classic KD wire records (windbgkd.h). Serialize explicitly so the compiler's
// host packing and the Windows SDK's CONTEXT definition cannot change the wire.
namespace kd64 {
using Bytes=std::vector<uint8_t>;
constexpr uint32_t initial=0x80800000, sync=0x800;
constexpr size_t limit=4000, header=56; // DBGKD_MANIPULATE_STATE64
enum Packet : uint16_t { manipulate=2, ack=4, resend=5, reset=6, change=7 };

inline void put(Bytes& b,size_t offset,uint64_t value,size_t width=4){
    for(size_t i=0;i<width;++i)b.at(offset+i)=uint8_t(value>>(8*i));
}
inline uint32_t sum(const Bytes& b){
    uint32_t result=0;
    for(auto byte:b)result+=byte;
    return result;
}
inline Bytes packet(Packet type,uint32_t id,const Bytes& payload={}){
    Bytes b(16);
    put(b,0,payload.empty()?0x69696969:0x30303030);
    put(b,4,type,2);
    put(b,6,payload.size(),2);
    put(b,8,id);
    put(b,12,sum(payload));
    if(!payload.empty()){
        b.insert(b.end(),payload.begin(),payload.end());
        b.push_back(0xaa);
    }
    return b;
}

inline bool kernel(uint64_t a){return a>=0xffff800000000000ULL && a!=UINT64_MAX;}
inline bool canonical(uint64_t a){return a<0x800000000000ULL || kernel(a);}

inline bool validVersion(const Bytes& block){
    return block.size()==40 && kd::read16(block,8)==0x8664 &&
           (kd::read16(block,6)&6)==6 && kernel(kd::read64(block,16)) &&
           !(kd::read64(block,16)&4095) && kernel(kd::read64(block,24)) &&
           kernel(kd::read64(block,32));
}

// Some kernels leave KPCR.KdVersionBlock null. Use the divide-error gate
// to locate the containing PE32+ image, then examine its .data section.
// Bound the search even if the guest provides corrupt image metadata.
template<class Read>
uint64_t locateVersion(uint64_t idt,Read read){
    Bytes gate,image,page;
    if(!kernel(idt) || !read(idt,16,gate) || gate.size()!=16 || !(gate[5]&0x80))return 0;
    const uint64_t handler=kd::read16(gate,0) | (uint64_t(kd::read16(gate,6))<<16) |
                           (uint64_t(kd::read32(gate,8))<<32);
    if(!kernel(handler))return 0;
    for(uint64_t delta=0;delta<0x1000000;delta+=0x1000){
        const uint64_t base=(handler&~uint64_t(4095))-delta;
        if(!kernel(base))break;
        if(!read(base,2,image) || image.size()!=2 || kd::read16(image,0)!=0x5a4d)continue;
        if(!read(base,4096,image) || image.size()!=4096)continue;
        const size_t nt=kd::read32(image,60);
        if(nt>4000 || kd::read32(image,nt)!=0x4550 || kd::read16(image,nt+4)!=0x8664 ||
           kd::read16(image,nt+24)!=0x20b)continue;
        const auto size=kd::read32(image,nt+80);
        if(handler-base>=size || size>0x8000000 || base>UINT64_MAX-size)continue;
        size_t section=nt+24+kd::read16(image,nt+20);
        for(unsigned i=0;i<kd::read16(image,nt+6) && section+40<=4096;++i,section+=40){
            if(kd::read32(image,section)!=0x7461642e || kd::read16(image,section+4)!=0x61)continue;
            const auto length=kd::read32(image,section+8),rva=kd::read32(image,section+12);
            if(rva>=size || length>size-rva || length>0x400000)continue;
            for(uint32_t pos=0;pos<length;pos+=4096){
                const auto addr=base+rva+pos;
                const auto n=(std::min)(length-pos,4096u+32);
                if(!read(addr,n,page) || page.size()!=n)continue;
                for(size_t j=0;j+40<=n;j+=8){
                    if(kd::read64(page,j+16)==base &&
                       validVersion(Bytes(page.begin()+j,page.begin()+j+40)))return addr+j;
                }
            }
        }
        break;
    }
    return 0;
}

struct Snapshot {
    uint64_t pcr=0,prcb=0,thread=0,pc=0,versionAddress=0;
    Bytes version,context;
    template<class Read>
    bool discover(uint64_t base,Read read){
        // CPU 0 KPCR.Self, CurrentPrcb, KdVersionBlock and KPRCB.CurrentThread.
        Bytes data,block,current;
        if(!kernel(base) || (base&0xfff) || !read(base,0x110,data) ||
           data.size()!=0x110 || kd::read64(data,0x18)!=base)return false;
        const auto cpu=kd::read64(data,0x20);
        if(!kernel(cpu) || cpu>UINT64_MAX-16 || !read(cpu+8,8,current) ||
           current.size()!=8 || !kernel(kd::read64(current,0)))return false;
        auto ptr=kd::read64(data,0x108);
        if(!ptr && pcr==base)ptr=versionAddress;
        if(!ptr)ptr=locateVersion(kd::read64(data,0x38),read);
        if(!kernel(ptr) || !read(ptr,40,block) || !validVersion(block))return false;
        versionAddress=ptr;
        pcr=base;
        prcb=cpu;
        thread=kd::read64(current,0);
        version.swap(block);
        return true;
    }

    bool capture(const rsp::Registers& regs){
        const char* integer[]={"rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi",
                               "r8","r9","r10","r11","r12","r13","r14","r15","rip"};
        const char* segments[]={"cs","ds","es","fs","gs","ss"};
        Bytes c(0x4d0);
        put(c,0x30,0x100007); // AMD64 control, integer and segments
        for(size_t i=0;i<17;++i){
            auto it=regs.find(integer[i]);
            if(it==regs.end())return false;
            put(c,0x78+i*8,it->second,8);
        }
        for(size_t i=0;i<6;++i){
            auto it=regs.find(segments[i]);
            if(it==regs.end())return false;
            put(c,0x38+i*2,it->second,2);
        }
        auto flags=regs.find("eflags");
        if(flags==regs.end())flags=regs.find("rflags");
        if(flags==regs.end() || !(flags->second&2) || !canonical(regs.at("rip")) ||
           !canonical(regs.at("rsp")))return false;
        put(c,0x44,flags->second);
        pc=regs.at("rip");
        context.swap(c);
        return true;
    }

    Bytes event(bool stepped,const Bytes& code) const {
        Bytes b(240); // DBGKD_ANY_WAIT_STATE_CHANGE
        put(b,0,0x3030);
        put(b,4,6,2);
        put(b,8,1);
        put(b,16,thread,8);
        put(b,24,pc,8);
        put(b,32,stepped?0x80000004:0x80000003);
        put(b,48,pc,8);
        put(b,184,1);
        constexpr size_t report=192;
        put(b,report+16,kd::read32(context,0x44));
        const size_t count=(std::min)(size_t(16),code.size());
        put(b,report+20,count,2);
        put(b,report+22,1,2);
        std::copy_n(code.begin(),count,b.begin()+report+24);
        std::copy_n(context.begin()+0x38,8,b.begin()+report+40);
        return b;
    }
};

enum class Action { Reply, Run, Step, Invalid };
template<class Read>
Action handle(const Snapshot& s,const Bytes& query,Bytes& result,Read read){
    if(query.size()<header || query.size()>limit)return Action::Invalid;
    result.assign(query.begin(),query.begin()+header);
    put(result,8,0xc00000bb); // STATUS_NOT_SUPPORTED
    if(kd::read16(query,6)!=0)return Action::Reply;
    const auto address=kd::read64(query,16);
    const auto length=kd::read32(query,24);
    Bytes data;
    switch(kd::read32(query,0)){
    case 0x3146: // GetVersion
        std::copy(s.version.begin(),s.version.end(),result.begin()+16);
        break;
    case 0x3132: // GetContext
        data=s.context;
        break;
    case 0x315f: { // GetContextEx
        const auto offset=kd::read32(query,16),count=kd::read32(query,20);
        if(offset>s.context.size() || count>s.context.size()-offset)return Action::Reply;
        data.assign(s.context.begin()+offset,s.context.begin()+offset+count);
        put(result,24,count);
        break;
    }
    case 0x3130: // ReadVirtualMemory
        put(result,28,0);
        if(!length || length>limit-header || address>UINT64_MAX-(length-1) ||
           !canonical(address) || !canonical(address+length-1) ||
           !read(address,length,data) || data.size()!=length){
            put(result,8,0xc0000005);
            return Action::Reply;
        }
        put(result,28,length);
        break;
    case 0x3137: // ReadControlSpace
        put(result,28,0);
        if(!length || (address!=0 && address!=1 && address!=3))return Action::Reply;
        data.resize((std::min)(length,8u));
        put(data,0,address==0?s.pcr:address==1?s.prcb:s.thread,data.size());
        put(result,28,data.size());
        break;
    case 0x3136:return Action::Run;
    case 0x313c:return kd::read32(query,20)?Action::Step:Action::Run;
    default:return Action::Reply;
    }
    put(result,8,0);
    result.insert(result.end(),data.begin(),data.end());
    return Action::Reply;
}
}

namespace kd64 {
// Only one outstanding KD request. A duplicate must never repeat a step.
struct Link {
    uint32_t incoming=initial,outgoing=initial|sync;
    Bytes last;
    template<class Send>
    bool send(Packet type,const Bytes& data,Send write){
        last=packet(type,outgoing,data);
        outgoing=(outgoing&~sync)^1;
        return write(last);
    }
    template<class Receive,class Send>
    bool next(Bytes& query,Receive receive,Send write){
        for(;;){
            Bytes h(16);
            unsigned run=0;
            uint8_t previous=0;
            while(run<4){
                uint8_t ch=0;
                if(!receive(&ch,1))return false;
                if(ch!=previous)run=0;
                if(ch==0x30 || ch==0x69)++run;
                previous=ch;
            }
            if(!receive(h.data()+4,12))return false;
            const auto type=kd::read16(h,4),count=kd::read16(h,6);
            const auto id=kd::read32(h,8);
            if(previous==0x69){
                if(count)return false;
                if(type==reset){
                    incoming=outgoing=initial;
                    last.clear();
                    if(!write(packet(reset,0)))return false;
                    query.clear(); // re-announce the stop
                    return true;
                }
                if(type==resend && !last.empty() && !write(last))return false;
                continue;
            }
            if(count>limit)return false;
            query.resize(count);
            uint8_t trailer=0;
            if((count && !receive(query.data(),count)) || !receive(&trailer,1))return false;
            if(trailer!=0xaa || sum(query)!=kd::read32(h,12) ||
               type!=manipulate || count<header || (id&~1u)!=initial){
                if(!write(packet(resend,0)))return false;
                continue;
            }
            if(!write(packet(ack,id)))return false;
            if(id!=incoming)continue;
            incoming^=1;
            return true;
        }
    }
};
}
