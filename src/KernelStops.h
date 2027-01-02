#pragma once
#include "Rsp.h"
#include "KdVersion.h"
#include <array>
#include <cstring>

namespace exdi {
// INT 2C has no error code. Capture the CPU frame before the IDT handler
// pushes any registers. This view never changes the real guest context.
struct AssertionFrame {
    uint64_t pc=0,sp=0,flags=0,cs=0,ss=0;
    using Bytes=std::vector<uint8_t>;
    static bool kernel(uint64_t a,bool wide){
        return wide?a>=0xffff800000000000ULL:(a>=0x80000000u && a<=UINT32_MAX);
    }

    template<class Read>
    static uint64_t gate(bool wide,uint64_t idt,uint64_t limit,Read read){
        const uint32_t n=wide?16:8,off=0x2c*n;
        if(!kernel(idt,wide) || limit>0xffff || limit<off+n-1 ||
           idt>UINT64_MAX-limit || !kernel(idt+limit,wide))return 0;
        Bytes b;
        if(!read(idt+off,n,b) || b.size()!=n ||
           kd::read16(b,2)!=(wide?0x10:8) || (b[5]&0x9e)!=0x8e ||
           (wide?((b[4]&0xf8)!=0 || kd::read32(b,12)!=0):b[4]!=0))return 0;
        uint64_t handler=kd::read16(b,0)|(uint64_t(kd::read16(b,6))<<16);
        if(wide)handler|=uint64_t(kd::read32(b,8))<<32;
        return kernel(handler,wide) && handler!=(wide?UINT64_MAX:UINT32_MAX)?handler:0;
    }

    template<class Read>
    static AssertionFrame recover(bool wide,const rsp::Registers& regs,Read read){
        const auto it=regs.find(wide?"rsp":"esp");
        if(it==regs.end())return {};
        const auto stack=it->second;
        const uint32_t n=wide?40:12;
        if(!kernel(stack,wide) || stack>UINT64_MAX-n || !kernel(stack+n,wide))return {};
        Bytes b;
        if(!read(stack,n,b) || b.size()!=n)return {};
        const uint64_t next=wide?kd::read64(b,0):kd::read32(b,0);
        AssertionFrame f;
        f.cs=kd::read16(b,wide?8:4);
        f.flags=wide?kd::read64(b,16):kd::read32(b,8);
        // x86 same-CPL entry pushes only EIP, CS and EFLAGS. Long mode
        // saves the old RSP and SS even without a privilege change.
        f.sp=wide?kd::read64(b,24):stack+n;
        f.ss=wide?kd::read16(b,32):(regs.count("ss")?regs.at("ss"):0);
        if(f.cs!=(wide?0x10:8) || (wide?(f.ss&3)!=0:f.ss!=0x10) ||
           !kernel(f.sp,wide) || !kernel(next,wide) || !kernel(next-2,wide) ||
           !rsp::validX86Flags(f.flags) || (f.flags&0x20000u))return {};
        if(!read(next-2,2,b) || b.size()!=2 || b[0]!=0xcd || b[1]!=0x2c)return {};
        f.pc=next-2;
        return f;
    }

    static bool unchanged(const rsp::Registers& view,const char* const* keys,
                          const uint64_t* values,size_t count){
        for(size_t i=0;i<count;++i){
            auto it=view.find(keys[i]);
            if(it==view.end() || it->second!=values[i])return false;
        }
        return true;
    }

    void apply(bool wide,rsp::Registers& regs) const {
        if(!pc)return;
        regs[wide?"rip":"eip"]=pc;
        regs[wide?"rsp":"esp"]=sp;
        regs["cs"]=cs;regs["ss"]=ss;
        regs["eflags"]=regs["rflags"]=flags;
    }
};

// Resolve only named, executable exports from the kernel selected by VDKG.
// Breakpoints use the transport's Z1 support. Never patch guest instructions.
struct KernelStops {
    using Bytes=std::vector<uint8_t>;
    static constexpr const char* names[]={"RtlAssert","DbgBreakPoint","DbgBreakPointWithStatus","INT 2C"};
    struct Site { uint64_t pc=0; bool armed=false; };
    std::array<Site,4> sites{};
    static constexpr int assertion=3;
    uint64_t image=0;

    template<class Read>
    bool discover(uint64_t base,bool wide,Read read){
        if(active())return false;
        const uint64_t top=wide?UINT64_MAX:UINT32_MAX;
        if(base<(wide?0xffff800000000000ULL:0x80000000ULL) ||
           (base&4095) || base>top-4095)return false;
        Bytes h;
        if(!read(base,64,h) || h.size()!=64 || kd::read16(h,0)!=0x5a4d)return false;
        const auto pe=kd::read32(h,60);
        if(pe<64 || pe>0xe00 || !read(base+pe,144,h) || h.size()!=144 ||
           kd::read32(h,0)!=0x4550 || kd::read16(h,4)!=(wide?0x8664:0x14c) ||
           kd::read16(h,24)!=(wide?0x20b:0x10b))return false;
        const uint32_t count=kd::read16(h,6),opt=kd::read16(h,20),dir=wide?136:120;
        const auto size=kd::read32(h,80),exports=kd::read32(h,dir),span=kd::read32(h,dir+4);
        auto fits=[size](uint32_t off,uint32_t n){return off && off<size && n<=size-off;};
        if(!count || count>96 || opt<dir+8-24 || !kd::read32(h,dir-4) ||
           size>0x10000000 || size>top-base || !fits(exports,span) || span<40 ||
           !fits(pe+24+opt,count*40))return false;
        Bytes sections;
        if(!read(base+pe+24+opt,count*40,sections) || sections.size()!=count*40 ||
           !read(base+exports,40,h) || h.size()!=40)return false;
        const auto nf=kd::read32(h,20),nn=kd::read32(h,24),functions=kd::read32(h,28),
                   strings=kd::read32(h,32),ordinals=kd::read32(h,36);
        if(!nf || nf>65536 || !nn || nn>65536 || !fits(functions,4*nf) ||
           !fits(strings,4*nn) || !fits(ordinals,2*nn))return false;
        // Sorted export names permit a bounded lookup even on a large image.
        std::array<Site,4> found{};
        bool any=false;
        for(size_t i=0;i<3;++i){
            uint32_t lo=0,hi=nn;
            while(lo<hi){
                const auto mid=lo+(hi-lo)/2;
                if(!read(base+strings+4*mid,4,h) || h.size()!=4)return false;
                const auto name=kd::read32(h,0);
                const auto n=static_cast<uint32_t>(std::strlen(names[i])+1);
                if(!fits(name,n) || !read(base+name,n,h) || h.size()!=n)return false;
                const int cmp=std::strncmp(reinterpret_cast<const char*>(h.data()),names[i],n);
                if(cmp<0){lo=mid+1;continue;}
                if(cmp>0){hi=mid;continue;}
                if(!read(base+ordinals+2*mid,2,h) || h.size()!=2)return false;
                const auto idx=kd::read16(h,0);
                if(idx>=nf || !read(base+functions+4*idx,4,h) || h.size()!=4)return false;
                const auto rva=kd::read32(h,0);
                if(!fits(rva,1) || (rva>=exports && rva<exports+span))break;
                for(size_t j=0;j<sections.size();j+=40){
                    const auto start=kd::read32(sections,j+12),len=kd::read32(sections,j+8);
                    if(!fits(start,len) || rva<start || rva-start>=len ||
                       !(kd::read32(sections,j+36)&0x20000000u))continue;
                    found[i].pc=base+rva;
                    any=true;
                    break;
                }
                break;
            }
        }
        if(!any)return false;
        sites=found;
        image=base;
        return true;
    }
    template<class Client>
    bool change(Client& client,bool enable,uint64_t skip=0){
        bool ok=true;
        // Give the assertion vector priority when the stub has limited slots.
        for(size_t i=0;i<sites.size();++i){
            auto& s=sites[(i+assertion)%sites.size()];
            if(!s.pc || s.armed==enable || (enable && (s.pc==skip || hit(s.pc)>=0)))continue;
            if(!client.lastStopNotification().empty())return false;
            std::string reply;
            if(!client.request(std::string(enable?"Z1,":"z1,")+rsp::hex(s.pc)+",1",reply))return false;
            if(reply=="OK")s.armed=enable;
            else ok=false;
        }
        return ok;
    }
    int hit(uint64_t pc) const {
        for(size_t i=0;i<sites.size();++i)
            if(sites[i].armed && sites[i].pc==pc)return static_cast<int>(i);
        return -1;
    }
    bool active() const {for(auto& s:sites)if(s.armed)return true;return false;}

    template<class Read>
    static std::string describe(int index,bool wide,const rsp::Registers& regs,Read read){
        if(index<0 || index>=3)return {};
        std::string text=std::string("[ExdiVBox] nt!")+names[index];
        const auto get=[&](const char* key){auto it=regs.find(key);return it==regs.end()?uint64_t(0):it->second;};
        const auto sp=get(wide?"rsp":"esp");
        const auto kernel=[wide](uint64_t p){
            return wide?p>=0xffff800000000000ULL:(p>=0x80000000u && p<=UINT32_MAX);
        };
        Bytes b;
        const uint32_t n=wide?8u:(index==0?16u:4u);
        uint64_t expression=get("rcx"),file=get("rdx"),line=get("r8");
        bool args=wide && regs.count("r8");
        if(kernel(sp) && sp<=UINT64_MAX-n && kernel(sp+n-1) && read(sp,n,b) && b.size()==n){
            const uint64_t caller=wide?kd::read64(b,0):kd::read32(b,0);
            if(kernel(caller))text+=" caller=0x"+rsp::hex(caller);
            if(!wide && index==0){
                expression=kd::read32(b,4);file=kd::read32(b,8);line=kd::read32(b,12);
                args=true;
            }
        }
        if(index!=0)return text;
        auto stringAt=[&](uint64_t p){
            std::string value;
            while(kernel(p) && value.size()<384){
                const auto take=(std::min)(64u,4096u-static_cast<uint32_t>(p&4095));
                if(!read(p,take,b) || b.size()!=take)break;
                for(auto ch:b){
                    if(!ch)return value;
                    value+=ch<32 || ch==127?' ':static_cast<char>(ch);
                }
                if(p>UINT64_MAX-take)break;
                p+=take;
            }
            return value.empty()?std::string("<unavailable>"):value+"...";
        };
        text+="\n*** Assertion failed: "+stringAt(expression)+"\nFile: "+stringAt(file);
        if(args)text+="  Line: "+std::to_string(static_cast<uint32_t>(line));
        return text;
    }
};
}
