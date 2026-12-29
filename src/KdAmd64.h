#pragma once
#include "KdVersion.h"
#include <algorithm>

namespace kd64 {
using Bytes=std::vector<uint8_t>;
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
    // Try large-page boundaries first. Keep the full 4 KiB search for
    // older kernels and avoid probing the same address twice.
    for(unsigned pass=0;pass<2;++pass){
      for(uint64_t delta=0;delta<0x1000000;delta+=0x1000){
        const uint64_t base=(handler&~uint64_t(4095))-delta;
        if(!kernel(base))break;
        if(((base&0x1fffff)==0)!=(pass==0))continue;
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
            // Carry the tail locally for a version record crossing a page.
            // A hole in the section must not hide the preceding readable page.
            Bytes tail;
            for(uint32_t pos=0;pos<length;pos+=4096){
                const auto addr=base+rva+pos;
                const auto n=(std::min)(length-pos,4096u);
                if(!read(addr,n,page) || page.size()!=n){
                    tail.clear();
                    continue;
                }
                const auto first=addr-tail.size();
                page.insert(page.begin(),tail.begin(),tail.end());
                for(size_t j=0;j+40<=page.size();j+=8){
                    if(kd::read64(page,j+16)==base &&
                       validVersion(Bytes(page.begin()+j,page.begin()+j+40)))return first+j;
                }
                if(page.size()>=32)tail.assign(page.end()-32,page.end());
            }
        }
        // Only an image containing the handler and a valid record can win.
      }
    }
    return 0;
}

struct Snapshot {
    uint64_t pcr=0,versionAddress=0;
    Bytes version;
    template<class Read>
    bool discover(uint64_t base,Read read){
        // CPU 0 KPCR.Self, CurrentPrcb and KdVersionBlock.
        Bytes data,block;
        if(!kernel(base) || (base&0xfff) || !read(base,0x110,data) ||
           data.size()!=0x110 || kd::read64(data,0x18)!=base)return false;
        if(!kernel(kd::read64(data,0x20)))return false;
        auto ptr=kd::read64(data,0x108);
        if(!ptr && pcr==base)ptr=versionAddress;
        if(!ptr)ptr=locateVersion(kd::read64(data,0x38),read);
        if(!kernel(ptr) || !read(ptr,40,block) || !validVersion(block))return false;
        versionAddress=ptr;
        pcr=base;
        version.swap(block);
        return true;
    }
};
}
