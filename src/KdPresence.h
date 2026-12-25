#pragma once
#include "KdVersion.h"
#include <algorithm>
#include <array>

namespace exdi {
namespace presence {
enum Symbol : unsigned {
    Enabled, Absent, Refresh, Print, PrintEx, VPrintEx, VPrintPrefix, Count
};
inline constexpr const char* names[Count]={
    "KdDebuggerEnabled","KdDebuggerNotPresent","KdRefreshDebuggerNotPresent",
    "DbgPrint","DbgPrintEx","vDbgPrintEx","vDbgPrintExWithPrefix"
};
using Addresses=std::array<uint32_t,Count>;
struct Result {
    Addresses slots{};
    const char* issue=nullptr;
    bool matched() const {
        for(auto slot:slots)if(slot)return true;
        return false;
    }
};

// Compare live PE32 import address table entries with resolved nt symbols.
// Bound every guest-directed read to the module that DbgEng enumerated.
template<class Read>
Result inspect(uint32_t base,uint32_t size,const Addresses& targets,Read read){
    Result result;
    auto fail=[&](const char* why){result.issue=why;return result;};
    if(base<0x80000000u || (base&3u) || size<64 || uint64_t(base)+size>0x100000000ULL)
        return fail("invalid module range");
    std::vector<uint8_t> data;
    auto fetch=[&](uint32_t rva,uint32_t n){
        if(rva>=size || n>size-rva)return false;
        data.resize(n);
        return read(base+rva,data.data(),n);
    };
    if(!fetch(0,64))return fail("DOS header unreadable");
    if(kd::read16(data,0)!=0x5a4d)return fail("missing MZ signature");
    const auto nt=kd::read32(data,60);
    // Signature, file header and PE32 optional header through directory 12.
    constexpr uint32_t iat=24+96+12*8;
    if(nt<64 || !fetch(nt,iat+8))return fail("PE header unavailable");
    if(kd::read32(data,0)!=0x4550 || kd::read16(data,4)!=0x14c ||
       kd::read16(data,24)!=0x10b)return fail("not an x86 PE image");
    if(kd::read16(data,20)<iat+8-24 || kd::read32(data,24+92)<=12)
        return fail("no IAT directory");
    auto rva=kd::read32(data,iat);
    auto remaining=kd::read32(data,iat+4);
    if(!rva || !remaining)return fail("empty IAT directory");
    if((rva&3) || (remaining&3) || rva>=size || remaining>size-rva || remaining>256*1024)
        return fail("invalid or oversized IAT");
    while(remaining){
        const auto n=(std::min)(remaining,4096u-((base+rva)&4095u));
        if(!fetch(rva,n))result.issue="partially unreadable IAT";
        else for(uint32_t i=0;i<n;i+=4){
            const auto dest=kd::read32(data,i);
            if(!dest)continue;
            for(unsigned j=0;j<Count;++j)
                if(dest==targets[j] && !result.slots[j])result.slots[j]=base+rva+i;
        }
        rva+=n;
        remaining-=n;
    }
    return result;
}
}
}
