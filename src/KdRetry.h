#pragma once
#include "KdVersion.h"
#include <array>
#include <cstring>

namespace exdi {
// A PDB path supplied by the guest is never used on the host. Only the
// RSDS identifier (GUID and age) is needed to match a local ntoskrnl.pdb.
struct RetryImage {
    uint32_t base=0,size=0;
    std::array<uint8_t,20> id{};
    bool contains(uint32_t rva,uint32_t n) const {
        return rva<size && n<=size-rva;
    }
    template<class Read>
    bool load(Read read,uint32_t kernel){
        base=kernel;
        uint16_t magic=0;
        uint32_t offset=0;
        if(base<0x80000000u || base>0xfffe0000u || (base&4095u) ||
           !read(base,&magic,2) || magic!=0x5a4d ||
           !read(base+60,&offset,4) || offset<64 || offset>65536)return false;
        // IMAGE_NT_HEADERS32 through the debug data directory.
        std::vector<uint8_t> nt(176);
        if(!read(base+offset,nt.data(),176) || kd::read32(nt,0)!=0x4550 ||
           kd::read16(nt,4)!=0x14c || kd::read16(nt,20)<152 ||
           kd::read16(nt,24)!=0x10b || kd::read32(nt,116)<7)return false;
        size=kd::read32(nt,80);
        if(size<0x10000 || size>0x4000000 || uint64_t(base)+size>0x100000000ULL)return false;
        const auto dir=kd::read32(nt,168), count=kd::read32(nt,172);
        if(!dir || !count || count>28*32 || count%28 || !contains(dir,count))return false;
        std::vector<uint8_t> entries(count);
        if(!read(base+dir,entries.data(),count))return false;
        for(uint32_t i=0;i<count;i+=28){
            if(kd::read32(entries,i+12)!=2 || kd::read32(entries,i+16)<24)continue;
            const auto rva=kd::read32(entries,i+20);
            std::vector<uint8_t> cv(24);
            if(!contains(rva,24) || !read(base+rva,cv.data(),24) ||
               kd::read32(cv,0)!=0x53445352 || !kd::read32(cv,20))continue;
            std::memcpy(id.data(),cv.data()+4,id.size());
            for(unsigned j=0;j<16;++j)if(id[j])return true;
        }
        return false;
    }
};

enum class RetryResult { Pending, MissingImage, MissingSymbols, Unexpected, Failed, Applied, Already };
struct RetryWatch {
    bool done=false;
    uint32_t version=0;
    // The version block can precede KD initialization. Avoid reopening
    // the PDB every 50 ms while the retry count is still zero.
    RetryImage cached{};
    uint32_t cachedContext=0;
    // Only a definite E81 for this one byte permits another transaction.
    // Re-run all guest checks outside the transport lock before using DBGC.
    template<class Read,class Resolve,class Send>
    RetryResult apply(uint32_t pcr,Read read,Resolve resolve,Send send){
        bool rejected=false;
        auto first=check(pcr,read,resolve,[&](uint32_t addr){
            return send(addr,false,rejected);
        });
        if(first!=RetryResult::Failed || !rejected)return first;
        const auto original=cached;
        const auto address=cachedContext;
        done=false;
        return check(pcr,read,resolve,[&](uint32_t addr){
            return addr==address && original.base==cached.base && original.id==cached.id &&
                   original.size==cached.size && send(addr,true,rejected);
        });
    }
    // Re-arm only after the boot PCR goes away or its version pointer changes.
    template<class Read,class Resolve,class Write>
    RetryResult check(uint32_t pcr,Read read,Resolve resolve,Write write){
        uint32_t ptr=0;
        if(pcr<0x80000000u || pcr>0xffffffc8u || !read(pcr+0x34,&ptr,4) ||
           ptr<0x80000000u || (ptr&3u)){
            done=false;
            cachedContext=0;
            return RetryResult::Pending;
        }
        if(done && ptr==version)return RetryResult::Pending;
        done=false;
        kd::VersionBlock block;
        std::vector<uint8_t> data;
        auto copy=[&](uint64_t addr,size_t n,std::vector<uint8_t>& bytes){
            bytes.resize(n);
            return read(static_cast<uint32_t>(addr),bytes.data(),static_cast<uint32_t>(n));
        };
        if(!kd::discoverX86VersionBlock(copy,block,data,pcr) || block.address!=ptr)
            return RetryResult::Pending;
        RetryImage image;
        if(!image.load(read,block.kernelBase)){cachedContext=0;version=ptr;done=true;return RetryResult::MissingImage;}
        if(!cachedContext || version!=ptr || image.base!=cached.base ||
           image.size!=cached.size || image.id!=cached.id){
            cachedContext=resolve(image,block.address);
            cached=image;
        }
        version=ptr;
        const auto context=cachedContext;
        if(!context || (context&3u) || !image.contains(context-image.base,8)){
            done=true;
            return RetryResult::MissingSymbols;
        }
        // KD_CONTEXT starts with ULONG KdpDefaultRetries, then BOOLEAN
        // KdpControlCPending. Never touch the flag or overwrite a custom count.
        uint32_t count=0;
        if(!read(context,&count,4) || !count)return RetryResult::Pending;
        done=true;
        if(count==1)return RetryResult::Already;
        if(count!=20)return RetryResult::Unexpected;
        // The VM can restart during symbol lookup. Recheck the session,
        // RSDS and actual word immediately before the single-byte change.
        RetryImage current;
        if(!kd::discoverX86VersionBlock(copy,block,data,pcr) || block.address!=version ||
           block.kernelBase!=image.base || !current.load(read,block.kernelBase) ||
           current.id!=image.id || current.size!=image.size ||
           !read(context,&count,4) || count!=20)return RetryResult::Unexpected;
        if(!write(context) || !read(context,&count,4) || count!=1)return RetryResult::Failed;
        return RetryResult::Applied;
    }
};
}
