#pragma once
#include "KdVersion.h"
#include <cstring>

namespace exdi {
// Resolve data exports in the guest PE32 image. No host symbol path or
// fixed flag address is needed. Reject forwarders and executable sections.
struct PresenceExports {
    uint32_t base=0,version=0,enabled=0,flag=0,slot=0;
    template<class Read>
    bool resolve(Read read,const kd::VersionBlock& kdBlock) {
        base=kdBlock.kernelBase;
        version=kdBlock.address;
        uint16_t mz=0;
        uint32_t off=0;
        std::vector<uint8_t> nt(128);
        if(base>0xfffe0000u || !read(base,&mz,2) || mz!=0x5a4d ||
           !read(base+60,&off,4) || off<64 || off>65536 ||
           !read(base+off,nt.data(),128) || kd::read32(nt,0)!=0x4550 ||
           kd::read16(nt,4)!=0x14c || kd::read16(nt,24)!=0x10b ||
           !kd::read32(nt,116))return false;
        const uint32_t size=kd::read32(nt,80),dir=kd::read32(nt,120),len=kd::read32(nt,124);
        const uint32_t sections=kd::read16(nt,6),opt=kd::read16(nt,20);
        if(size<65536 || size>0x4000000 || uint64_t(base)+size>0x100000000ULL ||
           version-base>=size || !dir || dir>=size || len<40 || len>size-dir ||
           !sections || sections>96 || opt<104 || opt>4096 || off+24+opt+sections*40>size)return false;
        std::vector<uint8_t> table(40),headers(sections*40);
        if(!read(base+dir,table.data(),40) ||
           !read(base+off+24+opt,headers.data(),sections*40))return false;
        const auto nf=kd::read32(table,20),nn=kd::read32(table,24);
        const auto funcs=kd::read32(table,28),names=kd::read32(table,32),ords=kd::read32(table,36);
        if(!nf || !nn || nn>65536 || nf>65536 || !funcs || !names || !ords ||
           funcs>=size || names>=size || ords>=size ||
           nf>(size-funcs)/4 || nn>(size-names)/4 || nn>(size-ords)/2)return false;
        auto lookup=[&](const char* target,uint32_t& result){
            uint32_t lo=0,hi=nn;
            while(lo<hi){
                const uint32_t mid=lo+(hi-lo)/2;
                char name[32]{};
                uint32_t rva=0;
                if(!read(base+names+mid*4,&rva,4) || !rva || rva>size-32 ||
                   !read(base+rva,name,32))return false;
                const int cmp=std::strncmp(name,target,32);
                if(cmp<0){lo=mid+1;continue;}
                if(cmp>0){hi=mid;continue;}
                uint16_t ordinal=0;
                if(!read(base+ords+mid*2,&ordinal,2) || ordinal>=nf)return false;
                slot=base+funcs+4u*ordinal;
                if(!read(slot,&rva,4) || !rva || rva>=size || (rva>=dir && rva-dir<len))return false;
                for(uint32_t i=0;i<sections*40;i+=40){
                    const auto start=kd::read32(headers,i+12);
                    if(rva>=start && rva-start<kd::read32(headers,i+8) &&
                       (kd::read32(headers,i+36)&0xa0000000u)==0x80000000u){
                        result=base+rva;
                        return true;
                    }
                }
                return false;
            }
            return false;
        };
        return lookup("KdDebuggerEnabled",enabled) && lookup("KdDebuggerNotPresent",flag) && enabled!=flag;
    }
};

struct PresenceWatch {
    enum class Result { Pending, Unavailable, Disabled, Present, Cleared, Failed, Restored, Changed };
    PresenceExports image{};
    uint64_t uptime=0;
    bool owned=false;
    // Windows 7 SP1 x86 ntdll tests (SharedUserData[0x2d4] & 3) == 3.
    // Only modify the presence bit via the kernel mapping, never bit 0.
    static constexpr uint32_t sharedFlag=0xffdf02d4u;
    static constexpr uint32_t userFlag=0x7ffe02d4u;
    uint16_t build=0;
    bool sharedOwned=false;
    uint8_t originalSharedBit=0xff;
    bool ownsChanges() const {return owned || sharedOwned;}
    template<class Read,class Write>
    Result updateShared(bool restore,Read read,Write write){
        if(build!=7601 || (restore && !sharedOwned))return Result::Present;
        uint8_t value=0,alias=0;
        if(!read(sharedFlag,&value,1) || !read(userFlag,&alias,1) || alias!=value)
            return Result::Pending;
        if(!restore && !(value&1u))return Result::Disabled;
        if(originalSharedBit==0xff)originalSharedBit=value&2u;
        const auto desired=static_cast<uint8_t>((value&~2u)|(restore?originalSharedBit:2u));
        if(desired!=value){
            if(!write(sharedFlag,desired))return Result::Failed;
            sharedOwned=true;
            if(!read(sharedFlag,&value,1) || value!=desired ||
               !read(userFlag,&alias,1) || alias!=desired)return Result::Failed;
        }
        if(restore)sharedOwned=false;
        return Result::Present;
    }
    uint8_t original=2; // unknown until both KD flags are valid
    // Between full identity checks, sample only the last validated byte.
    // A changed or unreadable value always goes through update before writing.
    template<class Read>
    bool needsValidation(Read read) const {
        uint8_t value=0;
        return !image.flag || !read(image.flag,&value,1) || value!=0 ||
               (build==7601 && (!read(sharedFlag,&value,1) || (value&3u)!=3u));
    }
    template<class Read,class Write>
    Result update(uint32_t pcr,bool restore,Read read,Write write) {
        if(restore && !ownsChanges())return Result::Restored;
        auto copy=[&](uint64_t addr,size_t n,std::vector<uint8_t>& bytes){
            bytes.resize(n);
            return read(static_cast<uint32_t>(addr),bytes.data(),static_cast<uint32_t>(n));
        };
        kd::VersionBlock block;
        std::vector<uint8_t> data;
        // x86 KUSER_SHARED_DATA.InterruptTime (KSYSTEM_TIME).
        uint32_t tick[3]{};
        if(!kd::discoverX86VersionBlock(copy,block,data,pcr) ||
           !read(0xffdf0008u,tick,12) || tick[1]!=tick[2])return Result::Pending;
        const uint64_t now=(uint64_t(tick[1])<<32)|tick[0];
        if(image.base!=block.kernelBase || image.version!=block.address || build!=block.minorVersion || now<uptime){
            if(restore)return Result::Changed;
            *this={};
            build=block.minorVersion;
        }
        uptime=now;
        if(!image.flag || restore){
            PresenceExports next;
            if(!next.resolve(read,block))return Result::Unavailable;
            if(restore && (image.flag!=next.flag || image.enabled!=next.enabled))return Result::Changed;
            image=next;
        }
        uint32_t rva=0;
        uint8_t enabled=0,value=0;
        if(!read(image.slot,&rva,4))return Result::Pending;
        if(rva!=image.flag-image.base){
            if(!restore)*this={};
            return Result::Changed;
        }
        if(!read(image.enabled,&enabled,1) || !read(image.flag,&value,1))return Result::Pending;
        if(enabled!=1 || value>1)return Result::Disabled;
        if(original==2)original=value;
        bool cleared=false;
        if((restore && owned) || (!restore && value)){
            const uint8_t desired=restore?original:0;
            if(value!=desired){
                if(!write(image.flag,desired))return Result::Failed;
                owned=true;
                if(!read(image.flag,&value,1) || value!=desired)return Result::Failed;
                cleared=true;
            }
            owned=!restore;
        }
        const auto shared=updateShared(restore,read,write);
        if(shared!=Result::Present)return shared;
        return restore?Result::Restored:(cleared?Result::Cleared:Result::Present);
    }
};
}
