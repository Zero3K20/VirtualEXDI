#pragma once
#include "KdVersion.h"
#include <array>
#include <string>
#include <cstdio>
#include <cstring>

namespace exdi {
// A PDB path supplied by the guest is never used on the host. Only the
// RSDS identifier (GUID and age) is needed to match a local kernel PDB.
struct RetryImage {
    uint32_t base=0,size=0;
    std::array<uint8_t,20> id{};
    uint16_t build=0;
    uint32_t sectionTable=0,sections=0;
    std::string symbolKey() const {
        // RSDS serializes the GUID's first three fields little endian.
        std::string result;
        for(auto i:{3,2,1,0,5,4,7,6,8,9,10,11,12,13,14,15}){
            const char* hex="0123456789ABCDEF";
            result+=hex[id[i]>>4];
            result+=hex[id[i]&15];
        }
        char age[9]{};
        uint32_t value=0;
        std::memcpy(&value,id.data()+16,4);
        std::snprintf(age,sizeof(age),"%X",static_cast<unsigned>(value));
        return result+age;
    }
    template<class Read>
    bool writableData(Read read,uint32_t address) const {
        if(!sections || sections>96 || !contains(sectionTable,40*sections) ||
           !contains(address-base,8))return false;
        std::vector<uint8_t> headers(40*sections);
        if(!read(base+sectionTable,headers.data(),40*sections))return false;
        for(uint32_t i=0;i<40*sections;i+=40){
            const auto start=kd::read32(headers,i+12),length=kd::read32(headers,i+8);
            if(length>=8 && contains(start,length) && address-base>=start &&
               address-base-start<=length-8)
                return (kd::read32(headers,i+36)&0xa0000000u)==0x80000000u;
        }
        return false;
    }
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
        sections=kd::read16(nt,6);
        sectionTable=offset+24+kd::read16(nt,20);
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

// Extract only explicit local directories and downstream cache locations.
// Never use guest-provided filenames or contact upstream symbol servers.
inline std::vector<std::string> retryDirectories(const std::string& paths){
    std::vector<std::string> dirs;
    for(size_t start=0,end=0;start<paths.size();start=end+1){
        end=paths.find(';',start);
        if(end==std::string::npos)end=paths.size();
        auto dir=paths.substr(start,end-start);
        auto sep=dir.find('*');
        if(sep!=std::string::npos){
            auto tag=dir.substr(0,sep);
            for(auto& c:tag)if(c>='A' && c<='Z')c=static_cast<char>(c+32);
            if(tag!="srv" && tag!="cache")continue;
            dir=dir.substr(sep+1);
            dir.resize(dir.find('*')==std::string::npos?dir.size():dir.find('*'));
        }
        if(dir.size()>=3 && dir[1]==':' && (dir[2]=='\\' || dir[2]=='/') &&
           dir.find_first_of("*?",2)==std::string::npos)dirs.push_back(dir);
    }
    return dirs;
}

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
        image.build=block.minorVersion;
        if(!cachedContext || cached.build!=image.build || version!=ptr || image.base!=cached.base ||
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
           current.id!=image.id || current.size!=image.size || block.minorVersion!=image.build ||
           !current.writableData(read,context) ||
           !read(context,&count,4) || count!=20)return RetryResult::Unexpected;
        if(!write(context) || !read(context,&count,4) || count!=1)return RetryResult::Failed;
        return RetryResult::Applied;
    }
};
}
