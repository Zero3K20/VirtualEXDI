#pragma once
#include "KdVersion.h"
#include <algorithm>
#include <cstring>
#include <initializer_list>

namespace exdi {
// Read-only discovery for the observed Win7 SP1 x86 ntdll. Each connection
// owns its own cache. Never use a host ntdll or assume a guest load base.
struct UserPrintDiscovery {
    uint32_t systemCall=0,kernel=0,base=0,start=0,end=0,wrapper=0,body=0,cold=0,site=0;
    uint64_t uptime=0;
    bool unsupported=false;
    bool identify(uint32_t image,uint32_t entry,uint64_t time){
        bool changed=image!=kernel || entry!=systemCall || time<uptime;
        if(changed)*this={};
        kernel=image;
        systemCall=entry;
        uptime=time;
        return changed;
    }
    static bool match(const std::vector<uint8_t>& data,size_t offset,std::initializer_list<uint8_t> pattern){
        return offset<=data.size() && pattern.size()<=data.size()-offset &&
               std::equal(pattern.begin(),pattern.end(),data.data()+offset);
    }
    bool executable(uint32_t address,uint32_t n) const {
        return address>=start && address<end && n<=end-address;
    }
    template<class Read>
    bool locate(Read read){
        if(systemCall<0x10000 || systemCall>=0x7ffe0000)return false;
        // Win32 images are allocation-granularity aligned. Limit probes to
        // the 2 MiB preceding the shared x86 system-call entry.
        for(uint32_t a=systemCall&0xffff0000u;a && systemCall-a<0x200000;a-=65536){
            uint16_t mz=0;
            uint32_t off=0;
            if(!read(a,&mz,2) || mz!=0x5a4d || !read(a+60,&off,4) || off<64 || off>4096)continue;
            std::vector<uint8_t> nt(128);
            if(!read(a+off,nt.data(),128) || kd::read32(nt,0)!=0x4550 ||
               kd::read16(nt,4)!=0x14c || kd::read16(nt,24)!=0x10b || !kd::read32(nt,116))continue;
            const auto size=kd::read32(nt,80),dir=kd::read32(nt,120),len=kd::read32(nt,124);
            const uint32_t sections=kd::read16(nt,6),opt=kd::read16(nt,20);
            if(size<65536 || size>0x400000 || a+size>0x7ffe0000 || systemCall-a>=size ||
               !dir || dir>=size || len<40 || len>size-dir ||
               !sections || sections>32 || opt<104 || opt>512)continue;
            std::vector<uint8_t> table(40),headers(size_t(sections)*40);
            if(!read(a+dir,table.data(),40) || !read(a+off+24+opt,headers.data(),sections*40))continue;
            char name[10]{};
            auto id=kd::read32(table,12);
            if(!id || id>size-10 || !read(a+id,name,10))continue;
            for(char& c:name)if(c>='A' && c<='Z')c=static_cast<char>(c+32);
            if(std::memcmp(name,"ntdll.dll",10))continue;
            const auto nf=kd::read32(table,20),nn=kd::read32(table,24);
            const auto funcs=kd::read32(table,28),names=kd::read32(table,32),ords=kd::read32(table,36);
            if(!nf || !nn || nf>65536 || nn>65536 || !funcs || !names || !ords ||
               funcs>=size || names>=size || ords>=size ||
               nf>(size-funcs)/4 || nn>(size-names)/4 || nn>(size-ords)/2)return false;
            uint32_t lo=0,hi=nn;
            while(lo<hi){
                const auto mid=lo+(hi-lo)/2;
                uint32_t rva=0;
                if(!read(a+names+4*mid,&rva,4) || !rva || rva>size-9 || !read(a+rva,name,9))return false;
                int cmp=std::strncmp(name,"DbgPrint",9);
                if(cmp<0){lo=mid+1;continue;}
                if(cmp>0){hi=mid;continue;}
                uint16_t ordinal=0;
                if(!read(a+ords+2*mid,&ordinal,2) || ordinal>=nf ||
                   !read(a+funcs+4u*ordinal,&rva,4) || rva>=size ||
                   (rva>=dir && rva-dir<len))return false;
                for(size_t i=0;i<headers.size();i+=40){
                    auto first=kd::read32(headers,i+12),span=kd::read32(headers,i+8);
                    if(first>=size || span>size-first || rva<first || rva-first>=span ||
                       (kd::read32(headers,i+36)&0xa0000000u)!=0x20000000u)continue;
                    base=a;start=a+first;end=start+span;wrapper=a+rva;
                    return true;
                }
                return false;
            }
            return false;
        }
        return false;
    }
    template<class Read>
    uint32_t resolve(Read read){
        if(site || unsupported)return site;
        if(!wrapper && !locate(read))return 0;
        auto reject=[this](){unsupported=true;return 0u;};
        std::vector<uint8_t> code(96);
        if(!body){
            if(!executable(wrapper,64))return reject();
            if(!read(wrapper,code.data(),64))return 0;
            // push INFO / push DEFAULT / push prefix / call rel32 / pop ebp / ret
            for(size_t i=0;i+16<=64;++i){
                if(!match(code,i,{0x6a,3,0x6a,0x65,0x68}) || code[i+9]!=0xe8 ||
                   !match(code,i+14,{0x5d,0xc3}))continue;
                body=wrapper+static_cast<uint32_t>(i)+14+kd::read32(code,i+10);
                break;
            }
            if(!executable(body,96))return reject();
        }
        if(!cold){
            if(!read(body,code.data(),96))return 0;
            // Follow the sentinel-component branch into the formatting path.
            for(size_t i=0;i+10<=96;++i){
                if(!match(code,i,{0x83,0x7d,0x0c,0xff,0x0f,0x84}))continue;
                cold=body+static_cast<uint32_t>(i)+10+kd::read32(code,i+6);
                break;
            }
            if(!executable(cold,512))return reject();
        }
        code.resize(512);
        if(!read(cold,code.data(),512))return 0;
        uint32_t found=0;
        for(size_t i=0;i+82<=512;++i){
            if(!match(code,i,{0xc7,0x85,0x74,0xfd,0xff,0xff,6,0,1,0x40}) ||
               !match(code,i+67,{0x8d,0x85,0x74,0xfd,0xff,0xff,0x50,0xe8}) ||
               !match(code,i+79,{0x89,0x75,0xfc}))continue;
            if(found || !executable(cold+static_cast<uint32_t>(i)+79+kd::read32(code,i+75),1))return reject();
            found=cold+static_cast<uint32_t>(i)+73;
        }
        if(!found)return reject();
        site=found;
        return site;
    }
};
}
