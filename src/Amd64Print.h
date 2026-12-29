#pragma once
#include "KernelPrint.h"

namespace exdi {
// Preserve guest pointers at full width. The mailbox carries only positions
// relative to the current buffer, using the existing PrintCursor convention.
struct Amd64Print {
    static constexpr uint32_t origin=0x80000000u;
    uint64_t write=0,wraps=0,baseField=0,sizeField=0,fixedBase=0,buffer=0;
    uint32_t fixedSize=0;
    static bool pointer(uint64_t a){return a>=0xffff800000000000ULL && a<=UINT64_MAX-8;}

    template<class Read>
    bool discover(uint64_t list,uint64_t kernel,Read read){
        uint64_t kdbg=0;
        std::vector<uint8_t> block(728);
        if(!pointer(list) || !read(list,&kdbg,8) || !pointer(kdbg) ||
           kdbg>UINT64_MAX-block.size() || !read(kdbg,block.data(),32))return false;
        const auto size=kd::read32(block,20);
        if(kd::read32(block,16)!=0x4742444b || size<512 || size>65536 ||
           kd::read64(block,24)!=kernel || !read(kdbg,block.data(),(std::min)(size,728u)))return false;
        Amd64Print fields;
        fields.write=kd::read64(block,496);
        fields.wraps=kd::read64(block,504);
        if(!pointer(fields.write) || !pointer(fields.wraps))return false;
        if(size>=728){
            fields.baseField=kd::read64(block,712);
            fields.sizeField=kd::read64(block,720);
        }
        if(!pointer(fields.baseField) || !pointer(fields.sizeField)){
            fields.baseField=fields.sizeField=0;
            fields.fixedBase=kd::read64(block,480);
            const auto end=kd::read64(block,488);
            if(!pointer(fields.fixedBase) || end<=fields.fixedBase ||
               end-fields.fixedBase>16*1024*1024)return false;
            fields.fixedSize=static_cast<uint32_t>(end-fields.fixedBase);
        }
        *this=fields;
        return true;
    }

    template<class Read>
    bool position(Read read,uint64_t& base,PrintCursor& pos) const {
        uint64_t current=0;
        uint32_t count=0,size=fixedSize;
        base=fixedBase;
        if(baseField && (!read(baseField,&base,8) || !read(sizeField,&size,4)))return false;
        if(!pointer(base) || !size || size>16u*1024*1024 || base>UINT64_MAX-size ||
           !read(write,&current,8) || !read(wraps,&count,4) ||
           current<base || current-base>=size)return false;
        pos={origin,size,origin+static_cast<uint32_t>(current-base),count};
        return true;
    }

    template<class Read>
    bool sample(Read read,PrintCursor& pos) const {
        uint64_t base=0;
        return position(read,base,pos) && base==buffer;
    }

    template<class Read>
    bool poll(Read read,PrintCursor& cursor,std::string& bytes,bool& lost){
        uint64_t base=0;
        PrintCursor now;
        if(!position(read,base,now))return false;
        auto next=*this;
        next.buffer=base;
        auto prior=base==buffer?cursor:PrintCursor{};
        auto mapped=[&](uint64_t address,void* dest,uint32_t n){
            if(address<=UINT32_MAX){
                if(address<origin || address-origin+n>now.size)return false;
                address=base+(address-origin);
            }
            return read(address,dest,n);
        };
        if(!samplePrint(next,mapped,prior,bytes,lost,now))return false;
        buffer=base;
        cursor=prior;
        return true;
    }
};
}
