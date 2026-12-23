#pragma once
#include <algorithm>
#include <cstdint>
#include <string>
#include "KdVersion.h"

namespace exdi {
struct PrintCursor {
    uint32_t base=0, size=0, write=0, wraps=0;
    bool valid() const {
        return base>=0x80000000u && size && size<=16u*1024*1024 &&
               uint64_t(base)+size<=0x100000000ULL && write>=base && write-base<size;
    }
};

// KDBG uses 64-bit slots even for x86. The legacy base and end are
// addresses, while the dynamic slots and both cursor slots are pointers.
template<class Reader>
const char* discoverPrint(Reader read, PrintCursor& result) {
    kd::VersionBlock version;
    std::vector<uint8_t> block;
    auto bytes=[&](uint64_t address,size_t n,std::vector<uint8_t>& out) {
        if (address<0x80000000u || address+n>0x100000000ULL) return false;
        out.resize(n);
        return read(static_cast<uint32_t>(address),out.data(),static_cast<uint32_t>(n));
    };
    if (!kd::discoverX86VersionBlock(bytes,version,block)) return "KPCR/KD version";
    uint32_t kdbg=0;
    if (!read(version.debuggerDataList,&kdbg,4) || kdbg<0x80000000u ||
        (kdbg&3) || !bytes(kdbg,32,block)) return "KDBG list/header";
    const uint32_t size=kd::read32(block,20);
    if (kd::read32(block,16)!=0x4742444bu || size<512 || size>65536 ||
        kd::read32(block,24)!=version.kernelBase) return "KDBG signature/size/kernel";
    if (!bytes(kdbg,(std::min)(size,728u),block)) return "KDBG fields";
    auto pointer=[&](size_t offset,uint32_t& value) {
        return kd::isKernelPointer(kd::read64(block,offset),value);
    };
    auto field=[&](size_t offset,uint32_t& value) {
        uint32_t addr=0;
        return pointer(offset,addr) && addr<=0xfffffffcu && read(addr,&value,4);
    };
    PrintCursor c;
    if (!field(496,c.write)) return "KdPrintWritePointer";
    if (!field(504,c.wraps)) return "KdPrintRolloverCount";
    if (size>=728 && field(712,c.base) && field(720,c.size) && c.valid()) {
        result=c;
        return nullptr;
    }
    uint32_t end=0;
    if (!pointer(480,c.base) || !pointer(488,end) || end<=c.base)
        return "KdPrint buffer bounds";
    c.size=end-c.base;
    if (!c.valid()) return "KdPrint cursor outside buffer";
    result=c;
    return nullptr;
}

// Read at most 64 KiB per stop. Advance only after both spans were read.
template<class Reader>
bool collectPrint(PrintCursor& last, const PrintCursor& now, Reader read,
                  std::string& bytes, bool& lost) {
    bytes.clear();
    lost=false;
    if (!now.valid()) return false;
    const uint32_t offset=now.write-now.base;
    uint64_t count=now.wraps ? now.size : offset;
    if (last.valid() && last.base==now.base && last.size==now.size) {
        const uint32_t prior=last.write-last.base;
        if (now.wraps==last.wraps && offset>=prior) count=offset-prior;
        else if (now.wraps>last.wraps || (last.wraps==UINT32_MAX && now.wraps==1)) {
            const uint64_t turns=now.wraps>last.wraps ? now.wraps-last.wraps : 1u;
            count=turns*now.size+offset-prior;
        } else lost=true; // counter reset
    }
    const uint32_t limit=(std::min)(now.size,65536u);
    if (count>limit) { count=limit; lost=true; }
    if (count) {
        const uint32_t n=static_cast<uint32_t>(count);
        const uint32_t start=(offset+now.size-n)%now.size;
        const uint32_t first=(std::min)(n,now.size-start);
        std::string data(n,'\0');
        if (!read(now.base+start,&data[0],first) ||
            (first<n && !read(now.base,&data[first],n-first))) return false;
        bytes.swap(data);
    }
    last=now;
    return true;
}

// Guest data is plain text, never a debugger command or a format string.
inline void cleanPrint(std::string& text) {
    for (char& c:text) {
        const auto b=static_cast<unsigned char>(c);
        if ((b<32 && c!='\t' && c!='\n' && c!='\r') || b==127) c=' ';
    }
}
} // namespace exdi
