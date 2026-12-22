#pragma once
#include <algorithm>
#include <cstdint>
#include <string>

namespace exdi {
struct PrintCursor {
    uint32_t base=0, size=0, write=0, wraps=0;
    bool valid() const {
        return base>=0x80000000u && size && size<=16u*1024*1024 &&
               uint64_t(base)+size<=0x100000000ULL && write>=base && write-base<size;
    }
};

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
