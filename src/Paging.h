#pragma once
#include <stdint.h>
#include <stddef.h>
#include <limits>
namespace exdivbox {
struct Paging { uint64_t cr0, cr3, cr4; bool longMode; };
// Read callback must read exactly n bytes of guest physical RAM or return false.
template<class Read> bool translate(const Paging& p, uint64_t va, uint64_t& pa, Read read) {
    const uint64_t mask = 0x000ffffffffff000ULL;
    if (!(p.cr0 & (1ULL<<31))) { if (p.longMode || va>0xffffffffULL) return false; pa=va; return true; }
    if (p.longMode) {
        if (!(p.cr4 & 32) || (p.cr4 & (1ULL<<12))) return false; // LA57 not supported
        if ((va>>48) != ((va&(1ULL<<47)) ? 0xffffULL : 0)) return false;
        uint64_t base=p.cr3&mask, e=0;
        for (int level=4;level>=1;--level) {
            unsigned shift=12+9*(level-1);
            if (!read(base+((va>>shift)&511)*8,&e,8) || !(e&1)) return false;
            if ((e&128) && (level==3 || level==2)) {
                uint64_t off=(1ULL<<shift)-1;
                pa=(e&mask&~off)|(va&off); return true;
            }
            if ((e&128) && level==4) return false;
            base=e&mask;
        }
        pa=base|(va&4095); return true;
    }
    // WinDbg can sign-extend 32-bit kernel virtual addresses.
    if (va>0xffffffffULL && (va>>32)!=0xffffffffULL) return false;
    va=uint32_t(va);
    if (p.cr4&32) { // 32-bit PAE
        uint64_t e=0;
        if (!read((p.cr3&0xffffffe0ULL)+((va>>30)&3)*8,&e,8) || !(e&1)) return false;
        if (!read((e&mask)+((va>>21)&511)*8,&e,8) || !(e&1)) return false;
        if (e&128) { pa=(e&mask&~0x1fffffULL)|(va&0x1fffff); return true; }
        if (!read((e&mask)+((va>>12)&511)*8,&e,8) || !(e&1)) return false;
        pa=(e&mask)|(va&4095); return true;
    }
    uint32_t e=0;
    if (!read((p.cr3&0xfffff000ULL)+((va>>22)&1023)*4,&e,4) || !(e&1)) return false;
    if (e&128) {
        if (!(p.cr4&16)) return false;
        pa=(uint64_t(e&0xffc00000U))|(uint64_t(e&0x001fe000U)<<19)|(va&0x3fffff); return true;
    }
    if (!read((e&0xfffff000U)+((va>>12)&1023)*4,&e,4) || !(e&1)) return false;
    pa=(e&0xfffff000U)|(va&4095); return true;
}
}
