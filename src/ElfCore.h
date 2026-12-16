#pragma once
#include <stdint.h>
#include <stddef.h>
#include <vector>
#include <algorithm>
#include <cstring>
namespace exdivbox {
struct Segment { uint64_t pa, offset, bytes; };
inline uint64_t le(const unsigned char* p, unsigned n) { uint64_t v=0; for(unsigned i=0;i<n;++i) v|=uint64_t(p[i])<<(8*i); return v; }
// ELF64 little-endian ET_CORE, PT_LOAD physical address, file-backed RAM only.
template<class Reader> bool parseCore(uint64_t size, Reader read, std::vector<Segment>& out) {
    out.clear(); unsigned char h[64]={};
    if(size<64 || !read(0,h,64) || memcmp(h,"\x7f" "ELF",4) || h[4]!=2 || h[5]!=1 || h[6]!=1 || le(h+16,2)!=4) return false;
    uint64_t ph=le(h+32,8), ents=le(h+54,2), count=le(h+56,2);
    if(ents<56 || count==0 || count==0xffff || ph>size || count>(size-ph)/ents) return false;
    for(uint64_t i=0;i<count;++i) { unsigned char b[56]={}; if(!read(ph+i*ents,b,56)) return false;
        if(le(b,4)!=1) continue;
        Segment s={le(b+24,8),le(b+8,8),le(b+32,8)};
        if(!s.bytes) continue;
        if(s.offset>size || s.bytes>size-s.offset || s.bytes>le(b+40,8) || s.pa>UINT64_MAX-s.bytes) return false;
        out.push_back(s);
    }
    std::sort(out.begin(),out.end(),[](const Segment&a,const Segment&b){return a.pa<b.pa;});
    for(size_t i=1;i<out.size();++i) if(out[i-1].pa+out[i-1].bytes>out[i].pa) return false;
    return !out.empty();
}
template<class Reader> bool readCore(const std::vector<Segment>& seg, uint64_t pa, void* dst, size_t n, Reader read) {
    if(n && pa>UINT64_MAX-(n-1)) return false;
    unsigned char* d=static_cast<unsigned char*>(dst);
    while(n) {
        auto it=std::upper_bound(seg.begin(),seg.end(),pa,[](uint64_t a,const Segment& s){return a<s.pa;});
        if(it==seg.begin()) return false;
        --it;
        uint64_t off=pa-it->pa; if(off>=it->bytes) return false;
        size_t take=static_cast<size_t>((std::min)(uint64_t(n),it->bytes-off));
        if(!read(it->offset+off,d,take)) return false;
        pa+=take; d+=take; n-=take;
    } return true;
}
}
