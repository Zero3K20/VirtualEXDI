#pragma once
#include <algorithm>
#include <cstring>
#include <cstdint>
#include <string>
#include "KdVersion.h"

namespace exdi {
// ReactOS x86 exposes KiBugCheckData[5] through the 64-bit KDBG
// layout. Only the pointer slot is 64-bit. Each guest word is 32-bit.
struct BugCheckRecord {
    uint32_t words[5]{};
    uint32_t context=0;
    uint32_t contextIp=0;
    // Consecutive i386 CONTEXT fields from SegGs through SegSs.
    uint32_t core[16]{};
    uint64_t eventPc(uint64_t live) const { return context?contextIp:live; }
    bool savedRegister(const char* name,uint32_t& value) const {
        static const char* const names[]={"gs","fs","es","ds","edi","esi","ebx","edx",
                                          "ecx","eax","ebp","eip","cs","eflags","esp","ss"};
        if(!context || !name)return false;
        for(unsigned i=0;i<16;i++){
            if(std::strcmp(names[i],name))continue;
            value=core[i];
            return true;
        }
        return false;
    }
    bool unchanged(const char* const* keys,const uint64_t* values,size_t count) const {
        for(size_t i=0;i<count;i++){
            uint32_t saved=0;
            if(!savedRegister(keys[i],saved) || values[i]!=saved)return false;
        }
        return true;
    }
    bool valid() const { return words[0]!=0; }
};

struct BugCheckWatch {
    bool reported=false;
    uint32_t address=0;
    bool latched=false;
    template<class Reader>
    uint32_t locate(Reader read,uint32_t pcr,uint32_t* saved=nullptr) const {
        kd::VersionBlock version;
        std::vector<uint8_t> bytes;
        auto copy=[&](uint64_t addr,size_t count,std::vector<uint8_t>& out){
            if(addr+count>0x100000000ULL)return false;
            out.resize(count);
            return read(static_cast<uint32_t>(addr),out.data(),static_cast<uint32_t>(count));
        };
        if(!kd::discoverX86VersionBlock(copy,version,bytes,pcr))return 0;
        uint32_t header=0,ptr=0;
        if(!read(version.debuggerDataList,&header,4) || header<0x80000000u ||
           (header&3u) || !copy(header,0x90,bytes) || kd::read32(bytes,16)!=0x4742444bu ||
           kd::read32(bytes,20)<0x90 || kd::read32(bytes,20)>65536 ||
           kd::read32(bytes,24)!=version.kernelBase ||
           kd::read32(bytes,0x48)!=version.loadedModuleList ||
           !kd::isKernelPointer(kd::read64(bytes,0x88),ptr) || (ptr&3u) ||
           ptr>0xffffffecu)return 0;
        // KDDEBUGGER_DATA64.SavedContext is a pointer to the CONTEXT itself.
        if(saved)kd::isKernelPointer(kd::read64(bytes,0x28),*saved);
        return ptr;
    }
    template<class Reader>
    BugCheckRecord stopped(Reader read,uint32_t pcr,uint32_t liveSp=0) {
        // Read again after the actual stop. The running sample can precede
        // the parameter stores, and its mailbox may already be acknowledged.
        uint32_t saved=0;
        const auto ptr=locate(read,pcr,&saved);
        BugCheckRecord record;
        if(!ptr || !read(ptr,record.words,20))return {};
        if(!record.valid()){ reported=latched=false; return {}; }
        if(reported)return {};
        reported=latched=true;
        // ReactOS KeBugCheckWithTf saves a local i386 CONTEXT. It can
        // leave ContextFlags unset. Validate the stack and control fields
        // instead, and never use a user-mode or stale off-stack record.
        constexpr uint32_t size=0x2cc;
        if(liveSp>=0x80000000u && saved>=liveSp && saved-liveSp<=0x10000u &&
           !(saved&3u) && saved<=0xffffffffu-size){
            std::vector<uint8_t> frame(size);
            if(read(saved,frame.data(),size)){
                const auto ip=kd::read32(frame,0xb8), sp=kd::read32(frame,0xc4);
                const auto cs=kd::read16(frame,0xbc), ss=kd::read16(frame,0xc8);
                if(ip>=0x80000000u && ip!=0xffffffffu && sp>=saved+size &&
                   sp-liveSp<=0x10000u && !(sp&3u) && cs && !(cs&3) &&
                   ss && !(ss&3) && (kd::read32(frame,0xc0)&2u)){
                    for(unsigned i=0;i<16;i++){
                        const auto offset=0x8cu+4*i;
                        // RtlCaptureContext stores selectors as words.
                        record.core[i]=(i<4 || i==12 || i==15)
                            ?kd::read16(frame,offset):kd::read32(frame,offset);
                    }
                    record.context=saved;
                    record.contextIp=ip;
                }
            }
        }
        return record;
    }
    template<class Reader>
    uint32_t poll(Reader read,uint32_t pcr) {
        if(!address)address=locate(read,pcr);
        uint32_t code=0;
        if(!address || !read(address,&code,4)) { address=0; return 0; }
        if(!code) { reported=latched=false; return 0; }
        if(latched)return 0;
        // Revalidate after a restart before asking WinDbg to interrupt.
        uint32_t confirm=0;
        if(locate(read,pcr)!=address || !read(address,&confirm,4) || confirm!=code) {
            address=0;
            return 0;
        }
        latched=true;
        return code;
    }
};

struct PrintCursor {
    uint32_t base=0, size=0, write=0, wraps=0;
    bool valid() const {
        return base>=0x80000000u && size && size<=16u*1024*1024 &&
               uint64_t(base)+size<=0x100000000ULL && write>=base && write-base<size;
    }
};

struct PrintFields {
    uint32_t write=0, wraps=0, base=0, size=0;
    PrintCursor fixed;
    template<class Reader>
    bool sample(Reader read,PrintCursor& c) const {
        c=fixed;
        // Often all four variables fit in one small RSP read.
        if (base) {
            const auto first=(std::min)({base,size,write,wraps});
            const auto last=(std::max)({base,size,write,wraps});
            if (last-first<=124 && (first>>12)==(last>>12)) {
                unsigned char span[128];
                if (!read(first,span,last-first+4)) return false;
                std::memcpy(&c.base,span+(base-first),4);
                std::memcpy(&c.size,span+(size-first),4);
                std::memcpy(&c.write,span+(write-first),4);
                std::memcpy(&c.wraps,span+(wraps-first),4);
                return c.valid();
            }
            // ReactOS keeps the write pointer, base and size together
            // while the rollover count lives on a different page.
            if(uint64_t(write)+4==base && uint64_t(write)+8==size &&
               (write&4095u)<=4096u-12){
                uint32_t trio[3]{};
                if(!read(write,trio,12) || !read(wraps,&c.wraps,4))return false;
                c.write=trio[0];
                c.base=trio[1];
                c.size=trio[2];
                return c.valid();
            }
        }
        if (base && (!read(base,&c.base,4) || !read(size,&c.size,4))) return false;
        // Read the cursor pair together when both variables share a small span.
        uint32_t lo=(std::min)(write,wraps), hi=(std::max)(write,wraps);
        if (hi-lo<=60 && (lo>>12)==(hi>>12)) {
            unsigned char pair[64];
            if (!read(lo,pair,hi-lo+4)) return false;
            std::memcpy(&c.write,pair+(write-lo),4);
            std::memcpy(&c.wraps,pair+(wraps-lo),4);
        } else if (!read(write,&c.write,4) || !read(wraps,&c.wraps,4)) return false;
        return c.valid();
    }
};

// KDBG uses 64-bit slots even for x86. The legacy base and end are
// addresses, while the dynamic slots and both cursor slots are pointers.
template<class Reader>
const char* discoverPrint(Reader read, PrintCursor& result, PrintFields* fields=nullptr,
                          bool* versionFound=nullptr,uint32_t pcr=kd::X86_PCR_ADDRESS) {
    kd::VersionBlock version;
    std::vector<uint8_t> block;
    auto bytes=[&](uint64_t address,size_t n,std::vector<uint8_t>& out) {
        if (address<0x80000000u || address+n>0x100000000ULL) return false;
        out.resize(n);
        return read(static_cast<uint32_t>(address),out.data(),static_cast<uint32_t>(n));
    };
    const bool found=kd::discoverX86VersionBlock(bytes,version,block,pcr);
    if (versionFound) *versionFound=found;
    if (!found) return "KPCR/KD version";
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
    PrintFields f;
    // Use one read for the common adjacent cursor/bounds layout. Keep
    // individual reads below for legacy targets and field diagnostics.
    if(size>=728 && pointer(496,f.write) && pointer(504,f.wraps) &&
       pointer(712,f.base) && pointer(720,f.size) &&
       (std::max)({f.write,f.wraps,f.base,f.size})<=0xfffffffcu && f.sample(read,c)){
        if(fields)*fields=f;
        result=c;
        return nullptr;
    }
    f={};
    if (!field(496,c.write)) return "KdPrintWritePointer";
    if (!field(504,c.wraps)) return "KdPrintRolloverCount";
    pointer(496,f.write);
    pointer(504,f.wraps);
    if (size>=728 && field(712,c.base) && field(720,c.size) && c.valid()) {
        pointer(712,f.base);
        pointer(720,f.size);
        if (fields) *fields=f;
        result=c;
        return nullptr;
    }
    uint32_t end=0;
    if (!pointer(480,c.base) || !pointer(488,end) || end<=c.base)
        return "KdPrint buffer bounds";
    c.size=end-c.base;
    if (!c.valid()) return "KdPrint cursor outside buffer";
    f.fixed=c;
    if (fields) *fields=f;
    result=c;
    return nullptr;
}

enum class PrintHistory { Retained, DeltaOnly };

// Read at most 64 KiB per stop. Advance only after both spans were read.
template<class Reader>
bool collectPrint(PrintCursor& last, const PrintCursor& now, Reader read,
                  std::string& bytes, bool& lost, PrintHistory history=PrintHistory::Retained) {
    bytes.clear();
    lost=false;
    if (!now.valid()) return false;
    const uint32_t offset=now.write-now.base;
    // At a debugger stop an unknown or reset cursor establishes a baseline.
    // Never interpret missing continuity as a request for retained history.
    const bool retained=history==PrintHistory::Retained;
    uint64_t count=retained?(now.wraps?now.size:offset):0;
    if (last.valid() && last.base==now.base && last.size==now.size) {
        const uint32_t prior=last.write-last.base;
        if (now.wraps==last.wraps && offset>=prior) count=offset-prior;
        else if (now.wraps>last.wraps || (last.wraps==UINT32_MAX && now.wraps==1)) {
            const uint64_t turns=now.wraps>last.wraps ? now.wraps-last.wraps : 1u;
            count=turns*now.size+offset-prior;
        } else lost=retained; // counter reset
    }
    const uint32_t limit=(std::min)(now.size,65536u);
    if (count>limit) { count=limit; lost=true; }
    if (count) {
        const uint32_t n=static_cast<uint32_t>(count);
        const uint32_t start=(offset+now.size-n)%now.size;
        const uint32_t first=(std::min)(n,now.size-start);
        std::string data(n,'\0');
        if(n==now.size && start){
            // One aligned ring transfer avoids splitting a page at write.
            if(!read(now.base,&data[0],n))return false;
            std::rotate(data.begin(),data.begin()+start,data.end());
        }else if (!read(now.base+start,&data[0],first) ||
                  (first<n && !read(now.base,&data[first],n-first))) return false;
        bytes.swap(data);
    }
    last=now;
    return true;
}

// Recheck after copying. Appends are safe until they overwrite our oldest byte.
template<class Reader,class Fields>
bool samplePrint(const Fields& fields,Reader read,PrintCursor& cursor,
                 std::string& data,bool& lost,PrintCursor now={},PrintCursor* ahead=nullptr) {
    if(ahead)*ahead={};
    if (!now.valid() && !fields.sample(read,now)) return false;
    PrintCursor next=cursor;
    if (!collectPrint(next,now,read,data,lost)) return false;
    if (!data.empty()) {
        PrintCursor after;
        if (!fields.sample(read,after) || after.base!=now.base || after.size!=now.size)
            return false;
        if(after.wraps<now.wraps && !(now.wraps==UINT32_MAX && after.wraps==1))return false;
        const uint32_t turns=after.wraps<now.wraps?1u:after.wraps-now.wraps;
        const uint64_t end=uint64_t(turns)*now.size+after.write;
        if(end<now.write)return false;
        // If the writer advanced, the verification read is also the next
        // snapshot. Never commit this cursor until its bytes are verified.
        if(ahead && end>now.write)*ahead=after;
        if(end-now.write>=now.size)return false;
        // A busy writer can advance during every full-ring copy. Keep the
        // suffix that still belongs to this snapshot instead of starving.
        const auto safe=static_cast<size_t>(now.size-(end-now.write));
        if (data.size()>safe) {
            data.erase(0,data.size()-safe);
            lost=true;
        }
    }
    cursor=next;
    return true;
}

// A live memory read can briefly fail during an address-space change.
// Require repeated failures to locate the kernel before discarding a cursor.
// A sustained outage still handles reboots that reuse the same addresses.
struct PrintPoller {
    uint32_t pcr=kd::X86_PCR_ADDRESS;
    PrintFields fields;
    PrintCursor ahead;
    unsigned delay=1;
    bool kernelMissing=false;
    unsigned missingProbes=0;
    uint64_t lastUptime=0;
    uint32_t lastWriteField=0;
    enum class Result { Retry, Idle, Publish };
    template<class Reader>
    Result poll(Reader read,PrintCursor& cursor,std::string& data,bool& lost,uint64_t uptime=0) {
        bool versionFound=true;
        PrintCursor initial=ahead;
        ahead={};
        const bool discoveryFailed=!fields.write &&
            discoverPrint(read,initial,&fields,&versionFound,pcr);
        // Win7 can temporarily lose the KPCR mapping while the same ring
        // keeps advancing. Check a fresh interrupt clock only on recovery.
        // A reset, stale clock, new mapping or ambiguous cursor still replays.
        bool continuous=false;
        if(kernelMissing && !discoveryFailed && lastUptime && uptime>=lastUptime &&
           lastWriteField && fields.write==lastWriteField && initial.valid() &&
           cursor.valid() && initial.base==cursor.base && initial.size==cursor.size &&
           cursor.wraps && cursor.wraps==initial.wraps && initial.write>cursor.write){
            uint32_t tick[3]{};
            if(read(0xffdf0008u,tick,12) && tick[1]==tick[2]){
                const uint64_t now=(uint64_t(tick[1])<<32)|tick[0];
                continuous=now>=uptime && now>lastUptime && now-lastUptime<=100000000ULL;
            }
        }
        PrintCursor next=kernelMissing && !continuous?PrintCursor{}:cursor;
        if (discoveryFailed || !samplePrint(fields,read,next,data,lost,initial,&ahead)) {
            if(ahead.valid()){
                // Writer lapped us. Discard the torn copy, retain the field
                // addresses and retry from the verified newer position.
                data.clear();
                delay=1;
                return Result::Retry;
            }
            if (versionFound) missingProbes=0;
            else if (!kernelMissing && ++missingProbes>=3) kernelMissing=true;
            fields={};
            delay=(std::min)((std::max)(delay*2,2u),250u);
            return Result::Retry;
        }
        missingProbes=0;
        lastUptime=uptime;
        lastWriteField=fields.write;
        // Publish even an empty first position so a break before the second
        // poll can still recover the first newly written message.
        const bool publish=!cursor.valid() || kernelMissing || !data.empty() || lost;
        cursor=next;
        kernelMissing=false;
        delay=data.empty()?(std::min)(delay+1,10u):0u;
        return publish?Result::Publish:Result::Idle;
    }
};

// Guest data is plain text, never a debugger command or a format string.
inline void cleanPrint(std::string& text) {
    for (char& c:text) {
        const auto b=static_cast<unsigned char>(c);
        if ((b<32 && c!='\t' && c!='\n' && c!='\r') || b==127) c=' ';
    }
}

// Leave the offset at the first rejected chunk so a retry cannot replay
// a prefix that the debugger already accepted.
template<class Emit>
bool emitPrint(std::string& data,size_t& pos,Emit emit) {
    if (!pos) cleanPrint(data);
    while (pos<data.size()) {
        char chunk[513];
        size_t n=(std::min)(data.size()-pos,sizeof(chunk)-1);
        // Group lines already in this batch. Never wait for more data.
        // Prefer the last full line at a chunk boundary.
        const auto start=data.data()+pos;
        if(pos+n<data.size()){
            auto end=n;
            while(end && start[end-1]!='\n')--end;
            if(end)n=end;
        }
        std::memcpy(chunk,data.data()+pos,n);
        chunk[n]=0;
        if (!emit(chunk,start[n-1]=='\n' || pos+n==data.size())) return false;
        pos+=n;
    }
    return true;
}
} // namespace exdi
