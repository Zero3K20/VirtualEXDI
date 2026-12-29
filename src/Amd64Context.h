#pragma once
#include <type_traits>
#include <string>
#include <cstdint>
#include <cstddef>
#pragma pack(push,8)
// Legacy IeXdiX86_64Context (Windows Server 2003 exdi.idl), pack 8.
struct EXDI_SEG64 {
    uint64_t SegBase, SegLimit;
    uint32_t SegFlags;
};
struct EXDI_SSE64 {
    uint32_t Reg0, Reg1, Reg2, Reg3;
};
struct CONTEXT_X86_64 {
    struct {
        int32_t fSegmentRegs, fControlRegs, fIntegerRegs, fFloatingPointRegs;
        int32_t fDebugRegs, fSegmentDescriptors, fSSERegisters, fSystemRegisters;
    } RegGroupSelection;
    uint32_t SegCs, SegSs, SegGs, SegFs, SegEs, SegDs;
    uint64_t ModeFlags, EFlags, Rbp, Rip, Rsp;
    uint64_t Rax, Rbx, Rcx, Rdx, Rsi, Rdi;
    uint64_t R8, R9, R10, R11, R12, R13, R14, R15;
    uint32_t ControlWord, StatusWord, TagWord, ErrorOffset, ErrorSelector, DataOffset, DataSelector;
    uint8_t RegisterArea[80];
    uint64_t Dr0, Dr1, Dr2, Dr3, Dr6, Dr7;
    EXDI_SEG64 DescriptorCs, DescriptorSs, DescriptorGs, DescriptorFs, DescriptorEs, DescriptorDs;
    uint64_t IDTBase, IDTLimit, GDTBase, GDTLimit;
    uint32_t SelLDT;
    EXDI_SEG64 SegLDT;
    uint32_t SelTSS;
    EXDI_SEG64 SegTSS;
    uint64_t RegCr0, RegCr2, RegCr3, RegCr4, RegCr8;
    uint32_t RegMXCSR;
    EXDI_SSE64 RegSSE[16];
};
#pragma pack(pop)
static_assert(sizeof(CONTEXT_X86_64)==912 && offsetof(CONTEXT_X86_64,Rip)==80 &&
              offsetof(CONTEXT_X86_64,Dr0)==320 && offsetof(CONTEXT_X86_64,RegCr0)==608 &&
              offsetof(CONTEXT_X86_64,RegSSE)==652,"Invalid legacy AMD64 context ABI");

namespace exdi {
// Shared read/write order. ModeFlags describes the current CS, not a register.
template<class Visit>
bool visitCore(CONTEXT_X86_64& c,Visit visit){
    const auto& groups=c.RegGroupSelection;
    if(groups.fControlRegs && !(visit("rip",c.Rip) && visit("rsp",c.Rsp) &&
        visit("rbp",c.Rbp) && visit("eflags",c.EFlags)))return false;
    if((groups.fControlRegs || groups.fSegmentRegs) &&
       !(visit("cs",c.SegCs) && visit("ss",c.SegSs)))return false;
    if(groups.fSegmentRegs && !(visit("ds",c.SegDs) && visit("es",c.SegEs) &&
        visit("fs",c.SegFs) && visit("gs",c.SegGs)))return false;
    return !groups.fIntegerRegs ||
        (visit("rax",c.Rax) && visit("rbx",c.Rbx) && visit("rcx",c.Rcx) &&
         visit("rdx",c.Rdx) && visit("rsi",c.Rsi) && visit("rdi",c.Rdi) &&
         visit("r8",c.R8) && visit("r9",c.R9) && visit("r10",c.R10) &&
         visit("r11",c.R11) && visit("r12",c.R12) && visit("r13",c.R13) &&
         visit("r14",c.R14) && visit("r15",c.R15));
}

template<class Registers>
bool readCore(CONTEXT_X86_64& c,const Registers& registers){
    if(!visitCore(c,[&](const char* name,auto& value){
        auto it=registers.find(name);
        if(it==registers.end() || (sizeof(value)==4 && it->second>UINT32_MAX))return false;
        value=static_cast<std::remove_reference_t<decltype(value)>>(it->second);
        return true;
    }))return false;
    // Windows compatibility-mode CS has D set. Native CS has L set.
    auto attr=registers.find("cs_attr");
    auto cs=registers.find("cs");
    const bool compat=attr==registers.end()?(cs!=registers.end() && cs->second==0x23):(attr->second&0x2000)==0;
    c.ModeFlags=4u|(compat?1u:2u);
    return true;
}

// Legacy dbgeng derives address width from DescriptorCs.SegFlags, even
// when ModeFlags supplies the CPU mode. VBox attributes use the same bits.
template<class Registers>
void readDescriptors(CONTEXT_X86_64& c,const Registers& regs,bool requested){
    auto field=[&](const std::string& key,auto& dest){
        auto it=regs.find(key);
        if(it==regs.end() || (sizeof(dest)==4 && it->second>UINT32_MAX))return false;
        dest=static_cast<std::remove_reference_t<decltype(dest)>>(it->second);
        return true;
    };
    auto segment=[&](const std::string& key,EXDI_SEG64& desc){
        bool ok=field(key+"_base",desc.SegBase);
        ok=field(key+"_lim",desc.SegLimit) && ok;
        return field(key+"_attr",desc.SegFlags) && ok;
    };
    c.DescriptorCs={};
    bool complete=segment("cs",c.DescriptorCs);
    uint32_t cs=c.SegCs;
    field("cs",cs);
    auto& flags=c.DescriptorCs.SegFlags;
    if((flags&0x98)!=0x98 || !(flags&0x6000) || (flags&0x6000)==0x6000){
        // Windows x64 flat code selectors, including WOW64. Never infer
        // compatibility mode from the low bits of the instruction pointer.
        if(cs==0x10 || cs==0x33 || cs==0x23){
            c.DescriptorCs={0,UINT32_MAX,cs==0x10?0xa09bu:cs==0x33?0xa0fbu:0xc0fbu};
            complete=true;
        }
    }
    if(flags&0x2000)c.ModeFlags=6;
    else if(flags&0x4000)c.ModeFlags=5;
    if(!requested)return;
    complete=segment("ss",c.DescriptorSs) && complete;
    complete=segment("gs",c.DescriptorGs) && complete;
    complete=segment("fs",c.DescriptorFs) && complete;
    complete=segment("es",c.DescriptorEs) && complete;
    complete=segment("ds",c.DescriptorDs) && complete;
    complete=field("idtr_base",c.IDTBase) && complete;
    complete=field("idtr_lim",c.IDTLimit) && complete;
    complete=field("gdtr_base",c.GDTBase) && complete;
    complete=field("gdtr_lim",c.GDTLimit) && complete;
    complete=field("ldtr",c.SelLDT) && complete;
    complete=segment("ldtr",c.SegLDT) && complete;
    complete=field("tr",c.SelTSS) && complete;
    complete=segment("tr",c.SegTSS) && complete;
    c.RegGroupSelection.fSegmentDescriptors=complete;
}

inline bool sameDescriptors(const CONTEXT_X86_64& a,const CONTEXT_X86_64& b){
    auto same=[](const EXDI_SEG64& x,const EXDI_SEG64& y){
        return x.SegBase==y.SegBase && x.SegLimit==y.SegLimit && x.SegFlags==y.SegFlags;
    };
    return same(a.DescriptorCs,b.DescriptorCs) && same(a.DescriptorSs,b.DescriptorSs) &&
        same(a.DescriptorDs,b.DescriptorDs) && same(a.DescriptorEs,b.DescriptorEs) &&
        same(a.DescriptorFs,b.DescriptorFs) && same(a.DescriptorGs,b.DescriptorGs) &&
        a.GDTBase==b.GDTBase && a.GDTLimit==b.GDTLimit &&
        a.IDTBase==b.IDTBase && a.IDTLimit==b.IDTLimit &&
        a.SelLDT==b.SelLDT && same(a.SegLDT,b.SegLDT) &&
        a.SelTSS==b.SelTSS && same(a.SegTSS,b.SegTSS);
}

inline bool narrowedKernelRip(uint64_t before,uint64_t after){
    return before>=0xffff800000000000ULL &&
           (after==uint16_t(before) || after==uint32_t(before));
}
}
