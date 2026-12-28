#pragma once
#include <type_traits>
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
}
