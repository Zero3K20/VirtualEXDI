#pragma once
// Legacy EXDI 1.0 ABI declarations transcribed from Microsoft's XP SP1 exdi.idl.
// Original: https://github.com/tongzx/nt5src/blob/master/Source/XPSP1/NT/sdktools/debuggers/exdi/exdi.idl
// Keep method order and native pointer signatures exactly aligned with that IDL.
#include <windows.h>
#include <objbase.h>
#include <unknwn.h>
#include <cstddef>
#pragma pack(push, 8)
using ADDRESS_TYPE = LONGLONG;
constexpr HRESULT EXDI_E_NOTIMPL = static_cast<HRESULT>(0xE0824001L);
constexpr HRESULT EXDI_E_NOLASTEXCEPTION = static_cast<HRESULT>(0xE0820002L);
constexpr HRESULT EXDI_E_ACCESSVIOLATION = static_cast<HRESULT>(0xE0820008L);
constexpr HRESULT EXDI_E_COMMUNICATION = static_cast<HRESULT>(0xE0820001L);

// Match the native MSVC IDL layout and keep the original constant names.
static_assert(sizeof(int)==4, "Legacy EXDI requires 32-bit enums");
enum class RUN_STATUS_TYPE : int { rsRunning, rsHalted, rsError, rsUnknown };
constexpr auto rsRunning = RUN_STATUS_TYPE::rsRunning;
constexpr auto rsHalted = RUN_STATUS_TYPE::rsHalted;
constexpr auto rsError = RUN_STATUS_TYPE::rsError;
constexpr auto rsUnknown = RUN_STATUS_TYPE::rsUnknown;
enum class HALT_REASON_TYPE : int { hrNone, hrUser, hrException, hrBp, hrStep, hrUnknown };
constexpr auto hrNone = HALT_REASON_TYPE::hrNone;
constexpr auto hrUser = HALT_REASON_TYPE::hrUser;
constexpr auto hrException = HALT_REASON_TYPE::hrException;
constexpr auto hrBp = HALT_REASON_TYPE::hrBp;
constexpr auto hrStep = HALT_REASON_TYPE::hrStep;
constexpr auto hrUnknown = HALT_REASON_TYPE::hrUnknown;
enum class CBP_KIND : int { cbptAlgo, cbptHW, cbptSW };
constexpr auto cbptAlgo = CBP_KIND::cbptAlgo;
constexpr auto cbptHW = CBP_KIND::cbptHW;
constexpr auto cbptSW = CBP_KIND::cbptSW;
enum class DATA_ACCESS_TYPE : int { daWrite = 0, daRead = 1, daBoth = 2 };
constexpr auto daWrite = DATA_ACCESS_TYPE::daWrite;
constexpr auto daRead = DATA_ACCESS_TYPE::daRead;
constexpr auto daBoth = DATA_ACCESS_TYPE::daBoth;
enum class MEM_TYPE : int { mtVirtual, mtPhysicalOrPeriIO, mtContext };
constexpr auto mtVirtual = MEM_TYPE::mtVirtual;
constexpr auto mtPhysicalOrPeriIO = MEM_TYPE::mtPhysicalOrPeriIO;
constexpr auto mtContext = MEM_TYPE::mtContext;
enum class EXCEPTION_DEFAULT_ACTION_TYPE : int { edaIgnore, edaNotify, edaStop };
constexpr auto edaIgnore = EXCEPTION_DEFAULT_ACTION_TYPE::edaIgnore;
constexpr auto edaNotify = EXCEPTION_DEFAULT_ACTION_TYPE::edaNotify;
constexpr auto edaStop = EXCEPTION_DEFAULT_ACTION_TYPE::edaStop;
struct EXCEPTION_TYPE { DWORD dwCode; ADDRESS_TYPE Address; };
struct EXCEPTION_DESCRIPTION_TYPE { DWORD dwExceptionCode; EXCEPTION_DEFAULT_ACTION_TYPE efd; wchar_t szDescription[60]; };
struct DEBUG_ACCESS_CAPABILITIES_STRUCT {
    BOOL fWriteCBPWhileRunning, fReadCBPWhileRunning;
    BOOL fWriteDBPWhileRunning, fReadDBPWhileRunning;
    BOOL fWriteVMWhileRunning, fReadVMWhileRunning;
    BOOL fWritePMWhileRunning, fReadPMWhileRunning;
    BOOL fWriteRegWhileRunning, fReadRegWhileRunning;
};
struct GLOBAL_TARGET_INFO_STRUCT {
    DWORD TargetProcessorFamily;
    DEBUG_ACCESS_CAPABILITIES_STRUCT dbc;
    LPOLESTR szTargetName;
    LPOLESTR szProbeName;
};
struct BREAKPOINT_SUPPORT_TYPE {
    BOOL fCodeBpBypassCountSupported;
    BOOL fDataBpBypassCountSupported;
    BOOL fDataBpSupported;
    BOOL fDataBpMaskableAddress;
    BOOL fDataBpMaskableData;
    BOOL fDataBpDataWidthSpecifiable;
    BOOL fDataBpReadWriteSpecifiable;
    BOOL fDataBpDataMatchSupported;
};
struct IeXdiCodeBreakpoint;
struct __declspec(uuid("47486F67-6461-6C65-5844-495357507400")) IeXdiDataBreakpoint : IUnknown {
    virtual HRESULT STDMETHODCALLTYPE GetAttributes(ADDRESS_TYPE*,ADDRESS_TYPE*,DWORD*,DWORD*,BYTE*,MEM_TYPE*,BYTE*,DATA_ACCESS_TYPE*,DWORD*,DWORD*,BOOL*)=0;
    virtual HRESULT STDMETHODCALLTYPE SetState(BOOL,BOOL)=0;
};
struct IeXdiEnumCodeBreakpoint;
struct __declspec(uuid("47486F67-6461-6C65-5844-495345575074")) IeXdiEnumDataBreakpoint : IUnknown {
    virtual HRESULT STDMETHODCALLTYPE Next(DWORD,IeXdiDataBreakpoint**,DWORD*)=0;
    virtual HRESULT STDMETHODCALLTYPE Skip(DWORD)=0;
    virtual HRESULT STDMETHODCALLTYPE Reset()=0;
    virtual HRESULT STDMETHODCALLTYPE GetCount(DWORD*)=0;
    virtual HRESULT STDMETHODCALLTYPE GetNext(IeXdiDataBreakpoint**)=0;
    virtual HRESULT STDMETHODCALLTYPE DisableAll()=0;
    virtual HRESULT STDMETHODCALLTYPE EnableAll()=0;
};
struct IeXdiClientNotifyRunChg;
struct IeXdiClientNotifyMemChg;

struct __declspec(uuid("47486F67-6461-6C65-5844-495352435201")) IeXdiServer : IUnknown {
    virtual HRESULT STDMETHODCALLTYPE GetTargetInfo(GLOBAL_TARGET_INFO_STRUCT*) = 0;
    virtual HRESULT STDMETHODCALLTYPE SetDebugMode(DWORD) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetExceptionDescriptionList(DWORD, EXCEPTION_DESCRIPTION_TYPE*, DWORD*) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetErrorDescription(HRESULT, LPOLESTR*) = 0;
    virtual HRESULT STDMETHODCALLTYPE SetWaitOnConcurentUse(BOOL) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetRunStatus(RUN_STATUS_TYPE*, HALT_REASON_TYPE*, ADDRESS_TYPE*, DWORD*) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetLastException(EXCEPTION_TYPE*) = 0;
    virtual HRESULT STDMETHODCALLTYPE Run() = 0;
    virtual HRESULT STDMETHODCALLTYPE Halt() = 0;
    virtual HRESULT STDMETHODCALLTYPE DoSingleStep() = 0;
    virtual HRESULT STDMETHODCALLTYPE DoMultipleStep(DWORD) = 0;
    virtual HRESULT STDMETHODCALLTYPE DoRangeStep(ADDRESS_TYPE, ADDRESS_TYPE) = 0;
    virtual HRESULT STDMETHODCALLTYPE Reboot() = 0;
    virtual HRESULT STDMETHODCALLTYPE GetBpSupport(BREAKPOINT_SUPPORT_TYPE*) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetNbCodeBpAvail(DWORD*, DWORD*) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetNbDataBpAvail(DWORD*) = 0;
    virtual HRESULT STDMETHODCALLTYPE AddCodeBreakpoint(ADDRESS_TYPE, CBP_KIND, MEM_TYPE, DWORD, DWORD, IeXdiCodeBreakpoint**) = 0;
    virtual HRESULT STDMETHODCALLTYPE DelCodeBreakpoint(IeXdiCodeBreakpoint*) = 0;
    virtual HRESULT STDMETHODCALLTYPE AddDataBreakpoint(ADDRESS_TYPE, ADDRESS_TYPE, DWORD, DWORD, BYTE, MEM_TYPE, BYTE, DATA_ACCESS_TYPE, DWORD, IeXdiDataBreakpoint**) = 0;
    virtual HRESULT STDMETHODCALLTYPE DelDataBreakpoint(IeXdiDataBreakpoint*) = 0;
    virtual HRESULT STDMETHODCALLTYPE EnumAllCodeBreakpoints(IeXdiEnumCodeBreakpoint**) = 0;
    virtual HRESULT STDMETHODCALLTYPE EnumAllDataBreakpoints(IeXdiEnumDataBreakpoint**) = 0;
    virtual HRESULT STDMETHODCALLTYPE EnumCodeBreakpointsInAddrRange(ADDRESS_TYPE, ADDRESS_TYPE, IeXdiEnumCodeBreakpoint**) = 0;
    virtual HRESULT STDMETHODCALLTYPE EnumDataBreakpointsInAddrRange(ADDRESS_TYPE, ADDRESS_TYPE, IeXdiEnumDataBreakpoint**) = 0;
    virtual HRESULT STDMETHODCALLTYPE StartNotifyingRunChg(IeXdiClientNotifyRunChg*, DWORD*) = 0;
    virtual HRESULT STDMETHODCALLTYPE StopNotifyingRunChg(DWORD) = 0;
    virtual HRESULT STDMETHODCALLTYPE ReadVirtualMemory(ADDRESS_TYPE, DWORD, BYTE, BYTE*, DWORD*) = 0;
    virtual HRESULT STDMETHODCALLTYPE WriteVirtualMemory(ADDRESS_TYPE, DWORD, BYTE, const BYTE*, DWORD*) = 0;
    virtual HRESULT STDMETHODCALLTYPE ReadPhysicalMemoryOrPeriphIO(ADDRESS_TYPE, BYTE, DWORD, BYTE, BYTE*) = 0;
    virtual HRESULT STDMETHODCALLTYPE WritePhysicalMemoryOrPeriphIO(ADDRESS_TYPE, BYTE, DWORD, BYTE, const BYTE*) = 0;
    virtual HRESULT STDMETHODCALLTYPE StartNotifyingMemChg(IeXdiClientNotifyMemChg*, DWORD*) = 0;
    virtual HRESULT STDMETHODCALLTYPE StopNotifyingMemChg(DWORD) = 0;
    virtual HRESULT STDMETHODCALLTYPE Ioctl(DWORD, const BYTE*, DWORD, DWORD*, BYTE*) = 0;
};

// Legacy x86 register context as defined in the XP SP1 IDL. It is not the
// newer EXDI v3 CONTEXT_X86_EX layout.
struct CONTEXT_X86 {
    struct { BOOL fSegmentRegs; BOOL fControlRegs; BOOL fIntegerRegs; BOOL fFloatingPointRegs; BOOL fDebugRegs; } RegGroupSelection;
    DWORD SegCs, SegSs, SegGs, SegFs, SegEs, SegDs;
    DWORD EFlags, Ebp, Eip, Esp;
    DWORD Eax, Ebx, Ecx, Edx, Esi, Edi;
    DWORD ControlWord, StatusWord, TagWord, ErrorOffset, ErrorSelector, DataOffset, DataSelector;
    BYTE RegisterArea[80];
    DWORD Cr0NpxState;
    DWORD Dr0, Dr1, Dr2, Dr3, Dr6, Dr7;
};
using PCONTEXT_X86 = CONTEXT_X86*;
static_assert(sizeof(CONTEXT_X86) == 220, "Legacy EXDI x86 context layout mismatch");
static_assert(offsetof(CONTEXT_X86, SegCs) == 20 && offsetof(CONTEXT_X86, EFlags) == 44 && offsetof(CONTEXT_X86, Eax) == 60, "Legacy EXDI x86 field offsets mismatch");

struct X86_SEG_DESC_INFO { DWORD Base, Limit, Flags; };
struct X86_SSE_REG { DWORD Reg0, Reg1, Reg2, Reg3; };
constexpr size_t X86_NUM_SSE_REGS = 8;
struct CONTEXT_X86_EX {
    struct {
        BOOL fSegmentRegs, fControlRegs, fIntegerRegs, fFloatingPointRegs;
        BOOL fDebugRegs, fSegmentDescriptors, fSSERegisters, fSystemRegisters;
    } RegGroupSelection;
    DWORD SegCs, SegSs, SegGs, SegFs, SegEs, SegDs;
    DWORD EFlags, Ebp, Eip, Esp;
    DWORD Eax, Ebx, Ecx, Edx, Esi, Edi;
    DWORD ControlWord, StatusWord, TagWord, ErrorOffset, ErrorSelector, DataOffset, DataSelector;
    BYTE RegisterArea[80];
    DWORD Cr0NpxState;
    DWORD Dr0, Dr1, Dr2, Dr3, Dr6, Dr7;
    X86_SEG_DESC_INFO DescriptorCs, DescriptorSs, DescriptorGs;
    X86_SEG_DESC_INFO DescriptorFs, DescriptorEs, DescriptorDs;
    DWORD IdtBase, IdtLimit, GdtBase, GdtLimit;
    DWORD Ldtr;
    X86_SEG_DESC_INFO DescriptorLdtr;
    DWORD Tr;
    X86_SEG_DESC_INFO DescriptorTr;
    DWORD Cr0, Cr2, Cr3, Cr4;
    DWORD Mxcsr;
    X86_SSE_REG Sse[X86_NUM_SSE_REGS];
};
using PCONTEXT_X86_EX = CONTEXT_X86_EX*;
static_assert(sizeof(CONTEXT_X86_EX) == 500, "Legacy extended EXDI x86 context layout mismatch");
static_assert(offsetof(CONTEXT_X86_EX, SegCs) == 32 &&
              offsetof(CONTEXT_X86_EX, Cr0) == 352 &&
              offsetof(CONTEXT_X86_EX, Mxcsr) == 368 &&
              offsetof(CONTEXT_X86_EX, Sse) == 372,
              "Legacy extended EXDI x86 field offsets mismatch");

struct __declspec(uuid("47486F67-6461-6C65-5844-495358383643")) IeXdiX86Context : IUnknown {
    virtual HRESULT STDMETHODCALLTYPE GetContext(PCONTEXT_X86) = 0;
    virtual HRESULT STDMETHODCALLTYPE SetContext(CONTEXT_X86) = 0;
};
struct __declspec(uuid("353BA159-FF30-4AF9-86AE-393809FEF440")) IeXdiX86ExContext : IUnknown {
    virtual HRESULT STDMETHODCALLTYPE GetContext(PCONTEXT_X86_EX) = 0;
    virtual HRESULT STDMETHODCALLTYPE SetContext(CONTEXT_X86_EX) = 0;
};
struct __declspec(uuid("47486F67-6461-6C65-5844-49434E525343")) IeXdiClientNotifyRunChg : IUnknown {
    virtual HRESULT STDMETHODCALLTYPE NotifyRunStateChange(RUN_STATUS_TYPE, HALT_REASON_TYPE, ADDRESS_TYPE, DWORD) = 0;
};
struct __declspec(uuid("47486F67-6461-6C65-5844-49434E4D4300")) IeXdiClientNotifyMemChg : IUnknown {
    virtual HRESULT STDMETHODCALLTYPE NotifyMemoryChange(MEM_TYPE, ADDRESS_TYPE, BYTE, DWORD, BYTE) = 0;
};
#pragma pack(pop)

#include "Amd64Context.h"
struct __declspec(uuid("4795B125-6CDE-4E76-B8D3-D5ED69ECE739")) IeXdiX86_64Context : IUnknown {
    virtual HRESULT STDMETHODCALLTYPE GetContext(CONTEXT_X86_64*) = 0;
    virtual HRESULT STDMETHODCALLTYPE SetContext(CONTEXT_X86_64) = 0;
};
