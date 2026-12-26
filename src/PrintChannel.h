#pragma once
#include "KernelPrint.h"
#include "ProxyStartup.h"
#include <windows.h>
#include <cwchar>
#include <cstring>

namespace exdi {
// One mailbox per local GDB connection. Only the server creates it.
// The proxy acknowledges a batch after copying it into private storage.
class PrintChannel {
    struct Box {
        volatile LONG state; // 0 unconnected, 1 ready, 2 data, 3 unavailable
        volatile LONG retired; // independent of print configuration and acknowledgements
        volatile LONG resumePath; // diagnostic only, never controls execution
        volatile LONG debuggerPid; // WinDbg claims this connection once
        volatile LONG bugCheck,watchStop;
        volatile LONG reloadSymbols;
        volatile LONG savedContext, savedIp;
        volatile LONG discovery;
        volatile LONG pcr;
        volatile LONG kernel; // published only after successful VDKG
        PrintCursor cursor;
        uint32_t length, lost;
        char bytes[65536];
        volatile LONG pathsReady;
        char paths[4096];
        volatile LONG userLength;
        char userBytes[544];
    };
    HANDLE handle=nullptr;
    Box* box=nullptr;
    LONG state() const { return box?InterlockedCompareExchange(&box->state,0,0):0; }
public:
    PrintChannel()=default;
    PrintChannel(const PrintChannel&)=delete;
    PrintChannel& operator=(const PrintChannel&)=delete;
    ~PrintChannel() {
        releaseView();
        if (handle) CloseHandle(handle);
    }
    void releaseView() {
        if (box) UnmapViewOfFile(box);
        box=nullptr;
    }
    bool connect(unsigned port,bool server) {
        if (box) return true;
        wchar_t name[80];
        swprintf_s(name,L"Local\\ExdiVBox.KdPrint.v12.%u",port);
        if (server) {
            handle=CreateFileMappingW(INVALID_HANDLE_VALUE,nullptr,PAGE_READWRITE,0,sizeof(Box),name);
            if (handle && GetLastError()==ERROR_ALREADY_EXISTS) {
                CloseHandle(handle);
                handle=nullptr;
                SetLastError(ERROR_ALREADY_EXISTS);
            }
        } else handle=OpenFileMappingW(FILE_MAP_WRITE,FALSE,name);
        if (!handle) return false;
        box=static_cast<Box*>(MapViewOfFile(handle,FILE_MAP_WRITE,0,0,sizeof(Box)));
        if (!box) { DWORD error=GetLastError(); CloseHandle(handle); handle=nullptr; SetLastError(error); }
        return box!=nullptr;
    }
    // Called only at a debugger stop, with the run worker quiescent.
    void start(PrintCursor cursor) {
        if (!box) return;
        box->cursor=cursor;
        InterlockedExchange(&box->state,1);
    }
    bool publishDebugger(DWORD pid) {
        if (!box || !pid || !InterlockedCompareExchange(&box->discovery,0,0)) return false;
        const auto prior=InterlockedCompareExchange(&box->debuggerPid,static_cast<LONG>(pid),0);
        return !prior || static_cast<DWORD>(prior)==pid;
    }
    bool publishPaths(const char* paths) {
        if(!box || !paths || !*paths || debuggerPid()!=GetCurrentProcessId() ||
           std::strlen(paths)>=sizeof(box->paths))return false;
        if(InterlockedCompareExchange(&box->pathsReady,1,0)!=0)return true;
        std::memcpy(box->paths,paths,std::strlen(paths)+1);
        InterlockedExchange(&box->pathsReady,2);
        return true;
    }
    bool hasPaths() const {
        return box && InterlockedCompareExchange(&box->pathsReady,0,0)==2;
    }
    std::string symbolPaths() const {
        if(!hasPaths())return {};
        std::string s(box->paths,sizeof(box->paths));
        s.resize(std::strlen(s.c_str()));
        return s;
    }
    DWORD debuggerPid() const {
        return box?static_cast<DWORD>(InterlockedCompareExchange(&box->debuggerPid,0,0)):0;
    }
    // A separate view keeps the original session alive during the handshake.
    // Never reopen by port after a disconnect or follow a replacement VM.
    bool shareWith(PrintChannel& other) const {
        if (!box || !handle || other.box) return false;
        other.box=static_cast<Box*>(MapViewOfFile(handle,FILE_MAP_WRITE,0,0,sizeof(Box)));
        return other.box!=nullptr;
    }
    void recordPath(ResumePath path) {
        if (box) InterlockedExchange(&box->resumePath,static_cast<LONG>(path));
    }
    ResumePath takePath() {
        return box?static_cast<ResumePath>(InterlockedExchange(&box->resumePath,0)):ResumePath::None;
    }
    void beginDiscovery() {
        if (box) InterlockedExchange(&box->discovery,1);
    }
    // Distinguish a finished, unsuccessful VDKG from one still in progress.
    void deferDiscovery() {
        if(box && !kernelBase())InterlockedExchange(&box->discovery,2);
    }
    bool discoveryDeferred() const {
        return box && InterlockedCompareExchange(&box->discovery,0,0)==2;
    }
    uint32_t pcrBase() const {
        const auto address=box?static_cast<uint32_t>(InterlockedCompareExchange(&box->pcr,0,0)):0;
        return address?address:kd::X86_PCR_ADDRESS;
    }
    void publishKernel(uint32_t base,uint32_t pcr=kd::X86_PCR_ADDRESS) {
        beginDiscovery();
        if (box) InterlockedExchange(&box->pcr,static_cast<LONG>(pcr));
        if (box) InterlockedExchange(&box->kernel,static_cast<LONG>(base));
    }
    uint32_t kernelBase() const {
        return box?static_cast<uint32_t>(InterlockedCompareExchange(&box->kernel,0,0)):0;
    }
    void retireAttach() {
        if (box) InterlockedExchange(&box->retired,1);
    }
    AttachStop attachStop() const {
        if (!box) return AttachStop::Unknown;
        return InterlockedCompareExchange(&box->retired,0,0)
            ?AttachStop::Retired:AttachStop::Initial;
    }
    void requestSymbols(bool pending) {
        if(box)InterlockedExchange(&box->reloadSymbols,pending?1:0);
    }
    bool symbolsPending() const {
        return box && InterlockedCompareExchange(&box->reloadSymbols,0,0)!=0;
    }
    bool takeSymbols() {
        return box && InterlockedExchange(&box->reloadSymbols,0)!=0;
    }
    void publishContext(uint32_t address,uint32_t ip=0) {
        if(!box)return;
        InterlockedExchange(&box->savedIp,static_cast<LONG>(ip));
        InterlockedExchange(&box->savedContext,static_cast<LONG>(address));
    }
    uint32_t contextIp() const {
        return box?static_cast<uint32_t>(InterlockedCompareExchange(&box->savedIp,0,0)):0;
    }
    uint32_t pendingContext() const {
        return box?static_cast<uint32_t>(InterlockedCompareExchange(&box->savedContext,0,0)):0;
    }
    bool claimContext(uint32_t address) {
        return box && address && static_cast<uint32_t>(InterlockedCompareExchange(
            &box->savedContext,0,static_cast<LONG>(address)))==address;
    }
    void signalWatch(bool hit,bool inferred=false) {
        if(box)InterlockedExchange(&box->watchStop,hit?(inferred?2:1):0);
    }
    LONG pendingWatch() const {
        return box?InterlockedCompareExchange(&box->watchStop,0,0):0;
    }
    void signalBugCheck(uint32_t code) {
        if(box)InterlockedExchange(&box->bugCheck,static_cast<LONG>(code));
    }
    uint32_t pendingBugCheck() const {
        return box?static_cast<uint32_t>(InterlockedCompareExchange(&box->bugCheck,0,0)):0;
    }
    // Single producer and consumer, independent of the kernel ring cursor.
    bool sendUser(const std::string& line) {
        if(!box || line.empty() || line.size()>sizeof(box->userBytes) ||
           InterlockedCompareExchange(&box->userLength,0,0))return false;
        std::memcpy(box->userBytes,line.data(),line.size());
        InterlockedExchange(&box->userLength,static_cast<LONG>(line.size()));
        return true;
    }
    bool receiveUser(std::string& line) {
        if(!box)return false;
        auto n=InterlockedCompareExchange(&box->userLength,0,0);
        if(n<=0 || static_cast<size_t>(n)>sizeof(box->userBytes))return false;
        line.assign(box->userBytes,static_cast<size_t>(n));
        InterlockedExchange(&box->userLength,0);
        return true;
    }
    bool ready() const { return state()==1; }
    unsigned pollDelay(unsigned delay) const {
        const auto status=state();
        if(status==1)return (std::min)(delay,50u);
        // A pending batch is active output. Check for its acknowledgement
        // promptly so the guest does not overwrite a small ring while we sleep.
        return status==2 ? 2u : 20u;
    }
    PrintCursor previous() const { return box->cursor; }
    void unavailable() { InterlockedExchange(&box->state,3); }
    void send(PrintCursor cursor,const std::string& data,bool lost) {
        if (data.size()>sizeof(box->bytes)) return;
        std::memcpy(box->bytes,data.data(),data.size());
        box->length=static_cast<uint32_t>(data.size());
        box->lost=lost;
        box->cursor=cursor;
        InterlockedExchange(&box->state,2);
    }
    bool receive(PrintCursor& cursor,std::string& data,bool& lost) {
        LONG status=state();
        if (status==3) return false;
        if (status==2) {
            const uint32_t n=box->length;
            const PrintCursor next=box->cursor;
            if (n>sizeof(box->bytes) || !next.valid()) return false;
            data.assign(box->bytes,n);
            cursor=next;
            lost=box->lost!=0;
            InterlockedExchange(&box->state,1);
        }
        return true;
    }
};
}
