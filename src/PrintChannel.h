#pragma once
#include "KernelPrint.h"
#include "StopMessages.h"
#include "ProxyStartup.h"
#include <windows.h>
#include <cwchar>
#include <cstring>

namespace exdi {
// One mailbox per local GDB connection. Only the server creates it.
// The proxy acknowledges a batch after copying it into private storage.
class PrintChannel {
    // One run worker produces and one proxy consumes. A spare slot
    // distinguishes an empty queue from four batches awaiting delivery.
    static constexpr unsigned slots=5,directSlots=33;
    struct Batch {
        PrintCursor cursor;
        uint32_t length,lost;
        char bytes[65536];
    };
    struct Box {
        volatile LONG state; // 0 unconnected, 1 streaming, 3 unavailable
        volatile LONG retired; // independent of print configuration and acknowledgements
        volatile LONG resumePath; // diagnostic only, never controls execution
        volatile LONG debuggerPid; // WinDbg claims this connection once
        volatile LONG bugCheck,watchStop;
        volatile LONG kernelStop;
        char stopText[1200];
        volatile LONG reloadSymbols;
        volatile LONG savedContext, savedIp;
        volatile LONG discovery;
        volatile LONG pcr;
        volatile LONG kernel; // published only after successful VDKG
        PrintCursor cursor;
        volatile LONG head,tail;
        Batch batches[slots];
        volatile LONG directPrint;
        volatile LONG userHead,userTail;
        struct DirectLine { uint32_t length; char bytes[544]; } direct[directSlots];
    };
    HANDLE handle=nullptr;
    HANDLE published=nullptr;
    void notify() const {
        if(published)SetEvent(published);
    }
    Box* box=nullptr;
    unsigned head() const {return static_cast<unsigned>(InterlockedCompareExchange(&box->head,0,0));}
    unsigned tail() const {return static_cast<unsigned>(InterlockedCompareExchange(&box->tail,0,0));}
    LONG state() const { return box?InterlockedCompareExchange(&box->state,0,0):0; }
public:
    PrintChannel()=default;
    PrintChannel(const PrintChannel&)=delete;
    PrintChannel& operator=(const PrintChannel&)=delete;
    ~PrintChannel() {
        releaseView();
        if (published) CloseHandle(published);
        if (handle) CloseHandle(handle);
    }
    void releaseView() {
        if (box) UnmapViewOfFile(box);
        box=nullptr;
    }
    bool connect(unsigned port,bool server) {
        if (box) return true;
        wchar_t name[80];
        swprintf_s(name,L"Local\\ExdiVBox.KdPrint.v17.%u",port);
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
        if(box){
            // The mapping is authoritative. This auto-reset event is only a
            // wakeup hint and can coalesce multiple publications.
            swprintf_s(name,L"Local\\ExdiVBox.KdPrint.v17.Data.%u",port);
            published=CreateEventW(nullptr,FALSE,FALSE,name);
        }
        return box!=nullptr;
    }
    DWORD waitForOutput(DWORD timeout) const {
        return published?WaitForSingleObject(published,timeout):WAIT_FAILED;
    }
    // Called only at a debugger stop, with the run worker quiescent.
    void start(PrintCursor cursor) {
        if (!box) return;
        box->cursor=cursor;
        InterlockedExchange(&box->head,0);
        InterlockedExchange(&box->tail,0);
        InterlockedExchange(&box->state,1);
    }
    bool publishDebugger(DWORD pid) {
        if (!box || !pid || !InterlockedCompareExchange(&box->discovery,0,0)) return false;
        const auto prior=InterlockedCompareExchange(&box->debuggerPid,static_cast<LONG>(pid),0);
        return !prior || static_cast<DWORD>(prior)==pid;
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
    // Separate from both print queues. Publish only after the CPU stops.
    void signalKernelStop(const std::string& text,StopNotice notice=StopNotice::Kernel){
        if(!box)return;
        InterlockedExchange(&box->kernelStop,0);
        if(text.empty())return;
        const size_t n=(std::min)(text.size(),sizeof(box->stopText)-1);
        std::memcpy(box->stopText,text.data(),n);
        box->stopText[n]=0;
        InterlockedExchange(&box->kernelStop,static_cast<LONG>(notice));
        notify();
    }
    StopNotice kernelNotice() const {
        return box?static_cast<StopNotice>(InterlockedCompareExchange(&box->kernelStop,0,0)):StopNotice::None;
    }
    bool pendingKernelStop() const {return kernelNotice()!=StopNotice::None;}
    std::string kernelStopText() const {
        if(!pendingKernelStop())return {};
        return std::string(box->stopText,strnlen_s(box->stopText,sizeof(box->stopText)));
    }
    void signalWatch(bool hit,bool inferred=false) {
        if(box)InterlockedExchange(&box->watchStop,hit?(inferred?2:1):0);
        if(hit)notify();
    }
    LONG pendingWatch() const {
        return box?InterlockedCompareExchange(&box->watchStop,0,0):0;
    }
    void signalBugCheck(uint32_t code) {
        if(box)InterlockedExchange(&box->bugCheck,static_cast<LONG>(code));
        if(code)notify();
    }
    uint32_t pendingBugCheck() const {
        return box?static_cast<uint32_t>(InterlockedCompareExchange(&box->bugCheck,0,0)):0;
    }
    // Single producer and consumer, independent of the kernel ring cursor.
    // While the legacy trap owns output, the stopped proxy must not replay
    // those same messages from the guest circular buffer.
    bool directPrint() const {
        return box && InterlockedCompareExchange(&box->directPrint,0,0)!=0;
    }
    void directPrint(bool active){
        if(box)InterlockedExchange(&box->directPrint,active?1:0);
    }
    // SPSC queue. Keep the producer independent of WinDbg callback latency.
    bool sendUser(const std::string& line) {
        if(!box || line.empty() || line.size()>sizeof(box->direct[0].bytes))return false;
        const auto h=static_cast<unsigned>(InterlockedCompareExchange(&box->userHead,0,0));
        const auto t=static_cast<unsigned>(InterlockedCompareExchange(&box->userTail,0,0));
        if(h>=directSlots || t>=directSlots || (t+1)%directSlots==h)return false;
        auto& item=box->direct[t];
        std::memcpy(item.bytes,line.data(),line.size());
        item.length=static_cast<uint32_t>(line.size());
        InterlockedExchange(&box->userTail,static_cast<LONG>((t+1)%directSlots));
        notify();
        return true;
    }
    bool receiveUser(std::string& line) {
        if(!box)return false;
        auto h=static_cast<unsigned>(InterlockedCompareExchange(&box->userHead,0,0));
        const auto stop=static_cast<unsigned>(InterlockedCompareExchange(&box->userTail,0,0));
        if(h>=directSlots || stop>=directSlots || h==stop)return false;
        line.clear();
        while(h!=stop){
            const auto& item=box->direct[h];
            const auto n=item.length;
            if(!n || n>sizeof(item.bytes)){line.clear();return false;}
            line.append(item.bytes,n);
            h=(h+1)%directSlots;
        }
        InterlockedExchange(&box->userHead,static_cast<LONG>(h));
        return true;
    }
    bool ready() const {
        if(state()!=1)return false;
        const auto h=head(),t=tail();
        return h<slots && t<slots && (t+1)%slots!=h;
    }
    unsigned pollDelay(unsigned delay) const {
        if(state()!=1)return 20u;
        return ready()?(std::min)(delay,50u):1u;
    }
    PrintCursor previous() const { return box->cursor; }
    void unavailable() { if(box)InterlockedExchange(&box->state,3); }
    void send(PrintCursor cursor,const std::string& data,bool lost) {
        if(!ready() || data.size()>sizeof(Batch::bytes))return;
        const auto t=tail();
        if(t>=slots)return;
        auto& batch=box->batches[t];
        std::memcpy(batch.bytes,data.data(),data.size());
        batch.length=static_cast<uint32_t>(data.size());
        batch.lost=lost;
        batch.cursor=cursor;
        box->cursor=cursor;
        InterlockedExchange(&box->tail,static_cast<LONG>((t+1)%slots));
        notify();
    }
    bool receive(PrintCursor& cursor,std::string& data,bool& lost) {
        const auto status=state();
        if(status!=1)return status!=3;
        auto h=head();
        const auto stop=tail();
        if(h>=slots || stop>=slots)return false;
        if(h==stop)return true;
        // Copy only the published snapshot. Release slots together, after
        // the proxy owns the bytes, so failed DbgEng delivery is retryable.
        data.clear();
        lost=false;
        PrintCursor next;
        while(h!=stop){
            const auto& batch=box->batches[h];
            const auto n=batch.length;
            next=batch.cursor;
            if(n>sizeof(batch.bytes) || !next.valid()){data.clear();return false;}
            data.append(batch.bytes,n);
            lost=lost || batch.lost!=0;
            h=(h+1)%slots;
        }
        cursor=next;
        InterlockedExchange(&box->head,static_cast<LONG>(h));
        return true;
    }
};
}
