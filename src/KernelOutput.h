#pragma once
#include "PrintChannel.h"
#include <windows.h>
#include <dbgeng.h>
#include <cwchar>
#include <cstring>
#include <cstdio>

namespace exdi {
class KernelOutput {
    wchar_t source[256]{};
    HANDLE serial=INVALID_HANDLE_VALUE;
    ULONGLONG retryAt=0;
    PrintCursor cursor;
    PrintChannel channel;
    unsigned port=1234;
    bool streaming=false;
    void (*diagnostic)(const char*,HRESULT);
    std::string pending;
    size_t offset=0;
    bool rejected=false,reported=false;
    bool deliver(IDebugControl* ctl,IDebugClient* client) {
        if (pending.empty()) return true;
        const HRESULT hr=print(ctl,pending,client,&offset);
        if (FAILED(hr)) {
            if (!rejected && diagnostic) diagnostic("KdPrint ControlledOutput failed, retaining unsent bytes",hr);
            rejected=true;
            return false;
        }
        if ((!reported || rejected) && diagnostic) {
            char message[96];
            std::snprintf(message,sizeof(message),"KdPrint DbgEng accepted batch bytes=%zu",pending.size());
            diagnostic(message,hr);
        }
        reported=true;
        rejected=false;
        pending.clear();
        offset=0;
        return true;
    }
    bool drain(IDebugControl* ctl,IDebugClient* client) {
        try {
            // Finish the local batch before acknowledging another mailbox.
            if (!deliver(ctl,client)) return false;
            if (channel.receiveUser(pending) && !deliver(ctl,client)) return false;
            if (!streaming) return true;
            bool lost=false;
            if (!channel.receive(cursor,pending,lost)) {
                streaming=false;
                warning(ctl,"Live KdPrint reads unavailable. Collecting at stops.");
                return true;
            }
            if (lost) warning(ctl,"Earlier KdPrint output overwritten.");
            return deliver(ctl,client);
        } catch (...) {
            warning(ctl,"Unable to display live KdPrint output.");
            return false;
        }
    }
    bool warned=false;
    bool live() const { return source[0]==L'\\'; }
    static ULONG64 x86(uint32_t addr) { return 0xffffffff00000000ULL|addr; }
    uint32_t failedAddress=0;
    HRESULT lastHr=S_OK;
    ULONG transferred=0,requested=0;
    bool read(IDebugDataSpaces* mem,uint32_t addr,void* data,ULONG count) {
        if (addr<0x80000000u || uint64_t(addr)+count>0x100000000ULL) return false;
        auto dest=static_cast<unsigned char*>(data);
        while (count) {
            const ULONG chunk=(std::min)(count,static_cast<ULONG>(4096-(addr&4095u)));
            ULONG done=0;
            HRESULT hr=mem->ReadVirtualUncached(x86(addr),dest,chunk,&done);
            if (hr!=S_OK || done!=chunk) {
                done=0;
                hr=mem->ReadVirtual(x86(addr),dest,chunk,&done);
            }
            if (hr!=S_OK || done!=chunk) {
                lastHr=hr;
                failedAddress=addr;
                transferred=done;
                requested=chunk;
                return false;
            }
            dest+=chunk;
            addr+=chunk;
            count-=chunk;
        }
        return true;
    }
    bool field(IDebugDataSpaces* mem,IDebugSymbols* symbols,ULONG index,
               const char* name,uint32_t& value,bool byName) {
        ULONG64 addr=0;
        ULONG done=0;
        if (byName) {
            if (!symbols || symbols->GetOffsetByName(name,&addr)!=S_OK) return false;
        } else if (mem->ReadDebuggerData(index,&addr,sizeof(addr),&done)!=S_OK ||
                   (done!=4 && done!=8)) return false;
        return ((addr>>32)==0 || (addr>>32)==0xffffffffu) &&
               read(mem,static_cast<uint32_t>(addr),&value,sizeof(value));
    }
    const char* lookup(IDebugDataSpaces* mem,IDebugSymbols* symbols,PrintCursor& c,bool byName) {
        if (!field(mem,symbols,DEBUG_DATA_KdPrintCircularBufferPtrAddr,"nt!KdPrintCircularBuffer",c.base,byName))
            return "base";
        if (!field(mem,symbols,DEBUG_DATA_KdPrintBufferSizeAddr,"nt!KdPrintBufferSize",c.size,byName))
            return "size";
        if (!field(mem,symbols,DEBUG_DATA_KdPrintWritePointerAddr,"nt!KdPrintWritePointer",c.write,byName))
            return "write pointer";
        if (!field(mem,symbols,DEBUG_DATA_KdPrintRolloverCountAddr,"nt!KdPrintRolloverCount",c.wraps,byName))
            return "wrap count";
        return c.valid()?nullptr:"invalid cursor";
    }
    static HRESULT print(IDebugControl* ctl,std::string& data,IDebugClient* client=nullptr,
                         size_t* offset=nullptr) {
        size_t local=0;
        HRESULT hr=S_OK;
        auto& pos=offset?*offset:local;
        const auto begin=pos;
        emitPrint(data,pos,[&](const char* chunk,bool) {
            hr=ctl->ControlledOutput(DEBUG_OUTCTL_ALL_CLIENTS,DEBUG_OUTPUT_NORMAL,"%s",chunk);
            return !FAILED(hr);
        });
        // Flush accepted output once, even if a later chunk was rejected.
        if(client && pos!=begin)client->FlushCallbacks();
        return hr;
    }
    void warning(IDebugControl* ctl,const char* message) {
        if (!warned)
            ctl->ControlledOutput(DEBUG_OUTCTL_ALL_CLIENTS,DEBUG_OUTPUT_WARNING,
                                  "[ExdiVBox] %s\n",message);
        warned=true;
    }
    static bool stillStopped(IDebugControl* ctl) {
        ULONG status=DEBUG_STATUS_NO_DEBUGGEE;
        return ctl->GetExecutionStatus(&status)==S_OK && status==DEBUG_STATUS_BREAK;
    }
    void readRing(IDebugDataSpaces* mem,IDebugSymbols* symbols,IDebugControl* ctl) {
        PrintCursor now;
        std::string data;
        bool lost=false;
        failedAddress=0;
        auto reader=[this,mem](uint32_t address,void* dest,uint32_t length){
            return read(mem,address,dest,length);
        };
        const bool initial=!cursor.valid() && channel.attachStop()==AttachStop::Initial;
        // Match the running reader's KDBG layout before trying DbgEng or
        // symbols. A different view can invalidate a perfectly good cursor.
        const char* raw=discoverPrint(reader,now,nullptr,nullptr,channel.pcrBase());
        const char* api=raw?lookup(mem,symbols,now,false):nullptr;
        const char* pdb=api?lookup(mem,symbols,now,true):nullptr;
        // A fallback lookup must not replace the live mapping with a
        // different ring and trigger a fresh history read on the next GO.
        if(raw && !pdb && streaming && cursor.valid() &&
           (cursor.base!=now.base || cursor.size!=now.size))return;
        // WinDbg can resume during symbol lookup or a memory read. Keep
        // the shared live cursor authoritative when the stop has expired.
        PrintCursor next=cursor;
        const bool collected=!pdb && collectPrint(next,now,reader,data,lost,
            initial?PrintHistory::Retained:PrintHistory::DeltaOnly);
        if (!stillStopped(ctl)) return;
        if (!collected) {
            char detail[320];
            if (pdb)
                std::snprintf(detail,sizeof(detail),"KdPrint lookup failed (DbgEng: %s, PDB: %s, direct: %s).",api,pdb,raw);
            else
                std::snprintf(detail,sizeof(detail),"KdPrint data read failed (base=%08X size=%X write=%08X).",
                              now.base,now.size,now.write);
            if (failedAddress) {
                const size_t used=std::strlen(detail);
                std::snprintf(detail+used,sizeof(detail)-used,
                              " Last read at %08X returned 0x%08lX (%lu/%lu bytes).",
                              failedAddress,static_cast<unsigned long>(lastHr),
                              static_cast<unsigned long>(transferred),static_cast<unsigned long>(requested));
            }
            warning(ctl,detail);
            return;
        }
        cursor=next;
        warned=false;
        if (initial && data.empty())
            ctl->ControlledOutput(DEBUG_OUTCTL_ALL_CLIENTS,DEBUG_OUTPUT_NORMAL,
                                  "[ExdiVBox] KdPrint buffer located, currently empty.\n");
        if (lost) warning(ctl,"KdPrint buffer reset or earlier messages overwritten/truncated.");
        if (!data.empty()) {
            if(initial)ctl->ControlledOutput(DEBUG_OUTCTL_ALL_CLIENTS,DEBUG_OUTPUT_NORMAL,"[ExdiVBox] KdPrint\n");
            pending.swap(data);
            const bool newline=pending.back()!='\n';
            if (deliver(ctl,nullptr) && newline)
                ctl->ControlledOutput(DEBUG_OUTCTL_ALL_CLIENTS,DEBUG_OUTPUT_NORMAL,"\n");
        }
    }
    void disconnect() {
        if (serial!=INVALID_HANDLE_VALUE) CloseHandle(serial);
        serial=INVALID_HANDLE_VALUE;
        retryAt=GetTickCount64()+1000;
    }
public:
    explicit KernelOutput(unsigned slot=0,void (*logger)(const char*,HRESULT)=nullptr)
        : diagnostic(logger) {
        wchar_t number[16]{};
        DWORD bytes=sizeof(number);
        if (RegGetValueW(HKEY_LOCAL_MACHINE,L"SOFTWARE\\ExdiVBox",L"EXDIVBOX_PORT",
                         RRF_RT_REG_SZ,nullptr,number,&bytes)==ERROR_SUCCESS)
            port=wcstoul(number,nullptr,10);
        port=channelKey(slot,port);
        DWORD size=sizeof(source);
        LONG rc=RegGetValueW(HKEY_LOCAL_MACHINE,L"SOFTWARE\\ExdiVBox",L"EXDIVBOX_DEBUG_OUTPUT",
                             RRF_RT_REG_SZ,nullptr,source,&size);
        if (rc==ERROR_FILE_NOT_FOUND) wcscpy_s(source,L"buffer");
        else if (rc!=ERROR_SUCCESS || (_wcsicmp(source,L"buffer") &&
                 (_wcsnicmp(source,L"\\\\.\\pipe\\",9) || !source[9]))) source[0]=0;
        // A machine-wide serial pipe cannot identify a VM. Keep the
        // per-session KdPrint ring for automatic sessions in serial mode.
        if(slot && live())wcscpy_s(source,L"buffer");
    }
    ~KernelOutput() { disconnect(); }
    KernelOutput(const KernelOutput&)=delete;
    KernelOutput& operator=(const KernelOutput&)=delete;
    AttachStop attachStop() {
        channel.connect(port,false);
        return channel.attachStop();
    }
    bool identifyDebugger() {
        return channel.connect(port,false) && channel.publishDebugger(GetCurrentProcessId());
    }
    void recordPath(ResumePath path) {
        if (path!=ResumePath::None) identifyDebugger();
        channel.recordPath(path);
    }
    uint32_t kernelBase() const { return channel.kernelBase(); }
    bool deferredAttach() const {
        return channel.discoveryDeferred() && channel.debuggerPid()==GetCurrentProcessId()
            && channel.attachStop()==AttachStop::Initial && !channel.kernelBase();
    }
    // The AMD64 producer initializes its own queue while halted.
    bool joinAmd64(){
        if(!identifyDebugger())return false;
        streaming=true;
        return true;
    }
    void waitAmd64(){
        if(channel.waitForOutput(50)==WAIT_FAILED)Sleep(50);
    }
    void prepareRunning() {
        // Start with an empty cursor so the run worker collects the retained
        // ring even if WinDbg never enters the stopped inspection path.
        if (active() && !live() && !streaming && channel.connect(port,false)) {
            channel.start(cursor);
            streaming=true;
        }
    }
    bool active() const { return source[0]!=0; }
    void stopped(IDebugClient* client,IDebugControl* ctl) {
        if (!active() || live()) return;
        if (!drain(ctl,client) || !stillStopped(ctl) || channel.directPrint()) return;
        IDebugDataSpaces* mem=nullptr;
        if (client->QueryInterface(__uuidof(IDebugDataSpaces),reinterpret_cast<void**>(&mem))!=S_OK)
            return;
        IDebugSymbols* symbols=nullptr;
        client->QueryInterface(__uuidof(IDebugSymbols),reinterpret_cast<void**>(&symbols));
        try { readRing(mem,symbols,ctl); }
        catch (...) { warning(ctl,"Unable to collect kernel messages."); }
        if (symbols) symbols->Release();
        mem->Release();
        if (!stillStopped(ctl)) return;
        streaming=channel.connect(port,false);
        if (streaming) channel.start(cursor);
        else warning(ctl,"Live KdPrint channel unavailable. Collecting at stops.");
    }
    bool symbolsPending() const { return channel.symbolsPending(); }
    bool takeSymbols() { return channel.takeSymbols(); }
    uint32_t pendingContext() const { return channel.pendingContext(); }
    uint32_t contextIp() const { return channel.contextIp(); }
    bool claimContext(uint32_t address) { return channel.claimContext(address); }
    LONG pendingWatch() const { return channel.pendingWatch(); }
    void acknowledgeWatch() { channel.signalWatch(false); }
    bool pendingKernelStop() const {return channel.pendingKernelStop();}
    bool kernelNeedsInterrupt() const {return needsInterrupt(channel.kernelNotice());}
    void reportKernelStop(IDebugControl* control){
        const auto notice=channel.kernelNotice();
        auto text=channel.kernelStopText();
        if(text.empty())return;
        // A generic DbgBreakPoint can be part of a bugcheck. Query only
        // after WinDbg has stopped, including on AMD64 guests.
        if(notice==StopNotice::Kernel){
            ULONG code=0;
            ULONG64 args[4]{};
            if(control->ReadBugCheckData(&code,&args[0],&args[1],&args[2],&args[3])==S_OK && code)
                text=bugCheckBanner(code,args,control->IsPointer64Bit()==S_OK)+"\n"+text;
        }
        if(FAILED(control->ControlledOutput(DEBUG_OUTCTL_ALL_CLIENTS,DEBUG_OUTPUT_NORMAL,
                                           "%s\n",text.c_str())))return;
        channel.signalKernelStop({});
        if(notice==StopNotice::Manual)return;
        // Use only a fixed command, never interpret text from guest memory.
        ULONG status=0;
        if(control->GetExecutionStatus(&status)==S_OK && status==DEBUG_STATUS_BREAK)
        {
            if(notice==StopNotice::InlineAssert){
                control->Execute(DEBUG_OUTCTL_ALL_CLIENTS,"ln @$ip",DEBUG_EXECUTE_NOT_LOGGED);
                if(control->GetExecutionStatus(&status)!=S_OK || status!=DEBUG_STATUS_BREAK)return;
            }
            const HRESULT hr=control->Execute(DEBUG_OUTCTL_ALL_CLIENTS,"kv",DEBUG_EXECUTE_NOT_LOGGED);
            if(diagnostic)diagnostic("Kernel breakpoint stack trace",hr);
        }
    }
    uint32_t pendingBugCheck() const { return channel.pendingBugCheck(); }
    void acknowledgeBugCheck() { channel.signalBugCheck(0); }
    bool polling() const { return streaming; }
    ULONG dispatchTimeout() const {
        // Missing event handles retain the original DbgEng wait. Always
        // dispatch callbacks, including under continuous output.
        return channel.waitForOutput(2)==WAIT_FAILED?2u:0u;
    }
    void pump(IDebugControl* ctl,IDebugClient* client=nullptr) {
        if (!live()) { drain(ctl,client); return; }
        if (GetTickCount64()<retryAt) return;
        if (serial==INVALID_HANDLE_VALUE) {
            serial=CreateFileW(source,GENERIC_READ,0,nullptr,OPEN_EXISTING,
                               SECURITY_SQOS_PRESENT|SECURITY_IDENTIFICATION,nullptr);
            if (serial==INVALID_HANDLE_VALUE) {
                warning(ctl,"Waiting for local serial output pipe.");
                disconnect(); return;
            }
            warned=false;
        }
        // Sole reader. Never wait for serial input or write to the guest UART.
        for (int batch=0;batch<4;++batch) {
            DWORD available=0,got=0;
            if (!PeekNamedPipe(serial,nullptr,0,nullptr,&available,nullptr)) { disconnect(); return; }
            if (!available) return;
            char block[4096];
            if (!ReadFile(serial,block,(std::min)(available,4096UL),&got,nullptr) || !got) {
                disconnect(); return;
            }
            try { std::string data(block,got); print(ctl,data); }
            catch (...) { disconnect(); return; }
        }
    }
};
} // namespace exdi
