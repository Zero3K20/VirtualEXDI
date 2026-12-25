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
    ULONGLONG retryAt=0,nextSymbolPath=0;
    PrintCursor cursor;
    PrintChannel channel;
    unsigned port=1234;
    bool streaming=false;
    void drain(IDebugControl* ctl,IDebugClient* client=nullptr) {
        if (!streaming) return;
        try {
            std::string data;
            bool lost=false;
            if (!channel.receive(cursor,data,lost)) {
                streaming=false;
                warning(ctl,"Live KdPrint reads unavailable. Collecting at stops.");
                return;
            }
            if (lost) warning(ctl,"Earlier KdPrint output overwritten.");
            if (!data.empty()) print(ctl,data,client);
        } catch (...) { warning(ctl,"Unable to display live KdPrint output."); }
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
    static void print(IDebugControl* ctl,std::string& data,IDebugClient* client=nullptr) {
        cleanPrint(data);
        for (size_t pos=0;pos<data.size();) {
            char chunk[513];
            size_t n=(std::min)(data.size()-pos,sizeof(chunk)-1);
            // Forward complete lines immediately and preserve partial lines
            // verbatim, including prints without a terminating newline.
            const auto start=data.data()+pos;
            const auto lf=static_cast<const char*>(std::memchr(start,'\n',n));
            if (lf) n=static_cast<size_t>(lf-start)+1;
            std::memcpy(chunk,data.data()+pos,n);
            chunk[n]=0;
            pos+=n;
            ctl->ControlledOutput(DEBUG_OUTCTL_ALL_CLIENTS,DEBUG_OUTPUT_NORMAL,"%s",chunk);
            if (client && (lf || pos==data.size())) client->FlushCallbacks();
        }
    }
    void warning(IDebugControl* ctl,const char* message) {
        if (!warned)
            ctl->ControlledOutput(DEBUG_OUTCTL_ALL_CLIENTS,DEBUG_OUTPUT_WARNING,
                                  "[ExdiVBox] %s\n",message);
        warned=true;
    }
    void readRing(IDebugDataSpaces* mem,IDebugSymbols* symbols,IDebugControl* ctl) {
        PrintCursor now;
        std::string data;
        bool lost=false;
        failedAddress=0;
        auto reader=[this,mem](uint32_t address,void* dest,uint32_t length){
            return read(mem,address,dest,length);
        };
        const char* api=lookup(mem,symbols,now,false);
        const char* pdb=api?lookup(mem,symbols,now,true):nullptr;
        const char* raw=nullptr;
        if(pdb){
            ULONG64 addr=0;
            uint32_t symbol=0;
            if(symbols && symbols->GetOffsetByName("nt!KdDebuggerDataBlock",&addr)==S_OK)
                kd::isKernelPointer(addr,symbol);
            failedAddress=0;
            raw=discoverPrint(reader,now,nullptr,nullptr,channel.pcrBase(),symbol);
            if(!raw)failedAddress=0;
        }
        const bool first=!cursor.valid();
        if (raw || !collectPrint(cursor,now,reader,data,lost)) {
            char detail[320];
            if (raw)
                std::snprintf(detail,sizeof(detail),"KdPrint lookup failed (DbgEng: %s, PDB: %s, direct: %s).",api,pdb,raw);
            else
                std::snprintf(detail,sizeof(detail),"KdPrint data read failed (base=%08X size=%X write=%08X).",
                              now.base,now.size,now.write);
            if (failedAddress) {
                const size_t used=std::strlen(detail);
                std::snprintf(detail+used,sizeof(detail)-used,
                              " Failed read at %08X returned 0x%08lX (%lu/%lu bytes).",
                              failedAddress,static_cast<unsigned long>(lastHr),
                              static_cast<unsigned long>(transferred),static_cast<unsigned long>(requested));
            }
            warning(ctl,detail);
            return;
        }
        warned=false;
        if (first && data.empty())
            ctl->ControlledOutput(DEBUG_OUTCTL_ALL_CLIENTS,DEBUG_OUTPUT_NORMAL,
                                  "[ExdiVBox] KdPrint buffer located, currently empty.\n");
        if (lost) warning(ctl,"KdPrint buffer reset or earlier messages overwritten/truncated.");
        if (!data.empty()) {
            ctl->ControlledOutput(DEBUG_OUTCTL_ALL_CLIENTS,DEBUG_OUTPUT_NORMAL,"[ExdiVBox] KdPrint\n");
            print(ctl,data);
            if (data.back()!='\n')
                ctl->ControlledOutput(DEBUG_OUTCTL_ALL_CLIENTS,DEBUG_OUTPUT_NORMAL,"\n");
        }
    }
    void disconnect() {
        if (serial!=INVALID_HANDLE_VALUE) CloseHandle(serial);
        serial=INVALID_HANDLE_VALUE;
        retryAt=GetTickCount64()+1000;
    }
public:
    explicit KernelOutput(unsigned slot=0) {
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
    void offerSymbols(IUnknown* client) {
        if(GetTickCount64()<nextSymbolPath)return;
        if(channel.hasPaths() || !identifyDebugger())return;
        nextSymbolPath=GetTickCount64()+500;
        IDebugSymbols* symbols=nullptr;
        if(client->QueryInterface(__uuidof(IDebugSymbols),reinterpret_cast<void**>(&symbols))!=S_OK)return;
        char paths[4096]{};
        if(symbols->GetSymbolPath(paths,sizeof(paths),nullptr)==S_OK)channel.publishPaths(paths);
        symbols->Release();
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
        drain(ctl);
        IDebugDataSpaces* mem=nullptr;
        if (client->QueryInterface(__uuidof(IDebugDataSpaces),reinterpret_cast<void**>(&mem))!=S_OK)
            return;
        IDebugSymbols* symbols=nullptr;
        client->QueryInterface(__uuidof(IDebugSymbols),reinterpret_cast<void**>(&symbols));
        try { readRing(mem,symbols,ctl); }
        catch (...) { warning(ctl,"Unable to collect kernel messages."); }
        if (symbols) symbols->Release();
        mem->Release();
        streaming=channel.connect(port,false);
        if (streaming) channel.start(cursor);
        else warning(ctl,"Live KdPrint channel unavailable. Collecting at stops.");
    }
    bool symbolsPending() const { return channel.symbolsPending(); }
    bool takeSymbols() { return channel.takeSymbols(); }
    uint32_t pendingContext() const { return channel.pendingContext(); }
    uint32_t contextIp() const { return channel.contextIp(); }
    bool claimContext(uint32_t address) { return channel.claimContext(address); }
    uint32_t pendingBugCheck() const { return channel.pendingBugCheck(); }
    void acknowledgeBugCheck() { channel.signalBugCheck(0); }
    bool polling() const { return streaming; }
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
