#pragma once
#include "KernelPrint.h"
#include <windows.h>
#include <dbgeng.h>
#include <cwchar>
#include <cstring>

namespace exdi {
class KernelOutput {
    wchar_t source[256]{};
    HANDLE serial=INVALID_HANDLE_VALUE;
    ULONGLONG retryAt=0;
    PrintCursor cursor;
    bool warned=false;
    bool live() const { return source[0]==L'\\'; }
    static ULONG64 x86(uint32_t addr) { return 0xffffffff00000000ULL|addr; }
    static bool read(IDebugDataSpaces* mem,uint32_t addr,void* data,ULONG count) {
        ULONG done=0;
        return addr>=0x80000000u && uint64_t(addr)+count<=0x100000000ULL &&
            mem->ReadVirtualUncached(x86(addr),data,count,&done)==S_OK && done==count;
    }
    static bool field(IDebugDataSpaces* mem,IDebugSymbols* symbols,ULONG index,
                      const char* name,uint32_t& value) {
        ULONG64 addr=0;
        ULONG done=0;
        if (mem->ReadDebuggerData(index,&addr,sizeof(addr),&done)==S_OK &&
            (done==4 || done==8) && ((addr>>32)==0 || (addr>>32)==0xffffffffu) &&
            read(mem,static_cast<uint32_t>(addr),&value,sizeof(value))) return true;
        return symbols && symbols->GetOffsetByName(name,&addr)==S_OK &&
               ((addr>>32)==0 || (addr>>32)==0xffffffffu) &&
               read(mem,static_cast<uint32_t>(addr),&value,sizeof(value));
    }
    static void print(IDebugControl* ctl,std::string& data) {
        cleanPrint(data);
        for (size_t pos=0;pos<data.size();pos+=512) {
            char chunk[513];
            const size_t n=(std::min)(data.size()-pos,sizeof(chunk)-1);
            std::memcpy(chunk,data.data()+pos,n);
            chunk[n]=0;
            ctl->ControlledOutput(DEBUG_OUTCTL_ALL_CLIENTS,DEBUG_OUTPUT_NORMAL,"%s",chunk);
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
        if (!field(mem,symbols,DEBUG_DATA_KdPrintCircularBufferPtrAddr,"nt!KdPrintCircularBuffer",now.base) ||
            !field(mem,symbols,DEBUG_DATA_KdPrintBufferSizeAddr,"nt!KdPrintBufferSize",now.size) ||
            !field(mem,symbols,DEBUG_DATA_KdPrintWritePointerAddr,"nt!KdPrintWritePointer",now.write) ||
            !field(mem,symbols,DEBUG_DATA_KdPrintRolloverCountAddr,"nt!KdPrintRolloverCount",now.wraps) ||
            !collectPrint(cursor,now,[mem](uint32_t addr,char* dest,uint32_t n){
                return read(mem,addr,dest,n);
            },data,lost)) {
            warning(ctl,"KdPrint buffer unavailable. Check nt symbols or configure a serial pipe.");
            return;
        }
        warned=false;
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
    KernelOutput() {
        DWORD size=sizeof(source);
        LONG rc=RegGetValueW(HKEY_LOCAL_MACHINE,L"SOFTWARE\\ExdiVBox",L"EXDIVBOX_DEBUG_OUTPUT",
                             RRF_RT_REG_SZ,nullptr,source,&size);
        if (rc==ERROR_FILE_NOT_FOUND) wcscpy_s(source,L"buffer");
        else if (rc!=ERROR_SUCCESS || (_wcsicmp(source,L"buffer") &&
                 (_wcsnicmp(source,L"\\\\.\\pipe\\",9) || !source[9]))) source[0]=0;
    }
    ~KernelOutput() { disconnect(); }
    KernelOutput(const KernelOutput&)=delete;
    KernelOutput& operator=(const KernelOutput&)=delete;
    bool active() const { return source[0]!=0; }
    void stopped(IDebugClient* client,IDebugControl* ctl) {
        if (!active() || live()) return;
        IDebugDataSpaces* mem=nullptr;
        if (client->QueryInterface(__uuidof(IDebugDataSpaces),reinterpret_cast<void**>(&mem))!=S_OK)
            return;
        IDebugSymbols* symbols=nullptr;
        client->QueryInterface(__uuidof(IDebugSymbols),reinterpret_cast<void**>(&symbols));
        try { readRing(mem,symbols,ctl); }
        catch (...) { warning(ctl,"Unable to collect kernel messages."); }
        if (symbols) symbols->Release();
        mem->Release();
    }
    void pump(IDebugControl* ctl) {
        if (!live() || GetTickCount64()<retryAt) return;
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
