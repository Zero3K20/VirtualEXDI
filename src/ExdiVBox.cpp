// ExdiVBox 0.3.8: diagnostic legacy EXDI 1.0 COM server backed by the verified GDB/RSP transport.
#include "GdbBackend.h"
#include "ExdiLegacyAbi.h"
#include "KdVersion.h"
#include <new>
#include <cstring>
#include <cwchar>

static const CLSID CLSID_ExdiVBox={0xa8dbef92,0x8f0a,0x4a29,{0x87,0xf6,0xff,0xaa,0x88,0xa8,0xc8,0x21}};
static const wchar_t regPath[]=L"Software\\Classes\\CLSID\\{A8DBEF92-8F0A-4A29-87F6-FFAA88A8C821}";
static HMODULE module=nullptr;
static volatile LONG objects=0,locks=0;
#define API HRESULT STDMETHODCALLTYPE
#define GUARDED(...) try { __VA_ARGS__ } catch(const std::bad_alloc&) { return E_OUTOFMEMORY; } catch(...) { trace(L"Unhandled C++ exception",E_FAIL); return E_FAIL; }
#define REG(field,name) do { uint64_t value=0; HRESULT x=vbox.reg(L##name,value); traceContextRegister(L##name,x); if(FAILED(x))return x; p->field=static_cast<DWORD>(value); } while(0)

static wchar_t* taskString(const wchar_t* s) {
    const size_t bytes=(wcslen(s)+1)*sizeof(wchar_t);
    auto p=static_cast<wchar_t*>(CoTaskMemAlloc(bytes));
    if(p) memcpy(p,s,bytes);
    return p;
}
static void traceContextRegister(const wchar_t* name,HRESULT hr) {
    wchar_t message[128];
    _snwprintf_s(message,_countof(message),_TRUNCATE,
        L"GetContext register %s result=0x%08lX",name,static_cast<unsigned long>(hr));
    trace(message,hr);
}
static void traceIoctlBytes(const wchar_t* label,const BYTE* bytes,DWORD count) {
    for(DWORD offset=0;offset<count;){
        wchar_t message[160];
        size_t used=static_cast<size_t>(_snwprintf_s(message,_countof(message),_TRUNCATE,
            L"Ioctl %s +%08lX:",label,static_cast<unsigned long>(offset)));
        const DWORD end=(count-offset<16)?count:offset+16;
        for(DWORD i=offset;i<end && used<_countof(message)-4;++i)
            used+=static_cast<size_t>(_snwprintf_s(message+used,_countof(message)-used,_TRUNCATE,
                L" %02X",static_cast<unsigned>(bytes[i])));
        trace(message);
        offset=end;
    }
}
static HRESULT exdiReadFailure(HRESULT hr) {
    return FAILED(hr) ? EXDI_E_ACCESSVIOLATION : hr;
}

class Server final : public IeXdiServer, public IeXdiX86Context, public IeXdiX86ExContext {
    volatile LONG refs=1;
    GdbBackend vbox;
    ComRef<IeXdiClientNotifyRunChg> runListener;
    ComRef<IeXdiClientNotifyMemChg> memListener;
    bool x64;
    bool haltNotificationPending=false;
    HRESULT ready() {
        if(x64) return EXDI_E_NOTIMPL; // XP SP1 legacy IDL has no AMD64 context interface.
        return vbox.ensure();
    }
    HRESULT readSegmentDescriptor(const x86::TableRegister& gdtr,
                                  const x86::TableRegister& ldtrTable,
                                  DWORD selector,const wchar_t* name,
                                  X86_SEG_DESC_INFO& result) {
        ZeroMemory(&result,sizeof(result));
        if((selector&0xfffc)==0){
            wchar_t message[96];
            _snwprintf_s(message,_countof(message),_TRUNCATE,
                L"Descriptor %s selector=0x%04lX is null",name,
                static_cast<unsigned long>(selector));
            trace(message);
            return S_OK;
        }
        const x86::TableRegister& table=(selector&4)?ldtrTable:gdtr;
        uint32_t address=0;
        if(!x86::descriptorAddress(gdtr,ldtrTable,selector,address)){
            wchar_t message[192];
            _snwprintf_s(message,_countof(message),_TRUNCATE,
                L"Descriptor %s selector=0x%04lX table=%s base=0x%08lX limit=0x%04lX address invalid",
                name,static_cast<unsigned long>(selector),(selector&4)?L"LDT":L"GDT",
                static_cast<unsigned long>(table.base),static_cast<unsigned long>(table.limit));
            trace(message,HRESULT_FROM_WIN32(ERROR_INVALID_DATA));
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        }
        wchar_t request[192];
        _snwprintf_s(request,_countof(request),_TRUNCATE,
            L"Descriptor %s selector=0x%04lX table=%s base=0x%08lX limit=0x%04lX address=0x%08lX",
            name,static_cast<unsigned long>(selector),(selector&4)?L"LDT":L"GDT",
            static_cast<unsigned long>(table.base),static_cast<unsigned long>(table.limit),
            static_cast<unsigned long>(address));
        trace(request);
        std::vector<uint8_t> bytes;
        HRESULT hr=vbox.readRaw(address,8,bytes);
        if(FAILED(hr)){
            wchar_t message[128];
            _snwprintf_s(message,_countof(message),_TRUNCATE,
                L"Descriptor %s memory read failed at 0x%08lX",
                name,static_cast<unsigned long>(address));
            trace(message,hr);
            if(hr==HRESULT_FROM_WIN32(ERROR_BUSY)||!vbox.isHealthy())return hr;
            return exdiReadFailure(hr);
        }
        if(bytes.size()!=8){
            wchar_t message[128];
            _snwprintf_s(message,_countof(message),_TRUNCATE,
                L"Descriptor %s read returned %llu bytes; expected 8",
                name,static_cast<unsigned long long>(bytes.size()));
            trace(message,HRESULT_FROM_WIN32(ERROR_PARTIAL_COPY));
            return EXDI_E_ACCESSVIOLATION;
        }
        wchar_t raw[96];
        _snwprintf_s(raw,_countof(raw),_TRUNCATE,
            L"Descriptor %s bytes: %02X %02X %02X %02X %02X %02X %02X %02X",
            name,bytes[0],bytes[1],bytes[2],bytes[3],bytes[4],bytes[5],bytes[6],bytes[7]);
        trace(raw);
        x86::SegmentDescriptor descriptor;
        if(!x86::decodeSegmentDescriptor(bytes.data(),bytes.size(),descriptor)){
            wchar_t message[96];
            _snwprintf_s(message,_countof(message),_TRUNCATE,
                L"Descriptor %s bytes could not be decoded",name);
            trace(message,HRESULT_FROM_WIN32(ERROR_INVALID_DATA));
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        }
        result.Base=descriptor.base;
        result.Limit=descriptor.limit;
        result.Flags=descriptor.flags;
        wchar_t decoded[160];
        _snwprintf_s(decoded,_countof(decoded),_TRUNCATE,
            L"Descriptor %s decoded base=0x%08lX limit=0x%08lX flags=0x%08lX",
            name,static_cast<unsigned long>(result.Base),static_cast<unsigned long>(result.Limit),
            static_cast<unsigned long>(result.Flags));
        trace(decoded);
        return S_OK;
    }
public:
    explicit Server(bool a):x64(a){InterlockedIncrement(&objects);}
    ~Server(){InterlockedDecrement(&objects);}
    API QueryInterface(REFIID iid,void** out) override {
        if(!out)return E_POINTER; *out=nullptr;
        const wchar_t* interfaceName=L"unknown interface";
        if(iid==IID_IUnknown)interfaceName=L"IUnknown";
        else if(iid==__uuidof(IeXdiServer))interfaceName=L"IeXdiServer";
        else if(iid==__uuidof(IeXdiX86Context))interfaceName=L"IeXdiX86Context";
        else if(iid==__uuidof(IeXdiX86ExContext))interfaceName=L"IeXdiX86ExContext";
        if(iid==IID_IUnknown || iid==__uuidof(IeXdiServer)) *out=static_cast<IeXdiServer*>(this);
        else if(iid==__uuidof(IeXdiX86Context) && !x64) *out=static_cast<IeXdiX86Context*>(this);
        else if(iid==__uuidof(IeXdiX86ExContext) && !x64) *out=static_cast<IeXdiX86ExContext*>(this);
        HRESULT hr=*out?S_OK:E_NOINTERFACE;
        wchar_t g[64]={},msg[160]={}; StringFromGUID2(iid,g,_countof(g));
        _snwprintf_s(msg,_countof(msg),_TRUNCATE,L"Legacy QueryInterface %s IID=%s",interfaceName,g);
        trace(msg,hr);
        if(*out)AddRef(); return hr;
    }
    ULONG STDMETHODCALLTYPE AddRef() override {return InterlockedIncrement(&refs);}
    ULONG STDMETHODCALLTYPE Release() override {LONG n=InterlockedDecrement(&refs);if(!n)delete this;return n;}

    API GetTargetInfo(GLOBAL_TARGET_INFO_STRUCT* p) override {GUARDED(
        trace(L"IeXdiServer::GetTargetInfo entered");
        if(!p)return E_POINTER; ZeroMemory(p,sizeof(*p));
        HRESULT hr=ready(); if(FAILED(hr))return hr;
        p->TargetProcessorFamily=0; // PROCESSOR_FAMILY_X86 in the XP SP1 IDL.
        // The adapter supports resume/interrupt, but no access while running or BP resources.
        p->szTargetName=taskString(L"VirtualBox x86 guest");
        p->szProbeName=taskString(L"ExdiVBox 0.3.8 legacy EXDI / GDB-RSP");
        if(!p->szTargetName||!p->szProbeName){CoTaskMemFree(p->szTargetName);CoTaskMemFree(p->szProbeName);ZeroMemory(p,sizeof(*p));return E_OUTOFMEMORY;}
        wchar_t info[512];
        _snwprintf_s(info,_countof(info),_TRUNCATE,
            L"GetTargetInfo values: ProcessorFamily=%lu dbc={%d,%d,%d,%d,%d,%d,%d,%d,%d,%d} TargetName=VirtualBox x86 guest ProbeName=ExdiVBox legacy GDB-RSP",
            static_cast<unsigned long>(p->TargetProcessorFamily),
            p->dbc.fWriteCBPWhileRunning,p->dbc.fReadCBPWhileRunning,
            p->dbc.fWriteDBPWhileRunning,p->dbc.fReadDBPWhileRunning,
            p->dbc.fWriteVMWhileRunning,p->dbc.fReadVMWhileRunning,
            p->dbc.fWritePMWhileRunning,p->dbc.fReadPMWhileRunning,
            p->dbc.fWriteRegWhileRunning,p->dbc.fReadRegWhileRunning);
        trace(info);
        trace(L"IeXdiServer::GetTargetInfo completed");
        return S_OK;
    )}
    API SetDebugMode(DWORD mode) override {wchar_t m[96];_snwprintf_s(m,_countof(m),_TRUNCATE,L"IeXdiServer::SetDebugMode mode=%lu",static_cast<unsigned long>(mode));trace(m);return S_OK;}
    API GetExceptionDescriptionList(DWORD capacity,EXCEPTION_DESCRIPTION_TYPE* table,DWORD* total) override {
        if(!total)return E_POINTER; *total=0; if(capacity && !table)return E_POINTER; return S_OK;
    }
    API GetErrorDescription(HRESULT error,LPOLESTR* out) override {
        if(!out)return E_POINTER; *out=nullptr; wchar_t text[96]; _snwprintf_s(text,_countof(text),_TRUNCATE,L"ExdiVBox HRESULT 0x%08lX",static_cast<unsigned long>(error));
        *out=taskString(text); return *out?S_OK:E_OUTOFMEMORY;
    }
    API SetWaitOnConcurentUse(BOOL) override {return S_OK;}
    API GetRunStatus(RUN_STATUS_TYPE* status,HALT_REASON_TYPE* reason,ADDRESS_TYPE* pc,DWORD* exceptionCode) override {GUARDED(
        trace(L"IeXdiServer::GetRunStatus entered");
        if(!status||!reason||!pc||!exceptionCode)return E_POINTER;
        *status=rsUnknown;*reason=hrUnknown;*pc=0;*exceptionCode=0;
        HRESULT hr=ready();if(FAILED(hr))return hr;
        bool running=false,failed=false,userStop=false;uint64_t ip=0;
        hr=vbox.runStatus(running,failed,userStop,ip);if(FAILED(hr))return hr;
        if(failed){*status=rsError;*reason=hrUnknown;return S_OK;}
        *status=running?rsRunning:rsHalted;
        *reason=running?hrNone:(userStop?hrUser:hrException);
        *pc=static_cast<ADDRESS_TYPE>(static_cast<DWORD>(ip));
        wchar_t m[160];_snwprintf_s(m,_countof(m),_TRUNCATE,L"IeXdiServer::GetRunStatus %s PC=0x%08lX",running?L"running":L"halted",static_cast<unsigned long>(static_cast<DWORD>(ip)));trace(m);return S_OK;
    )}
    API GetLastException(EXCEPTION_TYPE* p) override {if(!p)return E_POINTER;ZeroMemory(p,sizeof(*p));return EXDI_E_NOLASTEXCEPTION;
    }
    API Run() override {GUARDED(
        HRESULT hr=ready();if(FAILED(hr))return hr;
        hr=vbox.run();if(hr==S_OK)haltNotificationPending=true;
        trace(L"IeXdiServer::Run",hr);return hr;
    )}
    API Halt() override {GUARDED(
        HRESULT hr=ready();if(FAILED(hr))return hr;
        hr=vbox.halt();trace(L"IeXdiServer::Halt",hr);
        if(FAILED(hr)||!haltNotificationPending)return hr;
        bool running=false,failed=false,userStop=false;uint64_t ip=0;
        hr=vbox.runStatus(running,failed,userStop,ip);if(FAILED(hr))return hr;
        if(running||failed)return E_FAIL;
        haltNotificationPending=false;
        IeXdiClientNotifyRunChg* listener=runListener.get();
        if(listener){
            listener->AddRef();
            HRESULT notified=listener->NotifyRunStateChange(rsHalted,userStop?hrUser:hrException,
                static_cast<ADDRESS_TYPE>(static_cast<DWORD>(ip)),0);
            listener->Release();
            trace(L"IeXdiClientNotifyRunChg::NotifyRunStateChange halted",notified);
        }else trace(L"Halt completed without a registered run-state listener");
        return hr;
    )}
    API DoSingleStep() override {return EXDI_E_NOTIMPL;}
    API DoMultipleStep(DWORD) override {return EXDI_E_NOTIMPL;}
    API DoRangeStep(ADDRESS_TYPE,ADDRESS_TYPE) override {return EXDI_E_NOTIMPL;}
    API Reboot() override {return EXDI_E_NOTIMPL;}
    API GetBpSupport(BREAKPOINT_SUPPORT_TYPE* p) override {if(!p)return E_POINTER;ZeroMemory(p,sizeof(*p));return S_OK;}
    API GetNbCodeBpAvail(DWORD* hw,DWORD* sw) override {if(!hw||!sw)return E_POINTER;*hw=*sw=0;return S_OK;}
    API GetNbDataBpAvail(DWORD* n) override {if(!n)return E_POINTER;*n=0;return S_OK;}
    API AddCodeBreakpoint(ADDRESS_TYPE,CBP_KIND,MEM_TYPE,DWORD,DWORD,IeXdiCodeBreakpoint** p) override {if(p)*p=nullptr;return EXDI_E_NOTIMPL;}
    API DelCodeBreakpoint(IeXdiCodeBreakpoint*) override {return EXDI_E_NOTIMPL;}
    API AddDataBreakpoint(ADDRESS_TYPE,ADDRESS_TYPE,DWORD,DWORD,BYTE,MEM_TYPE,BYTE,DATA_ACCESS_TYPE,DWORD,IeXdiDataBreakpoint** p) override {if(p)*p=nullptr;return EXDI_E_NOTIMPL;}
    API DelDataBreakpoint(IeXdiDataBreakpoint*) override {return EXDI_E_NOTIMPL;}
    API EnumAllCodeBreakpoints(IeXdiEnumCodeBreakpoint** p) override {if(p)*p=nullptr;return EXDI_E_NOTIMPL;}
    API EnumAllDataBreakpoints(IeXdiEnumDataBreakpoint** p) override {if(p)*p=nullptr;return EXDI_E_NOTIMPL;}
    API EnumCodeBreakpointsInAddrRange(ADDRESS_TYPE,ADDRESS_TYPE,IeXdiEnumCodeBreakpoint** p) override {if(p)*p=nullptr;return EXDI_E_NOTIMPL;}
    API EnumDataBreakpointsInAddrRange(ADDRESS_TYPE,ADDRESS_TYPE,IeXdiEnumDataBreakpoint** p) override {if(p)*p=nullptr;return EXDI_E_NOTIMPL;}
    API StartNotifyingRunChg(IeXdiClientNotifyRunChg* p,DWORD* cookie) override {if(!p||!cookie)return E_POINTER;*cookie=0;if(runListener)return E_FAIL;runListener=p;*cookie=1;trace(L"Run-state listener registered");return S_OK;}
    API StopNotifyingRunChg(DWORD cookie) override {if(cookie!=1)return E_INVALIDARG;runListener.Release();trace(L"Run-state listener unregistered");return S_OK;}

    API ReadVirtualMemory(ADDRESS_TYPE address,DWORD count,BYTE width,BYTE* buffer,DWORD* actual) override {GUARDED(
        wchar_t request[192];_snwprintf_s(request,_countof(request),_TRUNCATE,L"IeXdiServer::ReadVirtualMemory address=0x%08lX count=%lu width=%u",static_cast<unsigned long>(static_cast<DWORD>(address)),static_cast<unsigned long>(count),static_cast<unsigned>(width));trace(request);
        if(!actual)return E_POINTER;*actual=0;if(count && !buffer)return E_POINTER;
        if(width!=8 && width!=16 && width!=32 && width!=64)return E_INVALIDARG;
        const uint64_t unit=(width+7u)/8u;const uint64_t bytes=static_cast<uint64_t>(count)*unit;
        if(!count)return S_OK;if(bytes>16u*1024u*1024u || bytes>MAXDWORD)return E_INVALIDARG;
        HRESULT hr=ready();if(FAILED(hr))return hr;
        uint64_t va=static_cast<uint64_t>(address);if((va>>32)==0xffffffffULL)va=static_cast<DWORD>(va);
        SAFEARRAY* arr=nullptr;hr=vbox.read(false,va,static_cast<DWORD>(bytes),&arr);if(FAILED(hr)){
            HRESULT mapped=exdiReadFailure(hr);wchar_t failure[224];
            _snwprintf_s(failure,_countof(failure),_TRUNCATE,L"ReadVirtualMemory failed address=0x%08lX requestedElements=%lu bytes=%llu backendHr=0x%08lX returnedHr=0x%08lX",
                static_cast<unsigned long>(static_cast<DWORD>(address)),static_cast<unsigned long>(count),
                static_cast<unsigned long long>(bytes),static_cast<unsigned long>(hr),static_cast<unsigned long>(mapped));
            trace(failure,mapped);return mapped;
        }
        void* src=nullptr;hr=SafeArrayAccessData(arr,&src);if(SUCCEEDED(hr)){
            memcpy(buffer,src,static_cast<size_t>(bytes));
            wchar_t preview[160]; size_t used=0; const BYTE* raw=static_cast<const BYTE*>(src);
            const size_t n=static_cast<size_t>(bytes)<16?static_cast<size_t>(bytes):16;
            used+=_snwprintf_s(preview+used,_countof(preview)-used,_TRUNCATE,L"ReadVirtualMemory data:");
            for(size_t i=0;i<n && used<_countof(preview)-4;i++) used+=_snwprintf_s(preview+used,_countof(preview)-used,_TRUNCATE,L" %02X",raw[i]);
            trace(preview); SafeArrayUnaccessData(arr);*actual=count;
        }
        SafeArrayDestroy(arr);wchar_t result[128];_snwprintf_s(result,_countof(result),_TRUNCATE,L"IeXdiServer::ReadVirtualMemory completed elements=%lu bytes=%llu",static_cast<unsigned long>(*actual),static_cast<unsigned long long>(bytes));trace(result,hr);return hr;
    )}
    API WriteVirtualMemory(ADDRESS_TYPE address,DWORD count,BYTE width,const BYTE* buffer,DWORD* actual) override {GUARDED(
        wchar_t request[192];_snwprintf_s(request,_countof(request),_TRUNCATE,L"IeXdiServer::WriteVirtualMemory address=0x%08lX count=%lu width=%u",static_cast<unsigned long>(static_cast<DWORD>(address)),static_cast<unsigned long>(count),static_cast<unsigned>(width));trace(request);
        if(!actual)return E_POINTER;*actual=0;if(count && !buffer)return E_POINTER;
        if(width!=8 && width!=16 && width!=32 && width!=64)return E_INVALIDARG;
        const uint64_t unit=(width+7u)/8u;const uint64_t bytes=static_cast<uint64_t>(count)*unit;
        if(!count)return S_OK;if(bytes>16u*1024u*1024u || bytes>MAXDWORD)return E_INVALIDARG;
        HRESULT hr=ready();if(FAILED(hr))return hr;
        uint64_t va=static_cast<uint64_t>(address);if((va>>32)==0xffffffffULL)va=static_cast<DWORD>(va);
        DWORD bytesWritten=0;hr=vbox.write(va,buffer,static_cast<DWORD>(bytes),&bytesWritten);
        *actual=static_cast<DWORD>(bytesWritten/unit);
        if(FAILED(hr)){
            wchar_t failure[224];_snwprintf_s(failure,_countof(failure),_TRUNCATE,L"WriteVirtualMemory failed address=0x%08lX requestedElements=%lu bytes=%llu backendHr=0x%08lX returnedHr=0x%08lX",
                static_cast<unsigned long>(static_cast<DWORD>(address)),static_cast<unsigned long>(count),
                static_cast<unsigned long long>(bytes),static_cast<unsigned long>(hr),static_cast<unsigned long>(EXDI_E_ACCESSVIOLATION));
            trace(failure,EXDI_E_ACCESSVIOLATION);return EXDI_E_ACCESSVIOLATION;
        }
        *actual=count;wchar_t result[160];_snwprintf_s(result,_countof(result),_TRUNCATE,L"IeXdiServer::WriteVirtualMemory completed elements=%lu bytes=%llu",static_cast<unsigned long>(*actual),static_cast<unsigned long long>(bytes));trace(result,S_OK);return S_OK;
    )}
    API ReadPhysicalMemoryOrPeriphIO(ADDRESS_TYPE address,BYTE addressSpace,DWORD count,BYTE width,BYTE*) override {
        wchar_t message[192];
        const HRESULT result=EXDI_E_NOTIMPL;
        _snwprintf_s(message,_countof(message),_TRUNCATE,
            L"IeXdiServer::ReadPhysicalMemoryOrPeriphIO address=0x%08lX addressSpace=%u count=%lu width=%u result=0x%08lX",
            static_cast<unsigned long>(static_cast<DWORD>(address)),static_cast<unsigned>(addressSpace),
            static_cast<unsigned long>(count),static_cast<unsigned>(width),
            static_cast<unsigned long>(result));
        trace(message,result);
        return result;
    }
    API WritePhysicalMemoryOrPeriphIO(ADDRESS_TYPE address,BYTE addressSpace,DWORD count,BYTE width,const BYTE*) override {
        wchar_t message[192];
        const HRESULT result=EXDI_E_NOTIMPL;
        _snwprintf_s(message,_countof(message),_TRUNCATE,
            L"IeXdiServer::WritePhysicalMemoryOrPeriphIO address=0x%08lX addressSpace=%u count=%lu width=%u result=0x%08lX",
            static_cast<unsigned long>(static_cast<DWORD>(address)),static_cast<unsigned>(addressSpace),
            static_cast<unsigned long>(count),static_cast<unsigned>(width),
            static_cast<unsigned long>(result));
        trace(message,result);
        return result;
    }
    API StartNotifyingMemChg(IeXdiClientNotifyMemChg* p,DWORD* cookie) override {if(!p||!cookie)return E_POINTER;*cookie=0;if(memListener)return E_FAIL;memListener=p;*cookie=1;return S_OK;}
    API StopNotifyingMemChg(DWORD cookie) override {if(cookie!=1)return E_INVALIDARG;memListener.Release();return S_OK;}
    API Ioctl(DWORD inSize,const BYTE* inBuffer,DWORD outCapacity,DWORD* outActual,BYTE* outBuffer) override {
        if(outActual) *outActual=0;
        if(inSize && !inBuffer){trace(L"Legacy Ioctl rejected: null input buffer",E_POINTER);return E_POINTER;}
        if(outCapacity && !outBuffer){trace(L"Legacy Ioctl rejected: null output buffer",E_POINTER);return E_POINTER;}
        if(!outActual){trace(L"Legacy Ioctl rejected: null returned-byte count",E_POINTER);return E_POINTER;}
        if(outCapacity) ZeroMemory(outBuffer,outCapacity);
        wchar_t line[256];
        _snwprintf_s(line,_countof(line),_TRUNCATE,L"Legacy Ioctl called: input=%lu outputCapacity=%lu",static_cast<unsigned long>(inSize),static_cast<unsigned long>(outCapacity));
        trace(line);
        traceIoctlBytes(L"input",inBuffer,inSize);
        DWORD request=0;
        if(inSize>=sizeof(DWORD)){
            memcpy(&request,inBuffer,sizeof(request));
            wchar_t decoded[96];
            _snwprintf_s(decoded,_countof(decoded),_TRUNCATE,L"Ioctl request DWORD=0x%08lX",static_cast<unsigned long>(request));
            trace(decoded);
        }
        const HRESULT result=[&]() -> HRESULT {
        // XP-era dbgeng's Kd=Ioctl mode sends 'VDKG' and expects the complete
        // DBGKD_GET_VERSION64 payload. Discover it through the x86 boot KPCR.
        if(inSize==sizeof(DWORD) && request==kd::EXDI_IOCTL_GET_KD_VERSION){
            if(x64)return EXDI_E_NOTIMPL;
            if(outCapacity<kd::KD_VERSION_BLOCK_SIZE)
                return HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER);
            HRESULT readHr=S_OK;
            auto reader=[this,&readHr](uint64_t address,size_t length,
                                       std::vector<uint8_t>& bytes){
                readHr=vbox.readRaw(address,length,bytes);
                return SUCCEEDED(readHr);
            };
            kd::VersionBlock version;
            std::vector<uint8_t> versionBytes;
            if(!kd::discoverX86VersionBlock(reader,version,versionBytes)){
                HRESULT failure=FAILED(readHr)?readHr:HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
                wchar_t message[160];
                _snwprintf_s(message,_countof(message),_TRUNCATE,
                    L"Ioctl VDKG could not discover a valid x86 KdVersionBlock (readHr=0x%08lX)",
                    static_cast<unsigned long>(readHr));
                trace(message,failure);
                return failure;
            }
            memcpy(outBuffer,versionBytes.data(),kd::KD_VERSION_BLOCK_SIZE);
            *outActual=static_cast<DWORD>(kd::KD_VERSION_BLOCK_SIZE);
            wchar_t message[192];
            _snwprintf_s(message,_countof(message),_TRUNCATE,
                L"Ioctl VDKG returned KdVersionBlock=0x%08lX KernBase=0x%08lX PsLoadedModuleList=0x%08lX DebuggerDataList=0x%08lX",
                static_cast<unsigned long>(version.address),
                static_cast<unsigned long>(version.kernelBase),
                static_cast<unsigned long>(version.loadedModuleList),
                static_cast<unsigned long>(version.debuggerDataList));
            trace(message);
            return S_OK;
        }
        trace(L"Ioctl request is not implemented",EXDI_E_NOTIMPL);
        return EXDI_E_NOTIMPL;
        }();
        _snwprintf_s(line,_countof(line),_TRUNCATE,
            L"Legacy Ioctl completed: result=0x%08lX returnedBytes=%lu outputCapacity=%lu",
            static_cast<unsigned long>(result),static_cast<unsigned long>(*outActual),
            static_cast<unsigned long>(outCapacity));
        trace(line,result);
        traceIoctlBytes(L"output",outBuffer,outCapacity);
        return result;
    }

    API GetContext(PCONTEXT_X86 p) override {GUARDED(
        trace(L"IeXdiX86Context::GetContext entered");
        if(!p)return E_POINTER;if(x64)return EXDI_E_NOTIMPL;
        const BOOL wantSegments=p->RegGroupSelection.fSegmentRegs;
        const BOOL wantControl=p->RegGroupSelection.fControlRegs;
        const BOOL wantInteger=p->RegGroupSelection.fIntegerRegs;
        const BOOL wantFloatingPoint=p->RegGroupSelection.fFloatingPointRegs;
        const BOOL wantDebug=p->RegGroupSelection.fDebugRegs;
        wchar_t groups[192];
        _snwprintf_s(groups,_countof(groups),_TRUNCATE,
            L"GetContext requested groups: segments=%d control=%d integer=%d floatingPoint=%d debug=%d (basic context has no descriptor fields)",
            wantSegments,wantControl,wantInteger,wantFloatingPoint,wantDebug);
        trace(groups);
        ZeroMemory(reinterpret_cast<BYTE*>(p)+sizeof(p->RegGroupSelection),sizeof(*p)-sizeof(p->RegGroupSelection));
        HRESULT hr=ready();if(FAILED(hr)){trace(L"Basic x86 GetContext backend unavailable",hr);return hr;}
        if(wantControl){REG(Eip,"eip");REG(Ebp,"ebp");REG(Esp,"esp");REG(EFlags,"eflags");}
        if(wantSegments||wantControl){REG(SegCs,"cs");REG(SegSs,"ss");}
        if(wantSegments){REG(SegGs,"gs");REG(SegFs,"fs");REG(SegEs,"es");REG(SegDs,"ds");}
        if(wantInteger){REG(Eax,"eax");REG(Ebx,"ebx");REG(Ecx,"ecx");REG(Edx,"edx");REG(Esi,"esi");REG(Edi,"edi");}
        p->RegGroupSelection.fSegmentRegs=wantSegments;p->RegGroupSelection.fControlRegs=wantControl;p->RegGroupSelection.fIntegerRegs=wantInteger;
        p->RegGroupSelection.fFloatingPointRegs=FALSE;p->RegGroupSelection.fDebugRegs=FALSE;
        wchar_t context[256];
        _snwprintf_s(context,_countof(context),_TRUNCATE,
            L"GetContext groups: segments=%d control=%d integer=%d EIP=%08lX ESP=%08lX EFLAGS=%08lX CS=%04lX SS=%04lX GS=%04lX FS=%04lX ES=%04lX DS=%04lX",
            wantSegments,wantControl,wantInteger,static_cast<unsigned long>(p->Eip),
            static_cast<unsigned long>(p->Esp),static_cast<unsigned long>(p->EFlags),
            static_cast<unsigned long>(p->SegCs),static_cast<unsigned long>(p->SegSs),
            static_cast<unsigned long>(p->SegGs),static_cast<unsigned long>(p->SegFs),
            static_cast<unsigned long>(p->SegEs),static_cast<unsigned long>(p->SegDs));
        trace(context);trace(L"IeXdiX86Context::GetContext completed");return S_OK;
    )}
    API SetContext(CONTEXT_X86) override {return EXDI_E_NOTIMPL;}
    API GetContext(PCONTEXT_X86_EX p) override {GUARDED(
        trace(L"IeXdiX86ExContext::GetContext entered");
        if(!p)return E_POINTER;if(x64)return EXDI_E_NOTIMPL;
        const BOOL wantSegments=p->RegGroupSelection.fSegmentRegs;
        const BOOL wantControl=p->RegGroupSelection.fControlRegs;
        const BOOL wantInteger=p->RegGroupSelection.fIntegerRegs;
        const BOOL wantDescriptors=p->RegGroupSelection.fSegmentDescriptors;
        wchar_t requested[192];
        _snwprintf_s(requested,_countof(requested),_TRUNCATE,
            L"Extended x86 GetContext requested groups: segments=%d control=%d integer=%d descriptors=%d",
            wantSegments,wantControl,wantInteger,wantDescriptors);
        trace(requested);
        ZeroMemory(&p->RegGroupSelection,sizeof(p->RegGroupSelection));
        ZeroMemory(reinterpret_cast<BYTE*>(p)+sizeof(p->RegGroupSelection),
                   sizeof(*p)-sizeof(p->RegGroupSelection));
        HRESULT hr=ready();if(FAILED(hr)){trace(L"Extended x86 GetContext backend unavailable",hr);return hr;}
        if(wantControl){REG(Eip,"eip");REG(Ebp,"ebp");REG(Esp,"esp");REG(EFlags,"eflags");}
        if(wantSegments||wantControl||wantDescriptors){REG(SegCs,"cs");REG(SegSs,"ss");}
        if(wantSegments||wantDescriptors){REG(SegGs,"gs");REG(SegFs,"fs");REG(SegEs,"es");REG(SegDs,"ds");}
        if(wantInteger){REG(Eax,"eax");REG(Ebx,"ebx");REG(Ecx,"ecx");REG(Edx,"edx");REG(Esi,"esi");REG(Edi,"edi");}
        if(wantDescriptors){
            x86::TableRegister gdtr,idtr;
            uint32_t ldtr=0,tr=0;
            hr=vbox.readDescriptorTables(gdtr,idtr,ldtr,tr);
            if(FAILED(hr)){trace(L"Extended x86 GetContext descriptor-table query failed",hr);return hr;}
            p->GdtBase=gdtr.base;p->GdtLimit=gdtr.limit;
            p->IdtBase=idtr.base;p->IdtLimit=idtr.limit;
            p->Ldtr=ldtr;p->Tr=tr;
            struct SegmentRequest { DWORD selector; X86_SEG_DESC_INFO* descriptor; const wchar_t* name; };
            const SegmentRequest segments[]={
                {p->SegCs,&p->DescriptorCs,L"CS"},{p->SegSs,&p->DescriptorSs,L"SS"},
                {p->SegGs,&p->DescriptorGs,L"GS"},{p->SegFs,&p->DescriptorFs,L"FS"},
                {p->SegEs,&p->DescriptorEs,L"ES"},{p->SegDs,&p->DescriptorDs,L"DS"}
            };
            const auto captureDescriptor=[this](DWORD selector,const wchar_t* name,
                                                 X86_SEG_DESC_INFO& descriptor,
                                                 const x86::TableRegister& gdt,
                                                 const x86::TableRegister& ldt){
                HRESULT descriptorHr=readSegmentDescriptor(gdt,ldt,selector,name,descriptor);
                if(FAILED(descriptorHr)){
                    if(descriptorHr!=HRESULT_FROM_WIN32(ERROR_INVALID_DATA) &&
                       descriptorHr!=EXDI_E_ACCESSVIOLATION)
                        return descriptorHr;
                    ZeroMemory(&descriptor,sizeof(descriptor));
                    wchar_t message[128];
                    _snwprintf_s(message,_countof(message),_TRUNCATE,
                        L"Could not resolve selector 0x%04lX; descriptor left invalid",
                        static_cast<unsigned long>(selector));
                    trace(message,descriptorHr);
                }
                return S_OK;
            };
            for(const auto& segment:segments){
                if(segment.selector&4)ZeroMemory(segment.descriptor,sizeof(*segment.descriptor));
                else {hr=captureDescriptor(segment.selector,segment.name,*segment.descriptor,gdtr,gdtr);if(FAILED(hr))return hr;}
            }
            hr=captureDescriptor(ldtr,L"LDTR",p->DescriptorLdtr,gdtr,gdtr);if(FAILED(hr))return hr;
            if((ldtr&0xfff8)!=0){
                if(!(p->DescriptorLdtr.Flags&0x80) ||
                   (p->DescriptorLdtr.Flags&0x10) ||
                   (p->DescriptorLdtr.Flags&0x1f)!=2)
                    ZeroMemory(&p->DescriptorLdtr,sizeof(p->DescriptorLdtr));
            }
            hr=captureDescriptor(tr,L"TR",p->DescriptorTr,gdtr,gdtr);if(FAILED(hr))return hr;
            const x86::TableRegister ldtTable{p->DescriptorLdtr.Base,p->DescriptorLdtr.Limit};
            for(const auto& segment:segments){
                if(segment.selector&4){
                    hr=captureDescriptor(segment.selector,segment.name,*segment.descriptor,gdtr,ldtTable);
                    if(FAILED(hr))return hr;
                }
            }
            wchar_t m[384];
            _snwprintf_s(m,_countof(m),_TRUNCATE,
                L"EX context GDT=0x%08lX:%04lX IDT=0x%08lX:%04lX LDTR=%04lX TR=%04lX selectors CS=%04lX SS=%04lX GS=%04lX FS=%04lX ES=%04lX DS=%04lX FSdesc=%08lX:%08lX:%08lX",
                static_cast<unsigned long>(p->GdtBase),static_cast<unsigned long>(p->GdtLimit),
                static_cast<unsigned long>(p->IdtBase),static_cast<unsigned long>(p->IdtLimit),
                static_cast<unsigned long>(p->Ldtr),static_cast<unsigned long>(p->Tr),
                static_cast<unsigned long>(p->SegCs),static_cast<unsigned long>(p->SegSs),
                static_cast<unsigned long>(p->SegGs),static_cast<unsigned long>(p->SegFs),
                static_cast<unsigned long>(p->SegEs),static_cast<unsigned long>(p->SegDs),
                static_cast<unsigned long>(p->DescriptorFs.Base),
                static_cast<unsigned long>(p->DescriptorFs.Limit),
                static_cast<unsigned long>(p->DescriptorFs.Flags));
            trace(m);
        }
        p->RegGroupSelection.fSegmentRegs=wantSegments;
        p->RegGroupSelection.fControlRegs=wantControl;
        p->RegGroupSelection.fIntegerRegs=wantInteger;
        p->RegGroupSelection.fFloatingPointRegs=FALSE;
        p->RegGroupSelection.fDebugRegs=FALSE;
        p->RegGroupSelection.fSegmentDescriptors=wantDescriptors;
        p->RegGroupSelection.fSSERegisters=FALSE;
        p->RegGroupSelection.fSystemRegisters=FALSE;
        trace(L"IeXdiX86ExContext::GetContext completed");
        return S_OK;
    )}
    API SetContext(CONTEXT_X86_EX) override {return EXDI_E_NOTIMPL;}
};
#undef REG

class Factory final : public IClassFactory {
    volatile LONG refs=1;
public:
    Factory(){InterlockedIncrement(&objects);}~Factory(){InterlockedDecrement(&objects);}
    API QueryInterface(REFIID iid,void** out) override {if(!out)return E_POINTER;*out=nullptr;if(iid!=IID_IUnknown&&iid!=IID_IClassFactory)return E_NOINTERFACE;*out=static_cast<IClassFactory*>(this);AddRef();return S_OK;}
    ULONG STDMETHODCALLTYPE AddRef() override {return InterlockedIncrement(&refs);}
    ULONG STDMETHODCALLTYPE Release() override {LONG n=InterlockedDecrement(&refs);if(!n)delete this;return n;}
    API CreateInstance(IUnknown* outer,REFIID iid,void** out) override {GUARDED(
        if(!out)return E_POINTER;*out=nullptr;if(outer)return CLASS_E_NOAGGREGATION;
        auto s=new(std::nothrow) Server(env(L"EXDIVBOX_ARCH")==L"x64");if(!s)return E_OUTOFMEMORY;HRESULT hr=s->QueryInterface(iid,out);s->Release();return hr;
    )}
    API LockServer(BOOL lock) override {if(lock)InterlockedIncrement(&locks);else InterlockedDecrement(&locks);return S_OK;}
};
BOOL WINAPI DllMain(HINSTANCE h,DWORD reason,LPVOID){if(reason==DLL_PROCESS_ATTACH)module=h;return TRUE;}
extern "C" API DllGetClassObject(REFCLSID clsid,REFIID iid,void** out){if(!out)return E_POINTER;*out=nullptr;if(clsid!=CLSID_ExdiVBox)return CLASS_E_CLASSNOTAVAILABLE;auto f=new(std::nothrow)Factory;if(!f)return E_OUTOFMEMORY;HRESULT hr=f->QueryInterface(iid,out);f->Release();return hr;}
extern "C" API DllCanUnloadNow(){return objects==0&&locks==0?S_OK:S_FALSE;}
static LONG setStr(HKEY key,const wchar_t* name,const wchar_t* value){return RegSetValueExW(key,name,0,REG_SZ,reinterpret_cast<const BYTE*>(value),static_cast<DWORD>((wcslen(value)+1)*sizeof(wchar_t)));}
extern "C" API DllRegisterServer(){
    wchar_t path[32768];DWORD n=GetModuleFileNameW(module,path,_countof(path));if(!n||n>=_countof(path))return E_FAIL;
    HKEY key=nullptr,sub=nullptr,app=nullptr;LONG r=RegCreateKeyExW(HKEY_LOCAL_MACHINE,regPath,0,nullptr,0,KEY_WRITE,nullptr,&key,nullptr);if(r)return HRESULT_FROM_WIN32(r);
    r=setStr(key,nullptr,L"ExdiVBox 0.3.8 Legacy EXDI");
    // WinDbg 6.12's legacy EXDI activation path is out-of-process. Register
    // this in-proc DLL for COM surrogate activation and marshal its interfaces
    // with the companion ExdiVBoxProxy.dll.
    if(!r)r=setStr(key,L"AppID",L"{A8DBEF92-8F0A-4A29-87F6-FFAA88A8C821}");
    if(!r)r=RegCreateKeyExW(key,L"InprocServer32",0,nullptr,0,KEY_WRITE,nullptr,&sub,nullptr);
    if(!r)r=setStr(sub,nullptr,path);if(!r)r=setStr(sub,L"ThreadingModel",L"Apartment");
    if(sub){RegCloseKey(sub);sub=nullptr;}RegCloseKey(key);key=nullptr;
    if(!r)r=RegCreateKeyExW(HKEY_LOCAL_MACHINE,L"Software\\Classes\\AppID\\{A8DBEF92-8F0A-4A29-87F6-FFAA88A8C821}",0,nullptr,0,KEY_WRITE,nullptr,&app,nullptr);
    if(!r)r=setStr(app,L"DllSurrogate",L"");if(app)RegCloseKey(app);
    return HRESULT_FROM_WIN32(r);
}
extern "C" API DllUnregisterServer(){
    LONG r=RegDeleteTreeW(HKEY_LOCAL_MACHINE,regPath);
    LONG a=RegDeleteTreeW(HKEY_LOCAL_MACHINE,L"Software\\Classes\\AppID\\{A8DBEF92-8F0A-4A29-87F6-FFAA88A8C821}");
    if(r==ERROR_FILE_NOT_FOUND)r=ERROR_SUCCESS;if(a!=ERROR_SUCCESS&&a!=ERROR_FILE_NOT_FOUND)return HRESULT_FROM_WIN32(a);return HRESULT_FROM_WIN32(r);
}
