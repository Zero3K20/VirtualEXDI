// ExdiVBox 0.3.64: diagnostic legacy EXDI 1.0 COM server backed by the verified GDB/RSP transport.
#include "GdbBackend.h"
#include "SurrogateWatch.h"
#include "ExdiLegacyAbi.h"
#include "KdVersion.h"
#include "KdAmd64.h"
#include "ExdiAddress.h"
#include <new>
#include <cstring>
#include <cwchar>
#include <utility>
#include <vector>

static HMODULE module=nullptr;
static volatile LONG objects=0;
#define API HRESULT STDMETHODCALLTYPE
#define GUARDED(...) try { __VA_ARGS__ } catch(const std::bad_alloc&) { return E_OUTOFMEMORY; } catch(...) { trace(L"Unhandled C++ exception",E_FAIL); return E_FAIL; }

static bool monitorDword(const rsp::MonitorRegisters& registers,const char* name,DWORD& value){
    uint32_t parsed=0;
    if(!rsp::parseMonitorDword(registers,name,parsed))return false;
    value=static_cast<DWORD>(parsed);return true;
}
static bool monitorSse(const rsp::MonitorRegisters& registers,const char* name,X86_SSE_REG& value){
    std::array<uint32_t,4> words{};
    if(!rsp::parseMonitorSse(registers,name,words))return false;
    value={words[0],words[1],words[2],words[3]};return true;
}
static bool monitorDescriptor(const rsp::MonitorRegisters& registers,const char* name,X86_SEG_DESC_INFO& descriptor){
    char field[32];
    _snprintf_s(field,_countof(field),_TRUNCATE,"%s_base",name);
    if(!monitorDword(registers,field,descriptor.Base))return false;
    _snprintf_s(field,_countof(field),_TRUNCATE,"%s_lim",name);
    if(!monitorDword(registers,field,descriptor.Limit))return false;
    _snprintf_s(field,_countof(field),_TRUNCATE,"%s_attr",name);
    return monitorDword(registers,field,descriptor.Flags);
}

static wchar_t* taskString(const wchar_t* s) {
    const size_t bytes=(wcslen(s)+1)*sizeof(wchar_t);
    auto p=static_cast<wchar_t*>(CoTaskMemAlloc(bytes));
    if(p) memcpy(p,s,bytes);
    return p;
}
static HRESULT exdiReadFailure(HRESULT hr) {
    return FAILED(hr) ? EXDI_E_ACCESSVIOLATION : hr;
}

#include "DataBreakpoints.h"

class Server final : public IeXdiServer, public IeXdiX86Context, public IeXdiX86ExContext, public IeXdiX86_64Context {
    volatile LONG refs=1;
    exdi::ServerLifetime lifetime;
    std::shared_ptr<GdbBackend> transport;
    GdbBackend& vbox;
    std::mutex dataGate;
    DataList dataBreakpoints;
    ComRef<IeXdiClientNotifyRunChg> runListener;
    ComRef<IeXdiClientNotifyMemChg> memListener;
    const bool x64;
    kd64::Snapshot amd64Kernel;
    bool haltNotificationPending=false;
    bool stepTrap=false;
    kd::PcrDescriptor pcrDescriptor{};
    HRESULT ready() {
        return vbox.ensure();
    }
    HRESULT writeContextRegisters(const std::vector<std::pair<const char*,uint64_t>>& requested,
                                  const wchar_t* operation){
        if(requested.empty())return ready();
        std::vector<const char*> keys;
        std::vector<uint64_t> values;
        keys.reserve(requested.size());
        values.reserve(requested.size());
        for(const auto& item:requested){
            keys.push_back(item.first);
            values.push_back(item.second);
        }
        size_t written=0;
        HRESULT hr=vbox.writeRegGroup(keys.data(),values.data(),keys.size(),&written);
        wchar_t detail[192];
        _snwprintf_s(detail,_countof(detail),_TRUNCATE,
            L"%s requested=%llu completed=%llu",
            operation,static_cast<unsigned long long>(requested.size()),
            static_cast<unsigned long long>(written));
        if(SUCCEEDED(hr)){
            trace(detail,S_OK);
            return S_OK;
        }
        HRESULT mapped=EXDI_E_COMMUNICATION;
        if(hr==E_NOTIMPL) mapped=EXDI_E_NOTIMPL;
        else if(hr==E_INVALIDARG) mapped=E_INVALIDARG;
        else if(hr==HRESULT_FROM_WIN32(ERROR_BUSY)) mapped=hr;
        else if(hr==HRESULT_FROM_WIN32(ERROR_WRITE_FAULT)) mapped=EXDI_E_COMMUNICATION;
        trace(detail,mapped);
        return mapped;
    }
public:
    Server(unsigned slot):lifetime(slot),transport(std::make_shared<GdbBackend>(slot)),
        vbox(*transport),x64(vbox.is64()){
        lifetime.track(transport);
        InterlockedIncrement(&objects);
    }
    bool accepted()const{return lifetime.accepted();}
    API QueryInterface(REFIID iid,void** out) override {
        if(!out)return E_POINTER; *out=nullptr;
        if(iid==IID_IUnknown || iid==__uuidof(IeXdiServer)) *out=static_cast<IeXdiServer*>(this);
        else if(iid==__uuidof(IeXdiX86Context) && !x64) *out=static_cast<IeXdiX86Context*>(this);
        else if(iid==__uuidof(IeXdiX86ExContext) && !x64) *out=static_cast<IeXdiX86ExContext*>(this);
        else if(iid==__uuidof(IeXdiX86_64Context) && x64) *out=static_cast<IeXdiX86_64Context*>(this);
        HRESULT hr=*out?S_OK:E_NOINTERFACE;
        wchar_t g[64]{},msg[128]{};
        if(StringFromGUID2(iid,g,_countof(g))){
            _snwprintf_s(msg,_countof(msg),_TRUNCATE,L"Legacy QueryInterface %s",g);
            trace(msg,hr);
        }else trace(L"Legacy QueryInterface",hr);
        if(*out)AddRef(); return hr;
    }
    ULONG STDMETHODCALLTYPE AddRef() override {return InterlockedIncrement(&refs);}
    ULONG STDMETHODCALLTYPE Release() override {LONG n=InterlockedDecrement(&refs);if(!n){delete this;InterlockedDecrement(&objects);}return n;}

    API GetTargetInfo(GLOBAL_TARGET_INFO_STRUCT* p) override {GUARDED(
        trace(L"IeXdiServer::GetTargetInfo entered");
        if(!p)return E_POINTER; ZeroMemory(p,sizeof(*p));
        HRESULT hr=ready(); if(FAILED(hr))return hr;
        lifetime.observe();
        p->TargetProcessorFamily=0; // PROCESSOR_FAMILY_X86 in the XP SP1 IDL.
        // The adapter supports resume/interrupt, but no access while running or BP resources.
        p->szTargetName=taskString(x64?L"VirtualBox AMD64 guest":L"VirtualBox x86 guest");
        p->szProbeName=taskString(L"ExdiVBox 0.3.64 legacy EXDI / GDB-RSP");
        if(!p->szTargetName||!p->szProbeName){CoTaskMemFree(p->szTargetName);CoTaskMemFree(p->szProbeName);ZeroMemory(p,sizeof(*p));return E_OUTOFMEMORY;}
        wchar_t info[512];
        _snwprintf_s(info,_countof(info),_TRUNCATE,
            L"GetTargetInfo values: ProcessorFamily=%lu dbc={%d,%d,%d,%d,%d,%d,%d,%d,%d,%d} TargetName=%s ProbeName=ExdiVBox legacy GDB-RSP",
            static_cast<unsigned long>(p->TargetProcessorFamily),
            p->dbc.fWriteCBPWhileRunning,p->dbc.fReadCBPWhileRunning,
            p->dbc.fWriteDBPWhileRunning,p->dbc.fReadDBPWhileRunning,
            p->dbc.fWriteVMWhileRunning,p->dbc.fReadVMWhileRunning,
            p->dbc.fWritePMWhileRunning,p->dbc.fReadPMWhileRunning,
            p->dbc.fWriteRegWhileRunning,p->dbc.fReadRegWhileRunning,p->szTargetName);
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
        // WinDbg needs the initial halted event before it can request VDKG.
        // Do not run from a status query, even with a listener registered.
        trace(L"IeXdiServer::GetRunStatus entered");
        if(!status||!reason||!pc||!exceptionCode)return E_POINTER;
        *status=rsUnknown;*reason=hrUnknown;*pc=0;*exceptionCode=0;
        HRESULT hr=ready();if(FAILED(hr))return hr;
        bool running=false,failed=false,userStop=false;uint64_t ip=0;
        hr=vbox.runStatus(running,failed,userStop,ip,*exceptionCode);if(FAILED(hr))return hr;
        if(failed){*status=rsError;*reason=hrUnknown;return S_OK;}
        *status=running?rsRunning:rsHalted;
        *reason=running?hrNone:(userStop?hrUser:(vbox.lastWatchStop()?hrBp:(stepTrap?hrStep:hrException)));
        *pc=static_cast<ADDRESS_TYPE>(ip);
        wchar_t m[160];_snwprintf_s(m,_countof(m),_TRUNCATE,L"IeXdiServer::GetRunStatus %s PC=0x%016llX",running?L"running":L"halted",static_cast<unsigned long long>(ip));trace(m);return S_OK;
    )}
    API GetLastException(EXCEPTION_TYPE* p) override {GUARDED(
        if(!p)return E_POINTER;
        ZeroMemory(p,sizeof(*p));
        uint64_t ip=0;
        p->dwCode=vbox.lastException(ip);
        if(!p->dwCode)return EXDI_E_NOLASTEXCEPTION;
        p->Address=static_cast<ADDRESS_TYPE>(ip);
        trace(p->dwCode==0xc0000420u?L"GetLastException returned STATUS_ASSERTION_FAILURE":
              p->dwCode==EXCEPTION_SINGLE_STEP?L"GetLastException returned data breakpoint":L"GetLastException returned kernel breakpoint");
        return S_OK;
    )}
    API Run() override {GUARDED(
        HRESULT hr=ready();if(FAILED(hr))return hr;
        hr=vbox.run();if(hr==S_OK){haltNotificationPending=true;stepTrap=false;pcrDescriptor={};}
        trace(L"IeXdiServer::Run",hr);return hr;
    )}
    API Halt() override {GUARDED(
        HRESULT hr=ready();if(FAILED(hr))return hr;
        hr=vbox.halt();trace(L"IeXdiServer::Halt",hr);
        if(FAILED(hr)||!haltNotificationPending)return hr;
        bool running=false,failed=false,userStop=false;uint64_t ip=0;
        DWORD exception=0;
        hr=vbox.runStatus(running,failed,userStop,ip,exception);if(FAILED(hr))return hr;
        if(running||failed)return E_FAIL;
        haltNotificationPending=false;
        if(exception==EXCEPTION_BREAKPOINT)trace(L"Reporting EXDI breakpoint exception");
        IeXdiClientNotifyRunChg* listener=runListener.get();
        if(listener){
            listener->AddRef();
            HRESULT notified=listener->NotifyRunStateChange(rsHalted,userStop?hrUser:(vbox.lastWatchStop()?hrBp:hrException),
                static_cast<ADDRESS_TYPE>(ip),exception);
            listener->Release();
            trace(L"IeXdiClientNotifyRunChg::NotifyRunStateChange halted",notified);
        }else trace(L"Halt completed without a registered run-state listener");
        return hr;
    )}
    API DoSingleStep() override {GUARDED(
        trace(L"IeXdiServer::DoSingleStep entered");
        HRESULT hr=ready();if(FAILED(hr))return hr;
        bool trap=false;uint64_t pc=0;
        hr=vbox.singleStep(trap,pc);
        if(FAILED(hr)){
            hr=hr==E_NOTIMPL?EXDI_E_NOTIMPL:EXDI_E_COMMUNICATION;
            trace(L"IeXdiServer::DoSingleStep failed",hr);
            return hr;
        }
        pcrDescriptor={};
        stepTrap=trap;
        haltNotificationPending=false;
        // WinDbg can register after the call and query the completed stop.
        // Notify existing listeners only on the owning COM thread.
        ComRef<IeXdiClientNotifyRunChg> listener;
        listener=runListener.get();
        if(listener){
            const bool watch=vbox.lastWatchStop();
            HRESULT notified=listener->NotifyRunStateChange(rsHalted,watch?hrBp:(trap?hrStep:hrException),
                static_cast<ADDRESS_TYPE>(pc),watch?EXCEPTION_SINGLE_STEP:0);
            trace(L"Step state notification",notified);
        }
        trace(L"IeXdiServer::DoSingleStep completed");
        return S_OK;
    )}
    API DoMultipleStep(DWORD count) override {
        if(count==1)return DoSingleStep();
        trace(L"IeXdiServer::DoMultipleStep unsupported count",EXDI_E_NOTIMPL);
        return EXDI_E_NOTIMPL;
    }
    API DoRangeStep(ADDRESS_TYPE,ADDRESS_TYPE) override {
        trace(L"IeXdiServer::DoRangeStep unsupported",EXDI_E_NOTIMPL);
        return EXDI_E_NOTIMPL;
    }
    API Reboot() override {return EXDI_E_NOTIMPL;}
    API GetBpSupport(BREAKPOINT_SUPPORT_TYPE* p) override {
        if(!p)return E_POINTER;
        ZeroMemory(p,sizeof(*p));
        if(!x64)p->fDataBpSupported=p->fDataBpDataWidthSpecifiable=p->fDataBpReadWriteSpecifiable=TRUE;
        return S_OK;
    }
    API GetNbCodeBpAvail(DWORD* hw,DWORD* sw) override {if(!hw||!sw)return E_POINTER;*hw=*sw=0;return S_OK;}
    API GetNbDataBpAvail(DWORD* n) override {GUARDED(if(!n)return E_POINTER;*n=x64?0:vbox.freeWatchpoints();return S_OK;)}
    API AddCodeBreakpoint(ADDRESS_TYPE,CBP_KIND,MEM_TYPE,DWORD,DWORD,IeXdiCodeBreakpoint** p) override {if(p)*p=nullptr;trace(L"AddCodeBreakpoint unsupported",EXDI_E_NOTIMPL);return EXDI_E_NOTIMPL;}
    API DelCodeBreakpoint(IeXdiCodeBreakpoint*) override {return EXDI_E_NOTIMPL;}
    API AddDataBreakpoint(ADDRESS_TYPE address,ADDRESS_TYPE mask,DWORD data,DWORD dataMask,
        BYTE width,MEM_TYPE type,BYTE space,DATA_ACCESS_TYPE access,DWORD bypass,IeXdiDataBreakpoint** out) override {GUARDED(
        if(!out)return E_POINTER;
        *out=nullptr;
        traceAscii("AddDataBreakpoint address=0x"+rsp::hex(address)+" width="+std::to_string(width)+
                   " access="+std::to_string(static_cast<int>(access))+" addressMask=0x"+rsp::hex(mask)+
                   " dataMask=0x"+rsp::hex(dataMask)+" space="+std::to_string(space)+" bypass="+std::to_string(bypass));
        if(x64 || type!=mtVirtual || space || bypass || (access!=daWrite && access!=daBoth) ||
           (mask && mask!=-1 && mask!=0xffffffffLL) || dataMask)return EXDI_E_NOTIMPL;
        exdi::WatchSpec spec;
        if(!exdi::normalizeX86Address(address,spec.address))return E_INVALIDARG;
        spec.access=access==daBoth;
        switch(width){
            case 1: case 2: case 4: spec.bytes=width;break;
            case 8: case 16: case 32: spec.bytes=width/8;break;
            default:return E_INVALIDARG;
        }
        if(!spec.valid())return E_INVALIDARG;
        HRESULT hr=ready();if(FAILED(hr))return hr;
        std::lock_guard<std::mutex> lock(dataGate);
        auto bp=std::shared_ptr<DataBreakpoint>(new DataBreakpoint(transport,spec,address,mask,width,data,dataMask),
                                                [](DataBreakpoint* p){p->Release();});
        dataBreakpoints.push_back(bp);
        hr=bp->SetState(TRUE,FALSE);
        if(FAILED(hr)){dataBreakpoints.pop_back();return hr;}
        bp->AddRef();*out=bp.get();return S_OK;
    )}
    API DelDataBreakpoint(IeXdiDataBreakpoint* bp) override {GUARDED(
        if(!bp)return E_POINTER;
        std::lock_guard<std::mutex> lock(dataGate);
        for(auto it=dataBreakpoints.begin();it!=dataBreakpoints.end();++it){
            if(it->get()!=bp)continue;
            HRESULT hr=(*it)->change(false,true);
            if(SUCCEEDED(hr))dataBreakpoints.erase(it);
            return hr;
        }
        return E_INVALIDARG;
    )}
    HRESULT enumerateData(uint32_t first,uint32_t last,IeXdiEnumDataBreakpoint** out){GUARDED(
        if(!out)return E_POINTER;
        *out=nullptr;
        if(first>last)return E_INVALIDARG;
        std::lock_guard<std::mutex> lock(dataGate);
        DataList list;
        for(auto& bp:dataBreakpoints)
            if(bp->spec.address>=first && bp->spec.address<=last)list.push_back(bp);
        *out=new DataEnumerator(std::move(list));
        return S_OK;
    )}
    API EnumAllCodeBreakpoints(IeXdiEnumCodeBreakpoint** p) override {if(p)*p=nullptr;return EXDI_E_NOTIMPL;}
    API EnumAllDataBreakpoints(IeXdiEnumDataBreakpoint** p) override {return enumerateData(0,UINT32_MAX,p);}
    API EnumCodeBreakpointsInAddrRange(ADDRESS_TYPE,ADDRESS_TYPE,IeXdiEnumCodeBreakpoint** p) override {if(p)*p=nullptr;return EXDI_E_NOTIMPL;}
    API EnumDataBreakpointsInAddrRange(ADDRESS_TYPE a,ADDRESS_TYPE b,IeXdiEnumDataBreakpoint** p) override {
        if(!p)return E_POINTER;
        *p=nullptr;
        uint32_t first=0,last=0;
        if(!exdi::normalizeX86Address(a,first) || !exdi::normalizeX86Address(b,last))return E_INVALIDARG;
        return enumerateData(first,last,p);
    }
    API StartNotifyingRunChg(IeXdiClientNotifyRunChg* p,DWORD* cookie) override {if(!p||!cookie)return E_POINTER;*cookie=0;if(runListener)return E_FAIL;runListener=p;*cookie=1;trace(L"Run-state listener registered");return S_OK;}
    API StopNotifyingRunChg(DWORD cookie) override {if(cookie!=1)return E_INVALIDARG;runListener.Release();trace(L"Run-state listener unregistered");return S_OK;}

    API ReadVirtualMemory(ADDRESS_TYPE address,DWORD count,BYTE width,BYTE* buffer,DWORD* actual) override {GUARDED(
        wchar_t request[192];_snwprintf_s(request,_countof(request),_TRUNCATE,L"IeXdiServer::ReadVirtualMemory address=0x%016llX count=%lu width=%u",static_cast<unsigned long long>(static_cast<uint64_t>(address)),static_cast<unsigned long>(count),static_cast<unsigned>(width));trace(request);
        if(!actual)return E_POINTER;*actual=0;if(count && !buffer)return E_POINTER;
        if(width!=8 && width!=16 && width!=32 && width!=64)return E_INVALIDARG;
        const uint64_t unit=(width+7u)/8u;const uint64_t bytes=static_cast<uint64_t>(count)*unit;
        if(!count)return S_OK;if(bytes>16u*1024u*1024u || bytes>MAXDWORD)return E_INVALIDARG;
        HRESULT hr=ready();if(FAILED(hr))return hr;
        uint64_t va=0;
        if(!exdi::guestRange(x64,static_cast<uint64_t>(address),bytes,va))
            return EXDI_E_ACCESSVIOLATION;
        SAFEARRAY* arr=nullptr;hr=vbox.read(false,va,static_cast<DWORD>(bytes),&arr);if(FAILED(hr)){
            HRESULT mapped=exdiReadFailure(hr);wchar_t failure[224];
            _snwprintf_s(failure,_countof(failure),_TRUNCATE,L"ReadVirtualMemory failed address=0x%016llX requestedElements=%lu bytes=%llu backendHr=0x%08lX returnedHr=0x%08lX",
                static_cast<unsigned long long>(static_cast<uint64_t>(address)),static_cast<unsigned long>(count),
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
        wchar_t request[192];_snwprintf_s(request,_countof(request),_TRUNCATE,L"IeXdiServer::WriteVirtualMemory address=0x%016llX count=%lu width=%u",static_cast<unsigned long long>(static_cast<uint64_t>(address)),static_cast<unsigned long>(count),static_cast<unsigned>(width));trace(request);
        if(!actual)return E_POINTER;*actual=0;if(count && !buffer)return E_POINTER;
        if(width!=8 && width!=16 && width!=32 && width!=64)return E_INVALIDARG;
        const uint64_t unit=(width+7u)/8u;const uint64_t bytes=static_cast<uint64_t>(count)*unit;
        if(!count)return S_OK;if(bytes>16u*1024u*1024u || bytes>MAXDWORD)return E_INVALIDARG;
        HRESULT hr=ready();if(FAILED(hr))return hr;
        uint64_t va=0;
        if(!exdi::guestRange(x64,static_cast<uint64_t>(address),bytes,va))
            return EXDI_E_ACCESSVIOLATION;
        DWORD bytesWritten=0;hr=vbox.write(va,buffer,static_cast<DWORD>(bytes),&bytesWritten);
        *actual=static_cast<DWORD>(bytesWritten/unit);
        if(FAILED(hr)){
            wchar_t failure[224];_snwprintf_s(failure,_countof(failure),_TRUNCATE,L"WriteVirtualMemory failed address=0x%016llX requestedElements=%lu bytes=%llu backendHr=0x%08lX returnedHr=0x%08lX",
                static_cast<unsigned long long>(static_cast<uint64_t>(address)),static_cast<unsigned long>(count),
                static_cast<unsigned long long>(bytes),static_cast<unsigned long>(hr),static_cast<unsigned long>(EXDI_E_ACCESSVIOLATION));
            trace(failure,EXDI_E_ACCESSVIOLATION);return EXDI_E_ACCESSVIOLATION;
        }
        *actual=count;wchar_t result[160];_snwprintf_s(result,_countof(result),_TRUNCATE,L"IeXdiServer::WriteVirtualMemory completed elements=%lu bytes=%llu",static_cast<unsigned long>(*actual),static_cast<unsigned long long>(bytes));trace(result,S_OK);return S_OK;
    )}
    API ReadPhysicalMemoryOrPeriphIO(ADDRESS_TYPE address,BYTE addressSpace,DWORD count,BYTE width,BYTE*) override {
        wchar_t message[192];
        _snwprintf_s(message,_countof(message),_TRUNCATE,
            L"IeXdiServer::ReadPhysicalMemoryOrPeriphIO address=0x%08lX addressSpace=%u count=%lu width=%u",
            static_cast<unsigned long>(static_cast<DWORD>(address)),static_cast<unsigned>(addressSpace),
            static_cast<unsigned long>(count),static_cast<unsigned>(width));
        trace(message,EXDI_E_NOTIMPL);
        return EXDI_E_NOTIMPL;
    }
    API WritePhysicalMemoryOrPeriphIO(ADDRESS_TYPE address,BYTE addressSpace,DWORD count,BYTE width,const BYTE*) override {
        wchar_t message[192];
        _snwprintf_s(message,_countof(message),_TRUNCATE,
            L"IeXdiServer::WritePhysicalMemoryOrPeriphIO address=0x%08lX addressSpace=%u count=%lu width=%u",
            static_cast<unsigned long>(static_cast<DWORD>(address)),static_cast<unsigned>(addressSpace),
            static_cast<unsigned long>(count),static_cast<unsigned>(width));
        trace(message,EXDI_E_NOTIMPL);
        return EXDI_E_NOTIMPL;
    }
    API StartNotifyingMemChg(IeXdiClientNotifyMemChg* p,DWORD* cookie) override {if(!p||!cookie)return E_POINTER;*cookie=0;if(memListener)return E_FAIL;memListener=p;*cookie=1;return S_OK;}
    API StopNotifyingMemChg(DWORD cookie) override {if(cookie!=1)return E_INVALIDARG;memListener.Release();return S_OK;}
    API Ioctl(DWORD inSize,const BYTE* inBuffer,DWORD outCapacity,DWORD* outActual,BYTE* outBuffer) override {
        // Diagnostic-only in this release: capture the legacy EXDI IOCTL framing
        // before implementing any operation. The XP-SP1 IDL defines the buffer
        // contract but not the WdbgExts operation framing. IG_GET_KERNEL_VERSION
        // is operation 15 in WdbgExts; do not assume its wire offset until logged.
        if(outActual) *outActual=0;
        if(inSize && !inBuffer) return E_POINTER;
        if(outCapacity && !outBuffer) return E_POINTER;
        if(outCapacity) ZeroMemory(outBuffer,outCapacity);
        if(!outActual) return E_POINTER;
        wchar_t line[256];
        _snwprintf_s(line,_countof(line),_TRUNCATE,L"Legacy Ioctl called: input=%lu outputCapacity=%lu",static_cast<unsigned long>(inSize),static_cast<unsigned long>(outCapacity));
        trace(line);
        DWORD request=0;
        if(inSize>=sizeof(DWORD)){
            memcpy(&request,inBuffer,sizeof(request));
            wchar_t decoded[96];
            _snwprintf_s(decoded,_countof(decoded),_TRUNCATE,L"Ioctl request DWORD=0x%08lX",static_cast<unsigned long>(request));
            trace(decoded);
        }
        // XP-era dbgeng's Kd=Ioctl mode sends 'VDKG' and expects the complete
        // DBGKD_GET_VERSION64 payload. Discover it through the guest KPCR.
        if(inSize==sizeof(DWORD) && request==kd::EXDI_IOCTL_GET_KD_VERSION){
            if(outCapacity<kd::KD_VERSION_BLOCK_SIZE)
                return HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER);
            const auto started=GetTickCount64();
            unsigned reads=0;
            HRESULT readHr=S_OK;
            auto reader=[this,&readHr,&reads](uint64_t address,size_t length,
                                       std::vector<uint8_t>& bytes){
                ++reads;
                readHr=vbox.readRaw(address,length,bytes);
                return SUCCEEDED(readHr);
            };
            if(x64){
                rsp::Registers regs;
                HRESULT hr=vbox.amd64Registers(regs,true);
                if(FAILED(hr))return hr;
                bool found=amd64Kernel.discover(amd64Kernel.pcr,reader);
                for(auto key:{"gs_base","gsbase","kernel_gs_base","kernelgsbase","msr_kernel_gs_base"}){
                    if(found)break;
                    auto it=regs.find(key);
                    if(it!=regs.end())found=amd64Kernel.discover(it->second,reader);
                }
                traceAscii("AMD64 discovery: reads="+std::to_string(reads)+
                           " elapsedMs="+std::to_string(GetTickCount64()-started));
                if(!found){
                    trace(L"No validated AMD64 KPCR and KdVersionBlock",E_FAIL);
                    return FAILED(readHr)?readHr:HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
                }
                vbox.publishAmd64(kd::read64(amd64Kernel.version,32),kd::read64(amd64Kernel.version,16),amd64Kernel.pcr);
                memcpy(outBuffer,amd64Kernel.version.data(),kd::KD_VERSION_BLOCK_SIZE);
                *outActual=static_cast<DWORD>(kd::KD_VERSION_BLOCK_SIZE);
                traceAscii("AMD64 VDKG: KPCR=0x"+rsp::hex(amd64Kernel.pcr)+
                           " KernBase=0x"+rsp::hex(kd::read64(amd64Kernel.version,16)));
                return S_OK;
            }
            kd::VersionBlock version;
            std::vector<uint8_t> versionBytes;
            vbox.beginDiscovery();
            lifetime.observe(&vbox.sessionChannel());
            uint32_t pcr=kd::X86_PCR_ADDRESS;
            bool found=kd::discoverX86VersionBlock(reader,version,versionBytes);
            if(!found){
                rsp::MonitorRegisters regs;
                if(SUCCEEDED(vbox.monitorRegisters(regs))){
                    found=GdbBackend::discoverRelocated(reader,regs,version,versionBytes,pcr);
                }
            }
            if(!found){
                HRESULT failure=FAILED(readHr)?readHr:HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
                wchar_t message[160];
                _snwprintf_s(message,_countof(message),_TRUNCATE,
                    L"Ioctl VDKG could not discover a valid x86 KdVersionBlock (readHr=0x%08lX)",
                    static_cast<unsigned long>(readHr));
                trace(message,failure);
                vbox.deferDiscovery();
                return failure;
            }
            pcrDescriptor={};
            if(kd::readPcrDescriptor(reader,pcr,pcrDescriptor))
                traceAscii("Validated PCR selector 0x30 base=0x"+rsp::hex(pcrDescriptor.base)+
                    " limit=0x"+rsp::hex(pcrDescriptor.limit)+" flags=0x"+rsp::hex(pcrDescriptor.flags));
            else trace(L"PCR descriptor unavailable, retaining VirtualBox segment state");
            memcpy(outBuffer,versionBytes.data(),kd::KD_VERSION_BLOCK_SIZE);
            vbox.publishKernel(version.kernelBase,pcr);
            traceAscii("VDKG validated KPCR at 0x"+rsp::hex(pcr));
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
        // Diagnostic compatibility experiment: WinDbg 6.12 sends 0x8665 with
        // a 4-byte input and 12-byte output capacity while marking the kernel
        // version block for EXDI mode. A third-party trace accepted this request
        // with S_OK, but its output payload was not captured. Do not fabricate
        // an undocumented payload: return S_OK with zero returned bytes and
        // retain the zero-filled output buffer. This is an experiment, not a
        // claim that the complete private IOCTL contract is known.
        if(inSize==sizeof(DWORD) && request==0x8665){
            *outActual=0;
            trace(L"Ioctl 0x8665 accepted experimentally: returnedBytes=0; output remains zero-filled",S_OK);
            return S_OK;
        }
        const DWORD dump=inSize<32?inSize:32;
        for(DWORD offset=0;offset<dump;offset+=16) {
            wchar_t hex[160]; size_t used=0;
            used+=_snwprintf_s(hex+used,_countof(hex)-used,_TRUNCATE,L"Ioctl input +%02lX:",static_cast<unsigned long>(offset));
            const DWORD end=(offset+16<dump)?offset+16:dump;
            for(DWORD i=offset;i<end && used<_countof(hex)-4;++i)
                used+=_snwprintf_s(hex+used,_countof(hex)-used,_TRUNCATE,L" %02X",static_cast<unsigned>(inBuffer[i]));
            trace(hex,EXDI_E_NOTIMPL);
        }
        trace(L"Ioctl completed: returnedBytes=0; no operation implemented",EXDI_E_NOTIMPL);
        return EXDI_E_NOTIMPL;
    }

    template<class Context>
    HRESULT syncDebug(Context& c,bool write){
        exdi::DebugContext dr;
        if(write){
            dr.address={c.Dr0,c.Dr1,c.Dr2,c.Dr3};
            dr.dr6=c.Dr6;dr.dr7=c.Dr7;
        }
        HRESULT hr=vbox.debugContext(dr,write);
        if(FAILED(hr))return hr==E_NOTIMPL?EXDI_E_NOTIMPL:EXDI_E_COMMUNICATION;
        if(!write){
            c.Dr0=dr.address[0];c.Dr1=dr.address[1];c.Dr2=dr.address[2];c.Dr3=dr.address[3];
            c.Dr6=dr.dr6;c.Dr7=dr.dr7;
        }
        return S_OK;
    }
    API GetContext(CONTEXT_X86_64* p) override {GUARDED(
        if(!p)return E_POINTER;
        if(!x64)return EXDI_E_NOTIMPL;
        trace(L"IeXdiX86_64Context::GetContext");
        const auto wanted=p->RegGroupSelection;
        *p={};
        rsp::Registers registers;
        HRESULT hr=vbox.amd64Registers(registers,wanted.fSystemRegisters || wanted.fSegmentDescriptors);
        if(FAILED(hr))return hr;
        auto& group=p->RegGroupSelection;
        group.fControlRegs=wanted.fControlRegs;
        group.fSegmentRegs=wanted.fSegmentRegs;
        group.fIntegerRegs=wanted.fIntegerRegs;
        if(!exdi::readCore(*p,registers))return EXDI_E_NOTIMPL;
        exdi::readDescriptors(*p,registers,wanted.fSegmentDescriptors!=0);
        traceAscii("AMD64 context RIP=0x"+rsp::hex(p->Rip)+" CS=0x"+rsp::hex(p->SegCs)+
                   " CS.attr=0x"+rsp::hex(p->DescriptorCs.SegFlags)+" mode=0x"+rsp::hex(p->ModeFlags));
        if(wanted.fSystemRegisters && registers.count("cr0") && registers.count("cr2") &&
           registers.count("cr3") && registers.count("cr4") && registers.count("cr8")){
            p->RegCr0=registers.at("cr0");p->RegCr2=registers.at("cr2");
            p->RegCr3=registers.at("cr3");p->RegCr4=registers.at("cr4");
            p->RegCr8=registers.at("cr8");
            group.fSystemRegisters=TRUE;
        }
        return S_OK;
    )}
    API SetContext(CONTEXT_X86_64 context) override {GUARDED(
        if(!x64)return EXDI_E_NOTIMPL;
        const auto& group=context.RegGroupSelection;
        if(group.fDebugRegs || group.fFloatingPointRegs || group.fSSERegisters)return EXDI_E_NOTIMPL;
        if(group.fSystemRegisters || group.fSegmentDescriptors){
            CONTEXT_X86_64 current{};
            current.RegGroupSelection.fSegmentDescriptors=group.fSegmentDescriptors;
            current.RegGroupSelection.fSystemRegisters=group.fSystemRegisters;
            HRESULT hr=GetContext(&current);
            if(FAILED(hr))return hr;
            if(group.fSegmentDescriptors && (!current.RegGroupSelection.fSegmentDescriptors ||
               !exdi::sameDescriptors(current,context)))return EXDI_E_NOTIMPL;
            if(group.fSystemRegisters && (!current.RegGroupSelection.fSystemRegisters ||
               memcmp(&current.RegCr0,&context.RegCr0,5*sizeof(uint64_t))))return EXDI_E_NOTIMPL;
        }
        if(group.fControlRegs && (!kd64::canonical(context.Rip) ||
           !kd64::canonical(context.Rsp) || !rsp::validX86Flags(context.EFlags)))return E_INVALIDARG;
        std::vector<std::pair<const char*,uint64_t>> requested;
        exdi::visitCore(context,[&](const char* key,uint64_t value){
            requested.emplace_back(key,value);
            return true;
        });
        return writeContextRegisters(requested,L"IeXdiX86_64Context::SetContext");
    )}
    API GetContext(PCONTEXT_X86 p) override {GUARDED(
        trace(L"IeXdiX86Context::GetContext entered");
        if(!p)return E_POINTER;if(x64)return EXDI_E_NOTIMPL;
        const BOOL wantSegments=p->RegGroupSelection.fSegmentRegs;
        const BOOL wantControl=p->RegGroupSelection.fControlRegs;
        const BOOL wantInteger=p->RegGroupSelection.fIntegerRegs;
        ZeroMemory(reinterpret_cast<BYTE*>(p)+sizeof(p->RegGroupSelection),sizeof(*p)-sizeof(p->RegGroupSelection));
        const char* keys[16];DWORD* fields[16];size_t count=0;
        auto add=[&](DWORD& field,const char* key){keys[count]=key;fields[count++]=&field;};
        if(wantControl){add(p->Eip,"eip");add(p->Ebp,"ebp");add(p->Esp,"esp");add(p->EFlags,"eflags");}
        if(wantSegments||wantControl){add(p->SegCs,"cs");add(p->SegSs,"ss");}
        if(wantSegments){add(p->SegGs,"gs");add(p->SegFs,"fs");add(p->SegEs,"es");add(p->SegDs,"ds");}
        if(wantInteger){add(p->Eax,"eax");add(p->Ebx,"ebx");add(p->Ecx,"ecx");add(p->Edx,"edx");add(p->Esi,"esi");add(p->Edi,"edi");}
        DWORD values[16]={};
        HRESULT hr=count?vbox.regGroup(keys,count,values):ready();if(FAILED(hr))return hr;
        for(size_t i=0;i<count;i++)*fields[i]=values[i];
        p->RegGroupSelection.fSegmentRegs=wantSegments;p->RegGroupSelection.fControlRegs=wantControl;p->RegGroupSelection.fIntegerRegs=wantInteger;
        p->RegGroupSelection.fFloatingPointRegs=FALSE;
        if(p->RegGroupSelection.fDebugRegs){
            hr=syncDebug(*p,false);
            if(FAILED(hr))return hr;
        }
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
    API SetContext(CONTEXT_X86 context) override {GUARDED(
        trace(L"IeXdiX86Context::SetContext entered");
        if(x64)return EXDI_E_NOTIMPL;
        const BOOL wantSegments=context.RegGroupSelection.fSegmentRegs;
        const BOOL wantControl=context.RegGroupSelection.fControlRegs;
        const BOOL wantInteger=context.RegGroupSelection.fIntegerRegs;
        const BOOL wantFloating=context.RegGroupSelection.fFloatingPointRegs;
        const BOOL wantDebug=context.RegGroupSelection.fDebugRegs;
        // The current VirtualBox GDB target description does not expose the
        // full x87 register area. Do not silently claim that this group was set.
        if(wantFloating)return EXDI_E_NOTIMPL;

        std::vector<std::pair<const char*,uint64_t>> requested;
        requested.reserve(24);
        if(wantInteger){
            requested.emplace_back("eax",context.Eax);
            requested.emplace_back("ebx",context.Ebx);
            requested.emplace_back("ecx",context.Ecx);
            requested.emplace_back("edx",context.Edx);
            requested.emplace_back("esi",context.Esi);
            requested.emplace_back("edi",context.Edi);
        }
        if(wantSegments||wantControl){
            requested.emplace_back("cs",context.SegCs);
            requested.emplace_back("ss",context.SegSs);
        }
        if(wantSegments){
            requested.emplace_back("gs",context.SegGs);
            requested.emplace_back("fs",context.SegFs);
            requested.emplace_back("es",context.SegEs);
            requested.emplace_back("ds",context.SegDs);
        }
        // Write EIP last so a multi-register update does not change the
        // instruction pointer before the remaining requested state is set.
        if(wantControl){
            requested.emplace_back("ebp",context.Ebp);
            requested.emplace_back("esp",context.Esp);
            requested.emplace_back("eflags",context.EFlags);
            requested.emplace_back("eip",context.Eip);
        }
        HRESULT hr=writeContextRegisters(requested,L"IeXdiX86Context::SetContext");
        if(SUCCEEDED(hr) && wantDebug)hr=syncDebug(context,true);
        trace(L"IeXdiX86Context::SetContext completed",hr);
        return hr;
    )}
    API GetContext(PCONTEXT_X86_EX p) override {GUARDED(
        trace(L"IeXdiX86ExContext::GetContext entered");
        if(!p)return E_POINTER;if(x64)return EXDI_E_NOTIMPL;
        const BOOL wantSegments=p->RegGroupSelection.fSegmentRegs;
        const BOOL wantControl=p->RegGroupSelection.fControlRegs;
        const BOOL wantInteger=p->RegGroupSelection.fIntegerRegs;
        const BOOL wantDebug=p->RegGroupSelection.fDebugRegs;
        const BOOL wantDescriptors=p->RegGroupSelection.fSegmentDescriptors;
        const BOOL wantSse=p->RegGroupSelection.fSSERegisters;
        const BOOL wantSystem=p->RegGroupSelection.fSystemRegisters;
        ZeroMemory(reinterpret_cast<BYTE*>(p)+sizeof(p->RegGroupSelection),
                   sizeof(*p)-sizeof(p->RegGroupSelection));

        CONTEXT_X86 legacy{};
        legacy.RegGroupSelection.fSegmentRegs=wantSegments||wantDescriptors;
        legacy.RegGroupSelection.fControlRegs=wantControl;
        legacy.RegGroupSelection.fIntegerRegs=wantInteger;
        HRESULT hr=GetContext(&legacy);if(FAILED(hr))return hr;
        constexpr size_t legacyBytes=offsetof(CONTEXT_X86,Dr0)-offsetof(CONTEXT_X86,SegCs);
        memcpy(reinterpret_cast<BYTE*>(p)+offsetof(CONTEXT_X86_EX,SegCs),
               reinterpret_cast<const BYTE*>(&legacy)+offsetof(CONTEXT_X86,SegCs),legacyBytes);

        rsp::MonitorRegisters registers;
        bool haveDebug=false,haveDescriptors=false,haveSse=false,haveSystem=false;
        if(wantDescriptors||wantSse||wantSystem){
            hr=vbox.monitorRegisters(registers);
            if(FAILED(hr))
                trace(L"Extended context monitor registers unavailable; optional groups omitted",hr);
        }
        if(wantDebug){
            const auto result=syncDebug(*p,false);
            if(FAILED(result))return result;
            haveDebug=true;
        }
        if(wantDescriptors&&SUCCEEDED(hr)){
            X86_SEG_DESC_INFO cs{},ss{},gs{},fs{},es{},ds{},ldtrDesc{},trDesc{};
            DWORD idtBase=0,idtLimit=0,gdtBase=0,gdtLimit=0,ldtr=0,tr=0;
            bool haveFs=monitorDescriptor(registers,"fs",fs);
            if(legacy.SegFs==0x30 && (!haveFs || !fs.Base || !fs.Limit || !fs.Flags)){
                if(!pcrDescriptor.base && vbox.sessionChannel().kernelBase()){
                    auto read=[this](uint64_t addr,size_t n,std::vector<uint8_t>& bytes){
                        return SUCCEEDED(vbox.readRaw(addr,n,bytes));
                    };
                    kd::readPcrDescriptor(read,vbox.sessionChannel().pcrBase(),pcrDescriptor);
                }
                if(pcrDescriptor.base){
                    fs={pcrDescriptor.base,pcrDescriptor.limit,pcrDescriptor.flags};
                    haveFs=true;
                    trace(L"Recovered FS descriptor from validated PCR selector");
                }
            }
            haveDescriptors=monitorDescriptor(registers,"cs",cs)&&
                monitorDescriptor(registers,"ss",ss)&&monitorDescriptor(registers,"gs",gs)&&
                haveFs&&monitorDescriptor(registers,"es",es)&&
                monitorDescriptor(registers,"ds",ds)&&
                monitorDword(registers,"idtr_base",idtBase)&&
                monitorDword(registers,"idtr_lim",idtLimit)&&
                monitorDword(registers,"gdtr_base",gdtBase)&&
                monitorDword(registers,"gdtr_lim",gdtLimit)&&
                monitorDword(registers,"ldtr",ldtr)&&monitorDescriptor(registers,"ldtr",ldtrDesc)&&
                monitorDword(registers,"tr",tr)&&monitorDescriptor(registers,"tr",trDesc);
            if(haveDescriptors){
                p->DescriptorCs=cs;p->DescriptorSs=ss;p->DescriptorGs=gs;
                p->DescriptorFs=fs;p->DescriptorEs=es;p->DescriptorDs=ds;
                p->IdtBase=idtBase;p->IdtLimit=idtLimit;p->GdtBase=gdtBase;p->GdtLimit=gdtLimit;
                p->Ldtr=ldtr;p->DescriptorLdtr=ldtrDesc;p->Tr=tr;p->DescriptorTr=trDesc;
            }
        }
        if(wantSystem&&SUCCEEDED(hr)){
            DWORD cr0=0,cr2=0,cr3=0,cr4=0;
            haveSystem=monitorDword(registers,"cr0",cr0)&&monitorDword(registers,"cr2",cr2)&&
                monitorDword(registers,"cr3",cr3)&&monitorDword(registers,"cr4",cr4);
            if(haveSystem){p->Cr0=cr0;p->Cr2=cr2;p->Cr3=cr3;p->Cr4=cr4;}
        }
        if(wantSse&&SUCCEEDED(hr)){
            DWORD mxcsr=0;
            X86_SSE_REG sse[X86_NUM_SSE_REGS]{};
            haveSse=monitorDword(registers,"mxcsr",mxcsr);
            for(size_t i=0;i<X86_NUM_SSE_REGS;i++){
                char name[8];_snprintf_s(name,_countof(name),_TRUNCATE,"xmm%u",static_cast<unsigned>(i));
                if(!monitorSse(registers,name,sse[i]))haveSse=false;
            }
            if(haveSse){
                p->Mxcsr=mxcsr;
                memcpy(p->Sse,sse,sizeof(sse));
            }
        }
        p->RegGroupSelection.fSegmentRegs=wantSegments;
        p->RegGroupSelection.fControlRegs=wantControl;
        p->RegGroupSelection.fIntegerRegs=wantInteger;
        p->RegGroupSelection.fFloatingPointRegs=FALSE;
        p->RegGroupSelection.fDebugRegs=haveDebug;
        p->RegGroupSelection.fSegmentDescriptors=haveDescriptors;
        p->RegGroupSelection.fSSERegisters=haveSse;
        p->RegGroupSelection.fSystemRegisters=haveSystem;
        wchar_t groups[160];
        _snwprintf_s(groups,_countof(groups),_TRUNCATE,
            L"Extended context groups: debug=%d descriptors=%d SSE=%d system=%d",
            haveDebug,haveDescriptors,haveSse,haveSystem);
        trace(groups);
        trace(L"IeXdiX86ExContext::GetContext completed");
        return S_OK;
    )}
    API SetContext(CONTEXT_X86_EX context) override {GUARDED(
        trace(L"IeXdiX86ExContext::SetContext entered");
        if(x64)return EXDI_E_NOTIMPL;
        const BOOL wantSegments=context.RegGroupSelection.fSegmentRegs;
        const BOOL wantControl=context.RegGroupSelection.fControlRegs;
        const BOOL wantInteger=context.RegGroupSelection.fIntegerRegs;
        const BOOL wantFloating=context.RegGroupSelection.fFloatingPointRegs;
        const BOOL wantDebug=context.RegGroupSelection.fDebugRegs;
        const BOOL wantDescriptors=context.RegGroupSelection.fSegmentDescriptors;
        const BOOL wantSse=context.RegGroupSelection.fSSERegisters;
        const BOOL wantSystem=context.RegGroupSelection.fSystemRegisters;
        // x87 values, XMM vectors and segment-descriptor tables are not scalar
        // registers in the current VirtualBox GDB target description.
        if(wantFloating)return EXDI_E_NOTIMPL;
        // DbgEng may echo optional read-only groups alongside a DR edit.
        // Accept only exact echoes, never discard actual register edits.
        bool writeSystem=wantSystem!=FALSE;
        if(wantDebug && (wantDescriptors || wantSse || wantSystem)){
            CONTEXT_X86_EX current{};
            current.RegGroupSelection.fSegmentDescriptors=wantDescriptors;
            current.RegGroupSelection.fSSERegisters=wantSse;
            current.RegGroupSelection.fSystemRegisters=wantSystem;
            const auto result=GetContext(&current);
            if(FAILED(result))return result;
            if(wantDescriptors && (!current.RegGroupSelection.fSegmentDescriptors ||
               std::memcmp(&current.DescriptorCs,&context.DescriptorCs,
                   offsetof(CONTEXT_X86_EX,Cr0)-offsetof(CONTEXT_X86_EX,DescriptorCs))))return EXDI_E_NOTIMPL;
            if(wantSse && (!current.RegGroupSelection.fSSERegisters || current.Mxcsr!=context.Mxcsr ||
               std::memcmp(current.Sse,context.Sse,sizeof(current.Sse))))return EXDI_E_NOTIMPL;
            if(wantSystem && current.RegGroupSelection.fSystemRegisters &&
               current.Cr0==context.Cr0 && current.Cr2==context.Cr2 &&
               current.Cr3==context.Cr3 && current.Cr4==context.Cr4)writeSystem=false;
        }else if(wantDescriptors || wantSse)return EXDI_E_NOTIMPL;

        std::vector<std::pair<const char*,uint64_t>> requested;
        requested.reserve(32);
        if(wantInteger){
            requested.emplace_back("eax",context.Eax);
            requested.emplace_back("ebx",context.Ebx);
            requested.emplace_back("ecx",context.Ecx);
            requested.emplace_back("edx",context.Edx);
            requested.emplace_back("esi",context.Esi);
            requested.emplace_back("edi",context.Edi);
        }
        if(wantSegments||wantControl){
            requested.emplace_back("cs",context.SegCs);
            requested.emplace_back("ss",context.SegSs);
        }
        if(wantSegments){
            requested.emplace_back("gs",context.SegGs);
            requested.emplace_back("fs",context.SegFs);
            requested.emplace_back("es",context.SegEs);
            requested.emplace_back("ds",context.SegDs);
        }
        if(writeSystem){
            requested.emplace_back("cr0",context.Cr0);
            requested.emplace_back("cr2",context.Cr2);
            requested.emplace_back("cr3",context.Cr3);
            requested.emplace_back("cr4",context.Cr4);
        }
        // Write EIP last, matching the basic context interface.
        if(wantControl){
            requested.emplace_back("ebp",context.Ebp);
            requested.emplace_back("esp",context.Esp);
            requested.emplace_back("eflags",context.EFlags);
            requested.emplace_back("eip",context.Eip);
        }
        HRESULT hr=writeContextRegisters(requested,L"IeXdiX86ExContext::SetContext");
        if(SUCCEEDED(hr) && wantDebug)hr=syncDebug(context,true);
        trace(L"IeXdiX86ExContext::SetContext completed",hr);
        return hr;
    )}
};

class Factory final : public IClassFactory {
    volatile LONG refs=1;
public:
    const unsigned slot;
    explicit Factory(unsigned id):slot(id){InterlockedIncrement(&objects);}~Factory(){InterlockedDecrement(&objects);}
    API QueryInterface(REFIID iid,void** out) override {if(!out)return E_POINTER;*out=nullptr;if(iid!=IID_IUnknown&&iid!=IID_IClassFactory)return E_NOINTERFACE;*out=static_cast<IClassFactory*>(this);AddRef();return S_OK;}
    ULONG STDMETHODCALLTYPE AddRef() override {return InterlockedIncrement(&refs);}
    ULONG STDMETHODCALLTYPE Release() override {LONG n=InterlockedDecrement(&refs);if(!n)delete this;return n;}
    API CreateInstance(IUnknown* outer,REFIID iid,void** out) override {GUARDED(
        if(!out)return E_POINTER;*out=nullptr;if(outer)return CLASS_E_NOAGGREGATION;
        exdi::autoLog.select(slot);
        auto s=new(std::nothrow) Server(slot);if(!s)return E_OUTOFMEMORY;
        if(!s->accepted()){s->Release();return CO_E_SERVER_STOPPING;}
        HRESULT hr=s->QueryInterface(iid,out);s->Release();return hr;
    )}
    API LockServer(BOOL lock) override {
        exdi::LifetimeGuard guard;
        return exdi::lifetime.lockServer(lock!=FALSE)?S_OK:CO_E_SERVER_STOPPING;
    }
};
BOOL WINAPI DllMain(HINSTANCE h,DWORD reason,LPVOID){if(reason==DLL_PROCESS_ATTACH)module=h;return TRUE;}
extern "C" _Use_decl_annotations_ API DllGetClassObject(REFCLSID clsid,REFIID iid,void** out){if(!out)return E_POINTER;*out=nullptr;wchar_t id[40]{};
    if(!StringFromGUID2(clsid,id,_countof(id)))return CLASS_E_CLASSNOTAVAILABLE;
    const int slot=exdi::sessionSlot(id);
    if(slot<0)return CLASS_E_CLASSNOTAVAILABLE;
    auto f=new(std::nothrow)Factory(static_cast<unsigned>(slot));if(!f)return E_OUTOFMEMORY;HRESULT hr=f->QueryInterface(iid,out);f->Release();return hr;}
extern "C" _Use_decl_annotations_ API DllCanUnloadNow(){
    exdi::LifetimeGuard guard;
    return objects==0 && !exdi::lifetime.locked()?S_OK:S_FALSE;
}
static LONG setStr(HKEY key,const wchar_t* name,const wchar_t* value){return RegSetValueExW(key,name,0,REG_SZ,reinterpret_cast<const BYTE*>(value),static_cast<DWORD>((wcslen(value)+1)*sizeof(wchar_t)));}
static HRESULT registerClass(const std::wstring& id){
    const auto keyPath=L"Software\\Classes\\CLSID\\"+id;
    const auto appPath=L"Software\\Classes\\AppID\\"+id;
    std::vector<wchar_t> path(32768);
    DWORD n=GetModuleFileNameW(module,path.data(),static_cast<DWORD>(path.size()));
    if(!n || n>=path.size())return E_FAIL;
    HKEY key=nullptr,sub=nullptr,app=nullptr;LONG r=RegCreateKeyExW(HKEY_LOCAL_MACHINE,keyPath.c_str(),0,nullptr,0,KEY_WRITE,nullptr,&key,nullptr);if(r)return HRESULT_FROM_WIN32(r);
    r=setStr(key,nullptr,L"ExdiVBox 0.3.64 Legacy EXDI");
    // WinDbg 6.12's legacy EXDI activation path is out-of-process. Register
    // this in-proc DLL for COM surrogate activation and marshal its interfaces
    // with the companion ExdiVBoxProxy.dll.
    if(!r)r=setStr(key,L"AppID",id.c_str());
    if(!r)r=RegCreateKeyExW(key,L"InprocServer32",0,nullptr,0,KEY_WRITE,nullptr,&sub,nullptr);
    if(!r)r=setStr(sub,nullptr,path.data());if(!r)r=setStr(sub,L"ThreadingModel",L"Apartment");
    if(sub){RegCloseKey(sub);sub=nullptr;}RegCloseKey(key);key=nullptr;
    if(!r)r=RegCreateKeyExW(HKEY_LOCAL_MACHINE,appPath.c_str(),0,nullptr,0,KEY_WRITE,nullptr,&app,nullptr);
    if(!r)r=setStr(app,L"DllSurrogate",L"");if(app)RegCloseKey(app);
    return HRESULT_FROM_WIN32(r);
}
extern "C" API DllRegisterServer(){GUARDED(
    for(unsigned i=0;i<=exdi::sessionSlots;++i){
        HRESULT hr=registerClass(exdi::sessionClass(i));
        if(FAILED(hr))return hr;
    }
    return S_OK;
)}
extern "C" API DllUnregisterServer(){GUARDED(
    HRESULT result=S_OK;
    for(unsigned i=0;i<=exdi::sessionSlots;++i){
        const auto id=exdi::sessionClass(i);
        for(auto prefix:{L"Software\\Classes\\CLSID\\",L"Software\\Classes\\AppID\\"}){
            const LONG r=RegDeleteTreeW(HKEY_LOCAL_MACHINE,(prefix+id).c_str());
            if(r!=ERROR_SUCCESS && r!=ERROR_FILE_NOT_FOUND)result=HRESULT_FROM_WIN32(r);
        }
    }
    return result;
)}
