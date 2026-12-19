#include "ExdiLegacyAbi.h"
#include <cstdio>
#include <cwchar>
static const CLSID cls={0xa8dbef92,0x8f0a,0x4a29,{0x87,0xf6,0xff,0xaa,0x88,0xa8,0xc8,0x21}};
class RunListener final : public IeXdiClientNotifyRunChg {
    volatile LONG refs=1;
public:
    unsigned notifications=0;
    RUN_STATUS_TYPE status=rsUnknown;
    HALT_REASON_TYPE reason=hrUnknown;
    ADDRESS_TYPE pc=0;
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid,void** out) override {
        if(!out)return E_POINTER;*out=nullptr;
        if(iid!=IID_IUnknown && iid!=__uuidof(IeXdiClientNotifyRunChg))return E_NOINTERFACE;
        *out=static_cast<IeXdiClientNotifyRunChg*>(this);AddRef();return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef() override {return InterlockedIncrement(&refs);}
    ULONG STDMETHODCALLTYPE Release() override {
        LONG remaining=InterlockedDecrement(&refs);if(!remaining)delete this;return remaining;
    }
    HRESULT STDMETHODCALLTYPE NotifyRunStateChange(RUN_STATUS_TYPE s,HALT_REASON_TYPE r,ADDRESS_TYPE a,DWORD) override {
        ++notifications;status=s;reason=r;pc=a;return S_OK;
    }
};

static bool probeRunControl(IeXdiServer* server){
    auto listener=new RunListener;
    DWORD cookie=0;
    HRESULT subscribed=server->StartNotifyingRunChg(listener,&cookie);
    std::printf("StartNotifyingRunChg: 0x%08lX\n",subscribed);
    if(FAILED(subscribed)){listener->Release();return false;}
    HRESULT run=server->Run();
    std::printf("Run: 0x%08lX\n",run);
    if(run==S_OK)Sleep(1000);
    HRESULT halt=run==S_OK?server->Halt():E_FAIL;
    std::printf("Halt: 0x%08lX; notifications=%u status=%lu reason=%lu pc=%llX\n",
        halt,listener->notifications,static_cast<unsigned long>(listener->status),
        static_cast<unsigned long>(listener->reason),static_cast<unsigned long long>(listener->pc));
    bool ok=run==S_OK && halt==S_OK && listener->notifications==1 &&
        listener->status==rsHalted && listener->reason==hrUser;
    RUN_STATUS_TYPE status=rsUnknown;HALT_REASON_TYPE reason=hrUnknown;ADDRESS_TYPE pc=0;DWORD code=0;
    HRESULT current=server->GetRunStatus(&status,&reason,&pc,&code);
    ok=ok && current==S_OK && status==listener->status && reason==listener->reason && pc==listener->pc;
    HRESULT again=server->Halt();
    ok=ok && again==S_OK && listener->notifications==1;
    HRESULT unsubscribed=server->StopNotifyingRunChg(cookie);
    ok=ok && unsubscribed==S_OK;
    listener->Release();
    std::printf("Run-control notification probe: %s\n",ok?"PASS":"FAIL");
    return ok;
}
static bool probeExtendedContext(IUnknown* server,const char* scope){
    IeXdiX86ExContext* context=nullptr;
    HRESULT q=server->QueryInterface(__uuidof(IeXdiX86ExContext),
                                     reinterpret_cast<void**>(&context));
    std::printf("%s QueryInterface(IeXdiX86ExContext): 0x%08lX\n",scope,q);
    if(FAILED(q)||!context)return false;
    CONTEXT_X86_EX state{};
    state.RegGroupSelection.fSegmentDescriptors=TRUE;
    HRESULT hr=context->GetContext(&state);
    std::printf("%s IeXdiX86ExContext::GetContext: 0x%08lX, GDT=0x%08lX:%04lX FS=%04lX base=0x%08lX\n",
        scope,hr,static_cast<unsigned long>(state.GdtBase),
        static_cast<unsigned long>(state.GdtLimit),
        static_cast<unsigned long>(state.SegFs),
        static_cast<unsigned long>(state.DescriptorFs.Base));
    const bool ok=SUCCEEDED(hr)&&state.RegGroupSelection.fSegmentDescriptors&&state.GdtBase!=0;
    context->Release();
    return ok;
}
static bool probeUnsupportedIoctl(IeXdiServer* server,const char* scope){
    DWORD request=0x8665,actual=1;
    BYTE output[12]={};
    HRESULT hr=server->Ioctl(sizeof(request),reinterpret_cast<const BYTE*>(&request),
                             sizeof(output),&actual,output);
    std::printf("%s Ioctl(0x8665): 0x%08lX, returnedBytes=%lu\n",
                scope,static_cast<unsigned long>(hr),static_cast<unsigned long>(actual));
    return hr==EXDI_E_NOTIMPL && actual==0;
}
int wmain(int argc,wchar_t** argv){
    HRESULT hr=CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED);if(FAILED(hr))return 1;
    HMODULE dll=LoadLibraryW(argc>1?argv[1]:L".\\ExdiVBox.dll");if(!dll){std::printf("LoadLibrary failed: %lu\n",GetLastError());CoUninitialize();return 2;}
    using GetClass=HRESULT (STDAPICALLTYPE*)(REFCLSID,REFIID,LPVOID*);
    auto fn=reinterpret_cast<GetClass>(GetProcAddress(dll,"DllGetClassObject"));IClassFactory* f=nullptr;IeXdiServer* server=nullptr;
    hr=fn?fn(cls,IID_IClassFactory,reinterpret_cast<void**>(&f)):E_NOINTERFACE;std::printf("DllGetClassObject: 0x%08lX\n",hr);
    if(SUCCEEDED(hr)){hr=f->CreateInstance(nullptr,__uuidof(IeXdiServer),reinterpret_cast<void**>(&server));std::printf("CreateInstance(IeXdiServer): 0x%08lX\n",hr);}
    bool contextInterfacesOk=true,ioctlOk=true;
    if(server){IUnknown* context=nullptr;HRESULT q=server->QueryInterface(__uuidof(IeXdiX86Context),reinterpret_cast<void**>(&context));std::printf("QueryInterface(IeXdiX86Context): 0x%08lX\n",q);contextInterfacesOk=contextInterfacesOk&&SUCCEEDED(q);if(context)context->Release();
        ioctlOk=probeUnsupportedIoctl(server,"Direct")&&ioctlOk;
        contextInterfacesOk=contextInterfacesOk&&probeExtendedContext(server,"Direct");
        GLOBAL_TARGET_INFO_STRUCT info{};HRESULT t=server->GetTargetInfo(&info);std::printf("GetTargetInfo: 0x%08lX\n",t);if(info.szTargetName)CoTaskMemFree(info.szTargetName);if(info.szProbeName)CoTaskMemFree(info.szProbeName);server->Release();}
    if(f)f->Release();FreeLibrary(dll);
    // Force CLSCTX_LOCAL_SERVER to exercise the DllSurrogate + proxy/stub path
    // required by older -kx EXDI activation modes.
    IeXdiServer* remote=nullptr;HRESULT activation=CoCreateInstance(cls,nullptr,CLSCTX_LOCAL_SERVER,__uuidof(IeXdiServer),reinterpret_cast<void**>(&remote));
    std::printf("CoCreateInstance(CLSCTX_LOCAL_SERVER): 0x%08lX\n",activation);
    bool runControlOk=true;
    if(remote){IUnknown* context=nullptr;HRESULT q=remote->QueryInterface(__uuidof(IeXdiX86Context),reinterpret_cast<void**>(&context));std::printf("Surrogate QueryInterface(IeXdiX86Context): 0x%08lX\n",q);contextInterfacesOk=contextInterfacesOk&&SUCCEEDED(q);if(context)context->Release();
        ioctlOk=probeUnsupportedIoctl(remote,"Surrogate")&&ioctlOk;
        contextInterfacesOk=contextInterfacesOk&&probeExtendedContext(remote,"Surrogate");
        GLOBAL_TARGET_INFO_STRUCT remoteInfo{};HRESULT rt=remote->GetTargetInfo(&remoteInfo);std::printf("Surrogate GetTargetInfo: 0x%08lX\n",rt);if(remoteInfo.szTargetName)CoTaskMemFree(remoteInfo.szTargetName);if(remoteInfo.szProbeName)CoTaskMemFree(remoteInfo.szProbeName);
        RUN_STATUS_TYPE status=rsUnknown;HALT_REASON_TYPE reason=hrUnknown;ADDRESS_TYPE pc=0;DWORD exceptionCode=0;HRESULT rs=remote->GetRunStatus(&status,&reason,&pc,&exceptionCode);std::printf("Surrogate GetRunStatus: 0x%08lX, status=%lu, pc=%llX\n",rs,static_cast<unsigned long>(status),static_cast<unsigned long long>(pc));
        if(argc>2 && wcscmp(argv[2],L"--run-control")==0)runControlOk=probeRunControl(remote);
        remote->Release();}
    CoUninitialize();return FAILED(hr)||FAILED(activation)||!runControlOk||!contextInterfacesOk||!ioctlOk?3:0;
}
