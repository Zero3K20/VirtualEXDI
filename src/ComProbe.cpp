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
static bool probeStartupRunControl(IeXdiServer* server){
    HRESULT run=server->Run();
    auto listener=new RunListener;
    DWORD cookie=0;
    HRESULT subscribed=run==S_OK?server->StartNotifyingRunChg(listener,&cookie):E_FAIL;
    HRESULT startupHalt=subscribed==S_OK?server->Halt():E_FAIL;
    RUN_STATUS_TYPE status=rsUnknown;HALT_REASON_TYPE reason=hrUnknown;ADDRESS_TYPE pc=0;DWORD code=0;
    HRESULT current=startupHalt==S_OK?server->GetRunStatus(&status,&reason,&pc,&code):E_FAIL;
    bool ok=run==S_OK && subscribed==S_OK && startupHalt==S_OK &&
        current==S_OK && status==rsRunning && listener->notifications==0;
    std::printf("Startup Run/Halt: run=0x%08lX halt=0x%08lX status=%lu notifications=%u\n",
        run,startupHalt,static_cast<unsigned long>(status),listener->notifications);
    if(ok){
        Sleep(1000);
        HRESULT halt=server->Halt();
        ok=halt==S_OK && listener->notifications==1 &&
            listener->status==rsHalted && listener->reason==hrUser;
        std::printf("User Halt after startup: 0x%08lX; notifications=%u status=%lu reason=%lu\n",
            halt,listener->notifications,static_cast<unsigned long>(listener->status),
            static_cast<unsigned long>(listener->reason));
    }
    if(subscribed==S_OK)server->StopNotifyingRunChg(cookie);
    listener->Release();
    std::printf("Startup run-control probe: %s\n",ok?"PASS":"FAIL");
    return ok;
}
int wmain(int argc,wchar_t** argv){
    HRESULT hr=CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED);if(FAILED(hr))return 1;
    HMODULE dll=LoadLibraryW(argc>1?argv[1]:L".\\ExdiVBox.dll");if(!dll){std::printf("LoadLibrary failed: %lu\n",GetLastError());CoUninitialize();return 2;}
    using GetClass=HRESULT (STDAPICALLTYPE*)(REFCLSID,REFIID,LPVOID*);
    auto fn=reinterpret_cast<GetClass>(GetProcAddress(dll,"DllGetClassObject"));IClassFactory* f=nullptr;IeXdiServer* server=nullptr;
    hr=fn?fn(cls,IID_IClassFactory,reinterpret_cast<void**>(&f)):E_NOINTERFACE;std::printf("DllGetClassObject: 0x%08lX\n",hr);
    if(SUCCEEDED(hr)){hr=f->CreateInstance(nullptr,__uuidof(IeXdiServer),reinterpret_cast<void**>(&server));std::printf("CreateInstance(IeXdiServer): 0x%08lX\n",hr);}
    if(server){IUnknown* context=nullptr;HRESULT q=server->QueryInterface(__uuidof(IeXdiX86Context),reinterpret_cast<void**>(&context));std::printf("QueryInterface(IeXdiX86Context): 0x%08lX\n",q);if(context)context->Release();
        GLOBAL_TARGET_INFO_STRUCT info{};HRESULT t=server->GetTargetInfo(&info);std::printf("GetTargetInfo: 0x%08lX\n",t);if(info.szTargetName)CoTaskMemFree(info.szTargetName);if(info.szProbeName)CoTaskMemFree(info.szProbeName);server->Release();}
    if(f)f->Release();FreeLibrary(dll);
    // Force CLSCTX_LOCAL_SERVER to exercise the DllSurrogate + proxy/stub path
    // required by older -kx EXDI activation modes.
    IeXdiServer* remote=nullptr;HRESULT activation=CoCreateInstance(cls,nullptr,CLSCTX_LOCAL_SERVER,__uuidof(IeXdiServer),reinterpret_cast<void**>(&remote));
    std::printf("CoCreateInstance(CLSCTX_LOCAL_SERVER): 0x%08lX\n",activation);
    bool runControlOk=true;
    if(remote){IUnknown* context=nullptr;HRESULT q=remote->QueryInterface(__uuidof(IeXdiX86Context),reinterpret_cast<void**>(&context));std::printf("Surrogate QueryInterface(IeXdiX86Context): 0x%08lX\n",q);if(context)context->Release();
        GLOBAL_TARGET_INFO_STRUCT remoteInfo{};HRESULT rt=remote->GetTargetInfo(&remoteInfo);std::printf("Surrogate GetTargetInfo: 0x%08lX\n",rt);if(remoteInfo.szTargetName)CoTaskMemFree(remoteInfo.szTargetName);if(remoteInfo.szProbeName)CoTaskMemFree(remoteInfo.szProbeName);
        RUN_STATUS_TYPE status=rsUnknown;HALT_REASON_TYPE reason=hrUnknown;ADDRESS_TYPE pc=0;DWORD exceptionCode=0;HRESULT rs=remote->GetRunStatus(&status,&reason,&pc,&exceptionCode);std::printf("Surrogate GetRunStatus: 0x%08lX, status=%lu, pc=%llX\n",rs,static_cast<unsigned long>(status),static_cast<unsigned long long>(pc));
        if(argc>2 && wcscmp(argv[2],L"--run-control")==0)runControlOk=probeRunControl(remote);
        else if(argc>2 && wcscmp(argv[2],L"--startup-run-control")==0)runControlOk=probeStartupRunControl(remote);
        remote->Release();}
    CoUninitialize();return FAILED(hr)||FAILED(activation)||!runControlOk?3:0;
}
