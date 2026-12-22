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
    // Reproduce the WinDbg 6.12 startup sequence before explicitly running.
    const DWORD setup=0x8665;
    BYTE output[12]={};
    DWORD used=0;
    HRESULT init=server->Ioctl(sizeof(setup),reinterpret_cast<const BYTE*>(&setup),
                               sizeof(output),&used,output);
    if(init!=S_OK)return false;
    auto listener=new RunListener;
    DWORD cookie=0;
    HRESULT subscribed=server->StartNotifyingRunChg(listener,&cookie);
    std::printf("StartNotifyingRunChg: 0x%08lX\n",subscribed);
    if(FAILED(subscribed)){listener->Release();return false;}
    RUN_STATUS_TYPE initial=rsUnknown;
    HALT_REASON_TYPE initialReason=hrUnknown;
    ADDRESS_TYPE initialPc=0;
    DWORD initialCode=0;
    HRESULT query=server->GetRunStatus(&initial,&initialReason,&initialPc,&initialCode);
    if(query!=S_OK || initial!=rsHalted || listener->notifications!=0){
        std::printf("FAIL: expected a halted target before explicit Run()\n");
        if(query==S_OK && initial==rsRunning)server->Halt();
        server->StopNotifyingRunChg(cookie);
        listener->Release();
        return false;
    }
    std::printf("Initial subscribed status: halted (PASS)\n");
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
static bool probeExtendedContext(IeXdiServer* server){
    IeXdiX86ExContext* context=nullptr;
    HRESULT q=server->QueryInterface(__uuidof(IeXdiX86ExContext),reinterpret_cast<void**>(&context));
    if(FAILED(q)||!context){std::printf("Extended-context QueryInterface failed: 0x%08lX\n",q);return false;}
    CONTEXT_X86_EX state{};
    state.RegGroupSelection.fSystemRegisters=TRUE;
    state.RegGroupSelection.fSSERegisters=TRUE;
    HRESULT hr=context->GetContext(&state);
    std::printf("IeXdiX86ExContext::GetContext: 0x%08lX CR0=%08lX CR2=%08lX CR3=%08lX CR4=%08lX MXCSR=%08lX XMM0=%08lX%08lX%08lX%08lX\n",
        hr,static_cast<unsigned long>(state.Cr0),static_cast<unsigned long>(state.Cr2),
        static_cast<unsigned long>(state.Cr3),static_cast<unsigned long>(state.Cr4),
        static_cast<unsigned long>(state.Mxcsr),static_cast<unsigned long>(state.Sse[0].Reg3),
        static_cast<unsigned long>(state.Sse[0].Reg2),static_cast<unsigned long>(state.Sse[0].Reg1),
        static_cast<unsigned long>(state.Sse[0].Reg0));
    context->Release();
    return SUCCEEDED(hr);
}
static bool probeRegisterWrite(IeXdiServer* server){
    IeXdiX86Context* context=nullptr;
    HRESULT q=server->QueryInterface(__uuidof(IeXdiX86Context),reinterpret_cast<void**>(&context));
    if(FAILED(q)||!context){
        std::printf("Register-write QueryInterface failed: 0x%08lX\n",q);
        return false;
    }

    // Round-trip the current values unchanged. This exercises COM SetContext
    // and the backend's per-register RSP P packets without intentionally
    // changing guest execution state.
    CONTEXT_X86 before{};
    before.RegGroupSelection.fSegmentRegs=TRUE;
    before.RegGroupSelection.fControlRegs=TRUE;
    before.RegGroupSelection.fIntegerRegs=TRUE;
    HRESULT readHr=context->GetContext(&before);
    if(FAILED(readHr)){
        std::printf("Register-write probe GetContext failed: 0x%08lX\n",readHr);
        context->Release();
        return false;
    }

    HRESULT writeHr=context->SetContext(before);
    CONTEXT_X86 after{};
    after.RegGroupSelection.fSegmentRegs=TRUE;
    after.RegGroupSelection.fControlRegs=TRUE;
    after.RegGroupSelection.fIntegerRegs=TRUE;
    HRESULT verifyHr=FAILED(writeHr)?writeHr:context->GetContext(&after);

    const bool unchanged=SUCCEEDED(verifyHr) &&
        before.Eax==after.Eax && before.Ebx==after.Ebx &&
        before.Ecx==after.Ecx && before.Edx==after.Edx &&
        before.Esi==after.Esi && before.Edi==after.Edi &&
        before.Ebp==after.Ebp && before.Esp==after.Esp &&
        before.Eip==after.Eip && before.EFlags==after.EFlags &&
        before.SegCs==after.SegCs && before.SegSs==after.SegSs &&
        before.SegDs==after.SegDs && before.SegEs==after.SegEs &&
        before.SegFs==after.SegFs && before.SegGs==after.SegGs;

    std::printf("IeXdiX86Context::SetContext unchanged-value probe: write=0x%08lX verify=0x%08lX EAX=%08lX EIP=%08lX result=%s\n",
        writeHr,verifyHr,static_cast<unsigned long>(before.Eax),
        static_cast<unsigned long>(before.Eip),unchanged?"PASS":"FAIL");
    context->Release();
    return SUCCEEDED(writeHr) && unchanged;
}
int wmain(int argc,wchar_t** argv){
    HRESULT hr=CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED);if(FAILED(hr))return 1;
    HMODULE dll=LoadLibraryW(argc>1?argv[1]:L".\\ExdiVBox.dll");if(!dll){std::printf("LoadLibrary failed: %lu\n",GetLastError());CoUninitialize();return 2;}
    using GetClass=HRESULT (STDAPICALLTYPE*)(REFCLSID,REFIID,LPVOID*);
    auto fn=reinterpret_cast<GetClass>(GetProcAddress(dll,"DllGetClassObject"));IClassFactory* f=nullptr;IeXdiServer* server=nullptr;
    hr=fn?fn(cls,IID_IClassFactory,reinterpret_cast<void**>(&f)):E_NOINTERFACE;std::printf("DllGetClassObject: 0x%08lX\n",hr);
    if(SUCCEEDED(hr)){hr=f->CreateInstance(nullptr,__uuidof(IeXdiServer),reinterpret_cast<void**>(&server));std::printf("CreateInstance(IeXdiServer): 0x%08lX\n",hr);}
    if(server){IUnknown* context=nullptr;HRESULT q=server->QueryInterface(__uuidof(IeXdiX86Context),reinterpret_cast<void**>(&context));std::printf("QueryInterface(IeXdiX86Context): 0x%08lX\n",q);if(context)context->Release();
        IUnknown* extendedContext=nullptr;HRESULT eq=server->QueryInterface(__uuidof(IeXdiX86ExContext),reinterpret_cast<void**>(&extendedContext));std::printf("QueryInterface(IeXdiX86ExContext): 0x%08lX\n",eq);if(extendedContext)extendedContext->Release();
        GLOBAL_TARGET_INFO_STRUCT info{};HRESULT t=server->GetTargetInfo(&info);std::printf("GetTargetInfo: 0x%08lX\n",t);if(info.szTargetName)CoTaskMemFree(info.szTargetName);if(info.szProbeName)CoTaskMemFree(info.szProbeName);server->Release();}
    if(f)f->Release();FreeLibrary(dll);
    // Force CLSCTX_LOCAL_SERVER to exercise the DllSurrogate + proxy/stub path
    // required by older -kx EXDI activation modes.
    IeXdiServer* remote=nullptr;HRESULT activation=CoCreateInstance(cls,nullptr,CLSCTX_LOCAL_SERVER,__uuidof(IeXdiServer),reinterpret_cast<void**>(&remote));
    std::printf("CoCreateInstance(CLSCTX_LOCAL_SERVER): 0x%08lX\n",activation);
    bool runControlOk=true;
    if(remote){IUnknown* context=nullptr;HRESULT q=remote->QueryInterface(__uuidof(IeXdiX86Context),reinterpret_cast<void**>(&context));std::printf("Surrogate QueryInterface(IeXdiX86Context): 0x%08lX\n",q);if(context)context->Release();
        IUnknown* extendedContext=nullptr;HRESULT eq=remote->QueryInterface(__uuidof(IeXdiX86ExContext),reinterpret_cast<void**>(&extendedContext));std::printf("Surrogate QueryInterface(IeXdiX86ExContext): 0x%08lX\n",eq);if(extendedContext)extendedContext->Release();
        GLOBAL_TARGET_INFO_STRUCT remoteInfo{};HRESULT rt=remote->GetTargetInfo(&remoteInfo);std::printf("Surrogate GetTargetInfo: 0x%08lX\n",rt);if(remoteInfo.szTargetName)CoTaskMemFree(remoteInfo.szTargetName);if(remoteInfo.szProbeName)CoTaskMemFree(remoteInfo.szProbeName);
        RUN_STATUS_TYPE status=rsUnknown;HALT_REASON_TYPE reason=hrUnknown;ADDRESS_TYPE pc=0;DWORD exceptionCode=0;HRESULT rs=remote->GetRunStatus(&status,&reason,&pc,&exceptionCode);std::printf("Surrogate GetRunStatus: 0x%08lX, status=%lu, pc=%llX\n",rs,static_cast<unsigned long>(status),static_cast<unsigned long long>(pc));
        if(argc>2 && wcscmp(argv[2],L"--run-control")==0)runControlOk=probeRunControl(remote);
        if(argc>2 && wcscmp(argv[2],L"--extended-context")==0)runControlOk=probeExtendedContext(remote)&&runControlOk;
        if(argc>2 && wcscmp(argv[2],L"--register-write")==0)runControlOk=probeRegisterWrite(remote)&&runControlOk;
        remote->Release();}
    CoUninitialize();return FAILED(hr)||FAILED(activation)||!runControlOk?3:0;
}
