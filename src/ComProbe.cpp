#include "ExdiLegacyAbi.h"
#include <cstdio>
static const CLSID cls={0xa8dbef92,0x8f0a,0x4a29,{0x87,0xf6,0xff,0xaa,0x88,0xa8,0xc8,0x21}};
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
    if(remote){IUnknown* context=nullptr;HRESULT q=remote->QueryInterface(__uuidof(IeXdiX86Context),reinterpret_cast<void**>(&context));std::printf("Surrogate QueryInterface(IeXdiX86Context): 0x%08lX\n",q);if(context)context->Release();
        GLOBAL_TARGET_INFO_STRUCT remoteInfo{};HRESULT rt=remote->GetTargetInfo(&remoteInfo);std::printf("Surrogate GetTargetInfo: 0x%08lX\n",rt);if(remoteInfo.szTargetName)CoTaskMemFree(remoteInfo.szTargetName);if(remoteInfo.szProbeName)CoTaskMemFree(remoteInfo.szProbeName);
        RUN_STATUS_TYPE status=rsUnknown;HALT_REASON_TYPE reason=hrUnknown;ADDRESS_TYPE pc=0;DWORD exceptionCode=0;HRESULT rs=remote->GetRunStatus(&status,&reason,&pc,&exceptionCode);std::printf("Surrogate GetRunStatus: 0x%08lX, status=%lu, pc=%llX\n",rs,static_cast<unsigned long>(status),static_cast<unsigned long long>(pc));remote->Release();}
    CoUninitialize();return FAILED(hr)||FAILED(activation)?3:0;
}
