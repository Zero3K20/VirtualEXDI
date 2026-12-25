#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <objbase.h>
#include <iphlpapi.h>
#include <shellapi.h>
#include <shlobj.h>
#include "VirtualBoxApi.h"
#include "AutoLaunch.h"

namespace {
using namespace autolaunch;
constexpr wchar_t runKey[]=L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";
constexpr wchar_t name[]=L"ExdiVBoxAutoLaunch";
constexpr wchar_t stopName[]=L"Local\\ExdiVBoxAutoLaunch.Stop";
struct Handle {
    HANDLE h;
    ~Handle(){if(h)CloseHandle(h);}
};

bool launch(const std::wstring& path,const std::wstring& args){
    std::wstring command=L"\""+path+L"\" "+args;
    STARTUPINFOW startup{};
    startup.cb=sizeof(startup);
    PROCESS_INFORMATION child{};
    const auto folder=path.substr(0,path.find_last_of(L"\\/")+1);
    if(!CreateProcessW(path.c_str(),command.data(),nullptr,nullptr,FALSE,0,nullptr,
                       folder.c_str(),&startup,&child))return false;
    CloseHandle(child.hThread);
    CloseHandle(child.hProcess);
    return true;
}

std::wstring setting(const wchar_t* key,const wchar_t* fallback){
    wchar_t text[1024]{};
    DWORD bytes=sizeof(text);
    LONG rc=RegGetValueW(HKEY_LOCAL_MACHINE,L"SOFTWARE\\ExdiVBox",key,
                         RRF_RT_REG_SZ,nullptr,text,&bytes);
    if(rc==ERROR_FILE_NOT_FOUND)return fallback;
    return rc==ERROR_SUCCESS?text:L"";
}

Listener inspect(unsigned port){
    DWORD bytes=0;
    std::vector<DWORD> table;
    for(int i=0;i<4;++i){
        DWORD rc=GetExtendedTcpTable(table.empty()?nullptr:table.data(),&bytes,FALSE,
                                     AF_INET,TCP_TABLE_OWNER_PID_ALL,0);
        if(rc==ERROR_INSUFFICIENT_BUFFER){
            table.resize(bytes/sizeof(DWORD)+1);
            continue;
        }
        if(rc!=NO_ERROR || table.empty())return {};
        const auto tcp=reinterpret_cast<const MIB_TCPTABLE_OWNER_PID*>(table.data());
        Listener result;
        for(DWORD j=0;j<tcp->dwNumEntries;++j){
            const auto& row=tcp->table[j];
            if(ntohs(static_cast<u_short>(row.dwLocalPort))!=port)continue;
            result.add(row.dwOwningPid,row.dwState==MIB_TCP_STATE_LISTEN,
                       row.dwState==MIB_TCP_STATE_ESTAB || row.dwState==MIB_TCP_STATE_SYN_RCVD,
                       !row.dwLocalAddr || row.dwLocalAddr==htonl(INADDR_LOOPBACK));
        }
        return result;
    }
    return {};
}

uint64_t birth(DWORD pid){
    Handle process{OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,FALSE,pid)};
    FILETIME start{},exit{},kernel{},user{};
    if(!process.h || !GetProcessTimes(process.h,&start,&exit,&kernel,&user))return 0;
    wchar_t path[1024]{};
    DWORD length=_countof(path);
    if(!QueryFullProcessImageNameW(process.h,0,path,&length))return 0;
    const auto leaf=wcsrchr(path,L'\\');
    if(!leaf || (_wcsicmp(leaf+1,L"VirtualBoxVM.exe") &&
        _wcsicmp(leaf+1,L"VBoxHeadless.exe") && _wcsicmp(leaf+1,L"VBoxSDL.exe") &&
        _wcsicmp(leaf+1,L"VirtualBox.exe")))return 0;
    return (uint64_t(start.dwHighDateTime)<<32)|start.dwLowDateTime;
}

std::wstring extra(IDispatch* vm,const wchar_t* key){
    VARIANTARG arg{};
    arg.vt=VT_BSTR;
    arg.bstrVal=SysAllocString(key);
    if(!arg.bstrVal)return {};
    VARIANT result{};
    HRESULT hr=vboxapi::invoke(vm,L"getExtraData",DISPATCH_METHOD,&result,&arg,1);
    VariantClear(&arg);
    std::wstring value;
    if(SUCCEEDED(hr) && result.vt==VT_BSTR && result.bstrVal)
        value.assign(result.bstrVal,SysStringLen(result.bstrVal));
    VariantClear(&result);
    return value;
}

bool configured(DWORD pid,unsigned port){
    using namespace vboxapi;
    DispatchRef client,box,vm;
    if(FAILED(createClient(client,box)))return false;
    const auto selected=setting(L"EXDIVBOX_VM",L"");
    const HRESULT hr=selected.empty()?machineByPid(box.get(),pid,vm):
        findMachine(box.get(),selected,vm);
    return SUCCEEDED(hr) && ownsConnection(vm.get(),pid) &&
        matches(extra(vm.get(),L"VBoxInternal/DBGC/gdb/Provider"),
                extra(vm.get(),L"VBoxInternal/DBGC/gdb/StubType"),
                extra(vm.get(),L"VBoxInternal/DBGC/gdb/Port"),port);
}

int watch(const std::wstring& debugger){
    Handle stop{CreateEventW(nullptr,TRUE,FALSE,stopName)};
    if(!stop.h)return 1;
    if(GetLastError()==ERROR_ALREADY_EXISTS)return 0;
    vboxapi::ComApartment com;
    if(FAILED(com.initialize()))return 1;
    Boot boot;
    DWORD delay=0;
    while(WaitForSingleObject(stop.h,delay)==WAIT_TIMEOUT){
        delay=250;
        const auto port=portNumber(setting(L"EXDIVBOX_PORT",L"1234"));
        if(!port || setting(L"EXDIVBOX_ARCH",L"x86")!=L"x86")continue;
        auto endpoint=inspect(port);
        if(!endpoint.owner || endpoint.ambiguous)continue;
        const auto started=birth(endpoint.owner);
        if(!boot.observe(endpoint,started))continue;
        // A listener can appear before Main exposes sessionPID. Retry until
        // the same VM owns the configured listener and no client is attached.
        if(!configured(endpoint.owner,port)){delay=1000;continue;}
        const auto current=inspect(port);
        if(current.owner!=endpoint.owner || !boot.observe(current,started) || !current.ready() ||
           birth(current.owner)!=started ||
           WaitForSingleObject(stop.h,0)!=WAIT_TIMEOUT)continue;
        boot.handled=true;
        if(!launch(debugger,options))
            MessageBoxW(nullptr,L"Could not start WinDbg. Check the configured executable path.",
                        name,MB_ICONERROR);
    }
    return 0;
}

bool stopWatcher(){
    Handle stop{OpenEventW(EVENT_MODIFY_STATE,FALSE,stopName)};
    if(!stop.h)return GetLastError()==ERROR_FILE_NOT_FOUND;
    if(!SetEvent(stop.h))return false;
    CloseHandle(stop.h);
    stop.h=nullptr;
    for(int i=0;i<100;++i){
        Sleep(50);
        Handle active{OpenEventW(SYNCHRONIZE,FALSE,stopName)};
        if(!active.h)return GetLastError()==ERROR_FILE_NOT_FOUND;
    }
    return false;
}

bool configure(const std::wstring& debugger){
    wchar_t folder[MAX_PATH]{};
    if(FAILED(SHGetFolderPathW(nullptr,CSIDL_LOCAL_APPDATA,nullptr,SHGFP_TYPE_CURRENT,folder)))return false;
    const auto dir=std::wstring(folder)+L"\\ExdiVBox";
    const auto installed=dir+L"\\VBoxAutoLaunch.exe";
    if(debugger.empty()){
        const auto rc=RegDeleteKeyValueW(HKEY_CURRENT_USER,runKey,name);
        if(rc!=ERROR_SUCCESS && rc!=ERROR_FILE_NOT_FOUND)return false;
        if(!stopWatcher())return false;
        DeleteFileW(installed.c_str());
        return true;
    }
    const auto slash=debugger.find_last_of(L"\\/");
    if(slash==std::wstring::npos || _wcsicmp(debugger.c_str()+slash+1,L"windbg.exe") ||
       debugger.find(L'"')!=std::wstring::npos || GetFileAttributesW(debugger.c_str())==INVALID_FILE_ATTRIBUTES)
        return false;
    wchar_t self[MAX_PATH]{};
    DWORD size=GetModuleFileNameW(nullptr,self,MAX_PATH);
    const auto args=L"--watch \""+debugger+L"\"";
    const auto entry=L"\""+installed+L"\" "+args;
    if(!size || size>=MAX_PATH || entry.size()>=260 || !stopWatcher())return false;
    if(!CreateDirectoryW(dir.c_str(),nullptr) && GetLastError()!=ERROR_ALREADY_EXISTS)return false;
    if(!CopyFileW(self,installed.c_str(),FALSE))return false;
    if(RegSetKeyValueW(HKEY_CURRENT_USER,runKey,name,REG_SZ,entry.c_str(),
                       static_cast<DWORD>((entry.size()+1)*sizeof(wchar_t)))!=ERROR_SUCCESS)return false;
    if(launch(installed,args))return true;
    RegDeleteKeyValueW(HKEY_CURRENT_USER,runKey,name);
    return false;
}
}

int WINAPI wWinMain(HINSTANCE,HINSTANCE,PWSTR,int){
    int count=0;
    auto args=CommandLineToArgvW(GetCommandLineW(),&count);
    if(!args)return 1;
    const std::wstring mode=count>=2?args[1]:L"";
    const std::wstring path=count==3?args[2]:L"";
    LocalFree(args);
    if(mode==L"--watch" && !path.empty())return watch(path);
    if((mode==L"--disable" && count==2) || (mode==L"--enable" && !path.empty())){
        if(configure(path))return 0;
        MessageBoxW(nullptr,L"Could not update auto-launch. Check your classic windbg.exe path and Windows user permissions.",
                    name,MB_ICONERROR);
    }
    return 1;
}
