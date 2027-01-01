#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <objbase.h>
#include <iphlpapi.h>
#include <shellapi.h>
#include <shlobj.h>
#include "VirtualBoxApi.h"
#include "AutoLaunch.h"
#include "AutoLog.h"
#include "Rsp.h"
#include <cstring>
#include <set>
#include <list>

namespace {
using namespace autolaunch;
constexpr wchar_t runKey[]=L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";
constexpr wchar_t name[]=L"ExdiVBoxAutoLaunch";
constexpr wchar_t stopName[]=L"Local\\ExdiVBoxAutoLaunch.Stop";
struct Handle {
    HANDLE h;
    explicit Handle(HANDLE value=nullptr):h(value){}
    Handle(const Handle&)=delete;
    Handle& operator=(const Handle&)=delete;
    ~Handle(){if(h)CloseHandle(h);}
};

bool launch(const std::wstring& path,const std::wstring& args,HANDLE route=nullptr,Handle* retained=nullptr){
    std::wstring command=L"\""+path+L"\" "+args;
    STARTUPINFOEXW startup{};
    startup.StartupInfo.cb=route?sizeof(startup):sizeof(STARTUPINFOW);
    // Keep only this reservation alive in WinDbg, even if the watcher exits.
    std::vector<BYTE> buffer;
    if(route){
        SIZE_T bytes=0;
        InitializeProcThreadAttributeList(nullptr,1,0,&bytes);
        if(!bytes)return false;
        buffer.resize(bytes);
        startup.lpAttributeList=reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(buffer.data());
        if(!InitializeProcThreadAttributeList(startup.lpAttributeList,1,0,&bytes))return false;
        if(!UpdateProcThreadAttribute(startup.lpAttributeList,0,PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                                      &route,sizeof(route),nullptr,nullptr)){
            DeleteProcThreadAttributeList(startup.lpAttributeList);
            return false;
        }
    }
    PROCESS_INFORMATION child{};
    const auto folder=path.substr(0,path.find_last_of(L"\\/")+1);
    const BOOL started=CreateProcessW(path.c_str(),command.data(),nullptr,nullptr,route!=nullptr,
        route?EXTENDED_STARTUPINFO_PRESENT:0,nullptr,folder.c_str(),&startup.StartupInfo,&child);
    if(route)DeleteProcThreadAttributeList(startup.lpAttributeList);
    if(!started)return false;
    CloseHandle(child.hThread);
    if(retained)retained->h=child.hProcess;
    else CloseHandle(child.hProcess);
    return true;
}

struct Session {
    Handle vm,debugger;
    Shutdown shutdown;
    bool posted=false;

    static BOOL CALLBACK closeWindow(HWND window,LPARAM param){
        auto& session=*reinterpret_cast<Session*>(param);
        DWORD pid=0;
        GetWindowThreadProcessId(window,&pid);
        if(!pid || pid!=GetProcessId(session.debugger.h) || !IsWindowVisible(window) ||
           GetWindow(window,GW_OWNER) || WaitForSingleObject(session.debugger.h,0)!=WAIT_TIMEOUT)
            return TRUE;
        if(!PostMessageW(window,WM_CLOSE,0,0))return TRUE;
        session.posted=true;
        return FALSE;
    }

    bool finished(){
        const auto child=WaitForSingleObject(debugger.h,0);
        if(child==WAIT_FAILED)return true;
        switch(shutdown.poll(WaitForSingleObject(vm.h,0)==WAIT_OBJECT_0,
                             child==WAIT_OBJECT_0,GetTickCount64())){
        case ExitAction::Release:return true;
        case ExitAction::RequestClose:
            // The VM can exit before the debugger has created its frame.
            if(!posted)EnumWindows(closeWindow,reinterpret_cast<LPARAM>(this));
            break;
        case ExitAction::EndChild:
            // EXDI may be blocked in a call after the VM disappears.
            // Only use the original handle returned by CreateProcess.
            if(!TerminateProcess(debugger.h,ERROR_PROCESS_ABORTED) &&
               WaitForSingleObject(debugger.h,0)==WAIT_TIMEOUT)
                OutputDebugStringW(L"ExdiVBox: could not close automatic WinDbg session");
            return true;
        case ExitAction::Watch:break;
        }
        return false;
    }
};

enum class LaunchResult { Started, Full, Failed };
LaunchResult launchVm(const std::wstring& path,const exdi::LaunchInfo& target,Handle& child){
    SECURITY_ATTRIBUTES security{sizeof(SECURITY_ATTRIBUTES),nullptr,TRUE};
    for(unsigned slot=1;slot<=exdi::sessionSlots;++slot){
        const auto key=exdi::routeName(slot);
        Handle mapping{CreateFileMappingW(INVALID_HANDLE_VALUE,&security,PAGE_READWRITE,
                        0,sizeof(target),key.c_str())};
        const auto error=GetLastError();
        if(!mapping.h)return LaunchResult::Failed;
        if(error==ERROR_ALREADY_EXISTS)continue;
        auto view=MapViewOfFile(mapping.h,FILE_MAP_WRITE,0,0,sizeof(target));
        if(!view)return LaunchResult::Failed;
        std::memcpy(view,&target,sizeof(target));
        UnmapViewOfFile(view);
        exdi::startDiagnosticLog(slot,target);
        return launch(path,debuggerOptions(slot,target),mapping.h,&child)?LaunchResult::Started:LaunchResult::Failed;
    }
    return LaunchResult::Full;
}

using Endpoints=std::map<unsigned,Listener>;
Endpoints inspect(){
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
        Endpoints result;
        for(DWORD j=0;j<tcp->dwNumEntries;++j){
            const auto& row=tcp->table[j];
            if(row.dwLocalAddr && row.dwLocalAddr!=htonl(INADDR_LOOPBACK) &&
               row.dwState==MIB_TCP_STATE_LISTEN)continue;
            const auto port=ntohs(static_cast<u_short>(row.dwLocalPort));
            if(!port || (row.dwState!=MIB_TCP_STATE_LISTEN && row.dwState!=MIB_TCP_STATE_ESTAB &&
                         row.dwState!=MIB_TCP_STATE_SYN_RCVD))continue;
            // A remote peer on a wildcard listener can also occupy the stub.
            result[port].add(row.dwOwningPid,row.dwState==MIB_TCP_STATE_LISTEN,
                             row.dwState!=MIB_TCP_STATE_LISTEN,
                             !row.dwLocalAddr || row.dwLocalAddr==htonl(INADDR_LOOPBACK));
        }
        return result;
    }
    return {};
}

uint64_t processBirth(const Handle& process){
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

uint64_t birth(DWORD pid){
    return processBirth(Handle{OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,FALSE,pid)});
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

unsigned configured(DWORD pid,exdi::LaunchInfo& info){
    using namespace vboxapi;
    DispatchRef client,box,vm;
    if(FAILED(createClient(client,box)) || FAILED(machineByPid(box.get(),pid,vm)) ||
       !ownsConnection(vm.get(),pid))return 0;
    const auto port=extra(vm.get(),L"VBoxInternal/DBGC/gdb/Port");
    const unsigned number=portNumber(port);
    VARIANT label{};
    if(SUCCEEDED(invoke(vm.get(),L"name",DISPATCH_PROPERTYGET,&label)) &&
       label.vt==VT_BSTR && label.bstrVal)
        info.setName(std::wstring(label.bstrVal,SysStringLen(label.bstrVal)));
    VariantClear(&label);
    return matches(extra(vm.get(),L"VBoxInternal/DBGC/gdb/Provider"),
                   extra(vm.get(),L"VBoxInternal/DBGC/gdb/StubType"),port,number)?number:0;
}

bool guestReady(Boot& boot,unsigned port){
    CpuState state=CpuState::Unknown;
    const auto hr=vboxapi::withDebugger(L"",boot.pid,[&](IDispatch* debugger){
        rsp::MonitorRegisters regs;
        if(SUCCEEDED(vboxapi::getRegisters(debugger,0,regs)))state=inspectCpu(regs);
        if(state==CpuState::Unknown){
            std::string text;
            if(vboxapi::guestInfo(debugger,text) &&
               (rsp::parseGuestSnapshot(text,regs,nullptr,true) ||
                rsp::parseGuestSnapshot(std::move(text),regs)))
                state=inspectCpu(regs);
        }
        return S_OK;
    });
    return boot.readiness.sample(port,SUCCEEDED(hr)?state:CpuState::Unknown);
}

// Use the existing reserved session route for explicit AMD64 launches too.
// dllhost does not inherit the environment of launch.cmd.
int attach64(const std::wstring& debugger,unsigned port){
    vboxapi::ComApartment com;
    if(!port || FAILED(com.initialize()))return 1;
    const auto endpoint=inspect()[port];
    if(!endpoint.ready())return 1;
    const auto started=birth(endpoint.owner);
    exdi::LaunchInfo info{};
    if(!started || configured(endpoint.owner,info)!=port || birth(endpoint.owner)!=started)return 1;
    info.route={started,endpoint.owner,port};
    info.amd64=1;
    Handle child;
    return launchVm(debugger,info,child)==LaunchResult::Started?0:1;
}

int watch(const std::wstring& debugger){
    Handle stop{CreateEventW(nullptr,TRUE,FALSE,stopName)};
    if(!stop.h)return 1;
    if(GetLastError()==ERROR_ALREADY_EXISTS)return 0;
    vboxapi::ComApartment com;
    if(FAILED(com.initialize()))return 1;
    std::map<DWORD,Boot> boots;
    std::list<Session> sessions;
    while(WaitForSingleObject(stop.h,250)==WAIT_TIMEOUT){
        for(auto it=sessions.begin();it!=sessions.end();){
            if(it->finished())it=sessions.erase(it);
            else ++it;
        }
        const auto endpoints=inspect();
        // A VM can own unrelated listeners. Query VirtualBox only once
        // per process, and only inspect the port that VM configured.
        std::set<DWORD> candidates;
        for(const auto& entry:endpoints){
            const auto pid=entry.second.owner;
            if(pid && !entry.second.ambiguous)candidates.insert(pid);
        }
        for(DWORD pid:candidates){
            const auto started=birth(pid);
            if(!started)continue;
            auto& boot=boots[pid];
            if(boot.handled && boot.created==started)continue;
            exdi::LaunchInfo info{};
            const auto port=configured(pid,info);
            info.route={started,pid,port};
            if(!info.vm[0])info.setName(info.name());
            auto found=endpoints.find(port);
            if(!port || found==endpoints.end() || found->second.owner!=pid ||
               !boot.observe(found->second,started)){
                boot.readiness={};
                continue;
            }
            if(!guestReady(boot,port))continue;
            info.amd64=boot.readiness.previous==CpuState::Ready64;
            const auto current=inspect()[port];
            if(current.owner!=pid || !boot.observe(current,started) || !current.ready() ||
               birth(pid)!=started || WaitForSingleObject(stop.h,0)!=WAIT_TIMEOUT){
                boot.readiness={};
                continue;
            }
            auto& session=sessions.emplace_back();
            session.vm.h=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION|SYNCHRONIZE,FALSE,pid);
            if(processBirth(session.vm)!=started || WaitForSingleObject(session.vm.h,0)!=WAIT_TIMEOUT){
                sessions.pop_back();
                continue;
            }
            const auto result=launchVm(debugger,info,session.debugger);
            if(result!=LaunchResult::Started)sessions.pop_back();
            boot.handled=result!=LaunchResult::Full;
            if(result==LaunchResult::Failed)
                OutputDebugStringW(L"ExdiVBox: automatic WinDbg launch failed");
        }
        for(auto it=boots.begin();it!=boots.end();){
            if(!candidates.count(it->first)){
                it->second.readiness={};
                if(birth(it->first)!=it->second.created){
                    it=boots.erase(it);
                    continue;
                }
            }
            ++it;
        }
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
    const std::wstring path=count>=3?args[2]:L"";
    const unsigned port=count==4?portNumber(args[3]):0;
    LocalFree(args);
    if(mode==L"--attach64" && count==4 && !path.empty())return attach64(path,port);
    if(count>3)return 1;
    if(mode==L"--watch" && !path.empty())return watch(path);
    if((mode==L"--disable" && count==2) || (mode==L"--enable" && !path.empty())){
        if(configure(path))return 0;
        MessageBoxW(nullptr,L"Could not update auto-launch. Check your classic windbg.exe path and Windows user permissions.",
                    name,MB_ICONERROR);
    }
    return 1;
}
