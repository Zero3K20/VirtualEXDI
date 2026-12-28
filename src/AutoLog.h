#pragma once
#include "SessionRoute.h"
#include <windows.h>
#include <mutex>
#include <cstring>
#include <vector>

namespace exdi {
// Resolve the installed server, even when the watcher was copied to LocalAppData.
inline std::wstring registeredFolder(unsigned slot){
    const auto key=L"SOFTWARE\\Classes\\CLSID\\"+sessionClass(slot)+L"\\InprocServer32";
    std::vector<wchar_t> dll(32768);
    DWORD size=static_cast<DWORD>(dll.size()*sizeof(wchar_t));
    if(RegGetValueW(HKEY_LOCAL_MACHINE,key.c_str(),nullptr,RRF_RT_REG_SZ,
                    nullptr,dll.data(),&size)!=ERROR_SUCCESS)return {};
    const auto slash=std::wcsrchr(dll.data(),L'\\');
    if(!slash || _wcsicmp(slash+1,L"ExdiVBox.dll"))return {};
    return std::wstring(dll.data(),static_cast<size_t>(slash-dll.data())+1);
}

inline bool appendLog(const std::wstring& path,const char* bytes,DWORD count){
    HANDLE file=CreateFileW(path.c_str(),FILE_APPEND_DATA,FILE_SHARE_READ|FILE_SHARE_WRITE,
                            nullptr,OPEN_ALWAYS,FILE_ATTRIBUTE_NORMAL,nullptr);
    if(file==INVALID_HANDLE_VALUE)return false;
    DWORD written=0;
    const bool ok=WriteFile(file,bytes,count,&written,nullptr) && written==count;
    CloseHandle(file);
    return ok;
}

inline bool logHeader(const std::wstring& path,const LaunchInfo& info){
    const auto line=L"\r\n[ExdiVBox] VM = "+info.name()+L"  PID = "+
        std::to_wstring(info.route.pid)+L"  GDB port = "+std::to_wstring(info.route.port)+L"\r\n";
    char bytes[4096];
    const int n=WideCharToMultiByte(CP_UTF8,0,line.c_str(),-1,bytes,sizeof(bytes),nullptr,nullptr);
    return n>1 && appendLog(path,bytes,static_cast<DWORD>(n-1));
}

inline void startDiagnosticLog(unsigned slot,const LaunchInfo& info){
    const auto folder=registeredFolder(slot);
    if(folder.empty() || !logHeader(folder+info.stem()+L".log",info))
        OutputDebugStringW(L"ExdiVBox: cannot write automatic diagnostic log");
}

// Each automatic slot has its own COM surrogate and WinDbg process. Cache
// the path once per activation, including for callbacks on other threads.
class AutoLog {
    std::mutex guard;
    std::wstring path;
public:
    void select(unsigned slot) noexcept {
        try{
            std::lock_guard<std::mutex> lock(guard);
            path.clear();
            if(!slot)return;
            const auto folder=registeredFolder(slot);
            if(folder.empty())return;
            HANDLE mapping=OpenFileMappingW(FILE_MAP_READ,FALSE,routeName(slot).c_str());
            if(!mapping)return;
            const auto view=MapViewOfFile(mapping,FILE_MAP_READ,0,0,sizeof(LaunchInfo));
            CloseHandle(mapping);
            if(!view)return;
            LaunchInfo info{};
            std::memcpy(&info,view,sizeof(info));
            UnmapViewOfFile(view);
            if(info.route.matches(info.route.pid,info.route.birth) && info.vm[0])
                path=folder+info.stem()+L".log";
        }catch(...){OutputDebugStringW(L"ExdiVBox: cannot select automatic log");}
    }
    bool write(const char* data,DWORD length) noexcept {
        try{
            std::lock_guard<std::mutex> lock(guard);
            return !path.empty() && appendLog(path,data,length);
        }catch(...){return false;}
    }
};
inline AutoLog autoLog;
}
