#pragma once
#include "SurrogateLifetime.h"
#include <rpc.h>
#include <rpcasync.h>
#include <shellapi.h>
#include <memory>
#include <new>
#pragma comment(lib,"rpcrt4.lib")
#pragma comment(lib,"shell32.lib")

namespace exdi {
namespace {
SRWLOCK lifetimeLock=SRWLOCK_INIT;
SurrogateLifetime lifetime;

struct LifetimeGuard {
    LifetimeGuard() { AcquireSRWLockExclusive(&lifetimeLock); }
    ~LifetimeGuard() { ReleaseSRWLockExclusive(&lifetimeLock); }
};

bool dedicatedSurrogate() {
    wchar_t path[MAX_PATH];
    DWORD n=GetModuleFileNameW(nullptr,path,MAX_PATH);
    if (!n || n>=MAX_PATH || !imageNamed(path,L"dllhost.exe")) return false;
    int count=0;
    auto args=CommandLineToArgvW(GetCommandLineW(),&count);
    if (!args) return false;
    const bool match=count==2 && !_wcsicmp(args[1],
        L"/Processid:{A8DBEF92-8F0A-4A29-87F6-FFAA88A8C821}");
    LocalFree(args);
    return match;
}

struct DebuggerWait {
    std::shared_ptr<SurrogateLifetime::Client> client;
    HANDLE debugger;
    HMODULE module;
};

DWORD WINAPI waitForDebugger(void* context) {
    auto wait=static_cast<DebuggerWait*>(context);
    HMODULE self=wait->module;
    const DWORD result=WaitForSingleObject(wait->debugger,INFINITE);
    CloseHandle(wait->debugger);
    if (result==WAIT_OBJECT_0) {
        // Let COM finish its normal disconnect first. Never scan for or
        // terminate other processes. The only fallback target is this host.
        Sleep(1500);
        bool close=false;
        {
            LifetimeGuard guard;
            lifetime.leave(*wait->client);
            close=lifetime.beginShutdown();
        }
        if (close) {
            trace(L"WinDbg exited, closing idle ExdiVBox surrogate");
            if (!TerminateProcess(GetCurrentProcess(),0)) {
                const DWORD error=GetLastError();
                { LifetimeGuard guard; lifetime.failedShutdown(); }
                trace(L"Surrogate shutdown failed",HRESULT_FROM_WIN32(error));
            }
        } else trace(L"WinDbg exited, keeping busy ExdiVBox surrogate");
    }
    delete wait;
    FreeLibraryAndExitThread(self,0);
}

// This member precedes the transport so that a normal COM release keeps the
// client counted until the socket and run worker have both been cleaned up.
class ServerLifetime {
    std::shared_ptr<SurrogateLifetime::Client> client=
        std::make_shared<SurrogateLifetime::Client>();
    bool admitted=false,watching=false;
public:
    ServerLifetime() {
        LifetimeGuard guard;
        admitted=lifetime.enter(*client);
    }
    ~ServerLifetime() {
        LifetimeGuard guard;
        lifetime.leave(*client);
    }
    bool accepted() const { return admitted; }
    ServerLifetime(const ServerLifetime&)=delete;
    ServerLifetime& operator=(const ServerLifetime&)=delete;

    // Called from a successful EXDI request on the RPC dispatch thread.
    // Resolve the caller once and hold its process handle across PID reuse.
    void observe() noexcept {
        if (watching) return;
        if (!dedicatedSurrogate()) {
            trace(L"Exit watcher skipped outside the dedicated ExdiVBox surrogate");
            return;
        }
        RPC_CALL_ATTRIBUTES_V2_W attrs{};
        attrs.Version=2;
        attrs.Flags=RPC_QUERY_CLIENT_PID;
        const RPC_STATUS status=RpcServerInqCallAttributesW(nullptr,&attrs);
        if (status!=RPC_S_OK || !attrs.ClientPID) {
            trace(L"WinDbg caller PID unavailable",HRESULT_FROM_WIN32(status?status:ERROR_NOT_FOUND));
            return;
        }
        const DWORD pid=HandleToULong(attrs.ClientPID);
        HANDLE process=OpenProcess(SYNCHRONIZE|PROCESS_QUERY_LIMITED_INFORMATION,FALSE,pid);
        if (!process) {
            trace(L"Cannot watch EXDI caller",HRESULT_FROM_WIN32(GetLastError()));
            return;
        }
        wchar_t path[MAX_PATH];
        DWORD length=_countof(path);
        if (!QueryFullProcessImageNameW(process,0,path,&length) || !imageNamed(path,L"windbg.exe")) {
            CloseHandle(process);
            return;
        }
        HMODULE self=nullptr;
        if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
                reinterpret_cast<LPCWSTR>(&lifetimeLock),&self)) {
            CloseHandle(process);
            return;
        }
        auto wait=new(std::nothrow) DebuggerWait{client,process,self};
        HANDLE thread=wait?CreateThread(nullptr,0,waitForDebugger,wait,0,nullptr):nullptr;
        if (!thread) {
            delete wait;
            FreeLibrary(self);
            CloseHandle(process);
            trace(L"Could not start WinDbg exit watcher");
            return;
        }
        watching=true;
        CloseHandle(thread);
        wchar_t line[96];
        _snwprintf_s(line,_countof(line),_TRUNCATE,L"Watching connected WinDbg PID %lu for exit",pid);
        trace(line);
    }
};
} // namespace
} // namespace exdi
