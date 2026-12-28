#pragma once
#include "SurrogateLifetime.h"
#include "PrintChannel.h"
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

bool dedicatedSurrogate(unsigned slot) {
    wchar_t path[MAX_PATH];
    DWORD n=GetModuleFileNameW(nullptr,path,MAX_PATH);
    if (!n || n>=MAX_PATH || !imageNamed(path,L"dllhost.exe")) return false;
    int count=0;
    auto args=CommandLineToArgvW(GetCommandLineW(),&count);
    if (!args) return false;
    const bool match=count==2 && !_wcsnicmp(args[1],L"/Processid:",11) &&
        sessionSlot(args[1]+11)==static_cast<int>(slot);
    LocalFree(args);
    return match;
}

struct DebuggerWait {
    std::shared_ptr<SurrogateLifetime::Client> client;
    HANDLE debugger=nullptr;
    HMODULE module=nullptr;
    PrintChannel channel;
    std::weak_ptr<GdbBackend> backend;
};

HANDLE openDebugger(DWORD pid) {
    HANDLE process=OpenProcess(SYNCHRONIZE|PROCESS_QUERY_LIMITED_INFORMATION,FALSE,pid);
    if (!process) {
        trace(L"Cannot watch EXDI caller",HRESULT_FROM_WIN32(GetLastError()));
        return nullptr;
    }
    wchar_t path[MAX_PATH];
    DWORD length=_countof(path);
    if (!QueryFullProcessImageNameW(process,0,path,&length) || !imageNamed(path,L"windbg.exe")) {
        CloseHandle(process);
        return nullptr;
    }
    return process;
}

DWORD WINAPI waitForDebugger(void* context) {
    auto wait=static_cast<DebuggerWait*>(context);
    HMODULE self=wait->module;
    if (!wait->debugger) {
        for (unsigned i=0;i<1200;++i) {
            const DWORD pid=wait->channel.debuggerPid();
            if (pid) {
                wait->debugger=openDebugger(pid);
                break;
            }
            {
                LifetimeGuard guard;
                if (!wait->client->active) break;
            }
            Sleep(50);
        }
        wait->channel.releaseView();
        if (!wait->debugger) trace(L"No verified WinDbg process from EXDI proxy");
    }
    DWORD result=WAIT_FAILED;
    if (wait->debugger) {
        wchar_t line[96];
        _snwprintf_s(line,_countof(line),_TRUNCATE,L"Watching connected WinDbg PID %lu for exit",
                     GetProcessId(wait->debugger));
        trace(line);
        result=WaitForSingleObject(wait->debugger,INFINITE);
        CloseHandle(wait->debugger);
    }
    if (result==WAIT_OBJECT_0) {
        // COM may still own a server when the surrogate grace period ends.
        // Hold a strong reference only for cleanup, never while waiting.
        if(auto backend=wait->backend.lock())backend->disconnectBreakpoints();
        // Let COM finish its normal disconnect first. Never scan for or
        // terminate other processes. The only fallback target is this host.
        Sleep(1500);
        bool close=false;
        {
            LifetimeGuard guard;
            lifetime.leave(*wait->client);
            close=lifetime.beginShutdown();
        }
        // COM can release the final factory lock just after the grace period.
        for (unsigned i=0;!close && i<20;++i) {
            Sleep(250);
            LifetimeGuard guard;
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
    unsigned slot;
    std::weak_ptr<GdbBackend> backend;
public:
    void track(const std::shared_ptr<GdbBackend>& owner){backend=owner;}
    explicit ServerLifetime(unsigned id):slot(id) {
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
    void observe(const PrintChannel* channel=nullptr) noexcept {
        if (watching) return;
        if (!dedicatedSurrogate(slot)) {
            trace(L"Exit watcher skipped outside the dedicated ExdiVBox surrogate");
            return;
        }
        RPC_CALL_ATTRIBUTES_V2_W attrs{};
        attrs.Version=2;
        attrs.Flags=RPC_QUERY_CLIENT_PID;
        const RPC_STATUS status=RpcServerInqCallAttributesW(nullptr,&attrs);
        const DWORD pid=status==RPC_S_OK?HandleToULong(attrs.ClientPID):0;
        if (!pid && !channel) return; // retry at successful VDKG
        HANDLE process=pid?openDebugger(pid):nullptr;
        if (!process && (!channel || pid)) return;
        HMODULE self=nullptr;
        if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
                reinterpret_cast<LPCWSTR>(&lifetimeLock),&self)) {
            if (process) CloseHandle(process);
            return;
        }
        auto wait=new(std::nothrow) DebuggerWait;
        if (!wait) {
            FreeLibrary(self);
            if (process) CloseHandle(process);
            trace(L"Could not allocate WinDbg exit watcher");
            return;
        }
        wait->client=client;
        wait->debugger=process;
        wait->module=self;
        wait->backend=backend;
        if (!process) {
            if (!channel || !channel->shareWith(wait->channel)) {
                trace(L"WinDbg exit watcher cannot access session channel");
                delete wait;
                FreeLibrary(self);
                return;
            }
            trace(L"RPC caller unavailable, awaiting WinDbg PID from EXDI proxy");
        }
        HANDLE thread=CreateThread(nullptr,0,waitForDebugger,wait,0,nullptr);
        if (!thread) {
            delete wait;
            FreeLibrary(self);
            if (process) CloseHandle(process);
            trace(L"Could not start WinDbg exit watcher");
            return;
        }
        watching=true;
        CloseHandle(thread);
    }
};
} // namespace
} // namespace exdi
