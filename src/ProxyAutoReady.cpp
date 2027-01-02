// The generated class factory still owns all RPC and marshaling behavior.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <objbase.h>
#include <shellapi.h>
#include <dbgeng.h>
#include <cwchar>
#include <cstdio>
#include <new>
#include <utility>
#include <vector>
#include "ProxyStartup.h"
#include "KernelOutput.h"
#include "AutoLog.h"

extern "C" HRESULT STDAPICALLTYPE ExdiMidlGetClassObject(REFCLSID, REFIID, void**);

namespace {
constexpr wchar_t settings[] = L"SOFTWARE\\ExdiVBox";
LONG started = 0;

bool eligibleHost(bool allowCommands,unsigned* slot=nullptr) {
    wchar_t image[MAX_PATH];
    const DWORD length = GetModuleFileNameW(nullptr, image, MAX_PATH);
    if (!length || length >= MAX_PATH) return false;
    const auto name = wcsrchr(image, L'\\');
    if (!name || _wcsicmp(name+1,L"windbg.exe") || !GetModuleHandleW(L"dbgeng.dll"))
        return false;
    int count = 0;
    auto args = CommandLineToArgvW(GetCommandLineW(), &count);
    if (!args) return false;
    const bool match=exdi::isExdiLaunch(count,args,allowCommands,slot);
    LocalFree(args);
    return match;
}

bool enabled() {
    wchar_t value[8]{};
    DWORD bytes = sizeof(value);
    const LONG result = RegGetValueW(HKEY_LOCAL_MACHINE,settings,L"EXDIVBOX_AUTO_RESUME",
                                     RRF_RT_REG_SZ,nullptr,value,&bytes);
    return exdi::autoResumeEnabled(result==ERROR_FILE_NOT_FOUND,result==ERROR_SUCCESS,value);
}

void logResult(const char* message, HRESULT hr=S_OK) {
    char line[256];
    const int n = _snprintf_s(line,sizeof(line),_TRUNCATE,
        "ExdiVBoxProxy [%lu] %s : 0x%08lX\r\n",GetCurrentProcessId(),message,
        static_cast<unsigned long>(hr));
    if (n<=0) return;
    OutputDebugStringA(line);
    if(exdi::autoLog.write(line,static_cast<DWORD>(n)))return;
    wchar_t path[MAX_PATH]{};
    DWORD size=sizeof(path);
    if (RegGetValueW(HKEY_LOCAL_MACHINE,settings,L"EXDIVBOX_LOG",RRF_RT_REG_SZ,
                     nullptr,path,&size)!=ERROR_SUCCESS || !path[0]) return;
    HANDLE file=CreateFileW(path,FILE_APPEND_DATA,FILE_SHARE_READ|FILE_SHARE_WRITE,
                            nullptr,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr);
    if (file!=INVALID_HANDLE_VALUE) {
        DWORD written=0;
        WriteFile(file,line,static_cast<DWORD>(n),&written,nullptr);
        CloseHandle(file);
    }
}

void signalReady() {
    wchar_t name[96];
    _snwprintf_s(name,_countof(name),_TRUNCATE,L"Local\\ExdiVBoxWinDbgReady-%lu",
                 GetCurrentProcessId());
    HANDLE event=OpenEventW(EVENT_MODIFY_STATE,FALSE,name);
    if (event) { SetEvent(event); CloseHandle(event); }
}

// Run only after DispatchCallbacks completes. Compare this engine view
// with the server's uncached stopped sample in the same diagnostic log.
void logBugCheck(IDebugControl* control) {
    ULONG code=0;
    ULONG64 args[4]{};
    const HRESULT hr=control->ReadBugCheckData(&code,&args[0],&args[1],&args[2],&args[3]);
    char message[160];
    _snprintf_s(message,sizeof(message),_TRUNCATE,
        "DbgEng ReadBugCheckData %08lX %08lX %08lX %08lX %08lX",code,
        static_cast<ULONG>(args[0]),static_cast<ULONG>(args[1]),
        static_cast<ULONG>(args[2]),static_cast<ULONG>(args[3]));
    logResult(message,hr);
}

// Keep the frontend's output callbacks, event filters and masks untouched.
// Buffer diagnostics until Execute returns so Output never reenters DbgEng.
class ReloadOutput final : public IDebugOutputCallbacks {
    LONG refs=1;
    std::string line;
    ULONG mask=0;
    std::vector<std::pair<ULONG,std::string>> messages;
    void finishLine(){
        if(line.empty())return;
        if((mask & (DEBUG_OUTPUT_ERROR|DEBUG_OUTPUT_WARNING)) || !exdi::reloadProgress(line))
            messages.emplace_back(mask,line);
        line.clear();
        mask=0;
    }
public:
    STDMETHOD(QueryInterface)(REFIID iid,void** out) override {
        if(!out)return E_POINTER;
        *out=nullptr;
        if(iid!=__uuidof(IUnknown) && iid!=__uuidof(IDebugOutputCallbacks))return E_NOINTERFACE;
        *out=static_cast<IDebugOutputCallbacks*>(this);
        AddRef();
        return S_OK;
    }
    STDMETHOD_(ULONG,AddRef)() override {return InterlockedIncrement(&refs);}
    STDMETHOD_(ULONG,Release)() override {
        const auto remaining=InterlockedDecrement(&refs);
        if(!remaining)delete this;
        return remaining;
    }
    STDMETHOD(Output)(ULONG type,PCSTR text) override {
        try {
            for(;text && *text;++text){
                line.push_back(*text);
                mask|=type;
                if(*text=='\n' || line.size()>=4096)finishLine();
            }
        }catch(...){return E_OUTOFMEMORY;}
        return S_OK;
    }
    void replay(IDebugControl* control){
        finishLine();
        for(const auto& entry:messages){
            const ULONG level=(entry.first & DEBUG_OUTPUT_ERROR)?DEBUG_OUTPUT_ERROR:
                (entry.first & DEBUG_OUTPUT_WARNING)?DEBUG_OUTPUT_WARNING:DEBUG_OUTPUT_NORMAL;
            control->ControlledOutput(DEBUG_OUTCTL_ALL_CLIENTS,level,"%s",entry.second.c_str());
        }
    }
};

void reloadStopSymbols(IDebugClient* client,IDebugControl* control,exdi::KernelOutput& output) {
    if(!output.symbolsPending())return;
    ULONG status=0;
    if(control->GetExecutionStatus(&status)!=S_OK || status!=DEBUG_STATUS_BREAK ||
       !output.takeSymbols())return;
    IDebugClient* local=nullptr;
    IDebugControl* command=nullptr;
    auto capture=new(std::nothrow) ReloadOutput;
    HRESULT hr=capture?client->CreateClient(&local):E_OUTOFMEMORY;
    if(hr==S_OK)hr=local->QueryInterface(__uuidof(IDebugControl),reinterpret_cast<void**>(&command));
    if(hr==S_OK)hr=local->SetOutputCallbacks(capture);
    const bool ready=hr==S_OK;
    if(ready){
        hr=command->Execute(DEBUG_OUTCTL_THIS_CLIENT|DEBUG_OUTCTL_NOT_LOGGED|DEBUG_OUTCTL_OVERRIDE_MASK,
                            ".reload",DEBUG_EXECUTE_NOT_LOGGED|DEBUG_EXECUTE_NO_REPEAT);
        local->FlushCallbacks();
        local->SetOutputCallbacks(nullptr);
    }
    if(!ready || hr==E_NOTIMPL || hr==E_UNEXPECTED || hr==E_NOINTERFACE){
        // Preserve discovery if a legacy engine cannot create another client.
        logResult("Private reload client unavailable",hr);
        IDebugSymbols* symbols=nullptr;
        hr=client->QueryInterface(__uuidof(IDebugSymbols),reinterpret_cast<void**>(&symbols));
        if(hr==S_OK){
            hr=symbols->Reload("");
            symbols->Release();
        }
    }
    if(command)command->Release();
    if(local)local->Release();
    if(capture){
        try {capture->replay(control);}catch(...){logResult("Reload output unavailable",E_OUTOFMEMORY);}
        capture->Release();
    }
    logResult("Automatic .reload",hr);
    if(hr!=S_OK)
        control->ControlledOutput(DEBUG_OUTCTL_ALL_CLIENTS,DEBUG_OUTPUT_WARNING,
            "[ExdiVBox] Automatic .reload failed (0x%08lX).\n",static_cast<unsigned long>(hr));
}

// The server already supplies the saved registers before the stop callback.
void announceCrashContext(IDebugControl* control,exdi::KernelOutput& output) {
    const auto address=output.pendingContext();
    const auto ip=output.contextIp();
    if(!address || !ip || !output.claimContext(address))return;
    control->ControlledOutput(DEBUG_OUTCTL_ALL_CLIENTS,DEBUG_OUTPUT_NORMAL,
        "[ExdiVBox] Saved bug-check registers (read-only), EIP=%08X, CONTEXT=%08X. "
        "Execution resumes from the live VM stop.\n",
        static_cast<unsigned>(ip),static_cast<unsigned>(address));
}

bool requestedInitialBreak(IDebugControl* control) {
    ULONG options=0;
    return control->GetEngineOptions(&options)==S_OK &&
           (options & (DEBUG_ENGOPT_INITIAL_BREAK | DEBUG_ENGOPT_INITIAL_MODULE_BREAK))!=0;
}

class StartupEvents final : public DebugBaseEventCallbacks {
    LONG refs=1;
    ULONGLONG start;
    IDebugControl* control;
    HRESULT imageEvent(ULONG64 base) {
        if (state.finished() || ended || !enabled()) return DEBUG_STATUS_NO_CHANGE;
        if (requestedInitialBreak(control)) {
            state.cancel();
            return DEBUG_STATUS_NO_CHANGE;
        }
        const auto server=output.attachStop();
        if (!state.kernelEvent(GetTickCount64()-start,server,output.kernelBase(),base))
            return DEBUG_STATUS_NO_CHANGE;
        // Give the decision to DbgEng while it still owns the event. It can
        // finish initialization and call Run without a second command.
        output.prepareRunning();
        output.recordPath(exdi::ResumePath::Image);
        early=true;
        signalReady();
        logResult("Initial EXDI kernel image event returned DEBUG_STATUS_GO");
        return DEBUG_STATUS_GO;
    }
public:
    StartupEvents(ULONGLONG tick,IDebugControl* ctl,unsigned slot):start(tick),control(ctl),output(slot,logResult) { control->AddRef(); }
    ~StartupEvents() { control->Release(); }
    exdi::KernelOutput output;
    exdi::ProxyStartup state;
    bool early=false;
    bool ended=false;
    bool pendingBreak=false;
    STDMETHOD_(ULONG,AddRef)() override { return InterlockedIncrement(&refs); }
    STDMETHOD_(ULONG,Release)() override {
        const LONG left=InterlockedDecrement(&refs);
        if (!left) delete this;
        return static_cast<ULONG>(left);
    }
    STDMETHOD(GetInterestMask)(PULONG mask) override {
        *mask=DEBUG_EVENT_CHANGE_ENGINE_STATE | DEBUG_EVENT_SESSION_STATUS |
              DEBUG_EVENT_EXCEPTION | DEBUG_EVENT_BREAKPOINT | DEBUG_EVENT_SYSTEM_ERROR |
              DEBUG_EVENT_CREATE_PROCESS | DEBUG_EVENT_LOAD_MODULE;
        return S_OK;
    }
    STDMETHOD(LoadModule)(ULONG64,ULONG64 base,ULONG,PCSTR,PCSTR,ULONG,ULONG) override {
        return imageEvent(base);
    }
    STDMETHOD(CreateProcess)(ULONG64,ULONG64,ULONG64 base,ULONG,PCSTR,PCSTR,
                             ULONG,ULONG,ULONG64,ULONG64,ULONG64) override {
        return imageEvent(base);
    }
    STDMETHOD(ChangeEngineState)(ULONG flags, ULONG64 arg) override {
        if (flags!=DEBUG_CES_ALL && (flags & DEBUG_CES_EXECUTION_STATUS)) {
            if (!(arg & (DEBUG_STATUS_INSIDE_WAIT|DEBUG_STATUS_WAIT_TIMEOUT)))
                pendingBreak=(arg & DEBUG_STATUS_MASK)==DEBUG_STATUS_BREAK;
            if ((arg & DEBUG_STATUS_MASK)==DEBUG_STATUS_NO_DEBUGGEE) return S_OK;
            state.execution((arg & DEBUG_STATUS_INSIDE_WAIT)!=0,
                            (arg & DEBUG_STATUS_WAIT_TIMEOUT)!=0,
                            (arg & DEBUG_STATUS_MASK)==DEBUG_STATUS_BREAK);
        }
        return S_OK;
    }
    STDMETHOD(SessionStatus)(ULONG status) override {
        if (status!=DEBUG_SESSION_ACTIVE) { state.cancel(); ended=true; }
        return DEBUG_STATUS_NO_CHANGE;
    }
    STDMETHOD(Exception)(PEXCEPTION_RECORD64,ULONG) override {
        state.cancel(); return DEBUG_STATUS_NO_CHANGE;
    }
    STDMETHOD(Breakpoint)(PDEBUG_BREAKPOINT) override {
        state.cancel(); return DEBUG_STATUS_NO_CHANGE;
    }
    STDMETHOD(SystemError)(ULONG,ULONG) override {
        state.cancel(); return DEBUG_STATUS_NO_CHANGE;
    }
};

bool matchingTarget(IDebugClient* client, IDebugControl* control, bool checkMemory=false) {
    ULONG kind=0, qualifier=0;
    if (control->GetDebuggeeType(&kind,&qualifier)!=S_OK ||
        kind!=DEBUG_CLASS_KERNEL || qualifier!=DEBUG_KERNEL_EXDI_DRIVER) return false;
    IDebugSymbols* symbols=nullptr;
    if (client->QueryInterface(__uuidof(IDebugSymbols),reinterpret_cast<void**>(&symbols))!=S_OK)
        return false;
    ULONG index=0;
    ULONG64 base=0;
    HRESULT hr=symbols->GetModuleByModuleName("nt",0,&index,&base);
    symbols->Release();
    if (hr!=S_OK || !base) return false;
    if (!checkMemory) return true;
    // WinDbg can publish BREAK and nt before debugger memory access is
    // available. Test the loaded image independently of KdPrint and PDBs.
    IDebugDataSpaces* mem=nullptr;
    if (client->QueryInterface(__uuidof(IDebugDataSpaces),reinterpret_cast<void**>(&mem))!=S_OK)
        return false;
    BYTE byte=0;
    ULONG got=0;
    hr=mem->ReadVirtualUncached(base,&byte,1,&got);
    if (hr!=S_OK || got!=1) {
        got=0;
        hr=mem->ReadVirtual(base,&byte,1,&got);
    }
    mem->Release();
    return hr==S_OK && got==1;
}

HRESULT requestResume(IDebugControl* control,exdi::KernelOutput& output,bool signal) {
    ULONG status=0;
    HRESULT hr=S_OK;
    if (signal) signalReady();
    // Recheck after the optional external notification and buffer reads.
    hr=control->GetExecutionStatus(&status);
    if (hr!=S_OK) {
        logResult("Cannot recheck execution status before GO",hr);
        return hr;
    }
    if (status!=DEBUG_STATUS_BREAK || requestedInitialBreak(control) ||
        output.attachStop()==exdi::AttachStop::Retired || !enabled()) {
        logResult("Execution status or configuration changed before GO");
        return S_FALSE;
    }
    hr=control->SetExecutionStatus(DEBUG_STATUS_GO);
    logResult("Requested DEBUG_STATUS_GO",hr);
    return hr;
}

void watch(IDebugClient* client, IDebugControl* control, ULONGLONG start) {
    unsigned slot=0;
    if(!eligibleHost(true,&slot))return;
    auto events=new(std::nothrow) StartupEvents(start,control,slot);
    if (!events) return;
    auto& output=events->output;
    bool startup=enabled() && eligibleHost(false) && !requestedInitialBreak(control);
    if (!startup) events->state.cancel();
    HRESULT hr=client->SetEventCallbacks(events);
    if (hr!=S_OK) {
        logResult("Could not subscribe",hr);
        events->Release();
        return;
    }
    bool connected=false, wasStopped=false, signalled=false, awaitingRun=false;
    if (startup) logResult("Waiting for EXDI kernel image event");
    if (output.active()) logResult("Kernel output monitor enabled");
    bool identified=false;
    ULONGLONG statusDeadline=0,watchRetry=0;
    while (!events->ended) {
        hr=client->DispatchCallbacks(!startup && output.polling() && !wasStopped ? output.dispatchTimeout() : 100);
        if (FAILED(hr)) { logResult("DispatchCallbacks failed",hr); break; }
        if (events->ended) break;
        const auto elapsed=GetTickCount64()-start;
        if (startup && (events->state.finished() || elapsed>=exdi::ProxyStartup::timeoutMs)) {
            if (events->early) awaitingRun=true;
            else logResult(events->state.finished()?"Attach resume cancelled by debugger event":"Attach resume timed out");
            startup=false;
        }
        ULONG status=DEBUG_STATUS_NO_DEBUGGEE;
        hr=control->GetExecutionStatus(&status);
        if (hr!=S_OK) {
            if (connected && !startup && !awaitingRun) {
                if (!statusDeadline) {
                    logResult("GetExecutionStatus failed, retrying",hr);
                    statusDeadline=elapsed+2000;
                }
                if (elapsed>=statusDeadline) break;
            } else if (elapsed>=exdi::ProxyStartup::timeoutMs) break;
            continue;
        }
        statusDeadline=0;
        if (status==DEBUG_STATUS_NO_DEBUGGEE) {
            if ((connected && !startup && !awaitingRun) || elapsed>=exdi::ProxyStartup::timeoutMs) break;
            continue;
        }
        if (!connected) {
            ULONG kind=0,qualifier=0;
            if (control->GetDebuggeeType(&kind,&qualifier)!=S_OK ||
                kind!=DEBUG_CLASS_KERNEL || qualifier!=DEBUG_KERNEL_EXDI_DRIVER) {
                if (elapsed>=exdi::ProxyStartup::timeoutMs) break;
                continue;
            }
            connected=true;
        }
        if (!identified) {
            identified=output.identifyDebugger();
            if (!identified && elapsed>=exdi::ProxyStartup::timeoutMs) identified=true;
        }
        const bool kernelHit=output.kernelNeedsInterrupt();
        const auto watchHit=output.pendingWatch();
        if (!watchHit && !kernelHit)watchRetry=0;
        if (watchHit && status==DEBUG_STATUS_BREAK) {
            const char* message=watchHit==2?
                "[ExdiVBox] Possible data breakpoint (generic VirtualBox trap). Check DR6 and ub @eip.\n":
                "[ExdiVBox] Data breakpoint hit. Check DR6 and ub @eip.\n";
            if(control->ControlledOutput(DEBUG_OUTCTL_ALL_CLIENTS,DEBUG_OUTPUT_NORMAL,"%s",message)==S_OK)
                output.acknowledgeWatch();
        }
        if ((((watchHit || kernelHit) && elapsed>=watchRetry) || output.pendingBugCheck()) && (status==DEBUG_STATUS_GO ||
            status==DEBUG_STATUS_GO_HANDLED || status==DEBUG_STATUS_GO_NOT_HANDLED)) {
            const HRESULT interrupt=control->SetInterrupt(DEBUG_INTERRUPT_ACTIVE);
            logResult(kernelHit?"Kernel breakpoint requested WinDbg break":watchHit?"Data breakpoint requested WinDbg break":"KiBugCheckData requested WinDbg break",interrupt);
            // SetInterrupt accepts a request. Wait for an actual break before acknowledgement.
            if(watchHit || kernelHit)watchRetry=elapsed+1000;
            else if(interrupt==S_OK)output.acknowledgeBugCheck();
        }
        output.pump(control,client);
        const bool stopped=status==DEBUG_STATUS_BREAK;
        if (awaitingRun) {
            // The image callback can return while the engine is still
            // constructing its first event. Leave the live cursor alone.
            if (output.attachStop()==exdi::AttachStop::Retired) {
                logResult("EXDI execution observed after kernel image event");
                awaitingRun=false;
                if (stopped && !events->pendingBreak) continue;
            } else if (events->pendingBreak || elapsed>=exdi::ProxyStartup::timeoutMs) {
                output.recordPath(exdi::ResumePath::None);
                logResult("Kernel image event did not start execution, preserving debugger stop");
                awaitingRun=false;
            } else continue;
        }
        bool completed=false,boot=false;
        if (startup) {
            const auto server=output.attachStop();
            boot=output.deferredAttach();
            completed=events->state.completedWait(elapsed,server,output.kernelBase(),stopped,boot);
            // DispatchCallbacks has returned. Do not call SetExecutionStatus
            // reentrantly from ChangeEngineState or wait for the disassembly.
            const bool ready=completed || events->state.poll(elapsed,server,stopped,
                stopped && (boot || matchingTarget(client,control,true)));
            if (events->state.finished()) {
                logResult("Initial stop already retired");
                startup=false;
            } else if (!ready) {
                continue;
            }
        }
        if(stopped && !startup && output.kernelBase() && output.symbolsPending()){
            reloadStopSymbols(client,control,output);
            if(events->ended || control->GetExecutionStatus(&status)!=S_OK ||
               status!=DEBUG_STATUS_BREAK)continue;
        }
        if(stopped && !startup && output.pendingKernelStop())output.reportKernelStop(control);
        if(stopped && !startup && output.kernelBase() && output.pendingContext() &&
           matchingTarget(client,control))announceCrashContext(control,output);
        const bool inspect=stopped && (events->pendingBreak || !wasStopped);
        const bool target=completed || (startup && boot && stopped) || (inspect && matchingTarget(client,control));
        if (target && !startup) {
            if (output.kernelBase()) logBugCheck(control);
            output.stopped(client,control);
        }
        events->pendingBreak=false;
        wasStopped=stopped && (target || wasStopped);
        if (!startup || !target || events->state.finished() || events->ended) continue;
        if (GetTickCount64()-start>=exdi::ProxyStartup::timeoutMs) continue;
        // Arm KdPrint before Run. The live reader collects retained data,
        // avoiding a separate stopped-state buffer walk on the startup path.
        output.prepareRunning();
        if(boot)logResult("Early attach: resuming before nt is available");
        output.recordPath(completed?exdi::ResumePath::CompletedWait:exdi::ResumePath::Poll);
        const HRESULT result=requestResume(control,output,!signalled);
        if (result!=S_OK) output.recordPath(exdi::ResumePath::None);
        signalled=true;
        // E_UNEXPECTED means the engine may still be initializing. Only
        // retry a rejected request while the server confirms no execution.
        if (result==E_UNEXPECTED && output.attachStop()==exdi::AttachStop::Initial) {
            wasStopped=false;
            continue;
        }
        if (result!=S_OK) wasStopped=false;
        events->state.cancel();
        startup=false;
    }
    if (output.active()) logResult("Kernel output monitor stopped",hr);
    const HRESULT removed=client->SetEventCallbacks(nullptr);
    events->Release();
    if (removed!=S_OK) {
        // A retained callback vtable must stay mapped for the engine's lifetime.
        HMODULE pinned=nullptr;
        GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS|GET_MODULE_HANDLE_EX_FLAG_PIN,
                           reinterpret_cast<LPCWSTR>(&started),&pinned);
        logResult("Unsubscribe failed",removed);
        return;
    }
}

// AMD64 uses an output-only client. No event subscription, startup
// callbacks, symbol probes or execution-status changes during discovery.
void pumpAmd64(unsigned slot,IDebugClient* client,IDebugControl* control){
    exdi::KernelOutput output(slot,logResult);
    if(!output.active())logResult("AMD64 KdPrint disabled, monitoring kernel stops only");
    const auto start=GetTickCount64();
    while(!output.joinAmd64()){
        if(GetTickCount64()-start>=120000){
            logResult("AMD64 KdPrint channel unavailable");
            return;
        }
        Sleep(50);
    }
    logResult("AMD64 KdPrint channel connected");
    auto lastActive=GetTickCount64();
    ULONGLONG nextBreak=0;
    while(output.polling()){
        ULONG status=DEBUG_STATUS_NO_DEBUGGEE;
        if(control->GetExecutionStatus(&status)==S_OK && status!=DEBUG_STATUS_NO_DEBUGGEE){
            lastActive=GetTickCount64();
            if(output.pendingKernelStop()){
                if(status==DEBUG_STATUS_BREAK){
                    output.reportKernelStop(control);
                    nextBreak=0;
                }else if(output.kernelNeedsInterrupt() && (status==DEBUG_STATUS_GO || status==DEBUG_STATUS_GO_HANDLED ||
                          status==DEBUG_STATUS_GO_NOT_HANDLED) && lastActive>=nextBreak){
                    logResult("AMD64 kernel breakpoint requested WinDbg break",
                              control->SetInterrupt(DEBUG_INTERRUPT_ACTIVE));
                    nextBreak=lastActive+1000;
                }
            }
            if(output.active())output.pump(control,client);
        }else{
            if(GetTickCount64()-lastActive>=120000)break;
            Sleep(50);
            continue;
        }
        output.waitAmd64();
    }
    logResult("AMD64 KdPrint channel closed");
}

bool amd64Session(unsigned slot){
    if(!slot)return false;
    HANDLE mapping=OpenFileMappingW(FILE_MAP_READ,FALSE,exdi::routeName(slot).c_str());
    if(!mapping)return false;
    auto info=static_cast<const exdi::LaunchInfo*>(
        MapViewOfFile(mapping,FILE_MAP_READ,0,0,sizeof(exdi::LaunchInfo)));
    CloseHandle(mapping);
    if(!info)return false;
    const bool amd64=info->amd64==1 && info->route.matches(info->route.pid,info->route.birth);
    UnmapViewOfFile(info);
    return amd64;
}

DWORD WINAPI worker(void* context) {
    const ULONGLONG start=GetTickCount64();
    unsigned slot=0;
    if(eligibleHost(true,&slot))exdi::autoLog.select(slot);
    const bool amd64=amd64Session(slot);
    HMODULE engine=nullptr;
    if (GetModuleHandleExW(0,L"dbgeng.dll",&engine)) {
        auto create=reinterpret_cast<decltype(&DebugCreate)>(GetProcAddress(engine,"DebugCreate"));
        IDebugClient* client=nullptr;
        HRESULT hr=create ? create(__uuidof(IDebugClient),reinterpret_cast<void**>(&client))
                          : E_NOINTERFACE;
        if (hr==S_OK && client) {
            IDebugControl* control=nullptr;
            hr=client->QueryInterface(__uuidof(IDebugControl),reinterpret_cast<void**>(&control));
            if (hr==S_OK && control) {
                if(amd64)pumpAmd64(slot,client,control);
                else watch(client,control,start);
                control->Release();
            } else logResult("IDebugControl unavailable",hr);
            client->Release();
        } else logResult("DebugCreate failed",hr);
        FreeLibrary(engine);
    }
    FreeLibraryAndExitThread(static_cast<HMODULE>(context),0);
}
} // namespace

// Called by COM after DLL initialization. No worker or debugger code in DllMain.
extern "C" HRESULT STDAPICALLTYPE DllGetClassObject(REFCLSID clsid,REFIID iid,void** out) {
    const HRESULT hr=ExdiMidlGetClassObject(clsid,iid,out);
    if (hr!=S_OK || !eligibleHost(true) ||
        InterlockedCompareExchange(&started,1,0)!=0) return hr;
    HMODULE self=nullptr;
    if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
                           reinterpret_cast<LPCWSTR>(&started),&self)) {
        HANDLE thread=CreateThread(nullptr,0,worker,self,0,nullptr);
        if (thread) CloseHandle(thread);
        else FreeLibrary(self);
    }
    return hr;
}
