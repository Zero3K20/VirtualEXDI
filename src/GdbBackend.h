#pragma once
#include "TcpStream.h"  // Winsock2 before windows.h
#include "VirtualBoxApi.h"
#include <windows.h>
#include <oleauto.h>
#include <cwchar>
#include <cstring>
#include <vector>
#include <algorithm>
#include <mutex>
#include <atomic>
#include <condition_variable>
#include <thread>
#include <chrono>
#include <utility>
#include <iterator>
#include "PrintChannel.h"
#include "AutoLog.h"
#include "Watchpoints.h"
#include "KernelStops.h"
#include "Amd64Context.h"
#include "Amd64Print.h"
#include "UserPrint.h"
#include "LegacyPrint.h"
#include "UserPrintDiscovery.h"

inline std::wstring env(const wchar_t* key){
    DWORD n=GetEnvironmentVariableW(key,nullptr,0);
    if(n){std::vector<wchar_t> b(n);DWORD r=GetEnvironmentVariableW(key,b.data(),n);if(r&&r<n)return std::wstring(b.data(),r);}
    // A COM local-server surrogate does not inherit the launching WinDbg
    // process environment. Fall back to the per-machine ExdiVBox settings.
    DWORD type=0,bytes=0;LONG q=RegGetValueW(HKEY_LOCAL_MACHINE,L"SOFTWARE\\ExdiVBox",key,RRF_RT_REG_SZ,&type,nullptr,&bytes);
    if(q!=ERROR_SUCCESS||bytes<sizeof(wchar_t))return L"";
    std::vector<wchar_t> b(bytes/sizeof(wchar_t)+1,L'\0');
    q=RegGetValueW(HKEY_LOCAL_MACHINE,L"SOFTWARE\\ExdiVBox",key,RRF_RT_REG_SZ,&type,b.data(),&bytes);
    return q==ERROR_SUCCESS?std::wstring(b.data()):L"";
}
inline bool wideToUtf8(const std::wstring& input,std::string& output){
    output.clear(); if(input.empty())return true;
    int required=WideCharToMultiByte(CP_UTF8,0,input.c_str(),-1,nullptr,0,nullptr,nullptr);
    if(required<=0)return false;
    std::vector<char> buffer(static_cast<size_t>(required));
    if(WideCharToMultiByte(CP_UTF8,0,input.c_str(),-1,buffer.data(),required,nullptr,nullptr)!=required)return false;
    output.assign(buffer.data(),static_cast<size_t>(required)-1); return true;
}
inline void trace(const wchar_t* msg,HRESULT hr=S_OK) noexcept {
    wchar_t line[768];_snwprintf_s(line,_countof(line),_TRUNCATE,L"ExdiVBox [%lu] %s : 0x%08lX\r\n",GetCurrentProcessId(),msg,static_cast<unsigned long>(hr));OutputDebugStringW(line);
    try {
        char utf8[3072];
        int n=WideCharToMultiByte(CP_UTF8,0,line,-1,utf8,sizeof(utf8),nullptr,nullptr);
        if(n<=1 || exdi::autoLog.write(utf8,n-1))return;
        auto path=env(L"EXDIVBOX_LOG");
        if(!path.empty())exdi::appendLog(path,utf8,n-1);
    }catch(...){}
}
inline void traceAscii(const std::string& s,HRESULT hr=S_OK){std::wstring w(s.begin(),s.end());trace(w.c_str(),hr);}
template<class T> class ComRef {
    T* p=nullptr;
public:
    ~ComRef(){if(p)p->Release();}
    ComRef()=default;ComRef(const ComRef&)=delete;ComRef& operator=(const ComRef&)=delete;
    explicit operator bool()const{return p!=nullptr;}
    T* operator->()const{return p;}
    T* get()const{return p;}
    ComRef& operator=(T* q){if(q)q->AddRef();auto old=p;p=q;if(old)old->Release();return *this;}
    void Release(){*this=nullptr;}
};
// Continue runs asynchronously. Instruction steps finish on the calling thread.
class GdbBackend {
    const unsigned slot;
    HANDLE routeHandle=nullptr;
    exdi::SessionRoute route{};
    bool routeValid=false;
    bool loadRoute(){
        routeHandle=OpenFileMappingW(FILE_MAP_READ,FALSE,exdi::routeName(slot).c_str());
        if(!routeHandle)return false;
        auto view=MapViewOfFile(routeHandle,FILE_MAP_READ,0,0,sizeof(exdi::LaunchInfo));
        if(!view)return false;
        exdi::LaunchInfo info{};
        std::memcpy(&info,view,sizeof(info));
        route=info.route;
        x64=info.amd64==1;
        UnmapViewOfFile(view);
        return info.amd64<=1 && route.matches(route.pid,route.birth);
    }
    bool routedPeer(DWORD pid) const {
        if(!slot)return true;
        if(!pid || pid!=route.pid)return false;
        HANDLE process=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,FALSE,pid);
        if(!process)return false;
        FILETIME created{},ended{},kernel{},user{};
        bool ok=GetProcessTimes(process,&created,&ended,&kernel,&user)!=FALSE;
        CloseHandle(process);
        return ok && route.matches(pid,(uint64_t(created.dwHighDateTime)<<32)|created.dwLowDateTime);
    }
    rsp::TcpStream stream;
    rsp::Client client{stream};
    rsp::PageCache cache;
    exdi::PrintChannel prints;
    uint32_t guestPcr=kd::X86_PCR_ADDRESS;
    exdi::BugCheckWatch crash;
    exdi::BugCheckRecord crashStop;
    exdi::BugCheckRecord captureCrash(const rsp::Registers& snapshot) {
        auto read=[this](uint32_t addr,void* dest,uint32_t size){
            std::vector<uint8_t> bytes;
            if(!client.read(addr,size,bytes) || bytes.size()!=size)return false;
            std::memcpy(dest,bytes.data(),size);
            return true;
        };
        const auto sp=snapshot.find("esp");
        auto record=crash.stopped(read,guestPcr,sp==snapshot.end()?0:static_cast<uint32_t>(sp->second));
        if(record.valid()){
            std::string line="Stopped KiBugCheckData";
            for(auto word:record.words)line+=" 0x"+rsp::hex(word);
            traceAscii(line);
            if(record.context)traceAscii("KDBG SavedContext=0x"+rsp::hex(record.context)+
                " EIP=0x"+rsp::hex(record.contextIp)+" live EIP=0x"+
                rsp::hex(snapshot.count("eip")?snapshot.at("eip"):0));
            else trace(L"No validated KDBG SavedContext, keeping live registers");
        }
        return record;
    }
    std::mutex liveRead;
    std::atomic<bool> interruptPending{false}, awaitingStop{false};
    exdi::DebugWatches watches;
    exdi::UserPrint userPrint;
    exdi::UserPrintDiscovery discovery;
    exdi::LegacyPrint legacy;
    exdi::LegacyRingProbe legacyRing;
    uint64_t legacyTime=0;
    bool legacyRejected=false;
    unsigned missingRing=0;
    std::atomic<bool> userCapture{false};
    uint32_t blockedSite=0;
    bool lostUser=false,liveRejected=false,refreshPrintPcr=false;
    std::atomic<bool> closingPrint{false};
    std::chrono::steady_clock::time_point nextDiscovery{};
    template<class Read>
    void armLegacyPrint(Read read,bool live,uint16_t build,bool ringAvailable){
        uint32_t version[2]{},tick[3]{};
        uint8_t shared[0x2d4-0x26c+1]{};
        if(!read(0xffdf026cu,shared,sizeof(shared)))return;
        std::memcpy(version,shared,sizeof(version));
        const uint8_t enabled=shared[sizeof(shared)-1];
        if(!exdi::LegacyPrint::supported(build,version[0],version[1]) ||
           !read(0xffdf0008u,tick,12) ||
           tick[1]!=tick[2])return;
        const uint64_t time=(uint64_t(tick[1])<<32)|tick[0];
        const bool reboot=time<legacyTime;
        legacyTime=time;
        if(reboot){
            legacyRing={};
            missingRing=0;
            legacyRejected=false;
            blockedSite=0;
            if(legacy.site){
                std::lock_guard<std::mutex> guard(liveRead);
                if(interruptPending || !client.lastStopNotification().empty() || !disarmUserPrint())return;
                legacy={};
            }
            prints.directPrint(false);
        }
        // Prefer normal polling when KD has a usable buffer. Allow transient
        // mapping failures before switching to a per-message breakpoint.
        if(!legacy.site && ringAvailable && !reboot && (enabled&1)){
            missingRing=0;
            return;
        }
        const bool active=live && legacy.site && userPrint.site==legacy.site && !reboot;
        if(build && (!legacy.site || !legacyRing.remaining) &&
           !(active && legacyRing.quiet(read))){
            exdi::PrintCursor cursor;
            exdi::PrintFields fields;
            if(!exdi::discoverPrint(read,cursor,&fields,nullptr,guestPcr)){
                missingRing=0;
                if(!legacy.site && ((enabled&1) || (legacyRing.proven &&
                   legacyRing.before.base==cursor.base && legacyRing.before.size==cursor.size)))return;
                if(active)legacyRing.refresh(fields,cursor);
                else legacyRing.begin(fields);
            }else if(!legacy.site && ((enabled&1) || legacyRing.proven)){
                if(live && ++missingRing<3)return;
                legacyRing={};
            }
        }
        exdi::LegacyPrint candidate;
        if(!candidate.locate(read,guestPcr))return;
        std::lock_guard<std::mutex> guard(liveRead);
        if(closingPrint || interruptPending || !client.lastStopNotification().empty())return;
        if(userPrint.site && (userPrint.site!=candidate.site || reboot)){
            if(!disarmUserPrint())return;
            legacyRejected=false;
        }
        if(userPrint.site || candidate.site==blockedSite || (live && legacyRejected))return;
        if(!userPrint.set(client,candidate.site)){
            if(live)legacyRejected=true;
            else blockedSite=candidate.site;
            trace(live?L"Legacy DbgPrint: live Z1 rejected, retrying on Run":
                       L"Legacy DbgPrint: Z1 unavailable, retaining ring reader");
            return;
        }
        legacy=candidate;
        userCapture=true;
        prints.directPrint(true);
        traceAscii("Legacy DbgPrint armed at 0x"+rsp::hex(legacy.site));
    }
    template<class Read>
    void armUserPrint(Read read,bool live,bool ringAvailable=false){
        if(x64 || watches.armed() || !prints.debuggerPid() ||
           crashStop.valid() || crash.latched || !prints.ready())return;
        kd::VersionBlock block;
        std::vector<uint8_t> bytes;
        auto probe=[&](uint64_t a,size_t n,std::vector<uint8_t>& out){
            out.resize(n);
            return read(static_cast<uint32_t>(a),out.data(),static_cast<uint32_t>(n));
        };
        const bool valid=kd::discoverX86VersionBlock(probe,block,bytes,guestPcr);
        // A guest without serial hardware may never publish a KD block.
        // Require the independent NT 5.x shared version and a valid IDT.
        if((valid && (block.minorVersion==2600 || block.minorVersion==3790)) ||
           (!valid && !discovery.kernel)){
            armLegacyPrint(read,live,valid?block.minorVersion:0,ringAvailable);
            return;
        }
        if(!valid || block.kernelBase!=prints.kernelBase()){
            // A reboot can move both the kernel and the boot processor PCR.
            if(discovery.kernel && !interruptPending && client.lastStopNotification().empty()){
                refreshPrintPcr=true;
                std::lock_guard<std::mutex> guard(liveRead);
                if(!interruptPending && userPrint.site)disarmUserPrint();
            }
            return;
        }
        refreshPrintPcr=false;
        legacyRing={};
        if(legacy.site){
            std::lock_guard<std::mutex> guard(liveRead);
            if(interruptPending || !client.lastStopNotification().empty() || !disarmUserPrint())return;
            legacy={};
        }
        uint32_t tick[3]{},entry=0;
        if(block.minorVersion!=7601){
            if(!userPrint.site)return;
        }else if(!read(0xffdf0008u,tick,12) || tick[1]!=tick[2] ||
                 !read(0xffdf0300u,&entry,4))return;
        if(discovery.identify(block.kernelBase,entry,(uint64_t(tick[1])<<32)|tick[0])){
            blockedSite=0;
            liveRejected=false;
        }
        if(userPrint.site && userPrint.site!=discovery.site){
            std::lock_guard<std::mutex> guard(liveRead);
            if(interruptPending || !client.lastStopNotification().empty() || !disarmUserPrint())return;
        }
        if(!entry || userPrint.site || discovery.unsupported || (live && liveRejected))return;
        auto address=discovery.resolve(read);
        if(discovery.unsupported)trace(L"User DbgPrint: unsupported ntdll layout, leaving capture inactive");
        if(!address || address==blockedSite)return;
        uint32_t verify=0;
        if(!read(0xffdf0300u,&verify,4) || entry!=verify)return;
        std::lock_guard<std::mutex> guard(liveRead);
        if(closingPrint || interruptPending || !client.lastStopNotification().empty())return;
        if(!userPrint.set(client,address)){
            if(live)liveRejected=true;
            else blockedSite=address;
            trace(live?L"User DbgPrint: live Z1 rejected, retrying at next Run":
                       L"User DbgPrint: Z1 unavailable, capture disabled");
            return;
        }
        userCapture=true;
        traceAscii("User DbgPrint armed at 0x"+rsp::hex(address));
    }
    bool disarmUserPrint(){
        if(!userPrint.set(client,0)){
            trace(L"User DbgPrint: could not remove Z1, refusing to resume");
            return false;
        }
        userCapture=false;
        return true;
    }
    exdi::KernelStops kernelStops;
    std::atomic<bool> kernelArmed{false};
    bool kernelBreak=false;
    uint64_t assertionPc=0,kernelPcr64=0;
    bool clearKernelStops(){
        const bool ok=kernelStops.change(client,false);
        kernelArmed=kernelStops.active();
        if(!ok)trace(L"Kernel breakpoint removal failed");
        return !kernelArmed;
    }
    void armKernelStops(uint64_t base,bool live){
        if(!base || watches.armed() || closingPrint || interruptPending ||
           !client.lastStopNotification().empty())return;
        if(kernelStops.active())return;
        auto read=[&](uint64_t address,uint32_t n,std::vector<uint8_t>& data){
            std::unique_lock<std::mutex> guard(liveRead,std::defer_lock);
            if(live)guard.lock();
            return !interruptPending && !closingPrint && client.lastStopNotification().empty() &&
                client.readPrint(address,n,data) && client.lastStopNotification().empty();
        };
        if(kernelStops.image!=base){
            kernelStops={};
            if(!kernelStops.discover(base,x64,read))
                trace(L"Kernel stop exports unavailable, checking INT 2C independently");
        }
        // Use the stopped processor's IDTR. Early live discovery has only
        // the validated KPCR, whose IDT pointer is at +0x38 on both targets.
        uint64_t idt=0,limit=0;
        if(live || !rsp::parseMonitorQword(cachedMonitorRegisters,"idtr_base",idt) ||
           !rsp::parseMonitorQword(cachedMonitorRegisters,"idtr_lim",limit)){
            std::vector<uint8_t> ptr;
            const uint64_t pcr=x64?kernelPcr64:guestPcr;
            const uint32_t n=x64?8u:4u;
            idt=0;
            if(exdi::AssertionFrame::kernel(pcr,x64) && pcr<=UINT64_MAX-0x40 &&
               read(pcr+0x38,n,ptr) && ptr.size()==n){
                idt=x64?kd::read64(ptr,0):kd::read32(ptr,0);
                limit=256*(x64?16u:8u)-1;
            }
        }
        auto& vector=kernelStops.sites[exdi::KernelStops::assertion];
        vector.pc=exdi::AssertionFrame::gate(x64,idt,limit,read);
        if(!vector.pc)trace(L"INT 2C gate unavailable, no inline assertion coverage");
        std::lock_guard<std::mutex> guard(liveRead);
        if(interruptPending || closingPrint || !client.lastStopNotification().empty())return;
        // Continuing from an entry must run the original guest instruction.
        // Leave that site out until the next Run away from the entry.
        const bool ok=kernelStops.change(client,true,live?0:lastPc);
        kernelArmed=kernelStops.active();
        if(!ok)trace(L"VirtualBox rejected one or more kernel execution breakpoints");
        for(size_t i=0;i<kernelStops.sites.size();++i){
            const auto& s=kernelStops.sites[i];
            if(s.armed && i==exdi::KernelStops::assertion)
                traceAscii("Kernel stop armed INT 2C at 0x"+rsp::hex(s.pc));
            else if(s.armed)traceAscii(std::string("Kernel stop armed nt!")+exdi::KernelStops::names[i]+
                                  " at 0x"+rsp::hex(s.pc));
            else if(s.pc && !live && s.pc==lastPc)
                traceAscii(std::string("Continuing from ")+exdi::KernelStops::names[i]+
                           ", skipping that site until next Run");
        }
    }
    bool watchStop=false;
    std::mutex breakpointCleanup;
    static HRESULT readX86Snapshot(IDispatch* debugger,rsp::MonitorRegisters& regs,
                                   const uint64_t* stoppedPc=nullptr){
        const auto hr=vboxapi::getRegisters(debugger,0,regs);
        if(SUCCEEDED(hr) && regs.count("gdtr_base") && regs.count("gdtr_lim") &&
           regs.count("cs_attr") && regs.count("fs_base"))return hr;
        std::string dump;
        rsp::MonitorRegisters snapshot;
        if(!vboxapi::guestInfo(debugger,dump) ||
           !rsp::parseGuestSnapshot(std::move(dump),snapshot,stoppedPc))return hr;
        // A running CPU can change context between calls. Keep one snapshot.
        if(stoppedPc && SUCCEEDED(hr))snapshot.insert(regs.begin(),regs.end());
        regs.swap(snapshot);
        return S_OK;
    }
    // Internal print stops stay in the same Run. Keep the scheduling
    // deadlines so a burst cannot cause one COM/KPCR scan per message.
    std::chrono::steady_clock::time_point nextCheck{},nextDescriptor{};
    exdi::Amd64Print ring64;
    exdi::PrintCursor cursor64;
    uint64_t dataList64=0,kernel64=0;
    bool reported64=false,failed64=false;

    // Only the stopped server or the run worker owns RSP reads. Yield between
    // chunks so a manual interrupt never waits for a whole ring transfer.
    unsigned pollAmd64Print(){
        if(!prints.ready())return 25;
        auto read=[this](uint64_t address,void* dest,uint32_t size){
            std::vector<uint8_t> data;
            while(size){
                std::lock_guard<std::mutex> guard(liveRead);
                if(interruptPending || !client.lastStopNotification().empty())return false;
                const uint32_t n=(std::min)(size,512u);
                if(!client.readPrint(address,n,data) || data.size()!=n ||
                   !client.lastStopNotification().empty())return false;
                std::memcpy(dest,data.data(),n);
                address+=n;
                dest=static_cast<char*>(dest)+n;
                size-=n;
            }
            return true;
        };
        if(!ring64.write){
            if(!ring64.discover(dataList64,kernel64,read)){
                if(!failed64)trace(L"AMD64 KdPrint: KDBG fields unavailable, retrying");
                failed64=true;
                return 1000;
            }
            traceAscii("AMD64 KdPrint: write field=0x"+rsp::hex(ring64.write));
            failed64=false;
        }
        auto& cursor=cursor64;
        std::string text;
        bool lost=false;
        if(!ring64.poll(read,cursor,text,lost)){
            if(!failed64)trace(L"AMD64 KdPrint: unstable or unreadable ring, retrying");
            failed64=true;
            return 250;
        }
        if(failed64 || !cursorLogged64){
            traceAscii("AMD64 KdPrint: base=0x"+rsp::hex(ring64.buffer)+
                " size="+std::to_string(cursor.size)+" offset="+std::to_string(cursor.write-cursor.base)+
                " wraps="+std::to_string(cursor.wraps));
            cursorLogged64=true;
        }
        failed64=false;
        if(text.empty() && !lost)return 50;
        prints.send(cursor,text,lost);
        if(!reported64 && !text.empty()){
            traceAscii("AMD64 KdPrint published bytes="+std::to_string(text.size()));
            reported64=true;
        }
        return 10;
    }
    bool cursorLogged64=false;
    bool waitAmd64(std::string& stop){
        unsigned delay=1;
        while(dataList64 && !interruptPending && client.ok() &&
              client.lastStopNotification().empty() && stream.idle(delay)){
            try {delay=pollAmd64Print();}
            catch(...){trace(L"AMD64 KdPrint polling stopped");break;}
        }
        return client.waitStop(stop);
    }
    bool waitWithOutput(std::string& stop,exdi::PrintPoller& poller,rsp::PrintTiming& polling) {
        std::vector<uint8_t> scratch;
        auto read=[this,&scratch,&polling](uint32_t addr,void* dest,uint32_t n) {
            while(n) {
                std::lock_guard<std::mutex> guard(liveRead);
                if(interruptPending || !client.lastStopNotification().empty())return false;
                uint32_t take=(std::min)(n,4096u-(addr&4095u));
                const bool sample=polling.memAck.count<64;
                rsp::Client::MeasurePrint measure(client,sample?&polling:nullptr);
                if(!client.read(addr,take,scratch) || !client.lastStopNotification().empty())return false;
                if(sample && (polling.memAck.count==1 || polling.memAck.count>=64))
                    traceAscii("RSP live reads count/mean-us m-ack="+polling.memAck.summary()+
                               " m-reply="+polling.memReply.summary());
                std::memcpy(dest,scratch.data(),take);
                dest=static_cast<char*>(dest)+take;
                addr+=take;
                n-=take;
            }
            return true;
        };
        // The run worker owns every receive. A stop racing an m reply is
        // deferred by Client::request and delivered by waitStop below.
        auto checkDelivery=std::chrono::steady_clock::now();
        bool waiting=false,quiet=false;
        bool sampled=poller.fields.write!=0,published=sampled,retrying=false;
        while(!interruptPending && client.ok() && client.lastStopNotification().empty()
              && (prints.ready() || prints.kernelBase() || prints.discoveryDeferred())
              && stream.idle(prints.pollDelay(poller.delay))) {
            try {
                const auto now=std::chrono::steady_clock::now();
                // Only the run worker owns RSP receives. Retry the standard
                // boot PCR without interrupting the VM or relying on KdPrint.
                const bool early=prints.discoveryDeferred();
                if((early && now>=nextCheck) || (refreshPrintPcr && now>=nextDescriptor)){
                    refreshPrintPcr=false;
                    if(early)nextCheck=now+std::chrono::milliseconds(100);
                    const auto oldPcr=guestPcr;
                    kd::VersionBlock version;
                    std::vector<uint8_t> bytes;
                    auto probe=[&](uint64_t address,size_t count,std::vector<uint8_t>& buf){
                        buf.resize(count);
                        return read(static_cast<uint32_t>(address),buf.data(),static_cast<uint32_t>(count));
                    };
                    bool found=kd::discoverX86VersionBlock(probe,version,bytes,guestPcr);
                    if(!found && now>=nextDescriptor && client.ok() && !interruptPending &&
                       client.lastStopNotification().empty()){
                        nextDescriptor=now+std::chrono::seconds(1);
                        // The initial stopped register cache may still describe the boot loader.
                        rsp::MonitorRegisters current;
                        const auto pid=stream.peerPid();
                        const auto hr=routedPeer(pid)?vboxapi::withDebugger(L"",pid,[&](IDispatch* debugger){
                            return readX86Snapshot(debugger,current);
                        }):E_ACCESSDENIED;
                        if(SUCCEEDED(hr))found=discoverRelocated(probe,current,version,bytes,guestPcr);
                    }
                    if(found && (early || guestPcr!=oldPcr || version.kernelBase!=prints.kernelBase())){
                        poller={};
                        poller.pcr=guestPcr;
                        crash.address=0;
                        // Arm the refresh only after checking the stopped mapping.
                        prints.publishKernel(version.kernelBase,guestPcr);
                        if(early && !kernelStops.active())armKernelStops(version.kernelBase,true);
                        trace(early?L"Early attach: guest KdVersionBlock ready":L"Guest kernel relocated");
                        nextCheck=now;
                    }
                    if(interruptPending || !client.ok() || !client.lastStopNotification().empty())break;
                }
                if(prints.kernelBase() && now>=nextCheck){
                    const auto code=crash.poll(read,guestPcr);
                    nextCheck=now+std::chrono::milliseconds(crash.address?40:250);
                    if(code){
                        traceAscii("KiBugCheckData detected code=0x"+rsp::hex(code));
                        prints.signalBugCheck(code);
                    }
                    if(interruptPending || !client.ok() || !client.lastStopNotification().empty())break;
                }
                if(!x64 && now>=nextDiscovery){
                    nextDiscovery=now+std::chrono::seconds(1);
                    armUserPrint(read,true,poller.fields.write!=0);
                    if(interruptPending || !client.ok() || !client.lastStopNotification().empty())break;
                }
                if(legacy.site && userPrint.site==legacy.site){
                    // Control and crash checks still run while the trap owns output.
                    poller.delay=10;
                    continue;
                }
                if(!prints.ready()) {
                    if(waiting && now>=checkDelivery) {
                        trace(L"KdPrint batch still awaiting proxy acknowledgement after 2 seconds");
                        waiting=false;
                    }
                    continue;
                }
                waiting=false;
                auto cursor=prints.previous();
                if(prints.directPrint()){
                    // Switching back after a user watchpoint or rejected rearm.
                    // Baseline the ring once rather than replaying trap output.
                    exdi::PrintCursor baseline;
                    if(exdi::discoverPrint(read,baseline,nullptr,nullptr,guestPcr)){
                        poller.delay=20;
                        continue;
                    }
                    if(interruptPending || !client.lastStopNotification().empty())break;
                    prints.send(baseline,{},false);
                    prints.directPrint(false);
                    poller={};
                    poller.pcr=guestPcr;
                    continue;
                }
                std::string data;
                bool lost=false;
                const bool missing=poller.kernelMissing;
                const auto result=poller.poll(read,cursor,data,lost,discovery.uptime);
                if(!client.ok() || !client.lastStopNotification().empty())break;
                if(missing!=poller.kernelMissing)
                    trace(poller.kernelMissing?L"KdPrint waiting for guest kernel initialization":
                                               L"KdPrint guest kernel rediscovered");
                if(result==exdi::PrintPoller::Result::Retry) {
                    retrying=!poller.ahead.valid();
                    continue;
                }
                if(!sampled || retrying) {
                    traceAscii("KdPrint sample base=0x"+rsp::hex(cursor.base)+
                               " size="+std::to_string(cursor.size)+" write=0x"+rsp::hex(cursor.write)+
                               " wraps="+std::to_string(cursor.wraps)+" bytes="+std::to_string(data.size()));
                    checkDelivery=now+std::chrono::seconds(10);
                    quiet=false;
                    sampled=true;
                    retrying=false;
                }
                if(!published && !quiet && sampled && now>=checkDelivery && data.empty()) {
                    trace(L"KdPrint polling active, no new bytes observed");
                    quiet=true;
                }
                if(result==exdi::PrintPoller::Result::Publish) {
                    prints.send(cursor,data,lost);
                    waiting=true;
                    checkDelivery=now+std::chrono::seconds(2);
                    if(!published && !data.empty()) {
                        traceAscii("KdPrint published bytes="+std::to_string(data.size()));
                        published=true;
                    }
                    if(!prints.kernelBase() && !prints.discoveryDeferred())while(!interruptPending && !prints.ready() && stream.idle(1)) {}
                }
            } catch(...) { prints.unavailable(); break; }
        }
        return client.waitStop(stop);
    }
    rsp::Registers regs;
    std::vector<rsp::RegisterInfo> targetRegisters;
    rsp::MonitorRegisters cachedMonitorRegisters;
    bool monitorRegistersAttempted=false;
    bool attached=false,attempted=false,x64=false,wire64=false,cacheEnabled=false;
    mutable std::mutex stateMutex;
    std::condition_variable stateChanged;
    std::thread runThread;
    bool running=false,runError=false,userStopRequested=true;
    uint64_t lastPc=0;
    HRESULT runResult=S_OK;
    void traceRspLog(){
        for(const auto& event:client.takeTraceLog())
            traceAscii("RSP: "+event);
    }
    template<class Operation>
    HRESULT withVmDebugger(Operation operation,bool readOnly=false){
        const auto vm=slot?std::wstring():env(L"EXDIVBOX_VM");
        const DWORD pid=stream.peerPid();
        if(!routedPeer(pid))return E_ACCESSDENIED;
        traceAscii(std::string("VirtualBox COM ")+(vm.empty()?"auto-detect":"configured VM")+
                   " GDB peer PID="+std::to_string(pid));
        DWORD mismatch=pid; // changed only on a failed session ownership check
        const HRESULT hr=vboxapi::withDebugger(vm,pid,operation,&mismatch);
        if(hr==E_ACCESSDENIED && !vm.empty() && mismatch!=pid){
            traceAscii("VM session PID="+std::to_string(mismatch)+
                " does not own GDB connection. Check EXDIVBOX_VM or use automatic detection.",hr);
            if(readOnly && pid && stream.peerPid()==pid){
                trace(L"Retrying register read by verified GDB peer PID");
                return vboxapi::withDebugger(L"",pid,operation);
            }
        }
        return hr;
    }
    HRESULT loadMonitorRegistersLocked(){
        if(monitorRegistersAttempted)
            return cachedMonitorRegisters.empty()?E_NOTIMPL:S_OK;
        monitorRegistersAttempted=true;
        std::string output;
        const bool monitorRead=client.monitorCommand("info registers",output);
        if(monitorRead){
            traceRspLog();
            rsp::MonitorRegisters monitorRegisters;
            if(rsp::parseMonitorRegisters(output,monitorRegisters))
                cachedMonitorRegisters=std::move(monitorRegisters);
            else
                trace(L"VirtualBox info registers output contained no parseable values",E_NOTIMPL);
        }else{
            traceAscii("VirtualBox info registers monitor request failed: "+client.lastError(),E_NOTIMPL);
            traceRspLog();
        }
        std::map<std::string,std::string> debuggerRegisters;
        const HRESULT debuggerHr=withVmDebugger([&](IDispatch* debugger){
            debuggerRegisters.clear();
            if(!x64)return readX86Snapshot(debugger,debuggerRegisters,&lastPc);
            const HRESULT hr=vboxapi::getRegisters(debugger,0,debuggerRegisters);
            if(!debuggerRegisters.count("gs_base") || !debuggerRegisters.count("cs_attr") ||
               !debuggerRegisters.count("tr_attr")){
                std::string dump;
                rsp::MonitorRegisters guest;
                if(vboxapi::guestInfo(debugger,dump) &&
                   rsp::parseGuestSnapshot(std::move(dump),guest,&lastPc,true)){
                    debuggerRegisters.insert(guest.begin(),guest.end());
                    return static_cast<HRESULT>(S_OK);
                }
            }
            return hr;
        },true);
        if(SUCCEEDED(debuggerHr)){
            cachedMonitorRegisters.insert(debuggerRegisters.begin(),debuggerRegisters.end());
            trace(L"Extended registers loaded through VirtualBox IMachineDebugger COM API");
        }else{
            wchar_t message[256];
            _snwprintf_s(message,_countof(message),_TRUNCATE,
                L"VirtualBox IMachineDebugger::getRegisters failed (0x%08lX)",
                static_cast<unsigned long>(debuggerHr));
            trace(message,debuggerHr);
            if(!x64 && !cachedMonitorRegisters.count("cs_attr") && client.ok()){
                rsp::MonitorRegisters guest;
                std::string dump;
                const bool received=client.monitorCommand("info cpumguest verbose",dump);
                traceRspLog();
                if(received && rsp::parseGuestContext(dump,lastPc,guest)){
                    cachedMonitorRegisters.swap(guest);
                    trace(L"Recovered extended x86 context through cpumguest");
                }else trace(L"No matching x86 cpumguest snapshot",E_FAIL);
            }
        }
        return cachedMonitorRegisters.empty()?E_NOTIMPL:S_OK;
    }
public:
    template<class Reader>
    static bool discoverRelocated(Reader read,const rsp::MonitorRegisters& regs,
                                   kd::VersionBlock& version,std::vector<uint8_t>& bytes,uint32_t& pcr){
        uint32_t fs=0,gdt=0,limit=0;
        rsp::parseMonitorDword(regs,"fs_base",fs);
        rsp::parseMonitorDword(regs,"gdtr_base",gdt);
        rsp::parseMonitorDword(regs,"gdtr_lim",limit);
        return kd::discoverRelocatedX86(read,version,bytes,pcr,fs,gdt,limit);
    }
    explicit GdbBackend(unsigned id=0):slot(id){
        if(slot)routeValid=loadRoute();
        else x64=env(L"EXDIVBOX_ARCH")==L"x64";
    }
    HRESULT debugContext(exdi::DebugContext& context,bool write){
        HRESULT hr=ensure();
        if(FAILED(hr))return hr;
        std::lock_guard<std::mutex> lock(stateMutex);
        if(running)return HRESULT_FROM_WIN32(ERROR_BUSY);
        if(runError)return runResult;
        if(!write){context=watches.get();return S_OK;}
        traceAscii("SetContext x86 DR7=0x"+rsp::hex(context.dr7)+" DR0=0x"+rsp::hex(context.address[0]));
        const auto result=watches.set(client,context);
        traceRspLog();
        using R=exdi::Watchpoints::Result;
        if(result==R::Ok){
            traceAscii("SetContext watchpoints armed="+std::to_string(4-watches.available()));
            return S_OK;
        }
        traceAscii("SetContext watchpoint update failed, result="+std::to_string(static_cast<int>(result)),E_FAIL);
        if(result==R::Invalid || result==R::Rejected)return E_NOTIMPL;
        if(result==R::Full)return HRESULT_FROM_WIN32(ERROR_NO_SYSTEM_RESOURCES);
        return E_FAIL;
    }
    unsigned freeWatchpoints(){
        std::lock_guard<std::mutex> lock(stateMutex);
        return watches.available();
    }
    HRESULT changeWatch(exdi::WatchSpec spec,bool enable){
        std::lock_guard<std::mutex> lock(stateMutex);
        if(running)return HRESULT_FROM_WIN32(ERROR_BUSY);
        if(x64 || !attached || !client.ok())return E_UNEXPECTED;
        using R=exdi::Watchpoints::Result;
        const auto result=watches.change(client,spec,enable);
        traceRspLog();
        if(result==R::Ok){trace(enable?L"Data breakpoint armed":L"Data breakpoint removed");return S_OK;}
        trace(L"VirtualBox data breakpoint request failed",E_FAIL);
        if(result==R::Full)return HRESULT_FROM_WIN32(ERROR_NO_SYSTEM_RESOURCES);
        if(result==R::Duplicate)return HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS);
        if(result==R::Rejected)return E_NOTIMPL;
        return result==R::Invalid?E_INVALIDARG:E_FAIL;
    }
    bool lastWatchStop(){
        std::lock_guard<std::mutex> lock(stateMutex);
        return !running && !runError && watchStop;
    }
    void disconnectBreakpoints() noexcept {
        try {
            std::lock_guard<std::mutex> cleanup(breakpointCleanup);
            {
                // Serialize teardown with the last live discovery transaction.
                std::lock_guard<std::mutex> guard(liveRead);
                closingPrint=true;
            }
            if(freeWatchpoints()==4 && !userCapture && !kernelArmed)return;
            // Drain the run worker before issuing any teardown RSP requests.
            if(FAILED(halt())){trace(L"EXDI disconnected before breakpoint cleanup");return;}
            std::lock_guard<std::mutex> lock(stateMutex);
            if(running)return;
            disarmUserPrint();
            clearKernelStops();
            watches.clear(client);
            if(watches.armed())trace(L"Some data breakpoints could not be removed on disconnect");
        } catch(...) {trace(L"EXDI breakpoint cleanup failed");}
    }
    ~GdbBackend(){
        disconnectBreakpoints();
        {
            std::lock_guard<std::mutex> lock(stateMutex);
            if(running)client.interrupt();
        }
        client.cancel();
        if(runThread.joinable())runThread.join();
        stream.close();
        if(routeHandle)CloseHandle(routeHandle);
    }
    const exdi::PrintChannel& sessionChannel() const { return prints; }
    void deferDiscovery(){
        std::lock_guard<std::mutex> lock(stateMutex);
        if(!running && client.ok() && prints.attachStop()==exdi::AttachStop::Initial)
            prints.deferDiscovery();
    }
    void beginDiscovery(){prints.beginDiscovery();}
    void publishAmd64(uint64_t list,uint64_t base,uint64_t pcr){
        if(!slot || !list || !base || !x64)return;
        std::lock_guard<std::mutex> lock(stateMutex);
        if(running || kernel64)return;
        const auto setting=env(L"EXDIVBOX_DEBUG_OUTPUT");
        const bool capture=_wcsicmp(setting.c_str(),L"off")!=0;
        if(!prints.connect(exdi::channelKey(slot,0),true)){
            trace(L"Cannot create AMD64 KdPrint channel",HRESULT_FROM_WIN32(GetLastError()));
            return;
        }
        kernel64=base;
        kernelPcr64=pcr;
        prints.retireAttach();
        if(!capture){prints.beginDiscovery();return;}
        dataList64=list;
        prints.start({});
        // Preserve boot output even if the first GO comes before the proxy
        // has connected. The consumer joins without resetting this queue.
        try {pollAmd64Print();}
        catch(...){trace(L"AMD64 KdPrint initial sample unavailable");}
        prints.beginDiscovery();
    }
    void publishKernel(uint32_t base,uint32_t pcr){
        std::lock_guard<std::mutex> lock(stateMutex);
        if(running)return;
        guestPcr=pcr;
        if(!crashStop.valid() && prints.attachStop()==exdi::AttachStop::Initial){
            crashStop=captureCrash(regs);
            if(crashStop.valid()){
                prints.retireAttach();
                prints.publishContext(crashStop.context,crashStop.contextIp);
                prints.signalKernelStop(exdi::bugCheckBanner(crashStop.words),exdi::StopNotice::BugCheck);
            }
        }
        // .reload itself can issue VDKG. Only arm on first discovery.
        if(!prints.kernelBase())prints.requestSymbols(true);
        prints.publishKernel(base,pcr);
    }
    bool is64()const{return x64;}
    HRESULT ensure(){
        if(attached)return S_OK;
        if(attempted)return E_ABORT;attempted=true;
        auto arch=env(L"EXDIVBOX_ARCH"),layout=env(L"EXDIVBOX_REG_LAYOUT"),port=env(L"EXDIVBOX_PORT");
        if(slot){
            if(!routeValid || !routedPeer(route.pid)){
                trace(L"Missing or stale automatic VM route",E_ACCESSDENIED);
                return E_ACCESSDENIED;
            }
            arch=x64?L"x64":L"x86";
            if(x64)layout=arch;
            port=std::to_wstring(route.port);
            traceAscii("Auto session "+std::to_string(slot)+" port="+std::to_string(route.port)+
                       " VM PID="+std::to_string(route.pid));
        }
        if(arch.empty())arch=L"x86";
        if(arch!=L"x86"&&arch!=L"x64"){trace(L"Set EXDIVBOX_ARCH=x86 or x64",E_INVALIDARG);return E_INVALIDARG;}
        if((arch==L"x64")!=x64)return E_INVALIDARG; // QI already selected the context ABI.
        if(layout.empty())layout=arch;
        if(layout!=L"x86"&&layout!=L"x64")return E_INVALIDARG;
        wire64=layout==L"x64";
        if(x64&&!wire64)return E_INVALIDARG;
        unsigned long p=1234;if(!port.empty()){wchar_t* end=nullptr;p=wcstoul(port.c_str(),&end,10);if(!end||*end||!p||p>65535)return E_INVALIDARG;}
        cacheEnabled=env(L"EXDIVBOX_CACHE")==L"1";
        client.enableTrace(env(L"EXDIVBOX_RSP_TRACE")==L"1");
        const auto started=GetTickCount64();
        auto retryStartup=[&](){
            const unsigned delay=slot?100:50;
            Sleep(delay);
            return GetTickCount64()-started<(slot?10000u:5000u);
        };
        auto connectPeer=[&](){
            do{
                if(slot && !routedPeer(route.pid))return false;
                if(!stream.open(static_cast<unsigned>(p)))continue;
                if(!slot)return true;
                // The server end may not yet appear in the TCP ownership table.
                DWORD owner=stream.peerPid();
                for(unsigned i=0;!owner && i<10;++i){
                    Sleep(20);
                    owner=stream.peerPid();
                }
                if(routedPeer(owner))return true;
                stream.close();
                if(owner){
                    trace(L"Automatic VM route does not match TCP owner",E_ACCESSDENIED);
                    return false;
                }
            }while(slot && retryStartup());
            return false;
        };
        if(!connectPeer()){trace(L"TCP loopback connection failed",E_FAIL);return E_FAIL;}
        std::string features,stop,g,targetXml;
        auto reopen=[&](unsigned attempt){
            if(!attempt)trace(L"Waiting for VirtualBox GDB startup negotiation");
            return retryStartup() && connectPeer();
        };
        if(!client.attachDuringBoot(features,stop,x64?"amd64":"i386",reopen,slot!=0)){
            traceAscii(client.lastError());traceRspLog();stream.close();return E_FAIL;
        }
        trace(stream.immediateAck()?L"GDB socket: immediate TCP acknowledgements enabled":
                              L"GDB socket: using host TCP acknowledgement defaults");
        traceAscii("qSupported: "+features);traceAscii("Stop: "+stop);

        bool haveTargetDescription = client.readTargetXml(targetXml) &&
            rsp::parseTargetXml(targetXml,targetRegisters);
        if(haveTargetDescription){
            traceAscii("Parsed target.xml register count="+std::to_string(targetRegisters.size()));
        }else{
            targetRegisters.clear();
            traceAscii("Target XML unavailable; using selected conventional register layout");
        }
        if(!client.request("g",g)){
            traceAscii("Cannot read g packet; hex digits="+std::to_string(g.size()));
            traceAscii(client.lastError());traceRspLog();stream.close();return E_FAIL;
        }
        bool decoded = haveTargetDescription
            ? rsp::decodeRegisterPacket(g,targetRegisters,regs)
            : rsp::coreRegisters(g,wire64,x64,regs);
        if(!decoded){
            traceAscii("Cannot decode g packet; hex digits="+std::to_string(g.size()));
            traceAscii(client.lastError());traceRspLog();stream.close();return E_FAIL;
        }
        if(x64 && haveTargetDescription && std::none_of(targetRegisters.begin(),targetRegisters.end(),
            [](const auto& info){return info.name=="rip" && info.bitsize==64;})){
            trace(L"AMD64 attachment requires a 64-bit RIP",E_FAIL);
            stream.close();return E_FAIL;
        }
        if(regs.find("eflags")!=regs.end())regs["rflags"]=regs["eflags"];
        if(regs.find(x64?"rip":"eip")==regs.end()){
            trace(L"Instruction pointer missing from GDB register packet",E_FAIL);
            stream.close();return E_FAIL;
        }
        traceAscii("g packet hex digits="+std::to_string(g.size()));
        traceRegisterDescription();
        traceRspLog();
        auto ip=regs.find(x64?"rip":"eip");
        if(ip!=regs.end())lastPc=ip->second;
        if(!x64){
            if(!prints.connect(exdi::channelKey(slot,static_cast<unsigned>(p)),true))
                trace(L"Cannot create EXDI session mapping",HRESULT_FROM_WIN32(GetLastError()));
            else if(!exdi::plainAttachTrap(stop))prints.retireAttach();
        }
        attached=true;trace(L"ExdiVBox 0.3.64: initial register snapshot ready for WinDbg");return S_OK;
    }
    HRESULT reg(const wchar_t* key,uint64_t& v){
        HRESULT hr=ensure();if(FAILED(hr))return hr;
        std::lock_guard<std::mutex> lock(stateMutex);
        if(running)return HRESULT_FROM_WIN32(ERROR_BUSY);
        std::wstring w(key);std::string s;if(!wideToUtf8(w,s))return E_INVALIDARG;
        auto it=regs.find(s);
        if(it==regs.end()){
            auto info=std::find_if(targetRegisters.begin(),targetRegisters.end(),
                [&s](const rsp::RegisterInfo& r){return r.name==s;});
            if(info!=targetRegisters.end() && info->bitsize<=64){
                uint64_t value=0;
                bool read=client.readRegister(info->regnum,info->bitsize,value);
                traceRspLog();
                if(read){
                    it=regs.emplace(s,value).first;
                }
            }
        }
        if(it==regs.end())return E_NOTIMPL;
        v=it->second;return S_OK;
    }
    HRESULT amd64Registers(rsp::Registers& result,bool extended){
        HRESULT hr=ensure();
        if(FAILED(hr))return hr;
        std::lock_guard<std::mutex> lock(stateMutex);
        if(running)return HRESULT_FROM_WIN32(ERROR_BUSY);
        if(!x64)return E_NOTIMPL;
        result=regs;
        if(extended || !regs.count("ss") || !regs.count("gs") || !regs.count("rax") || !regs.count("r15")){
            loadMonitorRegistersLocked();
            for(const auto& field:cachedMonitorRegisters){
                uint64_t value=0;
                if(rsp::parseMonitorQword(cachedMonitorRegisters,field.first,value))
                    result.emplace(field.first,value);
            }
        }
        // Partial g replies may contain only RIP. Recover missing scalar
        // registers by their advertised numbers, never by a guessed order.
        static constexpr const char* core[]={"rip","rsp","rbp","rax","rbx","rcx","rdx",
            "rsi","rdi","r8","r9","r10","r11","r12","r13","r14","r15",
            "eflags","rflags","cs","ss","gs","fs","ds","es"};
        for(const auto& info:targetRegisters){
            if(info.bitsize>64)continue;
            const auto& key=info.name;
            if(std::find(std::begin(core),std::end(core),key)==std::end(core) &&
               !(extended && (key=="gs_base" || key=="kernel_gs_base")))continue;
            // Include the halted COM snapshot in the unchanged-write filter.
            // VBox can end the g packet at SS and omit DS, ES, FS and GS.
            auto observed=result.find(key);
            if(observed!=result.end()){
                regs.emplace(key,observed->second);
                continue;
            }
            uint64_t value=0;
            if(client.readRegister(info.regnum,info.bitsize,value))
                regs[key]=result[key]=value;
        }
        if(!result.count("eflags") && result.count("rflags"))result["eflags"]=result.at("rflags");
        return S_OK;
    }
    HRESULT regGroup(const char* const* keys,size_t count,DWORD* values){
        if(!keys||!count||!values)return E_INVALIDARG;
        HRESULT hr=ensure();if(FAILED(hr))return hr;
        std::lock_guard<std::mutex> lock(stateMutex);
        if(running)return HRESULT_FROM_WIN32(ERROR_BUSY);
        // DbgEng can discard a .cxr scope during !analyze or .reload.
        // Serve the immutable crash record for the whole event instead.
        if(crashStop.context){
            for(size_t i=0;i<count;i++){
                uint32_t value=0;
                if(!crashStop.savedRegister(keys[i],value))return E_NOTIMPL;
                values[i]=value;
            }
            return S_OK;
        }
        std::vector<uint32_t> fetched;
        const bool available=rsp::readRegisterGroup(
            keys,count,regs,cachedMonitorRegisters,monitorRegistersAttempted,
            false,
            [this](rsp::MonitorRegisters& monitor){
                if(SUCCEEDED(loadMonitorRegistersLocked()))monitor=cachedMonitorRegisters;
            },
            [this](const char* key,uint64_t& value){
                auto info=std::find_if(targetRegisters.begin(),targetRegisters.end(),
                    [key](const rsp::RegisterInfo& item){return item.name==key;});
                return info!=targetRegisters.end()&&info->bitsize<=64&&
                    client.readRegister(info->regnum,info->bitsize,value);
            },fetched);
        traceRspLog();
        if(!available)return E_NOTIMPL;
        for(size_t i=0;i<count;i++){
            if(!x64 && std::strcmp(keys[i],"eflags")==0 && !rsp::validX86Flags(fetched[i])){
                regs.erase("eflags");
                regs.erase("rflags");
                trace(L"Rejected invalid stopped x86 EFLAGS",E_FAIL);
                return E_FAIL;
            }
        }
        for(size_t i=0;i<count;i++)values[i]=fetched[i];
        return S_OK;
    }
    HRESULT writeRegGroup(const char* const* keys,const uint64_t* values,
                          size_t count,size_t* registersWritten){
        if(registersWritten)*registersWritten=0;
        if(!keys||!values||!registersWritten||!count||count>64)return E_INVALIDARG;
        HRESULT hr=ensure();if(FAILED(hr))return hr;
        std::lock_guard<std::mutex> lock(stateMutex);
        if(running)return HRESULT_FROM_WIN32(ERROR_BUSY);

        if(assertionPc){
            // DbgEng may echo the displayed context on GO. Never write the
            // reconstructed driver IP or SP back into the interrupt handler.
            if(!exdi::AssertionFrame::unchanged(regs,keys,values,count))return E_NOTIMPL;
            *registersWritten=count;
            return S_OK;
        }
        if(crashStop.context){
            // Accept an unchanged SetContext echo without applying a historical
            // EIP/ESP to the halted CPU. Reject edits as an atomic group.
            if(!crashStop.unchanged(keys,values,count)){
                trace(L"Saved bug-check registers are read-only",E_NOTIMPL);
                return E_NOTIMPL;
            }
            if(registersWritten)*registersWritten=count;
            return S_OK;
        }
        std::vector<rsp::PendingRegister> pending;
        pending.reserve(count);

        // Validate the entire requested context before changing any register.
        // Register numbers and widths must come from the target's XML rather
        // than from an assumed i386 register ordering.
        for(size_t i=0;i<count;i++){
            if(!keys[i]||!*keys[i])return E_INVALIDARG;
            if(x64 && std::strcmp(keys[i],"rip")==0 && exdi::narrowedKernelRip(lastPc,values[i])){
                traceAscii("Rejected truncated AMD64 RIP 0x"+rsp::hex(lastPc)+" -> 0x"+
                           rsp::hex(values[i]),E_INVALIDARG);
                return E_INVALIDARG;
            }
            auto info=std::find_if(targetRegisters.begin(),targetRegisters.end(),
                [keys,i](const rsp::RegisterInfo& item){return item.name==keys[i];});
            if(x64 && info==targetRegisters.end() && !std::strcmp(keys[i],"eflags"))
                info=std::find_if(targetRegisters.begin(),targetRegisters.end(),
                    [](const auto& item){return item.name=="rflags";});
            if(info==targetRegisters.end()){
                traceAscii(std::string("RSP register write is unsupported: target.xml does not advertise ")+keys[i],E_NOTIMPL);
                return E_NOTIMPL;
            }
            if(!info->bitsize||info->bitsize>64||info->bitsize%8){
                traceAscii(std::string("RSP register write is unsupported: register width is not a scalar <=64-bit value: ")+keys[i],E_NOTIMPL);
                return E_NOTIMPL;
            }
            if(info->bitsize<64&&(values[i]>>info->bitsize)!=0)
                return E_INVALIDARG;
            for(const auto& previous:pending)
                if(previous.info->regnum==info->regnum)return E_INVALIDARG;
            pending.push_back({&*info,info->name.c_str(),values[i]});
        }

        *registersWritten=rsp::discardUnchanged(pending,regs);
        traceAscii("SetContext unchanged="+std::to_string(*registersWritten)+
                   " changed or unknown="+std::to_string(pending.size()));
        if(pending.empty())return S_OK;
        for(const auto& change:pending){
            const auto previous=regs.find(change.name);
            traceAscii(std::string("Pending context register ")+change.name+
                       " old="+(previous==regs.end()?"unknown":"0x"+rsp::hex(previous->second))+
                       " new=0x"+rsp::hex(change.value));
        }

        // VirtualBox 6.1.97 can ACK P without replying. Avoid sending it, even
        // as a probe. An unsuccessful COM call leaves the RSP stream usable.
        hr=withVmDebugger([&](IDispatch* debugger)->HRESULT{
            cache.clear();
            cachedMonitorRegisters.clear();
            monitorRegistersAttempted=false;
            HRESULT writeHr=S_OK;
            const bool verified=rsp::applyRegisterChanges(pending,regs,*registersWritten,
                [&](const rsp::PendingRegister& item){
                    writeHr=vboxapi::setRegister(debugger,item.info->name,item.value);
                    traceAscii("VirtualBox COM setRegister "+item.info->name,writeHr);
                    return SUCCEEDED(writeHr);
                },
                [&](const rsp::PendingRegister& item,uint64_t& observed){
                    const bool read=client.readRegister(item.info->regnum,item.info->bitsize,observed);
                    traceRspLog();
                    if(read && (item.info->name=="eip" || item.info->name=="rip"))lastPc=observed;
                    if(!read || observed!=item.value)
                        traceAscii("Register verification failed: "+item.info->name,
                                   HRESULT_FROM_WIN32(ERROR_WRITE_FAULT));
                    return read;
                });
            if(FAILED(writeHr))return writeHr;
            return verified?S_OK:HRESULT_FROM_WIN32(ERROR_WRITE_FAULT);
        });
        if(FAILED(hr))trace(L"VirtualBox COM context update failed",hr);
        return hr;
    }
    HRESULT monitorRegisters(rsp::MonitorRegisters& registers){
        registers.clear();
        HRESULT hr=ensure();if(FAILED(hr))return hr;
        std::lock_guard<std::mutex> lock(stateMutex);
        if(running)return HRESULT_FROM_WIN32(ERROR_BUSY);
        HRESULT loaded=loadMonitorRegistersLocked();
        if(SUCCEEDED(loaded))registers=cachedMonitorRegisters;
        return loaded;
    }
    HRESULT write(uint64_t a,const uint8_t* data,DWORD n,DWORD* bytesWritten){
        if(bytesWritten)*bytesWritten=0;
        if(!bytesWritten||!data||!n||n>16*1024*1024||a>UINT64_MAX-(n-1))return E_INVALIDARG;
        HRESULT hr=ensure();if(FAILED(hr))return hr;
        std::lock_guard<std::mutex> lock(stateMutex);
        if(running)return HRESULT_FROM_WIN32(ERROR_BUSY);
        // Invalidate before attempting the write because an RSP error can follow
        // one or more successful chunks (a partial write).
        cache.clear();
        size_t completed=0;
        bool written=client.writeWithByteFallback(a,data,n,completed,!x64);
        traceRspLog();
        if(!written){
            *bytesWritten=static_cast<DWORD>(completed);
            traceAscii("RSP virtual-memory write failed: "+client.lastError(),HRESULT_FROM_WIN32(ERROR_WRITE_FAULT));
            return HRESULT_FROM_WIN32(ERROR_WRITE_FAULT);
        }
        *bytesWritten=static_cast<DWORD>(completed);
        return S_OK;
    }
    HRESULT readRaw(uint64_t address,size_t length,std::vector<uint8_t>& data){
        data.clear();
        if(!length||length>16*1024*1024||address>UINT64_MAX-(length-1))
            return E_INVALIDARG;
        HRESULT hr=ensure();if(FAILED(hr))return hr;
        std::lock_guard<std::mutex> lock(stateMutex);
        if(running)return HRESULT_FROM_WIN32(ERROR_BUSY);
        bool read=x64?client.readDiscovery(address,length,data):client.read(address,length,data);
        traceRspLog();
        if(!read){
            traceAscii("RSP raw memory read failed at 0x"+rsp::hex(address)+
                       " length="+std::to_string(length)+": "+client.lastError(),
                       HRESULT_FROM_WIN32(ERROR_PARTIAL_COPY));
            data.clear();return HRESULT_FROM_WIN32(ERROR_PARTIAL_COPY);
        }
        return S_OK;
    }
    void traceRegisterDescription(){
        if(targetRegisters.empty())return;
        // The legacy x86 CONTEXT structure carries FS as a selector, not its
        // descriptor base or GDTR. If the VirtualBox target description exposes
        // those registers, fetch/log them so PCR-selector failures can be
        // diagnosed without guessing at a descriptor-table layout.
        const char* special[] = {"fs_base", "gs_base", "gdtr", "gdtr_base",
                                 "gdt_base", "idtr", "idtr_base"};
        for(const char* name:special){
            auto info=std::find_if(targetRegisters.begin(),targetRegisters.end(),
                [name](const rsp::RegisterInfo& r){return r.name==name;});
            if(info==targetRegisters.end())continue;
            auto value=regs.find(info->name);
            if(value==regs.end()){
                uint64_t fetched=0;
                if(client.readRegister(info->regnum,info->bitsize,fetched))
                    value=regs.emplace(info->name,fetched).first;
            }
            std::ostringstream detail;
            detail << "GDB descriptor register " << name << " bits=" << info->bitsize;
            if(value!=regs.end())detail << " value=0x" << std::hex << value->second;
            else detail << " value=<not-readable-in-g-packet-or-p-register>";
            traceAscii(detail.str(),value!=regs.end()?S_OK:E_NOTIMPL);
        }
        std::ostringstream line;
        line << "GDB target registers:";
        for(const auto& info:targetRegisters){
            line << " " << info.name << "/" << info.bitsize << "#" << info.regnum;
            auto value=regs.find(info.name);
            if(value!=regs.end())line << "=0x" << std::hex << value->second << std::dec;
        }
        traceAscii(line.str());
    }
    HRESULT read(bool phys,uint64_t a,DWORD n,SAFEARRAY** out){
        if(!out)return E_POINTER;*out=nullptr;if(phys)return E_NOTIMPL;if(!n||n>16*1024*1024||a>UINT64_MAX-(n-1))return E_INVALIDARG;
        HRESULT hr=ensure();if(FAILED(hr))return hr;
        std::lock_guard<std::mutex> lock(stateMutex);
        if(running)return HRESULT_FROM_WIN32(ERROR_BUSY);
        std::vector<uint8_t> b;auto exact=[this](uint64_t p,size_t len,std::vector<uint8_t>& data){return client.read(p,len,data);};
        bool ok=cacheEnabled?cache.read(a,n,b,exact):exact(a,n,b);
        traceRspLog();
        if(!ok||b.size()!=n){
            static volatile LONG failures=0;
            LONG sequence=InterlockedIncrement(&failures);
            if(sequence<=256){
                std::string detail="EXDI virtual read failed ("+std::to_string(sequence)+"): address=0x"+rsp::hex(a)+" length=0x"+rsp::hex(n)+"; "+client.lastError();
                traceAscii(detail,HRESULT_FROM_WIN32(ERROR_PARTIAL_COPY));
            }else if(sequence==257){
                trace(L"Further memory-read failures suppressed after 256 detailed entries",HRESULT_FROM_WIN32(ERROR_PARTIAL_COPY));
            }
            return HRESULT_FROM_WIN32(ERROR_PARTIAL_COPY);
        }
        *out=SafeArrayCreateVector(VT_UI1,0,n);if(!*out)return E_OUTOFMEMORY;void* dest=nullptr;hr=SafeArrayAccessData(*out,&dest);if(FAILED(hr)){SafeArrayDestroy(*out);*out=nullptr;return hr;}memcpy(dest,b.data(),n);SafeArrayUnaccessData(*out);return S_OK;
    }
    HRESULT singleStep(bool& trap, uint64_t& pc){
        HRESULT hr=ensure();if(FAILED(hr))return hr;
        std::lock_guard<std::mutex> lock(stateMutex);
        if(running)return HRESULT_FROM_WIN32(ERROR_BUSY);
        if(runError)return runResult;
        rsp::Registers fresh;
        std::string stop;
        prints.retireAttach();
        if(!clearKernelStops())return E_FAIL;
        const auto result=client.singleStep(targetRegisters,wire64,x64,fresh,stop);
        traceRspLog();
        if(result==rsp::Client::StepResult::Rejected){
            traceAscii(client.lastError(),E_NOTIMPL);
            return E_NOTIMPL;
        }
        cache.clear();
        cachedMonitorRegisters.clear();
        monitorRegistersAttempted=false;
        regs.clear();
        if(result!=rsp::Client::StepResult::Stopped){
            runError=true;
            runResult=HRESULT_FROM_WIN32(ERROR_READ_FAULT);
            traceAscii(client.lastError(),runResult);
            return runResult;
        }
        assertionPc=0;
        kernelBreak=false;
        prints.signalKernelStop({});
        crashStop={};
        prints.requestSymbols(false);
        prints.publishContext(0);
        regs.swap(fresh);
        lastPc=regs.at(x64?"rip":"eip");
        pc=lastPc;
        userStopRequested=false;
        watchStop=watches.hit(stop,true); // require an explicit watch address on step
        prints.signalWatch(false);
        trap=stop.compare(1,2,"05")==0;
        traceAscii("Step stop="+stop+" PC=0x"+rsp::hex(pc));
        return S_OK;
    }
    bool pendingRegisters=false;
    HRESULT refreshStoppedRegisters(rsp::Registers& fresh){
        using R=rsp::Client::StopRead;
        const auto status=client.stoppedRegisters(targetRegisters,wire64,x64,fresh);
        if(status==R::Disconnected)return HRESULT_FROM_WIN32(ERROR_READ_FAULT);
        if(status==R::Retried)trace(L"Recovered stopped registers on second g read");
        if(status==R::Individual)trace(L"Recovered stopped PC through individual register read");
        if(status!=R::Invalid)return S_OK;
        if(!x64){
            rsp::MonitorRegisters snapshot;
            const auto hr=withVmDebugger([&](IDispatch* debugger){
                return readX86Snapshot(debugger,snapshot);
            },true);
            uint32_t pc=0;
            if(SUCCEEDED(hr) && (rsp::parseMonitorDword(snapshot,"eip",pc) ||
                                rsp::parseMonitorDword(snapshot,"rip",pc))){
                fresh["eip"]=pc;
                for(auto key:{"eax","ebx","ecx","edx","esi","edi","esp","ebp","eflags","cs","ss","ds","es","fs","gs"}){
                    uint32_t value=0;
                    if(rsp::parseMonitorDword(snapshot,key,value))fresh[key]=value;
                }
                if(fresh.count("eflags"))fresh["rflags"]=fresh.at("eflags");
                trace(L"Recovered stopped x86 PC through VirtualBox COM");
                return S_OK;
            }
        }
        trace(L"Stopped register snapshot unavailable, Halt can retry");
        return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
    }
    // Only the run worker handles internal stops. Drop the execute breakpoint
    // before exposing any stop to WinDbg, including Ctrl+Break and failed steps.
    bool waitForDebuggerStop(std::string& stop){
        if(x64)return waitAmd64(stop);
        exdi::PrintPoller poller;
        poller.pcr=guestPcr;
        using Clock=std::chrono::steady_clock;
        Clock::duration captureTime{},registerTime{},decodeTime{},stepTime{},resumeTime{};
        bool reportedVerification=false,irqRecovered=false;
        unsigned captures=0,fast=0;
        exdi::LegacyResume resume;
        // Keep the COM reference in this worker's apartment. The temporary
        // shared session is unlocked by withVmDebugger before the first read.
        vboxapi::ComApartment cpuApartment;
        vboxapi::DispatchRef cpuDebugger;
        exdi::PrintCpu cpu;
        cpu.disabled=x64 || wire64 || env(L"EXDIVBOX_PRINT_COM")==L"0";
        rsp::PrintTiming::Phase cpuReads;
        exdi::LegacyPrint::CodeWindow code;
        const bool reuseCode=env(L"EXDIVBOX_STRICT_PRINT_CODE")!=L"1";
        rsp::PrintTiming transactions,polling;
        unsigned hits=0;
        auto expose=[&](){
            if(userPrint.site && !userPrint.set(client,0))
                trace(L"DbgPrint: failed to remove internal breakpoint at stop");
            return true;
        };
        for(;;){
            const auto priorTime=legacyTime;
            const bool received=waitWithOutput(stop,poller,polling);
            if(priorTime!=legacyTime)code={};
            awaitingStop=false;
            if(!received || !userPrint.site)return received;
            const auto started=Clock::now();
            rsp::Client::MeasurePrint measure(client,captures<64?&transactions:nullptr);
            const auto address=userPrint.site;
            const bool direct=legacy.site==address;
            // Keep the original disarm-first path until a normal verified
            // step has demonstrated the RF transition at this exact site.
            const bool candidate=!resume.disabled && resume.site==address &&
                (!direct || !legacyRing.remaining) && exdi::UserPrint::trap(stop);
            if(!candidate && !userPrint.set(client,0)){
                trace(L"User DbgPrint: Z1 removal failed, returning control to WinDbg");
                return true;
            }
            if(!client.lastStopNotification().empty() || interruptPending ||
               crash.latched || prints.pendingBugCheck() || !exdi::UserPrint::trap(stop))return expose();
            rsp::Registers snapshot;
            auto wireRead=[&](rsp::Registers& out){return SUCCEEDED(refreshStoppedRegisters(out));};
            bool sampled=false;
            if(candidate && resume.verified && !cpu.disabled && stop=="T05thread:01;"){
                const wchar_t* reason=L"DbgPrint COM: debugger connection failed, using GDB";
                if(!cpuDebugger){
                    if(FAILED(cpuApartment.initialize()) || FAILED(withVmDebugger([&](IDispatch* dbg){
                        dbg->AddRef();
                        cpuDebugger.reset(dbg);
                        return S_OK;
                    },true)))cpu.disabled=true;
                }
                if(!cpu.disabled){
                    std::string dump;
                    rsp::Registers current;
                    const auto beginRead=Clock::now();
                    const bool available=vboxapi::guestInfo(cpuDebugger.get(),dump,true);
                    using Issue=exdi::PrintCpu::Issue;
                    Issue issue=Issue::None;
                    const bool ok=available && exdi::PrintCpu::decode(dump,address,current,&issue);
                    const auto elapsed=Clock::now()-beginRead;
                    cpuReads.add(elapsed);
                    if(!available || elapsed>=std::chrono::milliseconds(16)){
                        reason=!available?L"DbgPrint COM: cpumguest unavailable, using GDB":
                                          L"DbgPrint COM: read took at least 16 ms, using GDB";
                        cpu.disabled=true;
                    }else if(!ok){
                        // Leave sampled false so this stop uses fresh GDB registers.
                        // Never carry a previous calibration across a rejected dump.
                        cpu.reject();
                        if(cpu.rejected<=3)
                            trace(issue==Issue::NoRf?L"DbgPrint COM: RF absent, checking GDB":
                                  issue==Issue::Flags?L"DbgPrint COM: invalid flags or TF set, checking GDB":
                                  issue==Issue::Site?L"DbgPrint COM: EIP or CS mismatch, checking GDB":
                                                     L"DbgPrint COM: malformed CPU 0 dump, checking GDB");
                        reason=L"DbgPrint COM: three consecutive rejections, using GDB for this run";
                    }else {
                        reason=L"DbgPrint COM: register mismatch, using GDB";
                        const auto checks=cpu.checks;
                        if(!cpu.selectSnapshot(current,resume.previous,wireRead,snapshot))return expose();
                        sampled=true;
                        if(checks==1 && cpu.checks==2 && cpu.rejected<=3)
                            trace(L"DbgPrint: verified COM CPU 0 snapshots against GDB");
                    }
                }
                if(cpu.disabled){
                    cpuDebugger.reset();
                    trace(reason);
                }
            }
            if((!sampled && !wireRead(snapshot)) || !snapshot.count("eip") ||
               snapshot.at("eip")!=address)return expose();
            const auto registeredAt=Clock::now();
            bool armed=candidate && resume.keep(address,snapshot);
            if(candidate && !armed && !userPrint.set(client,0))return true;
            if(interruptPending || !client.lastStopNotification().empty())return expose();
            blockedSite=address;
            std::string line;
            auto read=[this](uint32_t a,uint32_t n,std::vector<uint8_t>& bytes){
                return !interruptPending && client.readPrint(a,n,bytes);
            };
            std::string raw;
            const bool eligible=reuseCode && direct && armed && resume.verified && !legacyRing.remaining;
            if(!eligible)code={};
            const auto before=code.remaining;
            const bool verified=direct?legacy.decode(snapshot,read,line,legacyRing.remaining?&raw:nullptr,
                                                     client.maxPacket()/2,eligible?&code:nullptr):
                                        exdi::UserPrint{address}.decode(snapshot,read,line,client.maxPacket()/2);
            if(!verified || !client.lastStopNotification().empty()){
                trace(L"User DbgPrint: unverified stop, leaving target stopped");
                return expose();
            }
            if(before && code.entry && code.remaining+1==before)++hits;
            if(direct && !raw.empty() && prints.ready()){
                auto copy=[&](uint32_t a,void* dest,uint32_t n){
                    std::vector<uint8_t> bytes;
                    if(!client.lastStopNotification().empty() || !read(a,n,bytes) || bytes.size()!=n)return false;
                    std::memcpy(dest,bytes.data(),n);
                    return true;
                };
                const bool matched=legacyRing.observe(copy,raw);
                if(interruptPending || !client.lastStopNotification().empty())return true;
                if(matched){
                    // Z1 has already been removed and this print has not run
                    // yet. Commit the preceding cursor and let polling deliver
                    // this message once the guest appends it.
                    std::lock_guard<std::mutex> guard(liveRead);
                    if(interruptPending || closingPrint)return true;
                    prints.send(legacyRing.before,{},false);
                    prints.directPrint(false);
                    poller={};
                    poller.pcr=guestPcr;
                    poller.fields=legacyRing.fields;
                    legacyRing.proven=true;
                    legacyRing.remaining=0;
                    legacy={};
                    blockedSite=0;
                    userCapture=false;
                    trace(L"Legacy DbgPrint: verified ring output, continuing without print stops");
                    if(!client.resume("c"))return false;
                    awaitingStop=true;
                    continue;
                }
            }
            const auto decodedAt=Clock::now();
            if(!line.empty() && !prints.sendUser(line)){
                if(!lostUser)trace(L"User DbgPrint: proxy busy, dropped message");
                lostUser=true;
            }else lostUser=false;
            if(interruptPending)return expose();
            if(armed && resume.verified){
                resume.previous=std::move(snapshot);
                ++fast;
            }else{
                rsp::Registers after;
                for(;;){
                    const bool cpuZero=stop=="T05thread:01;";
                    if(!client.request("s",stop))return false;
                    if(!exdi::UserPrint::trap(stop) || FAILED(refreshStoppedRegisters(after)) ||
                       !client.lastStopNotification().empty() || interruptPending)return expose();
                    if(armed && snapshot==after){
                        // Trial hit the same Z1 before executing anything.
                        // Disarm and step once without forwarding twice.
                        resume.disabled=true;
                        armed=false;
                        if(!userPrint.set(client,0) || interruptPending ||
                           !client.lastStopNotification().empty())return true;
                        trace(L"DbgPrint: armed step retrapped, using disarmed steps");
                        continue;
                    }
                    if(!(direct?legacy.stepped(snapshot.at("esp"),after):
                                exdi::UserPrint::stepped(address,snapshot.at("esp"),stop,after))){
                        auto idtr=[&](uint32_t& base,uint32_t& limit){
                            rsp::MonitorRegisters current;
                            if(interruptPending || !client.lastStopNotification().empty())return false;
                            const auto hr=withVmDebugger([&](IDispatch* dbg){
                                return readX86Snapshot(dbg,current);
                            },true);
                            return SUCCEEDED(hr) && rsp::parseMonitorDword(current,"idtr_base",base) &&
                                   rsp::parseMonitorDword(current,"idtr_lim",limit);
                        };
                        // Only one recovery until a push actually completes.
                        // Resume at the IRQ entry through the usual guarded
                        // rearm path. Windows owns the interrupt and IRET.
                        if(!direct && cpuZero && !irqRecovered &&
                           exdi::UserPrint::interruptedStep(address,snapshot,stop,after,read,idtr) &&
                           !interruptPending && client.lastStopNotification().empty() &&
                           !crash.latched && !prints.pendingBugCheck()){
                            irqRecovered=true;
                            resume.verified=false;
                            resume.site=0;
                            trace(L"User DbgPrint: verified interrupt entry during push, resuming guest handler");
                            break;
                        }
                        trace(L"User DbgPrint: unexpected step, returning control to WinDbg");
                        return expose();
                    }
                    // Each decoder above validates its own instruction and
                    // stack transition before sharing the RF state machine.
                    irqRecovered=false;
                    resume.observe(address,snapshot,after,armed);
                    if(resume.verified && !reportedVerification){
                        reportedVerification=true;
                        trace(direct?L"Legacy DbgPrint: verified RF resume with Z1 armed":
                                                        L"User DbgPrint: verified RF resume with Z1 armed");
                    }
                    break;
                }
            }
            const auto steppedAt=Clock::now();
            blockedSite=0;
            std::lock_guard<std::mutex> guard(liveRead);
            if(interruptPending || closingPrint)return expose();
            if(!userPrint.set(client,address)){
                trace(L"User DbgPrint: rearm failed, leaving target stopped");
                return true;
            }
            if(interruptPending || !client.lastStopNotification().empty()){
                disarmUserPrint();
                return true;
            }
            if(!client.resume("c"))return false;
            awaitingStop=true;
            if(!line.empty() && captures<64){
                const auto finished=Clock::now();
                captureTime+=finished-started;
                registerTime+=registeredAt-started;
                decodeTime+=decodedAt-registeredAt;
                stepTime+=steppedAt-decodedAt;
                resumeTime+=finished-steppedAt;
                if(++captures==1 || captures==64){
                    auto mean=[captures](Clock::duration d){
                        return std::to_string(std::chrono::duration_cast<std::chrono::microseconds>(d).count()/captures);
                    };
                    const auto us=std::chrono::duration_cast<std::chrono::microseconds>(captureTime).count();
                    traceAscii("DbgPrint direct: first "+std::to_string(captures)+" prints, mean stop-to-resume us="+std::to_string(us/captures)+
                               " RF continues="+std::to_string(fast)+" repeats="+std::to_string(resume.repeats)+
                               " mean us: disarm+regs="+mean(registerTime)+" decode+probe="+mean(decodeTime)+
                               " publish+step="+mean(stepTime)+" rearm+resume="+mean(resumeTime));
                    traceAscii("RSP direct count/mean-us g-ack="+transactions.regsAck.summary()+
                               " g-reply="+transactions.regsReply.summary()+" m-ack="+transactions.memAck.summary()+
                               " m-reply="+transactions.memReply.summary()+" c-ack="+transactions.continueAck.summary()+
                               " code-reuses="+std::to_string(hits)+" com-read="+cpuReads.summary()+
                               " g-skipped="+std::to_string(cpu.used)+" com-rejected="+std::to_string(cpu.rejected));
                }
            }
        }
    }
    HRESULT run(){
        {
            std::lock_guard<std::mutex> stateLock(stateMutex);
            if(running)return S_FALSE;
        }
        HRESULT hr=ensure();if(FAILED(hr))return hr;
        std::unique_lock<std::mutex> lock(stateMutex);
        if(running)return S_FALSE;
        lock.unlock();
        if(runThread.joinable())runThread.join();
        lock.lock();
        if(running)return S_FALSE;
        cache.clear();
        userStopRequested=false;
        if(prints.attachStop()==exdi::AttachStop::Initial) {
            switch(prints.takePath()) {
            case exdi::ResumePath::Image: trace(L"Attach resume request: kernel image event"); break;
            case exdi::ResumePath::CompletedWait: trace(L"Attach resume request: completed wait"); break;
            case exdi::ResumePath::Poll: trace(L"Attach resume request: polling fallback"); break;
            default: trace(L"Attach Run without a recorded proxy request"); break;
            }
        }
        watchStop=false;
        pendingRegisters=false;
        prints.signalWatch(false);
        interruptPending=false;
        if(!disarmUserPrint() || !clearKernelStops())return E_FAIL;
        legacy={};
        legacyRejected=false;
        try {
            armKernelStops(x64?kernel64:prints.kernelBase(),false);
            armUserPrint([this](uint32_t a,void* dest,uint32_t n){
                std::vector<uint8_t> bytes;
                if(!client.read(a,n,bytes) || bytes.size()!=n)return false;
                std::memcpy(dest,bytes.data(),n);
                return true;
            },false);
        }
        catch(...) { return E_FAIL; }
        prints.retireAttach();
        prints.signalBugCheck(0);
        crash.address=0;
        nextCheck=nextDescriptor=std::chrono::steady_clock::now();
        if(!client.resume("c")){
            traceAscii(client.lastError());traceRspLog();
            runError=true;
            runResult=HRESULT_FROM_WIN32(ERROR_WRITE_FAULT);
            return runResult;
        }
        assertionPc=0;
        kernelBreak=false;
        prints.signalKernelStop({});
        crashStop={};
        prints.requestSymbols(false);
        prints.publishContext(0);
        regs.clear();
        cachedMonitorRegisters.clear();
        monitorRegistersAttempted=false;
        runError=false;
        runResult=S_OK;
        traceRspLog();
        running=true;
        awaitingStop=true;
        try {
            runThread=std::thread([this]{
                std::string stop;
                bool stopped=false;
                try { stopped=waitForDebuggerStop(stop); }
                catch(...) { trace(L"Run worker failed during stop processing"); }
                awaitingStop=false;
                if(!userPrint.site)userCapture=false;
                prints.signalBugCheck(0);
                if(stopped)traceAscii("Run worker received stop: "+stop);
                else traceAscii("Run worker failed: "+client.lastError());
                exdi::BugCheckRecord record;
                HRESULT result=S_OK;
                rsp::Registers freshRegisters;
                // Start a separate trace before g. Running memory polls can
                // fill the 512-event trace long before the watchpoint hits.
                const auto liveEvents=client.takeTraceLog();
                if(stopped){
                    result=refreshStoppedRegisters(freshRegisters);
                    stopped=SUCCEEDED(result);
                }else{
                    result=HRESULT_FROM_WIN32(ERROR_CONNECTION_ABORTED);
                }
                std::string kernelMessage;
                auto notice=exdi::StopNotice::Kernel;
                exdi::AssertionFrame assertion;
                uint64_t handlerPc=0;
                if(stopped && kernelStops.active()){
                    const auto ip=freshRegisters.find(x64?"rip":"eip");
                    const int which=ip==freshRegisters.end()?-1:kernelStops.hit(ip->second);
                    if(which>=0 && (stop=="S05" || stop.compare(0,3,"T05")==0)){
                        try {
                            auto read=[this](uint64_t a,uint32_t n,std::vector<uint8_t>& bytes){
                                return client.readPrint(a,n,bytes);
                            };
                            if(which==exdi::KernelStops::assertion){
                                assertion=exdi::AssertionFrame::recover(x64,freshRegisters,read);
                                if(assertion.pc){
                                    kernelMessage="*** Assertion failed (INT 2C) at 0x"+
                                        rsp::hex(assertion.pc)+" saved SP=0x"+rsp::hex(assertion.sp)+
                                        " handler=0x"+rsp::hex(ip->second);
                                    auto view=freshRegisters;
                                    assertion.apply(x64,view);
                                    handlerPc=ip->second;
                                    freshRegisters.swap(view);
                                    notice=exdi::StopNotice::InlineAssert;
                                }else{
                                    kernelMessage="[ExdiVBox] INT 2C entry, unverified kernel frame. Showing live handler.";
                                }
                            }else{
                                kernelMessage=exdi::KernelStops::describe(which,x64,freshRegisters,read);
                                if(which==0)notice=exdi::StopNotice::Assert;
                            }
                            traceAscii(kernelMessage);
                        }catch(...){kernelMessage="[ExdiVBox] Kernel breakpoint (details unavailable)";}
                    }
                }
                if(stopped && kernelArmed){
                    try {clearKernelStops();}
                    catch(...){trace(L"Kernel stop cleanup deferred until next Run");}
                }
                bool reloadReady=false;
                if(stopped && prints.kernelBase()){
                    try { if(kernelMessage.empty())record=captureCrash(freshRegisters); }
                    catch(...) { trace(L"Could not sample halted KiBugCheckData"); }
                    try {
                        reloadReady=kd::canReloadX86([this](uint64_t addr,size_t n,std::vector<uint8_t>& out){
                            return client.read(addr,n,out);
                        },guestPcr,prints.kernelBase());
                    } catch(...) { reloadReady=false; }
                    if(!reloadReady)
                        trace(L"Automatic .reload deferred: kernel or list heads unavailable at this stop");
                }
                // Do not hold up Halt while flushing hundreds of live-read log entries.
                const auto events=client.takeTraceLog();
                {
                    std::lock_guard<std::mutex> stateLock(stateMutex);
                    crashStop=record;
                    kernelBreak=!kernelMessage.empty();
                    pendingRegisters=result==HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
                    watchStop=(stopped || pendingRegisters) && !record.valid() && watches.hit(stop,userStopRequested);
                    if(watchStop){
                        userStopRequested=false;
                        const bool inferred=stop.find("watch:")==std::string::npos;
                        const auto& dr=watches.get();
                        std::string details=inferred?"Possible data breakpoint (generic trap)":"Data breakpoint";
                        for(auto key:{"eip","eax"}){
                            const auto it=freshRegisters.find(key);
                            if(it!=freshRegisters.end())details+=" "+std::string(key)+"=0x"+rsp::hex(it->second);
                        }
                        details+=" DR6=0x"+rsp::hex(dr.dr6);
                        for(unsigned i=0;i<4;++i)if(dr.dr6&(1u<<i))
                            details+=" DR"+std::to_string(i)+"=0x"+rsp::hex(dr.address[i]);
                        traceAscii(details);
                        prints.signalWatch(true,inferred);
                    }
                    if(stopped){
                        regs.swap(freshRegisters);
                        auto ip=regs.find(x64?"rip":"eip");
                        if(ip!=regs.end())lastPc=ip->second;
                        // Keep lastPc at the real gate for COM snapshots and
                        // resume. Only the EXDI-visible core registers change.
                        if(handlerPc)lastPc=handlerPc;
                        assertionPc=handlerPc?assertion.pc:0;
                        cache.clear();
                        runError=false;
                    }else{
                        runError=true;
                    }
                    runResult=result;
                    running=false;
                    if(stopped){
                        prints.publishContext(record.context,record.contextIp);
                        prints.requestSymbols(reloadReady);
                        if(record.valid())
                            prints.signalKernelStop(exdi::bugCheckBanner(record.words),exdi::StopNotice::BugCheck);
                        else if(kernelBreak)
                            prints.signalKernelStop(kernelMessage,notice);
                        else if(userStopRequested && !watchStop && !closingPrint && !crash.latched)
                            prints.signalKernelStop(exdi::manualBreakBanner,exdi::StopNotice::Manual);
                    }
                }
                stateChanged.notify_all();
                if(!stopped)trace(L"GDB run-control stop processing failed",result);
                for(const auto& event:liveEvents)traceAscii("RSP: "+event);
                for(const auto& event:events)traceAscii("RSP: "+event);
            });
        }catch(...){
            client.interrupt();
            client.cancel();
            running=false;
            runError=true;
            runResult=E_OUTOFMEMORY;
            stateChanged.notify_all();
            return E_OUTOFMEMORY;
        }
        return S_OK;
    }
    HRESULT halt(){
        std::unique_lock<std::mutex> lock(stateMutex);
        if(!running && pendingRegisters){
            // The stub already reported a stop. A manual break must not
            // re-send Ctrl+C or permanently return the first decode error.
            rsp::Registers fresh;
            runResult=refreshStoppedRegisters(fresh);
            traceRspLog();
            pendingRegisters=runResult==HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            if(FAILED(runResult))return runResult;
            regs.swap(fresh);
            lastPc=regs.at(x64?"rip":"eip");
            cache.clear();
            runError=false;
        }
        if(!running)return runError?runResult:S_OK;
        userStopRequested=true;
        interruptPending=true;
        // Finish any in-flight RSP memory transaction before Ctrl+C.
        // Never wait for a mailbox acknowledgement to stop polling.
        {
            std::lock_guard<std::mutex> guard(liveRead);
            if(awaitingStop){
                if(!client.interrupt())return HRESULT_FROM_WIN32(ERROR_WRITE_FAULT);
                trace(L"Halt sent RSP interrupt after draining live reads");
            }
        }
        const auto start=std::chrono::steady_clock::now();
        if(!stateChanged.wait_until(lock,start+std::chrono::seconds(1),[this]{return !running;})
           && awaitingStop){
            trace(L"Halt received no stop packet, retrying RSP interrupt once");
            if(!client.interrupt())return HRESULT_FROM_WIN32(ERROR_WRITE_FAULT);
        }
        if(!stateChanged.wait_until(lock,start+std::chrono::seconds(10),[this]{return !running;})){
            trace(awaitingStop?L"Halt timed out waiting for stop packet":
                               L"Halt timed out refreshing registers after stop");
            return HRESULT_FROM_WIN32(ERROR_TIMEOUT);
        }
        return runError?runResult:S_OK;
    }
    DWORD exceptionLocked() const {
        if(running || runError)return 0;
        if(assertionPc)return 0xc0000420u; // STATUS_ASSERTION_FAILURE
        if(kernelBreak || crashStop.valid())return EXCEPTION_BREAKPOINT;
        return watchStop?EXCEPTION_SINGLE_STEP:0;
    }
    DWORD lastException(uint64_t& pc) {
        std::lock_guard<std::mutex> lock(stateMutex);
        pc=assertionPc?assertionPc:crashStop.eventPc(lastPc);
        return exceptionLocked();
    }
    HRESULT runStatus(bool& isRunning,bool& failed,bool& userStop,uint64_t& pc,DWORD& exception){
        HRESULT hr=ensure();if(FAILED(hr))return hr;
        std::lock_guard<std::mutex> lock(stateMutex);
        isRunning=running;
        failed=runError;
        // EXDI carries a breakpoint exception, not the STOP number.
        // DbgEng reads the actual five bug-check words from guest memory.
        exception=exceptionLocked();
        userStop=userStopRequested && !exception;
        pc=assertionPc?assertionPc:crashStop.eventPc(lastPc);
        return S_OK;
    }
};
