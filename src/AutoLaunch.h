#pragma once
#include <cstdint>
#include <string>
#include "SessionRoute.h"
#include "Rsp.h"

namespace autolaunch {
inline constexpr wchar_t options[] =
    L"-kx \"exdi:clsid={A8DBEF92-8F0A-4A29-87F6-FFAA88A8C821},Kd=Ioctl\"";

inline std::wstring sessionOptions(unsigned slot){
    return L"-kx \"exdi:clsid="+exdi::sessionClass(slot)+L",Kd=Ioctl\"";
}

inline std::wstring debuggerOptions(unsigned slot,const exdi::LaunchInfo& target){
    auto name=target.name();
    for(auto& ch:name){
        if(ch==L'"')ch=L'\'';
        else if(ch<32)ch=L' ';
    }
    // Double trailing backslashes so they cannot escape the closing quote.
    size_t trailing=0;
    for(auto it=name.rbegin();it!=name.rend() && *it==L'\\';++it)++trailing;
    name.append(trailing,L'\\');
    return L"-Q -T \"WinDbg - "+name+L"\" "+sessionOptions(slot);
}

inline unsigned portNumber(const std::wstring& text) {
    unsigned value=0;
    for(wchar_t ch:text) {
        if(ch<L'0' || ch>L'9')return 0;
        value=value*10+static_cast<unsigned>(ch-L'0');
        if(value>65535)return 0;
    }
    return value;
}

// Only a confirmed VM process exit starts the grace period. Listener
// changes, failed process queries and resets are not shutdown signals.
enum class ExitAction { Watch, RequestClose, EndChild, Release };
struct Shutdown {
    bool closing=false;
    uint64_t since=0;
    ExitAction poll(bool vmExited,bool debuggerExited,uint64_t now){
        if(debuggerExited)return ExitAction::Release;
        if(!vmExited)return ExitAction::Watch;
        if(!closing){
            since=now;
            closing=true;
        }
        return now-since>=10000 ? ExitAction::EndChild : ExitAction::RequestClose;
    }
};

// Classify the server end only. Never connect to test readiness.
struct Listener {
    uint32_t owner=0;
    bool ambiguous=false,busy=false;
    void add(uint32_t pid,bool listening,bool connected,bool loopback) {
        if(connected)busy=true;
        if((!listening && !connected) || !loopback || !pid)return;
        if(owner && owner!=pid)ambiguous=true;
        owner=pid;
    }
    bool ready() const {return owner && !ambiguous && !busy;}
};

inline bool matches(const std::wstring& provider,const std::wstring& type,
                    const std::wstring& port,unsigned expected) {
    auto equal=[](std::wstring a,const wchar_t* b){
        for(auto& c:a)if(c>=L'A' && c<=L'Z')c=static_cast<wchar_t>(c+32);
        return a==b;
    };
    return expected && equal(provider,L"tcp") && equal(type,L"gdb") &&
           portNumber(port)==expected;
}

// Paging alone can be temporary in the Windows boot manager. Look for
// NT's kernel FS or its user-mode selectors with a kernel GDT.
enum class CpuState { Unknown, Booting, Ready, Ready64 };
inline CpuState inspectCpu(const rsp::MonitorRegisters& regs){
    uint32_t cr0=0,cs=0,fs=0,gdt=0,base=0,ip=0,flags=0;
    const bool paged=rsp::parseMonitorDword(regs,"cr0",cr0);
    if(paged && (cr0&0x80000001u)!=0x80000001u)return CpuState::Booting;
    if(!rsp::parseMonitorDword(regs,"cs",cs))return CpuState::Unknown;
    // NT AMD64 kernel, native user mode and WOW64. Require a canonical
    // kernel table or GS base so loader selectors alone cannot trigger us.
    if(cs==0x10 || cs==0x33 || cs==0x23){
        uint64_t address=0,efer=0;
        if(rsp::parseMonitorQword(regs,"efer",efer) && !(efer&0x400))return CpuState::Booting;
        if(cs!=0x23 && rsp::parseMonitorDword(regs,"cs_attr",flags) && !(flags&0x2000))
            return CpuState::Booting;
        for(auto key:{"gdtr_base","idtr_base","kernel_gs_base","kernelgsbase","gs_base"})
            if(rsp::parseMonitorQword(regs,key,address) &&
               address>=0xffff800000000000ULL && address!=UINT64_MAX)return CpuState::Ready64;
        return regs.count("gdtr_base")?CpuState::Booting:CpuState::Unknown;
    }
    if(cs!=8 && cs!=0x1b)return CpuState::Booting;
    if(rsp::parseMonitorDword(regs,"cs_attr",flags) && !(flags&0x4000u))
        return CpuState::Booting;
    if(!rsp::parseMonitorDword(regs,"fs",fs))return CpuState::Unknown;
    if(fs!=(cs==8?0x30u:0x3bu))return CpuState::Booting;
    if(rsp::parseMonitorDword(regs,"gdtr_base",gdt))
        return gdt>=0x80000000u ? CpuState::Ready : CpuState::Booting;
    if(cs==8 && rsp::parseMonitorDword(regs,"fs_base",base))
        return base>=0x80000000u ? CpuState::Ready : CpuState::Booting;
    if(paged && cs==8 && (rsp::parseMonitorDword(regs,"eip",ip) ||
                          rsp::parseMonitorDword(regs,"rip",ip)))
        return ip>=0x80000000u ? CpuState::Ready : CpuState::Booting;
    return CpuState::Unknown;
}

struct Readiness {
    unsigned port=0;
    CpuState previous=CpuState::Unknown;
    bool sample(unsigned current,CpuState state){
        const bool consecutive=current && current==port && state==previous;
        previous=state;
        port=(state==CpuState::Ready || state==CpuState::Ready64) ? current : 0;
        return consecutive && port;
    }
};

// A paused VM, a replaced listener and a closing debugger all keep the
// same VM process. Only a new process is a new opportunity to launch.
struct Boot {
    uint32_t pid=0;
    uint64_t created=0;
    bool handled=false;
    Readiness readiness;
    bool observe(const Listener& endpoint,uint64_t birth) {
        if(!endpoint.owner || endpoint.ambiguous || !birth)return false;
        if(pid!=endpoint.owner || birth!=created){
            pid=endpoint.owner; created=birth; handled=false; readiness={};
        }
        if(endpoint.busy)handled=true;
        return !handled;
    }
};
}
