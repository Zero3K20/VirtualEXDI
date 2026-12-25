#pragma once
#include <cstdint>
#include <string>
#include "SessionRoute.h"

namespace autolaunch {
inline constexpr wchar_t options[] =
    L"-kx \"exdi:clsid={A8DBEF92-8F0A-4A29-87F6-FFAA88A8C821},Kd=Ioctl\"";

inline std::wstring sessionOptions(unsigned slot){
    return L"-kx \"exdi:clsid="+exdi::sessionClass(slot)+L",Kd=Ioctl\"";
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

// A paused VM, a replaced listener and a closing debugger all keep the
// same VM process. Only a new process is a new opportunity to launch.
struct Boot {
    uint32_t pid=0;
    uint64_t created=0;
    bool handled=false;
    bool observe(const Listener& endpoint,uint64_t birth) {
        if(!endpoint.owner || endpoint.ambiguous || !birth)return false;
        if(pid!=endpoint.owner || birth!=created){
            pid=endpoint.owner; created=birth; handled=false;
        }
        if(endpoint.busy)handled=true;
        return !handled;
    }
};
}
