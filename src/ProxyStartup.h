#pragma once
#include <cstdint>
#include "SessionRoute.h"
#include <cwchar>
#include <string>

namespace exdi {
// Only applied to complete lines from our private .reload command.
inline bool reloadProgress(const std::string& line) {
    const auto start=line.find_first_not_of(". \t\r\n");
    if(start==std::string::npos)return true;
    if(line.find("ERROR")!=std::string::npos || line.find("WARNING")!=std::string::npos ||
       line.find("failed")!=std::string::npos)return false;
    for(const char* prefix:{"ModLoad:", "ModUnload:", "Loading symbols for ",
                            "Loading Kernel Symbols", "Loading User Symbols",
                            "Loading unloaded module list", "Connected to "})
        if(line.compare(start,std::char_traits<char>::length(prefix),prefix)==0)return true;
    return false;
}

inline bool autoResumeEnabled(bool missing, bool readable, const wchar_t* value) {
    return missing || (readable && value && !std::wcscmp(value,L"1"));
}

// Match the explicit classic WinDbg invocation. Respect existing startup
// commands, which may already continue the target or request inspection.
inline bool sameOption(const wchar_t* text, const wchar_t* option, bool prefix=false) {
    while (*option) {
        wchar_t c=*text++;
        if (c>=L'A' && c<=L'Z') c=static_cast<wchar_t>(c-L'A'+L'a');
        if (c!=*option++) return false;
    }
    return !*text || (prefix && *text==L',');
}
inline bool isExdiLaunch(int count, const wchar_t* const* args, bool allowCommands=false,unsigned* selected=nullptr) {
    bool match=false;
    for(int i=1;i<count;++i) {
        if (!allowCommands && (sameOption(args[i],L"-b") || sameOption(args[i],L"-d") ||
            sameOption(args[i],L"-c") || sameOption(args[i],L"-cf") ||
            sameOption(args[i],L"-cfr"))) return false;
        if (sameOption(args[i],L"-kx") && i+1<count) {
            const wchar_t* target=args[++i];
            match=false;
            if(!classText(target,L"EXDI:CLSID=",11))continue;
            target+=11;
            if(std::wcscspn(target,L",")!=38)continue;
            wchar_t id[39]{};
            std::wmemcpy(id,target,38);
            const int slot=sessionSlot(id);
            match=slot>=0;
            if(match && selected)*selected=static_cast<unsigned>(slot);
        }
    }
    return match;
}

// Only plain VirtualBox attach traps are candidates. Preserve extended
// stop reasons such as watchpoints, swbreak and hwbreak.
inline bool plainAttachTrap(const std::string& stop) {
    if (stop=="S05" || stop=="T05") return true;
    constexpr char prefix[]="T05thread:";
    constexpr size_t first=sizeof(prefix)-1;
    if (stop.compare(0,first,prefix)!=0) return false;
    const auto end=stop.find_first_not_of("0123456789abcdefABCDEF",first);
    return end!=std::string::npos && end>first && end+1==stop.size() && stop[end]==';';
}

// The server permanently retires the attach stop on Run or DoSingleStep.
// Without that evidence require a completed BREAK callback.
enum class ResumePath { None, Image, CompletedWait, Poll };
enum class AttachStop { Unknown, Initial, Retired };
class ProxyStartup {
    bool notified=false, done=false, settling=false, sawRunning=false;
    uint64_t since=0;
public:
    static constexpr unsigned timeoutMs=60000;
    void cancel() { done=true; }
    bool finished() const { return done; }
    // Only decide during the original image event. Never let a later
    // .reload or a higher-priority stop trigger a second continue.
    bool kernelEvent(uint64_t elapsed,AttachStop server,uint32_t kernel,uint64_t image) {
        if (done || notified || settling || elapsed>=timeoutMs ||
            server!=AttachStop::Initial || kernel<0x80000000u) return false;
        if (image!=kernel && image!=(0xffffffff00000000ULL|kernel)) return false;
        done=true;
        return true;
    }
    void execution(bool insideWait, bool timedOut, bool stopped) {
        if (done || insideWait || timedOut) return;
        if (stopped) notified=true; // duplicate BREAK describes the same stop
        else {
            sawRunning=true;
            if (notified || settling) cancel();
            settling=false;
        }
    }
    // VDKG has completed or explicitly deferred kernel discovery. Only a completed
    // wait can skip the polling probes, never a transitional BREAK status.
    bool completedWait(uint64_t elapsed,AttachStop server,uint32_t kernel,bool stopped,bool deferred=false) const {
        return !done && notified && stopped && elapsed<timeoutMs &&
               server==AttachStop::Initial && (kernel>=0x80000000u || (deferred && !kernel));
    }
    bool poll(uint64_t elapsed,AttachStop server,bool stopped,bool accessible) {
        if (elapsed>=timeoutMs || server==AttachStop::Retired) cancel();
        if (!stopped) sawRunning=true;
        if (sawRunning && server==AttachStop::Unknown) cancel();
        if (done) return false;
        if (!stopped || !accessible || (!notified && server!=AttachStop::Initial)) {
            settling=false;
            return false;
        }
        // Dispatch pending callbacks before acting on the first usable stop.
        if (!settling) { settling=true; since=elapsed; return false; }
        return elapsed-since>=100;
    }
};
} // namespace exdi
