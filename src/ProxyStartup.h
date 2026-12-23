#pragma once
#include <cstdint>
#include <cwchar>

namespace exdi {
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
inline bool isExdiLaunch(int count, const wchar_t* const* args, bool allowCommands=false) {
    bool match=false;
    for(int i=1;i<count;++i) {
        if (!allowCommands && (sameOption(args[i],L"-c") || sameOption(args[i],L"-cf") ||
            sameOption(args[i],L"-cfr"))) return false;
        if (sameOption(args[i],L"-kx") && i+1<count) {
            match=sameOption(args[++i],
                L"exdi:clsid={a8dbef92-8f0a-4a29-87f6-ffaa88a8c821}",true);
        }
    }
    return match;
}

// The server permanently retires the attach stop on Run or DoSingleStep.
// Without that evidence require a completed BREAK callback.
enum class AttachStop { Unknown, Initial, Retired };
class ProxyStartup {
    bool notified=false, done=false, settling=false, sawRunning=false;
    uint64_t since=0;
public:
    static constexpr unsigned timeoutMs=60000;
    void cancel() { done=true; }
    bool finished() const { return done; }
    void execution(bool insideWait, bool timedOut, bool stopped) {
        if (done || insideWait || timedOut) return;
        if (stopped) notified=true; // duplicate BREAK describes the same stop
        else {
            sawRunning=true;
            if (notified || settling) cancel();
            settling=false;
        }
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
