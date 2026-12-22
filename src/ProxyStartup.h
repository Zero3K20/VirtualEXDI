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

// Only the first completed wait is eligible. A missed startup callback
// must never turn a subsequent manual break into a continue.
class ProxyStartup {
    enum class Phase { Waiting, Ready, Done };
    Phase phase = Phase::Waiting;
public:
    static constexpr unsigned timeoutMs = 60000;
    void cancel() { phase = Phase::Done; }
    bool ready() const { return phase == Phase::Ready; }
    bool waiting() const { return phase == Phase::Waiting; }
    void execution(bool insideWait, bool timedOut, bool stopped) {
        if (phase == Phase::Done || insideWait || timedOut) return;
        phase = (waiting() && stopped) ? Phase::Ready : Phase::Done;
    }
    bool consume(uint64_t elapsed, bool matchingTarget, bool stillStopped) {
        const bool resume = phase == Phase::Ready && elapsed < timeoutMs &&
                            matchingTarget && stillStopped;
        cancel();
        return resume;
    }
};
} // namespace exdi
