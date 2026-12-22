#pragma once
#include <string>

namespace exdi {

// VirtualBox reports a plain trap at attach. Do not continue a fault or a
// stop with extra reasons (for example a watchpoint or software breakpoint).
inline bool isAttachTrap(const std::string& stop) {
    if (stop == "S05" || stop == "T05") return true;
    const std::string prefix = "T05thread:";
    if (stop.compare(0, prefix.size(), prefix) != 0) return false;
    const auto end = stop.find_first_not_of("0123456789abcdefABCDEF", prefix.size());
    return end != std::string::npos && end > prefix.size() &&
           end + 1 == stop.size() && stop[end] == ';';
}

// Per EXDI server instance. Only WinDbg's startup handshake arms this.
// ComProbe also subscribes and polls status, but does not issue 0x8665.
class AttachResume {
    enum class State { Initial, Armed, Finished };
    State state = State::Initial;
public:
    void onDebuggerSetup() noexcept {
        if (state == State::Initial) state = State::Armed;
    }
    void cancel() noexcept { state = State::Finished; }
    bool take(bool subscribed, bool attachTrap) noexcept {
        if (!subscribed) return false;
        const bool resume = state == State::Armed && attachTrap;
        cancel(); // Consume before sending any packet, even if the ACK fails.
        return resume;
    }
};

} // namespace exdi
