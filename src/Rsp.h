#pragma once
#include <cstdint>
#include <chrono>
#include <cstdlib>
#include <string>
#include <vector>
#include <map>
#include <algorithm>
#include <array>
#include <cctype>
#include <limits>
#include <sstream>
#include <stdexcept>
#include <utility>

namespace rsp {
inline int nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
inline std::string hex(uint64_t n) {
    char digits[16];
    auto end=digits+sizeof(digits), first=end;
    do {
        *--first="0123456789abcdef"[n&15];
        n>>=4;
    } while(n);
    return std::string(first,end);
}
inline std::string frame(const std::string& s) {
    unsigned char sum = 0;
    for (unsigned char c : s) sum += c;
    static const char digits[] = "0123456789abcdef";
    return "$" + s + "#" + digits[sum >> 4] + digits[sum & 15];
}
inline bool decodeHex(const std::string& s, std::vector<uint8_t>& out) {
    out.clear();
    if (s.size() % 2) return false;
    out.reserve(s.size() / 2);
    for (size_t i = 0; i < s.size(); i += 2) {
        int a = nibble(s[i]), b = nibble(s[i + 1]);
        if (a < 0 || b < 0) { out.clear(); return false; }
        out.push_back(uint8_t(a * 16 + b));
    }
    return true;
}
inline bool decodePayload(const std::string& wire, std::string& out) {
    out.clear();
    for (size_t i = 0; i < wire.size(); ++i) {
        unsigned char c = wire[i];
        if (c == '}') {
            if (++i >= wire.size()) return false;
            out.push_back(char(wire[i] ^ 0x20));
        } else if (c == '*') {
            if (out.empty() || ++i >= wire.size()) return false;
            int n = static_cast<unsigned char>(wire[i]) - 29;
            if (n < 3 || n > 97) return false;
            out.append(size_t(n), out.back());
        } else {
            out.push_back(char(c));
        }
        if (out.size() > 1024 * 1024) return false;
    }
    return true;
}
inline bool stopReply(const std::string& s) {
    return s.size() >= 3 && (s[0] == 'S' || s[0] == 'T') &&
        nibble(s[1]) >= 0 && nibble(s[2]) >= 0;
}
inline bool little(const std::string& s, size_t pos, size_t bytes, uint64_t& value) {
    if (bytes > 8 || pos > s.size() || bytes * 2 > s.size() - pos) return false;
    uint64_t v = 0;
    for (size_t i = 0; i < bytes; ++i) {
        int a = nibble(s[pos + i * 2]), b = nibble(s[pos + i * 2 + 1]);
        if (a < 0 || b < 0) return false;
        v |= ((static_cast<uint64_t>(a) << 4) | static_cast<uint64_t>(b)) << (8 * i);
    }
    value = v;
    return true;
}
using Registers = std::map<std::string, uint64_t>;
using MonitorRegisters = std::map<std::string, std::string>;

inline bool parseMonitorRegisters(const std::string& text, MonitorRegisters& out) {
    out.clear();
    size_t lineStart = 0;
    while (lineStart < text.size()) {
        size_t lineEnd = text.find_first_of("\r\n", lineStart);
        if (lineEnd == std::string::npos) lineEnd = text.size();
        const std::string line = text.substr(lineStart, lineEnd - lineStart);
        lineStart = lineEnd + 1;
        if (lineStart < text.size() && text[lineEnd] == '\r' && text[lineStart] == '\n')
            ++lineStart;

        size_t pos = 0;
        while (pos < line.size()) {
            pos = line.find_first_not_of(" \t", pos);
            if (pos == std::string::npos) break;
            const size_t nameStart = pos;
            while (pos < line.size() &&
                   (std::isalnum(static_cast<unsigned char>(line[pos])) ||
                    line[pos] == '_' || line[pos] == '.')) ++pos;
            if (pos == nameStart) {
                ++pos;
                continue;
            }
            const size_t nameEnd = pos;
            pos = line.find_first_not_of(" \t", pos);
            if (pos == std::string::npos) break;
            if (line[pos] == '=') {
                ++pos;
                pos = line.find_first_not_of(" \t", pos);
                if (pos == std::string::npos) break;
            } else if (line.compare(pos, 2, "0x") != 0 &&
                       line.compare(pos, 2, "0X") != 0) {
                while (pos < line.size() && line[pos] != ' ' && line[pos] != '\t') ++pos;
                continue;
            }
            if (line.compare(pos, 2, "0x") == 0 || line.compare(pos, 2, "0X") == 0)
                pos += 2;
            const size_t valueStart = pos;
            while (pos < line.size() && nibble(line[pos]) >= 0) ++pos;
            const size_t valueEnd = pos;
            if (valueEnd > valueStart && valueEnd - valueStart <= 32 &&
                (pos == line.size() || line[pos] == ' ' || line[pos] == '\t')) {
                std::string name = line.substr(nameStart, nameEnd - nameStart);
                std::transform(name.begin(), name.end(), name.begin(),
                               [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
                const size_t dot = name.find('.');
                if (dot != std::string::npos) {
                    size_t cpuEnd = 3;
                    while (cpuEnd < dot && name[cpuEnd] >= '0' && name[cpuEnd] <= '9')
                        ++cpuEnd;
                    if (name.compare(0, 3, "cpu") != 0 || cpuEnd != dot ||
                        name.compare(0, dot, "cpu0") != 0) continue;
                    name.erase(0, dot + 1);
                }
                out[name] = line.substr(valueStart, valueEnd - valueStart);
            }
            if (pos < line.size() && line[pos] != ' ' && line[pos] != '\t') {
                while (pos < line.size() && line[pos] != ' ' && line[pos] != '\t') ++pos;
            }
        }
    }
    return !out.empty();
}
inline bool parseMonitorQword(const MonitorRegisters& registers, const std::string& name,
                              uint64_t& value) {
    auto it = registers.find(name);
    if (it == registers.end() || it->second.empty() || it->second.size() > 16) return false;
    uint64_t parsed = 0;
    for (char c : it->second) {
        int digit = nibble(c);
        if (digit < 0) return false;
        parsed = (parsed << 4) | static_cast<unsigned>(digit);
    }
    value=parsed;
    return true;
}
inline bool parseMonitorDword(const MonitorRegisters& registers, const std::string& name,
                              uint32_t& value) {
    uint64_t parsed=0;
    if(!parseMonitorQword(registers,name,parsed))return false;
    if (parsed > UINT32_MAX) return false;
    value = static_cast<uint32_t>(parsed);
    return true;
}
// VirtualBox "info cpumguest verbose" uses structured descriptors rather
// than the flat names returned by IMachineDebugger. Accept only a complete
// snapshot. For stopped reads also require the RSP instruction pointer.
inline bool parseGuestSnapshot(std::string text, MonitorRegisters& output, const uint64_t* pc=nullptr,bool amd64=false) {
    if (text.find("error:")!=std::string::npos) return false;
    std::transform(text.begin(),text.end(),text.begin(),
                   [](unsigned char c){return static_cast<char>(std::tolower(c));});
    auto end=text.find("sysenter");
    if (end!=std::string::npos) text.resize(end);
    MonitorRegisters regs;
    auto take=[&](size_t& pos,const std::string& key) {
        const size_t first=pos;
        while (pos<text.size() && nibble(text[pos])>=0) ++pos;
        regs[key]=text.substr(first,pos-first);
        if(amd64 && key.size()>=5 && key.compare(key.size()-5,5,"_base")==0){
            uint64_t address=0;
            return parseMonitorQword(regs,key,address);
        }
        uint32_t value=0;
        return parseMonitorDword(regs,key,value);
    };
    auto expect=[&](size_t& pos,const char* literal) {
        pos=text.find_first_not_of(" \t",pos);
        if (pos==std::string::npos || text.compare(pos,std::char_traits<char>::length(literal),literal)) return false;
        pos+=std::char_traits<char>::length(literal);
        return true;
    };
    std::istringstream lines(text);
    std::string line;
    while (std::getline(lines,line)) {
        auto start=line.find_first_not_of(" \t");
        if (start==std::string::npos) continue;
        line.erase(0,start);
        const auto brace=line.find("={");
        if (brace!=std::string::npos) {
            const auto close=line.find('}',brace);
            if (close==std::string::npos) return false;
            line.erase(0,close+1);
        }
        MonitorRegisters flat;
        parseMonitorRegisters(line,flat);
        for (const auto& entry:flat) {
            const auto& name=entry.first;
            if (name=="eip" || name=="rip" || name.substr(0,2)=="cr" || name.substr(0,2)=="dr") {
                if (!regs.insert(entry).second) return false;
            }
        }
    }
    uint64_t ip=0;
    if(!parseMonitorQword(regs,amd64?"rip":"eip",ip) &&
       (amd64 || !parseMonitorQword(regs,"rip",ip)))return false;
    if((!amd64 && ip>UINT32_MAX) || (pc && ip!=*pc))return false;
    for (std::string name:{"cs","ss","ds","es","fs","gs","ldtr","tr","gdtr","idtr"}) {
        size_t pos=0;
        for (;;) {
            pos=text.find(name,pos);
            if (pos==std::string::npos) return false;
            const bool boundary=!pos || std::isspace(static_cast<unsigned char>(text[pos-1]));
            pos+=name.size();
            if (boundary && expect(pos,"=")) break;
        }
        if (name=="gdtr" || name=="idtr") {
            if (!take(pos,name+"_base") || !expect(pos,":") || !take(pos,name+"_lim") ||
                (pos<text.size() && !std::isspace(static_cast<unsigned char>(text[pos])))) return false;
        } else if (!expect(pos,"{") || !take(pos,name) ||
                   !expect(pos,"base=") || !take(pos,name+"_base") ||
                   !expect(pos,"limit=") || !take(pos,name+"_lim") ||
                   !expect(pos,"flags=") || !take(pos,name+"_attr") || !expect(pos,"}")) return false;
    }
    output.swap(regs);
    return true;
}
inline bool parseGuestContext(std::string text, uint64_t pc, MonitorRegisters& output) {
    return parseGuestSnapshot(std::move(text),output,&pc);
}
inline bool parseMonitorSse(const MonitorRegisters& registers, const std::string& name,
                            std::array<uint32_t, 4>& words) {
    auto it = registers.find(name);
    if (it == registers.end() || it->second.empty() || it->second.size() > 32) return false;
    words = {};
    size_t end = it->second.size();
    for (size_t word = 0; word < words.size() && end; ++word) {
        size_t start = end > 8 ? end - 8 : 0;
        uint32_t parsed = 0;
        for (size_t i = start; i < end; ++i) {
            int digit = nibble(it->second[i]);
            if (digit < 0) return false;
            parsed = (parsed << 4) | static_cast<unsigned>(digit);
        }
        words[word] = parsed;
        end = start;
    }
    return true;
}
template <typename MonitorReader, typename RegisterReader>
inline bool readRegisterGroup(const char* const* names, size_t count, Registers& registers,
                              MonitorRegisters& monitorRegisters, bool& monitorAttempted,
                              bool queryMonitor,
                              MonitorReader&& monitorReader, RegisterReader&& registerReader,
                              std::vector<uint32_t>& values) {
    if (!names || !count) return false;
    std::vector<uint64_t> fetched(count);
    std::vector<bool> available(count, false);
    bool needMonitor = false;
    for (size_t i = 0; i < count; ++i) {
        auto it = registers.find(names[i]);
        if (it != registers.end()) {
            fetched[i] = it->second;
            available[i] = true;
        } else {
            uint32_t value = 0;
            if (monitorAttempted && parseMonitorDword(monitorRegisters, names[i], value)) {
                fetched[i] = value;
                available[i] = true;
            } else if (queryMonitor && !monitorAttempted) {
                needMonitor = true;
            }
        }
    }
    if (needMonitor) {
        monitorReader(monitorRegisters);
        monitorAttempted = true;
        for (size_t i = 0; i < count; ++i) {
            if (available[i]) continue;
            uint32_t value = 0;
            if (parseMonitorDword(monitorRegisters, names[i], value)) {
                fetched[i] = value;
                available[i] = true;
            }
        }
    }
    for (size_t i = 0; i < count; ++i) {
        if (available[i]) continue;
        uint64_t value = 0;
        if (registerReader(names[i], value)) {
            registers[names[i]] = value;
            fetched[i] = value;
            available[i] = true;
        }
    }
    for (bool found : available)
        if (!found) return false;
    values.resize(count);
    for (size_t i = 0; i < count; ++i) values[i] = static_cast<uint32_t>(fetched[i]);
    return true;
}

// A target description defines the order and width of registers in the RSP "g"
// packet. Do not assume that VirtualBox uses GDB's conventional i386 ordering.
struct RegisterInfo {
    std::string name;
    size_t bitsize = 0;
    unsigned regnum = 0;
};
struct PendingRegister {
    const RegisterInfo* info;
    const char* name;
    uint64_t value;
};

// Only compare against values captured at this halt. Unknown is never equal.
inline size_t discardUnchanged(std::vector<PendingRegister>& pending, const Registers& regs) {
    const size_t count = pending.size();
    pending.erase(std::remove_if(pending.begin(), pending.end(), [&](const PendingRegister& item) {
        const auto it = regs.find(item.name);
        return it != regs.end() && it->second == item.value;
    }), pending.end());
    return count - pending.size();
}

// Verify through an independent target read, never through the write cache.
template<class Writer, class Reader>
inline bool applyRegisterChanges(const std::vector<PendingRegister>& pending, Registers& regs,
                                 size_t& completed, Writer write, Reader read) {
    for (const auto& item : pending) {
        regs.erase(item.name);
        if (item.info->name == "eflags") regs.erase("rflags");
        if (!write(item)) return false;
        uint64_t observed = 0;
        if (!read(item, observed)) return false;
        regs[item.name] = observed;
        if (item.info->name == "eflags") regs["rflags"] = observed;
        if (observed != item.value) return false;
        ++completed;
    }
    return true;
}

inline bool xmlAttribute(const std::string& tag, const char* name, std::string& value) {
    const std::string key = std::string(name) + "=";
    size_t p = 0;
    while ((p = tag.find(key, p)) != std::string::npos) {
        if (p && !(tag[p - 1] == ' ' || tag[p - 1] == '\t' || tag[p - 1] == '\r' || tag[p - 1] == '\n')) {
            p += key.size();
            continue;
        }
        p += key.size();
        if (p >= tag.size() || (tag[p] != '"' && tag[p] != '\'')) return false;
        char quote = tag[p++];
        size_t e = tag.find(quote, p);
        if (e == std::string::npos) return false;
        value.assign(tag, p, e - p);
        return true;
    }
    return false;
}
inline bool parseTargetXml(const std::string& xml, std::vector<RegisterInfo>& regs) {
    regs.clear();
    size_t pos = 0;
    while ((pos = xml.find("<reg", pos)) != std::string::npos) {
        size_t afterName = pos + 4;
        if (afterName < xml.size() &&
            !(xml[afterName] == ' ' || xml[afterName] == '\t' || xml[afterName] == '\r' || xml[afterName] == '\n' || xml[afterName] == '/')) {
            pos = afterName;
            continue;
        }
        size_t end = xml.find('>', afterName);
        if (end == std::string::npos) return false;
        std::string tag = xml.substr(pos, end - pos + 1);
        std::string name, bits, number;
        if (!xmlAttribute(tag, "name", name) ||
            !xmlAttribute(tag, "bitsize", bits) ||
            !xmlAttribute(tag, "regnum", number)) return false;
        char* tail = nullptr;
        unsigned long bitCount = std::strtoul(bits.c_str(), &tail, 10);
        if (!tail || *tail || !bitCount || bitCount > 4096 || (bitCount % 8)) return false;
        tail = nullptr;
        unsigned long regnum = std::strtoul(number.c_str(), &tail, 10);
        if (!tail || *tail || regnum > 65535) return false;
        RegisterInfo info;
        info.name = name;
        info.bitsize = static_cast<size_t>(bitCount);
        info.regnum = static_cast<unsigned>(regnum);
        regs.push_back(info);
        if (regs.size() > 4096) return false;
        pos = end + 1;
    }
    std::sort(regs.begin(), regs.end(), [](const RegisterInfo& a, const RegisterInfo& b) {
        return a.regnum < b.regnum;
    });
    for (size_t i = 1; i < regs.size(); ++i) {
        if (regs[i - 1].regnum == regs[i].regnum || regs[i - 1].name == regs[i].name) return false;
    }
    return !regs.empty();
}
// EFLAGS bit 1 is fixed, bits 22..31 are reserved. A delayed
// memory reply must never be published as stopped x86 flags.
inline bool validX86Flags(uint64_t flags) {
    return (flags&2u)!=0 && flags<0x400000u;
}
inline bool decodeRegisterPacket(const std::string& packet, const std::vector<RegisterInfo>& description, Registers& out) {
    out.clear();
    size_t offset = 0;
    for (const auto& reg : description) {
        const size_t chars = reg.bitsize / 4;
        if (offset > packet.size() || chars > packet.size() - offset) break; // VBox may omit trailing segment/FPU registers.
        if (reg.bitsize <= 64) {
            uint64_t value = 0;
            if (!little(packet, offset, reg.bitsize / 8, value)) return false;
            out[reg.name] = value;
        }
        offset += chars; // Skip wider registers (e.g. 80-bit x87 values).
    }
    return !out.empty();
}
inline bool coreRegisters(const std::string& s, bool wire64, bool guest64, Registers& out) {
    out.clear();
    if (guest64 && !wire64) return false;
    const char* x86[] = {"eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi", "eip", "eflags", "cs", "ss", "ds", "es", "fs", "gs"};
    const char* x64[] = {"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "rip", "eflags", "cs", "ss", "ds", "es", "fs", "gs"};
    size_t offset = 0;
    Registers r;
    size_t count = wire64 ? 24 : 16;
    for (size_t i = 0; i < count; ++i) {
        size_t bytes = wire64 && i < 17 ? 8 : 4;
        uint64_t v = 0;
        if (!little(s, offset, bytes, v)) return false;
        r[wire64 ? x64[i] : x86[i]] = v;
        offset += bytes * 2;
    }
    if (wire64 && !guest64) {
        const char* a[] = {"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "rip"};
        const char* b[] = {"eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp", "eip"};
        for (size_t i = 0; i < 9; ++i) r[b[i]] = uint32_t(r[a[i]]);
    }
    r["rflags"] = r["eflags"];
    out.swap(r);
    return true;
}
class Stream {
public:
    virtual ~Stream() = default;
    virtual bool sendAll(const std::string&) = 0;
    virtual bool receive(char&) = 0;
    virtual bool receiveRun(char& c) { return receive(c); }
    virtual void close() = 0;
};
// Timing is scoped to the run worker's direct-print transactions.
struct PrintTiming {
    using Clock=std::chrono::steady_clock;
    struct Phase {
        unsigned count=0;
        Clock::duration elapsed{};
        void add(Clock::duration d){++count;elapsed+=d;}
        std::string summary() const {
            const auto us=std::chrono::duration_cast<std::chrono::microseconds>(elapsed).count();
            return std::to_string(count)+"/"+std::to_string(count?us/count:0);
        }
    };
    Phase regsAck,regsReply,memAck,memReply,continueAck;
};
class Client {
    PrintTiming* timing=nullptr;
    Stream& stream;
    bool healthy = true;
    bool negotiating = false;
    bool awaitingGreeting = false;
    std::string greeting;
    size_t packetSize = 1024;
    bool discoveryPageReads=false;
    std::string error;
    std::string stopNotification;
    bool tracing = false, printRead = false;
    bool captureConsole = false;
    std::string consoleOutput;
    std::vector<std::string> traceEvents;

    static std::string printable(const std::string& s) {
        std::string out;
        const size_t limit = 180;
        for (size_t i = 0; i < s.size() && i < limit; ++i) {
            const unsigned char c = static_cast<unsigned char>(s[i]);
            if (c >= 32 && c <= 126 && c != '\\') out.push_back(static_cast<char>(c));
            else if (c == '\\') out += "\\\\";
            else if (c == '\0') out += "\\0";
            else if (c == '\r') out += "\\r";
            else if (c == '\n') out += "\\n";
            else {
                static const char digits[] = "0123456789abcdef";
                out += "\\x"; out.push_back(digits[c >> 4]); out.push_back(digits[c & 15]);
            }
        }
        if (s.size() > limit) out += "...(" + std::to_string(s.size()) + " bytes)";
        return out;
    }
    void record(const std::string& event) {
        if (tracing && traceEvents.size() < 512) traceEvents.push_back(event);
    }
    bool fail(const char* s) {
        error = s;
        record(std::string("ERROR: ") + s);
        healthy = false;
        stream.close();
        return false;
    }
    bool packet(char first, std::string& out, bool waitForRun = false) {
        auto receive = [this, waitForRun](char& c) {
            return waitForRun ? stream.receiveRun(c) : stream.receive(c);
        };
        char c = first;
        for (unsigned tries = 0; tries < 3; ++tries) {
            unsigned count = 0;
            while (c != '$' && c != '%') {
                if (++count > 65536 || !receive(c)) return fail("No RSP response packet");
            }
            std::string wire;
            unsigned char sum = 0;
            while (true) {
                if (!receive(c)) return fail("Truncated RSP packet");
                if (c == '#') break;
                if (wire.size() >= 1024 * 1024) return fail("Oversized RSP packet");
                wire.push_back(c);
                sum += static_cast<unsigned char>(c);
            }
            char a, b;
            if (!receive(a) || !receive(b)) return fail("Missing RSP checksum");
            if (nibble(a) < 0 || nibble(b) < 0 || sum != nibble(a) * 16 + nibble(b)) {
                record("RX packet checksum mismatch; TX NAK -");
                if (!stream.sendAll("-") || !stream.receive(c)) return fail("Checksum retry failed");
                continue;
            }
            // VBox can disconnect before our ACK, even after a complete
            // checksummed console packet. Preserve the boot diagnostic first.
            if (negotiating && wire.size()>1 && wire[0]=='O' && wire.size()<=257) {
                std::vector<uint8_t> bytes;
                if (decodeHex(wire.substr(1),bytes) && greeting.size()+bytes.size()<=256) {
                    greeting.append(bytes.begin(),bytes.end());
                    if (greeting.find("error: Invalid CPU mode")!=std::string::npos)
                        return fail("VirtualBox rejected attach: Invalid CPU mode");
                }
            }
            if (!stream.sendAll("+")) return fail("Cannot ACK response");
            // Ordinary register and memory responses contain only hex.
            if(wire.find('}')==std::string::npos && wire.find('*')==std::string::npos)out.swap(wire);
            else if (!decodePayload(wire, out)) return fail("Unsupported or invalid RSP encoding");
            // VirtualBox r150532 appends a NUL byte to some ASCII replies (including
            // "g" and "m"). GDB tolerates this padding; textual decoders must too.
            while (!out.empty() && out.back() == '\0') out.pop_back();
            if (captureConsole && out.size() > 1 && out[0] == 'O')
                record("RX monitor console output packet");
            else if(tracing && !printRead && traceEvents.size()<512)
                record("RX packet: " + printable(out));
            record("TX ACK +");
            return true;
        }
        return fail("Repeated RSP checksum errors");
    }
    bool waitForAck(char& ack, bool& nak) {
        for (unsigned i = 0; i < 64; ++i) {
            if (!stream.receive(ack)) return fail("Send/ACK timed out or connection closed");
            if (negotiating) awaitingGreeting=false;
            if (ack == '+') { record("RX ACK +"); nak = false; return true; }
            if (ack == '-') { record("RX NAK -"); nak = true; return true; }
            if (ack == '$' || ack == '%') {
                // Some VirtualBox GDB stubs send the initial Txx stop reply before
                // acknowledging qSupported. Consume and ACK it, then keep waiting.
                std::string unsolicited;
                if (!packet(ack, unsolicited)) return false;
                if (stopReply(unsolicited)) stopNotification = unsolicited;
                // This client always uses ACK mode with one outstanding
                // command. A pre-ACK packet can be console output or a late
                // reply to a live read. It cannot satisfy the new request.
                else record("Ignored pre-ACK packet: " + printable(unsolicited));
                continue;
            }
            // Ignore line noise/control bytes while waiting for the ACK.
            if (ack == '\r' || ack == '\n' || ack == '\0') continue;
        }
        return fail("No RSP ACK after asynchronous packets");
    }
public:
    class MeasurePrint {
        Client& client;
        PrintTiming* previous;
    public:
        MeasurePrint(Client& c,PrintTiming* value):client(c),previous(c.timing){c.timing=value;}
        ~MeasurePrint(){client.timing=previous;}
        MeasurePrint(const MeasurePrint&)=delete;
        MeasurePrint& operator=(const MeasurePrint&)=delete;
    };
    explicit Client(Stream& s) : stream(s) {}
    bool ok() const { return healthy; }
    const std::string& lastError() const { return error; }
    const std::string& lastStopNotification() const { return stopNotification; }
    void clearStopNotification() { stopNotification.clear(); }
    size_t maxPacket() const { return packetSize; }
    void enableTrace(bool enabled = true) { tracing = enabled; }
    const std::vector<std::string>& traceLog() const { return traceEvents; }
    std::vector<std::string> takeTraceLog() {
        std::vector<std::string> events;
        events.swap(traceEvents);
        return events;
    }

    bool request(const std::string& cmd, std::string& response) {
        response.clear();
        if (!healthy) return false;
        error.clear();
        char ack = 0;
        bool gotAck = false;
        const bool memory=timing && !cmd.empty() && cmd[0]=='m';
        const bool measure=memory || (timing && cmd=="g");
        using Clock=PrintTiming::Clock;
        const auto started=measure?Clock::now():Clock::time_point{};
        for (unsigned retry = 0; retry < 3; ++retry) {
            if(tracing && traceEvents.size()<512)record("TX command: " + printable(cmd));
            if (!stream.sendAll(frame(cmd))) return fail("Cannot send RSP request");
            bool nak = false;
            if (!waitForAck(ack, nak)) return false;
            if (!nak) { gotAck = true; break; }
        }
        if (!gotAck) return fail("Repeated request NAK");

        const auto accepted=measure?Clock::now():Clock::time_point{};
        // A fast single-step stop may arrive before the command ACK.
        if (cmd == "s" && stopReply(stopNotification)) {
            response.swap(stopNotification);
            return true;
        }
        char first = ack;
        // VirtualBox may split a single printf into many small O packets.
        const unsigned packetLimit=captureConsole ? 4096u : 64u;
        for (unsigned i = 0; i < packetLimit; ++i) {
            if (!packet(first, response)) return false;
            // A stop notification may race with an ordinary command reply.
            // Both '?' and 's' expect the stop itself as their reply.
            if (stopReply(response) && cmd != "?" && cmd != "s") {
                stopNotification = response;
                record("Deferred asynchronous stop notification: " + printable(response));
                if (!stream.receive(first)) return fail("No response after stop notification");
                continue;
            }
            if (response.size() > 1 && response[0] == 'O' && response != "OK") {
                std::vector<uint8_t> console;
                if (decodeHex(response.substr(1), console)) {
                    if (captureConsole) {
                        if (consoleOutput.size() <= 1024 * 1024 - console.size())
                            consoleOutput.append(console.begin(), console.end());
                        else
                            return fail("Monitor command output exceeded the limit");
                        record("Monitor console output: " +
                               printable(std::string(console.begin(), console.end())));
                    } else {
                        record("Deferred console output packet");
                    }
                    if (!stream.receive(first)) return fail("No response after console output");
                    continue;
                }
            }
            if(measure){
                (memory?timing->memAck:timing->regsAck).add(accepted-started);
                (memory?timing->memReply:timing->regsReply).add(Clock::now()-accepted);
            }
            return true;
        }
        return fail("Too many asynchronous RSP packets");
    }

    enum class StepResult { Stopped, Rejected, Failed };
    StepResult singleStep(const std::vector<RegisterInfo>& layout, bool wire64, bool guest64,
                          Registers& fresh, std::string& stop) {
        // Use the bounded command receive path. Never retry a missing stop
        // as a continue, since the instruction may already have executed.
        clearStopNotification();
        fresh.clear();
        if (!request("s", stop)) return StepResult::Failed;
        if (stop.empty() || stop[0] == 'E') {
            error = "RSP single step rejected: " + printable(stop);
            return StepResult::Rejected;
        }
        if (!stopReply(stop)) {
            error = "Unexpected single-step reply: " + printable(stop);
            return StepResult::Failed;
        }
        std::string packetData;
        if (!request("g", packetData)) return StepResult::Failed;
        clearStopNotification();
        Registers decoded;
        const bool valid = layout.empty() ? coreRegisters(packetData, wire64, guest64, decoded)
                                          : decodeRegisterPacket(packetData, layout, decoded);
        if (!valid || !decoded.count(guest64 ? "rip" : "eip")) {
            error = "Missing or invalid instruction pointer after step";
            return StepResult::Failed;
        }
        if (decoded.count("eflags")) decoded["rflags"] = decoded.at("eflags");
        fresh.swap(decoded);
        return StepResult::Stopped;
    }

    bool resume(const std::string& cmd) {
        if (!healthy) return false;
        error.clear();
        using Clock=PrintTiming::Clock;
        const bool measure=timing && cmd=="c";
        const auto started=measure?Clock::now():Clock::time_point{};
        for (unsigned retry = 0; retry < 3; ++retry) {
            if(tracing && traceEvents.size()<512)record("TX command: " + printable(cmd));
            if (!stream.sendAll(frame(cmd))) return fail("Cannot send RSP resume request");
            char ack = 0;
            bool nak = false;
            if (!waitForAck(ack, nak)) return false;
            if (!nak) {
                if(measure)timing->continueAck.add(Clock::now()-started);
                return true;
            }
        }
        return fail("Repeated resume request NAK");
    }

    bool waitStop(std::string& stop) {
        stop.clear();
        if (!healthy) return false;
        if (stopReply(stopNotification)) {
            stop.swap(stopNotification);
            return true;
        }
        stopNotification.clear();
        for (;;) {
            char first = 0;
            if (!stream.receiveRun(first)) return fail("GDB connection closed while target was running");
            if (first != '$' && first != '%') continue;
            std::string packetData;
            if (!packet(first, packetData, true)) return false;
            if (stopReply(packetData)) {
                stop.swap(packetData);
                stopNotification.clear();
                return true;
            }
            if (packetData.size() > 1 && packetData[0] == 'O') {
                std::vector<uint8_t> console;
                if (decodeHex(packetData.substr(1), console)) continue;
            }
            record("Ignoring RSP packet while waiting for stop: " + printable(packetData));
        }
    }

    bool interrupt() {
        return stream.sendAll(std::string(1, '\x03'));
    }

    void cancel() { stream.close(); }

    bool initialize(std::string& features, std::string& stop, const std::string& registerXml = "i386") {
        // Match the feature negotiation used by the working GDB session. Some
        // development VirtualBox GDB stubs behave differently for bare qSupported.
        const std::string query =
            "qSupported:multiprocess+;swbreak+;hwbreak+;qRelocInsn+;fork-events+;"
            "vfork-events+;exec-events+;vContSupported+;QThreadEvents+;QThreadOptions+;"
            "no-resumed+;memory-tagging+;xmlRegisters=" + registerXml + ";error-message+";
        greeting.clear();
        awaitingGreeting=true;
        negotiating=true;
        const bool supported=request(query, features);
        negotiating=false;
        if (!supported) return false;
        auto p = features.find("PacketSize=");
        discoveryPageReads=registerXml=="amd64" && p==std::string::npos;
        if (p != std::string::npos) {
            p += 11;
            auto e = features.find(';', p);
            auto v = features.substr(p, e - p);
            char* end = nullptr;
            auto n = std::strtoul(v.c_str(), &end, 16);
            if (end && !*end && n >= 64) packetSize = (std::min)(size_t(n), size_t(65536));
        }
        if (!request("?", stop)) return false;
        if (!stopReply(stop)) {
            error = "Expected stopped target (Sxx/Txx); got: " + stop;
            return false;
        }
        stopNotification.clear();
        return true;
    }
    // Only reconnect during initial negotiation. Never replay a run,
    // write or step after losing an established connection.
    template<class Reopen>
    bool attachDuringBoot(std::string& features,std::string& stop,
                          const std::string& layout,Reopen reopen,bool automatic=false) {
        for (unsigned attempt=0;;++attempt) {
            if (initialize(features,stop,layout)) return true;
            const bool invalidMode=greeting.find("error: Invalid CPU mode")!=std::string::npos;
            if ((!invalidMode && !(automatic && awaitingGreeting)) || !stopNotification.empty() ||
                attempt>=100 || !reopen(attempt)) return false;
            healthy=true;
            stopNotification.clear();
            features.clear();
            stop.clear();
        }
    }
    bool readTargetXml(std::string& xml) {
        xml.clear();
        const size_t chunk = (std::max)(size_t(64), (std::min)(size_t(512), packetSize / 2));
        size_t offset = 0;
        for (unsigned i = 0; i < 4096; ++i) {
            std::string reply;
            const std::string command = "qXfer:features:read:target.xml:" + hex(offset) + "," + hex(chunk);
            if (!request(command, reply)) return false;
            if (reply.empty() || (reply[0] != 'm' && reply[0] != 'l')) {
                error = "Target XML transfer is not supported or returned an invalid marker";
                return false;
            }
            const size_t count = reply.size() - 1;
            if (!count || xml.size() > 1024 * 1024 - count) {
                error = "Empty or oversized target XML transfer";
                return false;
            }
            xml.append(reply, 1, count);
            offset += count;
            if (reply[0] == 'l') return true;
        }
        error = "Target XML transfer exceeded the chunk limit";
        return false;
    }
    bool readRegister(unsigned regnum, size_t bitsize, uint64_t& value) {
        if (!bitsize || bitsize > 64 || bitsize % 8) return false;
        std::string reply;
        if (!request("p" + hex(regnum), reply) || reply.size()!=bitsize/4) return false;
        uint64_t decoded = 0;
        if (!little(reply, 0, bitsize / 8, decoded)) return false;
        value = decoded;
        return true;
    }
    // A T/S stop is independent of the following register reply. Retry only
    // reads on a synchronized connection. Never replay the continue.
    enum class StopRead { Bulk, Retried, Individual, Invalid, Disconnected };
    StopRead stoppedRegisters(const std::vector<RegisterInfo>& layout,bool wire64,
                              bool guest64,Registers& fresh) {
        fresh.clear();
        const std::string ip=guest64?"rip":"eip";
        for(unsigned attempt=0;attempt<2;++attempt){
            std::string packet;
            if(!request("g",packet))return StopRead::Disconnected;
            clearStopNotification();
            Registers decoded;
            const bool valid=layout.empty()?coreRegisters(packet,wire64,guest64,decoded)
                                           :decodeRegisterPacket(packet,layout,decoded);
            const bool flagsOk=guest64 || !decoded.count("eflags") ||
                               validX86Flags(decoded.at("eflags"));
            if(valid && flagsOk && decoded.count(ip)){
                if(decoded.count("eflags"))decoded["rflags"]=decoded.at("eflags");
                fresh.swap(decoded);
                return attempt?StopRead::Retried:StopRead::Bulk;
            }
            record("Invalid stopped g reply, length="+std::to_string(packet.size()));
        }
        // regGroup fetches remaining registers on demand using target.xml.
        for(const auto& reg:layout)if(reg.name==ip){
            uint64_t value=0;
            if(!readRegister(reg.regnum,reg.bitsize,value))
                return healthy?StopRead::Invalid:StopRead::Disconnected;
            clearStopNotification();
            fresh[ip]=value;
            return StopRead::Individual;
        }
        return StopRead::Invalid;
    }
    bool writeRegister(unsigned regnum, size_t bitsize, uint64_t value) {
        if (!healthy) {
            error = "RSP connection is not healthy";
            return false;
        }
        if (!bitsize || bitsize > 64 || bitsize % 8) {
            error = "Unsupported RSP register width";
            return false;
        }
        if (bitsize < 64 && (value >> bitsize) != 0) {
            error = "RSP register value does not fit the advertised register width";
            return false;
        }

        // Optional protocol primitive. ExdiVBox avoids P on VirtualBox 6.1.97
        // because the stub can acknowledge receipt without sending a reply.
        // RSP values are byte strings in target byte order (little-endian here).
        static const char digits[] = "0123456789abcdef";
        const size_t byteCount = bitsize / 8;
        std::string command = "P" + hex(regnum) + "=";
        command.reserve(command.size() + byteCount * 2);
        for (size_t i = 0; i < byteCount; ++i) {
            const unsigned byte = static_cast<unsigned>((value >> (i * 8)) & 0xff);
            command.push_back(digits[byte >> 4]);
            command.push_back(digits[byte & 0x0f]);
        }

        std::string reply;
        if (!request(command, reply)) {
            const std::string cause = error;
            error = "RSP register-write transaction failed: regnum=" + hex(regnum) +
                    " cause=\"" + cause.substr(0, 160) + "\"";
            return false;
        }
        if (reply != "OK") {
            error = "RSP register write rejected: regnum=" + hex(regnum) +
                    " reply=\"" + reply.substr(0, 80) + "\"";
            record("ERROR: " + error);
            return false;
        }
        return true;
    }
    bool monitorCommand(const std::string& command, std::string& output) {
        static const char digits[] = "0123456789abcdef";
        std::string encoded;
        encoded.reserve(command.size() * 2);
        for (unsigned char c : command) {
            encoded.push_back(digits[c >> 4]);
            encoded.push_back(digits[c & 0x0f]);
        }
        std::string response;
        consoleOutput.clear();
        captureConsole = true;
        bool received = false;
        try {
            received = request("qRcmd," + encoded, response);
        } catch (...) {
            captureConsole = false;
            throw;
        }
        captureConsole = false;
        output.swap(consoleOutput);
        if (!received) return false;
        if (response != "OK") {
            error = "Monitor command failed: " + printable(response);
            return false;
        }
        return true;
    }
    bool write(uint64_t address, const uint8_t* bytes, size_t length, size_t* bytesWritten = nullptr,
               bool* rejectedE81 = nullptr) {
        if (rejectedE81) *rejectedE81 = false;
        if (bytesWritten) *bytesWritten = 0;
        if (!healthy) return false;
        if (!bytes || !length || length > 16 * 1024 * 1024 ||
            address > UINT64_MAX - (length - 1)) {
            error = "Invalid RSP memory-write range";
            return false;
        }

        // The RSP M packet hex-encodes each byte. Keep each packet below the
        // negotiated payload limit, reserving room for the address/length header.
        const size_t payloadBudget = packetSize > 32 ? packetSize - 32 : 2;
        const size_t maxWrite = (std::max)(size_t(1), payloadBudget / 2);
        static const char digits[] = "0123456789abcdef";
        size_t offset = 0;
        while (offset < length) {
            const size_t take = (std::min)(length - offset, maxWrite);
            const uint64_t current = address + offset;
            std::string command = "M" + hex(current) + "," + hex(take) + ":";
            command.reserve(command.size() + take * 2);
            for (size_t i = 0; i < take; ++i) {
                const unsigned value = bytes[offset + i];
                command.push_back(digits[value >> 4]);
                command.push_back(digits[value & 0x0f]);
            }

            std::string reply;
            if (!request(command, reply)) {
                const std::string cause = error;
                std::ostringstream detail;
                detail << "RSP memory-write transaction failed: address=0x" << std::hex
                       << current << " length=0x" << take
                       << " cause=\"" << cause.substr(0, 160) << "\"";
                error = detail.str();
                return false;
            }
            if (reply != "OK") {
                std::ostringstream detail;
                if (rejectedE81) *rejectedE81 = reply == "E81";
                detail << "RSP memory write rejected: address=0x" << std::hex
                       << current << " length=0x" << take
                       << " reply=\"" << reply.substr(0, 80) << "\"";
                error = detail.str();
                record("ERROR: " + error);
                return false;
            }
            offset += take;
            if (bytesWritten) *bytesWritten = offset;
        }
        return true;
    }

    // For stopped EXDI writes. Never replay a partial
    // transfer or a request whose completion is unknown (e.g. a timeout).
    bool writeWithByteFallback(uint64_t address,const uint8_t* bytes,size_t length,
                      size_t& completed,bool x86) {
        bool rejected=false;
        if (write(address,bytes,length,&completed,&rejected)) return true;
        if (!rejected || !x86 || length!=1 || completed || address<0x80000000u ||
            address>0xffffffffu || !healthy || !stopNotification.empty()) return false;

        // VBox monitor eb takes a flat virtual address, including odd addresses.
        // Keep the trailing space for stubs that drop the final character.
        const std::string value=hex(bytes[0]);
        std::string output;
        record("Guest byte write rejected (E81), trying VirtualBox monitor eb");
        if (!monitorCommand("eb %0x"+hex(address)+" 0x"+(value.size()==1?"0":"")+value+" ",output))
            return false;
        if (!stopNotification.empty()) {
            error="Stop notification during monitor byte write";
            return false;
        }
        // The monitor may reply OK even when its console reports an error.
        std::vector<uint8_t> check;
        if (!read(address,1,check)) return false;
        if (!stopNotification.empty() || check.size()!=1 || check[0]!=bytes[0]) {
            error="VirtualBox monitor byte write verification failed at 0x"+hex(address);
            if (!output.empty()) error+=": "+printable(output);
            return false;
        }
        completed=1;
        error.clear();
        record("VirtualBox monitor byte write verified at 0x"+hex(address));
        return true;
    }

    // A combined print read can include padding or unrelated stack bytes.
    // Keep the request diagnostics but never log its response payload.
    bool readPrint(uint64_t address, size_t length, std::vector<uint8_t>& bytes) {
        struct Restore { bool& flag; ~Restore(){flag=false;} } restore{printRead};
        printRead=true;
        return read(address,length,bytes);
    }
    // VBox can omit PacketSize. Try a single page only for stopped AMD64
    // discovery, and fall back to the conservative size on a clean rejection.
    bool readDiscovery(uint64_t address,size_t length,std::vector<uint8_t>& bytes){
        if(discoveryPageReads && length>512 && length<=4096){
            if(read(address,length,bytes,true))return true;
            if(!healthy || !stopNotification.empty())return false;
            discoveryPageReads=false;
        }
        return read(address,length,bytes);
    }
    bool read(uint64_t address, size_t length, std::vector<uint8_t>& bytes,bool pageRead=false) {
        bytes.clear();
        if (!length || length > 16 * 1024 * 1024 || address > UINT64_MAX - (length - 1)) return false;
        bytes.reserve(length);
        size_t maxRead = pageRead?4096:(std::min)(size_t(4096), packetSize / 2);
        while (bytes.size() < length) {
            size_t take = (std::min)(length - bytes.size(), maxRead);
            std::string reply;
            if (!request("m" + hex(address + bytes.size()) + "," + hex(take), reply)) {
                const std::string cause = error;
                std::ostringstream detail;
                detail << "RSP memory-read transaction failed: address=0x" << std::hex
                       << (address + bytes.size()) << " length=0x" << take
                       << " cause=\"" << cause.substr(0, 160) << "\"";
                error = detail.str();
                bytes.clear();
                return false;
            }
            std::vector<uint8_t> part;
            if (!decodeHex(reply, part) || part.size() != take) {
                // Keep the exact failing guest address and request size. The
                // GDB RSP E.. payload is stub-specific, so do not translate it
                // into a guessed VirtualBox or Windows status code.
                std::ostringstream detail;
                detail << "RSP memory read failed: address=0x" << std::hex
                       << (address + bytes.size()) << " length=0x" << take
                       << " replyLength=0x" << reply.size()
                       << " reply=\"" << (printRead?"<print data>":reply.substr(0, 80)) << "\"";
                error = detail.str();
                bytes.clear();
                return false;
            }
            bytes.insert(bytes.end(), part.begin(), part.end());
        }
        return true;
    }
};
// A bounded cache of halted virtual memory pages. Never use while running.
class PageCache {
    std::map<uint64_t, std::vector<uint8_t>> pages;
public:
    void clear() { pages.clear(); }
    template<class Reader>
    bool read(uint64_t address, size_t length, std::vector<uint8_t>& out, Reader exact) {
        out.clear();
        if (!length || length > 16 * 1024 * 1024 || address > UINT64_MAX - (length - 1)) return false;
        while (out.size() < length) {
            auto a = address + out.size(), base = a & ~uint64_t(4095);
            size_t off = size_t(a - base), take = (std::min)(length - out.size(), size_t(4096) - off);
            auto it = pages.find(base);
            if (it == pages.end()) {
                std::vector<uint8_t> page;
                if (exact(base, 4096, page) && page.size() == 4096) {
                    if (pages.size() >= 256) pages.clear();
                    it = pages.emplace(base, std::move(page)).first;
                }
            }
            if (it != pages.end()) out.insert(out.end(), it->second.begin() + off, it->second.begin() + off + take);
            else {
                std::vector<uint8_t> piece;
                if (!exact(a, take, piece) || piece.size() != take) { out.clear(); return false; }
                out.insert(out.end(), piece.begin(), piece.end());
            }
        }
        return true;
    }
};
}
