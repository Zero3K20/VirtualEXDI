#include "TcpStream.h"
#include <cstdio>
#include <cstring>
#include <iostream>
#include <vector>

static const rsp::RegisterInfo* findRegister(const std::vector<rsp::RegisterInfo>& regs, const std::string& name) {
    for (const auto& r : regs) if (r.name == name) return &r;
    return nullptr;
}

static void dumpTrace(const rsp::Client& client) {
    const auto& events = client.traceLog();
    if (events.empty()) return;
    std::cerr << "RSP wire trace (oldest first):\n";
    for (const auto& event : events) std::cerr << "  " << event << "\n";
}

int main(int argc, char** argv) {
    if (argc < 3 || argc > 4) {
        std::fprintf(stderr, "Usage: GdbProbe <port> <x86|x64> [wire-layout: x86|x64]\n");
        return 1;
    }
    char* end = nullptr;
    unsigned long p = std::strtoul(argv[1], &end, 10);
    std::string arch = argv[2], wire = argc == 4 ? argv[3] : arch;
    if (!end || *end || !p || p > 65535 ||
        (arch != "x86" && arch != "x64") ||
        (wire != "x86" && wire != "x64") ||
        (arch == "x64" && wire != "x64")) return 1;

    try {
        rsp::TcpStream stream;
        if (!stream.open(static_cast<unsigned>(p))) {
            std::fprintf(stderr, "Cannot connect to 127.0.0.1:%lu\n", p);
            return 2;
        }
        rsp::Client client(stream);
        client.enableTrace();
        std::string features, stop, targetXml, g;
        if (!client.initialize(features, stop, arch == "x64" ? "amd64" : "i386")) {
            std::cerr << client.lastError() << "\n";
            dumpTrace(client);
            return 3;
        }
        std::cout << "qSupported: " << features << "\nStop: " << stop
                  << "\nPacketSize: " << client.maxPacket() << "\n";

        rsp::Registers regs;
        std::vector<rsp::RegisterInfo> description;
        if (client.readTargetXml(targetXml) && rsp::parseTargetXml(targetXml, description)) {
            std::cout << "Target XML registers: " << description.size() << "\n";
            if (!client.request("g", g)) {
                std::cerr << client.lastError() << "\n";
                dumpTrace(client);
                return 4;
            }
            if (!rsp::decodeRegisterPacket(g, description, regs)) {
                std::cerr << "Could not decode register packet using target.xml; send raw packet for diagnosis.\n";
                std::cerr << "Raw g packet: " << g << "\n";
                dumpTrace(client);
                return 5;
            }
            std::cout << "Register packet decoded using target.xml order.\n";
            // VirtualBox r150532 advertises DS/ES/FS/GS in target.xml but may omit
            // them from the bulk "g" reply. Try individual p<regnum> reads.
            const char* optional[] = {"ds", "es", "fs", "gs"};
            for (const char* name : optional) {
                if (regs.find(name) != regs.end()) continue;
                const auto* info = findRegister(description, name);
                uint64_t value = 0;
                if (info && client.readRegister(info->regnum, info->bitsize, value)) {
                    regs[name] = value;
                    std::cout << name << " = 0x" << rsp::hex(value) << " (individual p packet)\n";
                } else if (info) {
                    std::cout << name << " = unavailable (p" << rsp::hex(info->regnum) << " not supported)\n";
                }
            }
        } else {
            std::cout << "Target XML unavailable; using explicitly selected conventional "
                      << wire << " register layout.\n";
            if (!client.request("g", g)) {
                std::cerr << client.lastError() << "\n";
                dumpTrace(client);
                return 4;
            }
            if (!rsp::coreRegisters(g, wire == "x64", arch == "x64", regs)) {
                std::cerr << "Register layout mismatch or unavailable register; send raw packet for diagnosis.\n";
                std::cerr << "Raw g packet: " << g << "\n";
                dumpTrace(client);
                return 5;
            }
        }

        std::cout << "Raw g packet (" << g.size() << " hex digits): " << g << "\n";
        for (const auto& r : regs) {
            std::cout << r.first << " = 0x" << rsp::hex(r.second) << "\n";
        }
        const auto pcIt = regs.find(arch == "x64" ? "rip" : "eip");
        if (pcIt == regs.end()) {
            std::cerr << "Instruction pointer is missing from the target register packet.\n";
            return 5;
        }
        std::vector<uint8_t> bytes;
        if (!client.read(pcIt->second, 16, bytes)) {
            std::cerr << "Read at PC: " << client.lastError() << "\n";
            dumpTrace(client);
            return 6;
        }
        std::printf("Memory at PC: ");
        for (auto b : bytes) std::printf("%02x ", static_cast<unsigned>(b));
        std::printf("\nPASS: read-only GDB probe\n");
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << "\n";
        return 7;
    }
}
