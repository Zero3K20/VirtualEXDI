#pragma once

#include <cstdint>
#include <cctype>
#include <cstdlib>
#include <algorithm>
#include <string>
#include <vector>

namespace x86 {
struct TableRegister {
    uint32_t base = 0;
    uint32_t limit = 0;
};

struct SegmentDescriptor {
    uint32_t base = 0;
    uint32_t limit = 0;
    uint32_t flags = 0;
};

inline bool descriptorAddress(const TableRegister& gdtr,const TableRegister& ldtr,
                              uint32_t selector,uint32_t& address) {
    address=0;
    if((selector&0xfffc)==0)return true;
    const TableRegister& table=(selector&4)?ldtr:gdtr;
    const uint32_t offset=selector&0xfff8;
    if(offset>table.limit || table.limit-offset<7 ||
       table.base>UINT32_MAX-offset-7)return false;
    address=table.base+offset;
    return true;
}

inline std::string trim(const std::string& value) {
    const size_t first = value.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) return {};
    const size_t last = value.find_last_not_of(" \t\r\n");
    return value.substr(first, last - first + 1);
}

inline bool parseHex(const std::string& text, uint32_t& value) {
    std::string number = trim(text);
    if (number.size() > 2 && number[0] == '0' &&
        (number[1] == 'x' || number[1] == 'X')) {
        number.erase(0, 2);
    }
    if (number.empty()) return false;
    char* end = nullptr;
    const unsigned long long parsed = std::strtoull(number.c_str(), &end, 16);
    if (!end || *end || end == number.c_str() || parsed > UINT32_MAX) return false;
    value = static_cast<uint32_t>(parsed);
    return true;
}

inline bool findRegisterLine(const std::string& output, const std::string& name,
                             std::string& value) {
    value.clear();
    size_t position = 0;
    bool found = false;
    while (position <= output.size()) {
        const size_t end = output.find('\n', position);
        const std::string line = trim(output.substr(position,
            end == std::string::npos ? std::string::npos : end - position));
        const size_t equals = line.find('=');
        std::string key = trim(line.substr(0, equals));
        if (equals != std::string::npos && key.size() == name.size() &&
            std::equal(key.begin(), key.end(), name.begin(),
                [](unsigned char a, unsigned char b) {
                    return std::tolower(a) == std::tolower(b);
                })) {
            if (found) return false;
            value = trim(line.substr(equals + 1));
            found = true;
        }
        if (end == std::string::npos) break;
        position = end + 1;
    }
    return found;
}

inline bool parseTableRegister(const std::string& output, const std::string& name,
                               TableRegister& table) {
    std::string value;
    if (!findRegisterLine(output, name, value)) return false;
    const size_t colon = value.find(':');
    if (colon == std::string::npos) return false;
    TableRegister parsed;
    if (!parseHex(value.substr(0, colon), parsed.base) ||
        !parseHex(value.substr(colon + 1), parsed.limit)) return false;
    table = parsed;
    return true;
}

inline bool parseRegisterValue(const std::string& output, const std::string& name,
                               uint32_t& result) {
    std::string value;
    return findRegisterLine(output, name, value) && parseHex(value, result);
}

inline bool decodeSegmentDescriptor(const uint8_t* bytes, size_t count,
                                    SegmentDescriptor& descriptor) {
    if (!bytes || count != 8) return false;
    SegmentDescriptor parsed;
    parsed.limit = static_cast<uint32_t>(bytes[0]) |
        (static_cast<uint32_t>(bytes[1]) << 8) |
        (static_cast<uint32_t>(bytes[6] & 0x0f) << 16);
    parsed.base = static_cast<uint32_t>(bytes[2]) |
        (static_cast<uint32_t>(bytes[3]) << 8) |
        (static_cast<uint32_t>(bytes[4]) << 16) |
        (static_cast<uint32_t>(bytes[7]) << 24);
    const uint8_t access = bytes[5];
    const uint8_t attributes = bytes[6] >> 4;
    if (attributes & 0x08) parsed.limit = (parsed.limit << 12) | 0x0fff;

    parsed.flags = static_cast<uint32_t>(access) |
        (static_cast<uint32_t>(attributes) << 8);
    descriptor = parsed;
    return true;
}
}
