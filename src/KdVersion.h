#pragma once
#include <cstddef>
#include <cstdint>
#include <vector>

namespace kd {
// The x86 boot-processor KPCR address and KdVersionBlock offset used by
// Windows XP/Server 2003 and compatible x86 kernels.
constexpr uint32_t X86_PCR_ADDRESS = 0xffdff000u;
constexpr uint32_t X86_KD_VERSION_BLOCK_OFFSET = 0x34u;
constexpr size_t KD_VERSION_BLOCK_SIZE = 0x28u;
constexpr uint32_t EXDI_IOCTL_GET_KD_VERSION = 0x56444b47u; // MSVC ((ULONG)'VDKG')

struct VersionBlock {
    uint32_t address = 0;
    uint16_t majorVersion = 0;
    uint16_t minorVersion = 0;
    uint16_t flags = 0;
    uint16_t machineType = 0;
    uint32_t kernelBase = 0;
    uint32_t loadedModuleList = 0;
    uint32_t debuggerDataList = 0;
};

inline uint16_t read16(const std::vector<uint8_t>& bytes, size_t offset) {
    return static_cast<uint16_t>(bytes[offset]) |
        static_cast<uint16_t>(static_cast<uint16_t>(bytes[offset + 1]) << 8);
}

inline uint32_t read32(const std::vector<uint8_t>& bytes, size_t offset) {
    return static_cast<uint32_t>(bytes[offset]) |
        (static_cast<uint32_t>(bytes[offset + 1]) << 8) |
        (static_cast<uint32_t>(bytes[offset + 2]) << 16) |
        (static_cast<uint32_t>(bytes[offset + 3]) << 24);
}

inline uint64_t read64(const std::vector<uint8_t>& bytes, size_t offset) {
    return static_cast<uint64_t>(read32(bytes, offset)) |
        (static_cast<uint64_t>(read32(bytes, offset + 4)) << 32);
}

inline bool isKernelPointer(uint64_t pointer, uint32_t& address) {
    const uint32_t low = static_cast<uint32_t>(pointer);
    const uint32_t high = static_cast<uint32_t>(pointer >> 32);
    if ((high != 0 && high != 0xffffffffu) || low < 0x80000000u)
        return false;
    address = low;
    return true;
}

inline bool parseVersionBlock(const std::vector<uint8_t>& bytes,
                              uint32_t address,
                              VersionBlock& result) {
    if (bytes.size() < KD_VERSION_BLOCK_SIZE ||
        address < 0x80000000u || (address & 3u) != 0)
        return false;

    const uint16_t major = read16(bytes, 0);
    const uint16_t flags = read16(bytes, 6);
    const uint16_t machine = read16(bytes, 8);
    uint32_t kernelBase = 0, loadedModuleList = 0, debuggerDataList = 0;
    if ((major != 0x0cu && major != 0x0fu) ||
        (flags & 0x0002u) == 0 || machine != 0x014cu ||
        !isKernelPointer(read64(bytes, 0x10), kernelBase) ||
        !isKernelPointer(read64(bytes, 0x18), loadedModuleList) ||
        !isKernelPointer(read64(bytes, 0x20), debuggerDataList) ||
        (kernelBase & 0xfffu) != 0)
        return false;

    result.address = address;
    result.majorVersion = major;
    result.minorVersion = read16(bytes, 2);
    result.flags = flags;
    result.machineType = machine;
    result.kernelBase = kernelBase;
    result.loadedModuleList = loadedModuleList;
    result.debuggerDataList = debuggerDataList;
    return true;
}

template<typename Reader>
bool discoverX86VersionBlock(Reader read, VersionBlock& result,
                             std::vector<uint8_t>& versionBytes) {
    std::vector<uint8_t> pointerBytes;
    if (!read(static_cast<uint64_t>(X86_PCR_ADDRESS) +
                  X86_KD_VERSION_BLOCK_OFFSET,
              sizeof(uint32_t), pointerBytes) ||
        pointerBytes.size() != sizeof(uint32_t))
        return false;

    const uint32_t address = read32(pointerBytes, 0);
    if (address < 0x80000000u || (address & 3u) != 0)
        return false;

    if (!read(address, KD_VERSION_BLOCK_SIZE, versionBytes))
        return false;
    return parseVersionBlock(versionBytes, address, result);
}
}
