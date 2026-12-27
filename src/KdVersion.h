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

struct PcrDescriptor {
    uint32_t base=0,limit=0,flags=0;
};

// x86 KGDT_R0_PCR is selector 0x30, even when FS currently selects a user TEB.
template<typename Reader>
uint32_t x86PcrFromGdt(Reader read,uint32_t base,uint32_t limit,PcrDescriptor* result=nullptr) {
    std::vector<uint8_t> descriptor;
    if (base<0x80000000u || base>0xffffffc8u || limit<0x37 || limit>0xffff ||
        !read(uint64_t(base)+0x30u,8,descriptor) || descriptor.size()!=8) return 0;
    if ((descriptor[5]&0xfeu)!=0x92u) return 0; // present, writable ring-zero data
    PcrDescriptor d;
    d.base=read16(descriptor,2) | (uint32_t(descriptor[4])<<16) |
           (uint32_t(descriptor[7])<<24);
    d.limit=read16(descriptor,0) | (uint32_t(descriptor[6]&15u)<<16);
    if(descriptor[6]&0x80u)d.limit=(d.limit<<12)|0xfffu;
    d.flags=descriptor[5] | (uint32_t(descriptor[6]&0xf0u)<<8);
    if(d.limit<0x3fu || d.base<0x80000000u || (d.base&3u))return 0;
    if(result)*result=d;
    return d.base;
}

// Cross-check the KPCR self pointer and the actual KGDT_R0_PCR entry
// before using its hidden segment state. Never substitute this for a TEB.
template<typename Reader>
bool readPcrDescriptor(Reader read,uint32_t pcr,PcrDescriptor& result) {
    std::vector<uint8_t> bytes;
    if(pcr<0x80000000u || pcr>0xffffffc0u || (pcr&3u) ||
       !read(uint64_t(pcr)+0x1c,0x24,bytes) || bytes.size()!=0x24 || read32(bytes,0)!=pcr)return false;
    PcrDescriptor d;
    if(x86PcrFromGdt(read,read32(bytes,0x20),0xffff,&d)!=pcr)return false;
    result=d;
    return true;
}

template<typename Reader>
bool discoverX86VersionBlock(Reader read, VersionBlock& result,
                             std::vector<uint8_t>& versionBytes,
                             uint32_t pcr=X86_PCR_ADDRESS) {
    std::vector<uint8_t> pointerBytes;
    if (pcr<0x80000000u || pcr>0xffffffc8u || (pcr&3u)) return false;
    // A descriptor can point at a TEB or stale memory. Require SelfPcr
    // before following a dynamically selected KPCR.
    if (pcr!=X86_PCR_ADDRESS &&
        (!read(uint64_t(pcr)+0x1cu,4,pointerBytes) || pointerBytes.size()!=4 ||
         read32(pointerBytes,0)!=pcr)) return false;
    if (!read(static_cast<uint64_t>(pcr) +
                  X86_KD_VERSION_BLOCK_OFFSET,
              sizeof(uint32_t), pointerBytes) ||
        pointerBytes.size() != sizeof(uint32_t))
        return false;

    const uint32_t address = read32(pointerBytes, 0);
    if (address < 0x80000000u || (address & 3u) != 0)
        return false;

    if (address>0x100000000ULL-KD_VERSION_BLOCK_SIZE ||
        !read(address, KD_VERSION_BLOCK_SIZE, versionBytes))
        return false;
    return parseVersionBlock(versionBytes, address, result);
}

// A stop can expose user pages while the previous kernel mapping is
// inaccessible. Never discard DbgEng's module list on the strength of a
// previously published kernel base alone. Use fresh, uncached reads.
template<class Reader>
bool canReloadX86(Reader read,uint32_t pcr,uint32_t expectedBase){
    VersionBlock version;
    std::vector<uint8_t> bytes;
    if(!expectedBase || !discoverX86VersionBlock(read,version,bytes,pcr) ||
       version.kernelBase!=expectedBase)return false;
    auto linked=[&](uint32_t head){
        if(head>0xfffffffcu || !read(head,4,bytes) || bytes.size()!=4)return false;
        const auto first=read32(bytes,0);
        return first>=0x80000000u && !(first&3u) && first!=head;
    };
    return linked(version.debuggerDataList) && linked(version.loadedModuleList);
}

// Try the current kernel FS and the ring-zero PCR selector. A user FS
// identifies the TEB, so GDT discovery must also work from user mode.
template<class Reader>
bool discoverRelocatedX86(Reader read,VersionBlock& version,std::vector<uint8_t>& bytes,
                          uint32_t& pcr,uint32_t fs,uint32_t gdt,uint32_t limit){
    auto probe=[&](uint32_t candidate){
        if(!candidate || candidate==pcr ||
           !discoverX86VersionBlock(read,version,bytes,candidate))return false;
        pcr=candidate;
        return true;
    };
    return probe(fs) || probe(x86PcrFromGdt(read,gdt,limit));
}
}
