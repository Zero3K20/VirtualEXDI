#pragma once
#include <cstdint>
#include <limits>

namespace exdi {

// Convert the signed 64-bit legacy EXDI ADDRESS_TYPE to the 32-bit address
// space used by an x86 guest. A sign-extended value is valid only when the
// original 32-bit value has its sign bit set; do not truncate arbitrary
// 0xffffffffXXXXXXXX addresses.
inline bool normalizeX86Address(uint64_t rawAddress,
                                uint32_t& guestAddress) noexcept {
    if (rawAddress <= std::numeric_limits<uint32_t>::max()) {
        guestAddress = static_cast<uint32_t>(rawAddress);
        return true;
    }

    if ((rawAddress >> 32) == 0xffffffffULL &&
        (rawAddress & 0x80000000ULL) != 0) {
        guestAddress = static_cast<uint32_t>(rawAddress);
        return true;
    }

    return false;
}

} // namespace exdi
