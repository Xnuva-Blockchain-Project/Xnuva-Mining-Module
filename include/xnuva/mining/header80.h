// SPDX-License-Identifier: MIT
#pragma once
#include <array>
#include <cstdint>
namespace xnuva::mining {
// Bitcoin-family serialized header convention only. Chain adapters must
// explicitly opt in; this is not a generic consensus serialization.
using Header80 = std::array<std::uint8_t, 80>;
using Uint256LE = std::array<std::uint8_t, 32>;
inline Header80 WithNonce(Header80 header, std::uint32_t nonce) noexcept
{
    for (unsigned i = 0; i < 4; ++i)
        header[76 + i] = static_cast<std::uint8_t>(nonce >> (8 * i));
    return header;
}
// Both operands must already be in little-endian integer representation.
// The adapter, not this helper, validates compact targets and pow limits.
inline bool MeetsTarget(const Uint256LE& hash, const Uint256LE& target) noexcept
{
    for (int i = 31; i >= 0; --i) {
        if (hash[i] != target[i]) return hash[i] < target[i];
    }
    return true;
}
} // namespace xnuva::mining
