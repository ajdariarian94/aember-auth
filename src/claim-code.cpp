/**
 * @file claim-code.cpp
 * @brief ClaimCode (see claim-code.h); SHA-256 from mbedTLS (2.28 and 3.6).
 */
#include <array>
#include <cstdint>
#include <string_view>

#include <mbedtls/version.h>

#include <aember-auth/claim-code.h>
#include <mbedtls/sha256.h>

namespace aember::auth {

std::string ClaimCode(const DeviceKey::PublicKey& public_key) {
  constexpr std::string_view kPrefix = "aember-claim-v1\n";
  std::array<unsigned char, kPrefix.size() + 32> input{};
  for (std::size_t i = 0; i < kPrefix.size(); ++i) {
    input[i] = static_cast<unsigned char>(kPrefix[i]);
  }
  for (std::size_t i = 0; i < public_key.size(); ++i) {
    input[kPrefix.size() + i] = public_key[i];
  }
  std::array<unsigned char, 32> digest{};
#if MBEDTLS_VERSION_MAJOR >= 3
  mbedtls_sha256(input.data(), input.size(), digest.data(), 0);
#else
  mbedtls_sha256_ret(input.data(), input.size(), digest.data(), 0);
#endif
  std::uint64_t bits = 0;
  for (int i = 0; i < 5; ++i) bits = (bits << 8) | digest[i];
  constexpr std::string_view kAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  std::string code;
  for (int i = 0; i < 8; ++i) {
    if (i == 4) code += '-';
    code += kAlphabet[(bits >> (35 - 5 * i)) & 31];
  }
  return code;
}

}  // namespace aember::auth
