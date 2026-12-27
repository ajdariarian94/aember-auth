/**
 * @file claim-code.h
 * @brief The code a device shows so that an admin can claim it in the fleet
 *        (`aember-fleet claim XXXX-XXXX`).
 *
 * base32 (RFC 4648 alphabet) of the first 40 bits of
 * SHA-256("aember-claim-v1\n" + the device's raw Ed25519 public key), as
 * XXXX-XXXX. aember-fleet's server computes the same
 * (`security.claim_code`): change both together.
 */
#pragma once

#include <string>

#include <aember-auth/device-key.h>

namespace aember::auth {

std::string ClaimCode(const DeviceKey::PublicKey& public_key);

}  // namespace aember::auth
