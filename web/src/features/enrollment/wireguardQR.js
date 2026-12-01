import { encode } from 'uqr'

export function encodeWireGuardQR(config) {
  // Keep the four-module quiet zone scanners expect on every side of the code.
  return encode(config, { border: 4, boostEcc: true })
}
