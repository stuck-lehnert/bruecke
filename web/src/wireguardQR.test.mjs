import assert from 'node:assert/strict'
import test from 'node:test'
import jsQR from 'jsqr'
import { encodeWireGuardQR } from './features/enrollment/wireguardQR.js'

const config = `[Interface]
PrivateKey = AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
Address = 10.77.0.2/32, fd77::2/128
DNS = 10.77.0.1, intern.example

[Peer]
PublicKey = EBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8=
Endpoint = vpn.example:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
`

test('the WireGuard QR code decodes to the exact downloadable configuration', () => {
  const { size, data } = encodeWireGuardQR(config)
  const scale = 5
  const width = size * scale
  const pixels = new Uint8ClampedArray(width * width * 4).fill(255)

  for (let y = 0; y < width; y++) {
    for (let x = 0; x < width; x++) {
      if (data[Math.floor(y / scale)][Math.floor(x / scale)]) {
        const offset = (y * width + x) * 4
        pixels.fill(0, offset, offset + 3)
      }
    }
  }

  const decoded = jsQR(pixels, width, width, { inversionAttempts: 'dontInvert' })

  assert.ok(decoded, 'the generated QR code can be scanned')
  assert.deepEqual(Buffer.from(decoded.binaryData), Buffer.from(config))
})

test('oversized configurations cannot be encoded as a single QR code', () => {
  assert.throws(() => encodeWireGuardQR(config.repeat(20)), RangeError)
})
