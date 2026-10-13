# signer v0 (Cardputer ADV). TEST KEY, no eFuse

The ed25519 key is generated on the device at first boot; the secret sits in NVS in plain form (prototype) and only `pubkey` is ever sent out. Signature format: ../../signcheck/FORMAT.md. Channels: USB-serial 115200 and BLE (same protocol, JSON lines terminated by `\n`). The device uses its own BLE address (base MAC stored in NVS); otherwise macOS reports CBError 14 because of a stale pairing.

Requests:
- `{"cmd":"pubkey"}` -> `{"pubkey":"<b64>","fp":"<16 hex>","alg":"ed25519","test":true}`
- `{"cmd":"sign","v":"v1","kind":"perm","id":"..","nonce":"<16..64 hex>","iat":N,"exp":N,"text":"<ASCII 1..156>"}` -> the device shows the request and waits 60 s for a press: the physical BtnA button (GPIO0, on the side) = choice yes (only after scrolling to the end of the text; scroll with the `;` and `.` keys), the `n` key = no (there is no `y` key). Reply: `{"msg":{..},"sig":"..","fp":".."}`. On timeout or a bad field: `{"error":"timeout|bad_*|busy","id":..}` and no signature.

Build and flash: `pio run -t upload --upload-port /dev/cu.usbmodemXXXX`
Host script: ../../tools/cardputer-sign [--ble] pubkey|sign (checks the reply with `signcheck verify` against the saved key signcheck/test-keys/device.pub.json).

## Confirmation by button (BtnA)
- "Yes" is given only by the physical BtnA button (GPIO0). Safeguards: presses during the first 1.5 s after the request is shown are ignored; only a new press after a release counts (a button held down at the moment of display does not); "yes" is accepted only after scrolling to the end.
- GPIO0 is the ESP32-S3 boot button: if it is held while the board resets, the board enters the bootloader (blank screen, firmware does not start). Opening the serial port resets the board, so do not hold the button when starting `cardputer-sign`; press it only when a request is on the screen.
