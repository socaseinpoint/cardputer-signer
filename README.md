# cardputer-signer

A hardware approval signer for AI agents, running on the M5 Cardputer ADV.

When an agent wants to do something risky (for example `git push origin main`), it sends the exact action text to the device. The device shows the text on its screen, and only a physical button press by a human produces a signature. The agent-side hook then verifies the signature with `signcheck` and proceeds only on an explicit "yes". No answer, a timeout, or any verification failure means "no".

## How it works

- An ed25519 key pair is generated on the device on first boot. The private key never leaves the device; only the public key can be read out (`pubkey` command).
- Approval is physical: the request text must be scrolled to the end, and "yes" is the BtnA hardware button (a press during the first 1.5 s after the request is shown is ignored). The keyboard can only answer "no".
- The signed message covers kind, id, choice, nonce, issue/expiry time and the full request text, so the signature is bound to exactly what the human saw.
- `signcheck verify` checks the signature, that kind/id/text match what the agent asked, the time window, and that the nonce was not used before. Altered text is rejected as `bad_sig`; a re-submitted answer is rejected as `replay`.
- Transports: USB serial (115200) and BLE, same line-based JSON protocol.

## Layout

- `firmware/signer/` - PlatformIO firmware for the Cardputer ADV.
- `signcheck/` - verifier, a device emulator for tests (`signcheck sign`, test keys only), and tests.
- `tools/cardputer-sign` - host client: sends a request to the device and verifies the reply. `--save-response PATH` stores the signed reply.
- `tools/forgery-check` - takes a saved reply, checks that tampered text gives `bad_sig` and a repeat gives `replay`.

## Build and flash

    cd firmware/signer
    pio run -t upload --upload-port /dev/cu.usbmodemXXXX

Needs [PlatformIO](https://platformio.org/). Dependencies (M5Cardputer, M5Unified, ArduinoJson, NimBLE-Arduino, Crypto) are in `platformio.ini`.

## Host tools

Create a Python 3.12 venv with `cryptography` (and `pyserial`, `bleak` for the device client) as `.venv` next to the wrappers, or edit the wrappers to point at your interpreter.

    tools/cardputer-sign pubkey --save        # trust the device key once
    tools/cardputer-sign sign --kind perm --id demo-1 --text "git push origin main"
    signcheck/run-tests.sh                    # needs pytest in signcheck/.venv

## Protocol

See [signcheck/FORMAT.md](signcheck/FORMAT.md) for the signed message format and verification rules.

## Limitations

This is a prototype. The private key is stored in ESP32 NVS in plain form: no flash encryption, no secure boot, no eFuse protection. Anyone with physical access and a USB cable can extract it. Do not treat it as a production trust anchor. Keys marked `test: true` are rejected for the `go` kind.

## License

MIT, see [LICENSE](LICENSE).
