# signcheck: verify a human's approval signature

TEST prototype: the keys in test-keys/ are test keys; a production key must come from the Cardputer after eFuse protection. Format: FORMAT.md. No hook is installed here.

Environment: `.venv` (Python 3.12 with `cryptography`). Run the wrapper as `signcheck/signcheck` (clean env, `python -I`).
Tests: `signcheck/run-tests.sh`.

Commands:
- `signcheck keygen` creates test-keys/test.{key,pub}.json (marked `"test": true`).
- `signcheck sign --kind perm --id demo-1 --text "git push main" [--choice yes]` is a device emulator; it prints the JSON reply.
- `signcheck verify <file|-> --kind K --id I --text T [--expect-choice yes] [--pub key] [--revoked file]`.

## Calling verify from an agent hook (PreToolUse example, not installed)
The hook builds the request text itself, sends it to the device, receives the reply and verifies it:

    TEXT="git push origin main"            # what was shown to the human
    # ... the device reply is stored in $RESP (single-line JSON)
    OUT=$(printf '%s' "$RESP" | /abs/path/signcheck verify - \
          --kind perm --id "$SESSION_ID" --text "$TEXT" --expect-choice yes \
          --pub /Library/Application\ Support/signing/user.pub.json \
          --nonces /var/lib/signing/nonces.txt --journal .../signatures.jsonl)
    case $? in 0) exit 0 ;;                       # allow the action
              *) echo "$OUT" >&2; exit 2 ;; esac   # PreToolUse: exit 2 blocks the call

Rules: no reply, a timeout, or any exit code other than 0 means "no". In production the signcheck path, the key and the nonce store should live in a root-owned directory; by default the state/ directory next to the script is used. Mark an action as "signed" only on exit code 0, never based on a journal entry.
