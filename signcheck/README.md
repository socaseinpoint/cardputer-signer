# signcheck: проверка подписи пользователя

ТЕСТОВЫЙ прототип: ключи в test-keys/ тестовые, прод-ключ только с Cardputer после eFuse. Формат: FORMAT.md. Хук здесь НЕ установлен.

Окружение: `.venv` (python 3.12 из uv + cryptography), системный brew python не используется. Запуск обёртки: `signcheck/signcheck` (чистый env, `python -I`).
Тесты: `signcheck/run-tests.sh`.

Команды:
- `signcheck keygen` создаёт test-keys/test.{key,pub}.json (помечены "test": true).
- `signcheck sign --kind perm --id demo-1 --text "git push main" [--choice yes]` эмулятор устройства, печатает ответ JSON.
- `signcheck verify <файл|-> --kind K --id I --text T [--expect-choice yes] [--pub ключ] [--revoked файл]`.

## Вызов verify из хука агента (пример для PreToolUse, не установлен)
Хук сам строит текст запроса, шлёт его на устройство, получает ответ и проверяет:

    TEXT="git push origin main"            # то, что показано пользователю
    # ... ответ устройства сохранён в $RESP (JSON одной строкой)
    OUT=$(printf '%s' "$RESP" | /abs/path/signcheck verify - \
          --kind perm --id "$SESSION_ID" --text "$TEXT" --expect-choice yes \
          --pub /Library/Application\ Support/signing/user.pub.json \
          --nonces /var/lib/signing/nonces.txt --journal .../signatures.jsonl)
    case $? in 0) exit 0 ;;                       # разрешить действие
              *) echo "$OUT" >&2; exit 2 ;; esac   # PreToolUse: код 2 блокирует вызов

Правила: нет ответа/таймаут/любой код кроме 0 = «не да». Путь к signcheck, ключ и nonce-хранилище в проде лежат в root-каталоге; по умолчанию здесь используется state/ рядом. Метку «подписано» ставить только по коду 0, а не по записи в журнале.
