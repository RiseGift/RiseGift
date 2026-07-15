#!/usr/bin/env python3
"""RiseGift — Provably Fair verifier.

Проверяет, что икс (crash_point) раунда честно выведен из server_seed,
который сервер закоммитил ДО раунда через SHA-256, и раскрыл ПОСЛЕ.

Использование:
    python3 verify.py <server_seed> <client_seed> <nonce> [expected_hash] [expected_crash]

Пример (данные берутся из окна "Provably Fair" в игре, после краха):
    python3 verify.py 3f9c...e21 RiseGift-Provably-Fair-v1 12345 \
        8a1b...  4.27
"""
import sys
import hmac
import hashlib


def sha256_hex(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def crash_from_seed(server_seed: str, client_seed: str, nonce: int) -> float:
    """Та же формула, что на сервере (bot.py::crash_from_seed).

    r берётся из HMAC-SHA256(server_seed, "client_seed:nonce"), поэтому по
    опубликованному SHA-256(server_seed) результат не предсказать — только проверить.
    ~5% раундов дают мгновенный крах 1.00, преимущество казны ~5%.
    """
    msg = f"{client_seed}:{nonce}".encode()
    digest = hmac.new(server_seed.encode(), msg, hashlib.sha256).hexdigest()
    r = int(digest[:16], 16) / float(1 << 64)   # равномерно [0, 1)
    if r < 0.05:
        return 1.0
    return max(1.0, min(1000.0, round(1 / (1 - r) * 0.95, 2)))


def main() -> int:
    if len(sys.argv) < 4:
        print(__doc__)
        return 2

    server_seed = sys.argv[1]
    client_seed = sys.argv[2]
    nonce = int(sys.argv[3])
    expected_hash = sys.argv[4] if len(sys.argv) > 4 else None
    expected_crash = float(sys.argv[5]) if len(sys.argv) > 5 else None

    commit = sha256_hex(server_seed)
    crash = crash_from_seed(server_seed, client_seed, nonce)

    print("server_seed :", server_seed)
    print("client_seed :", client_seed)
    print("nonce       :", nonce)
    print("SHA-256(seed):", commit)
    print("crash_point :", f"x{crash:.2f}")
    print("-" * 48)

    ok = True
    if expected_hash is not None:
        match = commit.lower() == expected_hash.lower()
        ok = ok and match
        print(f"[{'OK ' if match else 'FAIL'}] хеш совпал с опубликованным до раунда"
              if match else
              f"[FAIL] хеш НЕ совпал! ожидалось {expected_hash}")
    if expected_crash is not None:
        match = abs(crash - expected_crash) < 0.01
        ok = ok and match
        print(f"[{'OK ' if match else 'FAIL'}] икс совпал ({crash:.2f} vs {expected_crash:.2f})")

    if expected_hash is None and expected_crash is None:
        print("(передай expected_hash и expected_crash, чтобы получить вердикт)")
        return 0

    print("-" * 48)
    print("РЕЗУЛЬТАТ:", "✅ ЧЕСТНО — раунд подтверждён" if ok else "❌ НЕСОВПАДЕНИЕ")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
