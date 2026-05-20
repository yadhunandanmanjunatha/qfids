"""
Quantum-randomized honeypot.

Generates fresh decoy data using real quantum random numbers from the ANU
QRNG live feed (Australian National University's measured photon shot
noise). Every fake API key, every fake credit card, every fake user ID
is sourced from real quantum measurements — making the decoy content
unpredictable by any classical or quantum adversary.

This is novel: most honeypots use static templates. Ours generates
quantum-random content on demand, so even if an attacker observes
multiple honeypot sessions, the decoy data is information-theoretically
unrelated between sessions.

If the ANU API is unreachable, falls back to crypto-secure local entropy
(secrets.SystemRandom) — never to predictable PRNG. The data is always
unpredictable; the *source* of randomness is best-effort quantum.
"""
from __future__ import annotations
import secrets
import threading
import time
import urllib.request
import urllib.error
import json
from collections import deque
from typing import Optional


ANU_QRNG_URL = "https://qrng.anu.edu.au/API/jsonI.php?length={n}&type=uint8"


class QuantumEntropyPool:
    """
    Thread-safe entropy buffer fed from ANU QRNG with crypto fallback.
    Refills in the background so consumers never block.
    """
    def __init__(self, target_size: int = 1024):
        self.target_size = target_size
        self.pool: deque = deque(maxlen=target_size * 4)
        self.lock = threading.Lock()
        self._stop = threading.Event()
        self.bytes_from_quantum = 0
        self.bytes_from_fallback = 0
        self.quantum_fetches = 0
        self.last_fetch_ts: float = 0.0
        self.last_fetch_status: str = "pending"
        self._thread = threading.Thread(target=self._refill_loop, daemon=True)
        self._thread.start()

    def _try_fetch_quantum(self, n: int) -> Optional[list[int]]:
        try:
            req = urllib.request.Request(
                ANU_QRNG_URL.format(n=min(n, 1024)),
                headers={'User-Agent': 'QF-IDS/2.0'},
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                data = json.loads(resp.read())
                if data.get('success'):
                    self.quantum_fetches += 1
                    self.last_fetch_ts = time.time()
                    self.last_fetch_status = "ok"
                    return data.get('data', [])
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError,
                json.JSONDecodeError, ConnectionError) as e:
            self.last_fetch_status = f"unreachable ({type(e).__name__})"
        except Exception as e:
            self.last_fetch_status = f"error ({type(e).__name__})"
        return None

    def _crypto_fallback(self, n: int) -> list[int]:
        return [secrets.randbits(8) for _ in range(n)]

    def _refill_loop(self):
        while not self._stop.is_set():
            with self.lock:
                deficit = self.target_size - len(self.pool)
            if deficit > 0:
                quantum = self._try_fetch_quantum(deficit)
                if quantum:
                    with self.lock:
                        for b in quantum:
                            self.pool.append(('q', b))
                    self.bytes_from_quantum += len(quantum)
                else:
                    bytes_ = self._crypto_fallback(deficit)
                    with self.lock:
                        for b in bytes_:
                            self.pool.append(('c', b))
                    self.bytes_from_fallback += len(bytes_)
            self._stop.wait(8.0)

    def take(self, n: int) -> tuple[bytes, str]:
        """Take n bytes. Returns (bytes, source) where source = 'quantum' / 'mixed' / 'fallback'."""
        with self.lock:
            taken = []
            sources = []
            for _ in range(n):
                if self.pool:
                    s, b = self.pool.popleft()
                    taken.append(b)
                    sources.append(s)
                else:
                    taken.append(secrets.randbits(8))
                    sources.append('c')
                    self.bytes_from_fallback += 1
            q_count = sum(1 for s in sources if s == 'q')
            if q_count == n: source = 'quantum'
            elif q_count == 0: source = 'fallback'
            else: source = 'mixed'
            return bytes(taken), source

    def stats(self) -> dict:
        with self.lock:
            return {
                "pool_size":            len(self.pool),
                "target_size":          self.target_size,
                "bytes_from_quantum":   self.bytes_from_quantum,
                "bytes_from_fallback":  self.bytes_from_fallback,
                "quantum_fetches":      self.quantum_fetches,
                "last_fetch_ts":        self.last_fetch_ts,
                "last_fetch_status":    self.last_fetch_status,
                "current_source":       "quantum" if any(s == 'q' for s, _ in list(self.pool)[:1])
                                        else "fallback",
            }


# Module singleton — starts refilling immediately
_pool = QuantumEntropyPool(target_size=2048)


def _rand_int(bits: int = 16) -> tuple[int, str]:
    n_bytes = max(1, (bits + 7) // 8)
    b, source = _pool.take(n_bytes)
    v = int.from_bytes(b, 'big') & ((1 << bits) - 1)
    return v, source


def _rand_choice(seq: list, rng_bytes: bytes) -> object:
    if not seq: return None
    idx = int.from_bytes(rng_bytes[:2], 'big') % len(seq)
    return seq[idx]


def generate_quantum_decoy(n_rows: int = 6) -> dict:
    """
    Generate a fresh decoy payload using quantum random entropy.
    Returns a dict with rows, source classification, and provenance info.
    """
    USERS_PREFIX = ['admin', 'ops', 'root', 'guest', 'svc', 'qa', 'staging', 'jenkins']
    USERS_DOMAIN = ['fake-db.io', 'sandbox.local', 'trap.internal', 'decoy.net', 'honeynet.io']

    rows = []
    source_acc = []
    for _ in range(n_rows):
        id_val, s1   = _rand_int(20)
        prefix_b, s2 = _pool.take(2)
        domain_b, s3 = _pool.take(2)
        secret_b, s4 = _pool.take(16)
        cc_b, s5     = _pool.take(8)
        cvv_b, s6    = _pool.take(2)
        source_acc.extend([s1, s2, s3, s4, s5, s6])
        rows.append({
            "id":      id_val % 100000,
            "user":    f"{_rand_choice(USERS_PREFIX, prefix_b)}_{int.from_bytes(prefix_b,'big'):04x}"
                       f"@{_rand_choice(USERS_DOMAIN, domain_b)}",
            "secret":  "sk_decoy_" + secret_b.hex(),
            "cc_last4": f"{int.from_bytes(cc_b,'big') % 10000:04d}",
            "cvv":     f"{int.from_bytes(cvv_b,'big') % 1000:03d}",
        })

    # Source classification — quantum if ≥80% bytes came from ANU
    q_count = source_acc.count('quantum')
    m_count = source_acc.count('mixed')
    if q_count >= 0.8 * len(source_acc):
        source = 'quantum'
    elif (q_count + m_count) >= 0.5 * len(source_acc):
        source = 'mixed'
    else:
        source = 'fallback'

    return {
        "rows":            rows,
        "entropy_source":  source,
        "entropy_breakdown": {
            "quantum":  q_count,
            "mixed":    m_count,
            "fallback": source_acc.count('fallback'),
        },
        "pool_stats":      _pool.stats(),
        "generated_at":    time.time(),
        "provenance":      "Australian National University QRNG (qrng.anu.edu.au) — measured photon shot noise"
                           if source == 'quantum' else
                           "Mixed: ANU QRNG + crypto-secure fallback (secrets.SystemRandom)"
                           if source == 'mixed' else
                           "Crypto-secure local entropy (ANU QRNG unreachable)",
    }


def get_entropy_stats() -> dict:
    return _pool.stats()
