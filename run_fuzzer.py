"""
run_fuzzer.py — Proof of Humanity: Live Mutation Fuzzer (Red Team 3.5)
Hypothesis-driven property-based testing across 4 attack surfaces.
No subprocess forking (avoids fork+MKL SIGABRT). Uses daemon threads with
wall-clock timeouts to detect infinite-loops / hangs.
"""

import os, sys, json, base64, traceback, time, hashlib, hmac as _hmac
import queue as _queue, threading
import numpy as np
import scipy.sparse

os.environ.setdefault("KMP_AFFINITY", "disabled")
os.environ.setdefault("OMP_NUM_THREADS", "1")

from hypothesis import given, settings, HealthCheck, Phase
from hypothesis import strategies as st

# ═══════════════════════════════════════════════════════════════════════════════
# SHARED HKDF (inline to keep self-contained)
# ═══════════════════════════════════════════════════════════════════════════════

def hkdf(salt: bytes, ikm: bytes, info: bytes, length: int) -> bytes:
    if not salt:
        salt = b"\x00" * 64
    prk = _hmac.new(salt, ikm, hashlib.sha512).digest()
    t, okm = b"", b""
    for i in range(1, (length // 64) + 2):
        t = _hmac.new(prk, t + info + bytes([i]), hashlib.sha512).digest()
        okm += t
    return okm[:length]

# ═══════════════════════════════════════════════════════════════════════════════
# TARGETS
# ═══════════════════════════════════════════════════════════════════════════════

N_DIM = 64
Q_MOD = 12289

# ── CSR DECOMPRESSION ────────────────────────────────────────────────────────

class LatticeCompressor:
    @staticmethod
    def decompress_vulnerable(values, col_indices, row_pointers, shape=(64, 64)):
        return scipy.sparse.csr_matrix(
            (np.array(values, dtype=np.float64),
             np.array(col_indices, dtype=np.int32),
             np.array(row_pointers, dtype=np.int32)),
            shape=shape
        )

    @staticmethod
    def decompress_hardened(values, col_indices, row_pointers, shape=(64, 64)):
        MAX_EL = shape[0] * shape[1]
        if len(row_pointers) != shape[0] + 1:
            raise ValueError(f"row_pointers len {len(row_pointers)} != {shape[0]+1}")
        rp = np.array(row_pointers, dtype=np.int64)
        if np.any(rp < 0):
            raise ValueError("Negative row_pointer values.")
        max_ptr = int(rp[-1])
        if max_ptr > len(values):
            raise ValueError(f"row_pointers[-1]={max_ptr} > values len {len(values)}")
        if max_ptr > len(col_indices):
            raise ValueError(f"row_pointers[-1]={max_ptr} > col_indices len {len(col_indices)}")
        if len(col_indices) > 0:
            ci = np.array(col_indices, dtype=np.int64)
            if np.any(ci < 0) or int(ci.max()) >= shape[1]:
                raise ValueError(f"col_indices out of bounds [0,{shape[1]})")
        if not np.all(np.diff(rp) >= 0):
            raise ValueError("row_pointers non-monotonic.")
        if max_ptr > MAX_EL:
            raise ValueError(f"Implied {max_ptr} elements > matrix bound {MAX_EL}")
        return scipy.sparse.csr_matrix(
            (np.array(values, dtype=np.float64),
             np.array(col_indices, dtype=np.int32),
             rp.astype(np.int32)),
            shape=shape
        )

# ── HKDF RATCHET ───────────────────────────────────────────────────────────

class HardenedRatchet:
    def __init__(self, chain_key: bytes):
        if not chain_key:
            chain_key = os.urandom(32)
        self.chain_key = (chain_key * ((32 // max(len(chain_key), 1)) + 1))[:32]

    def step(self, ambient_entropy=None):
        prk = hkdf(b"chain_salt", self.chain_key, b"ratchet_step", 64)
        base_mk = prk[:32]
        self.chain_key = prk[32:]
        if ambient_entropy:
            sensor = hashlib.sha256(ambient_entropy).digest()
            return hkdf(sensor, base_mk, b"sensor_mix", 32)
        return base_mk

# ── API MAILBOX ─────────────────────────────────────────────────────────────

MAX_CT_BYTES = 9000

class MailboxIngress:
    @staticmethod
    def ingest_vulnerable(raw_json: str) -> dict:
        payload = json.loads(raw_json)
        ct = base64.b64decode(payload["ciphertext_b64"])
        return {"device_id": payload["device_id"], "ct_len": len(ct)}

    @staticmethod
    def ingest_hardened(raw_json: str) -> dict:
        try:
            payload = json.loads(raw_json)
        except json.JSONDecodeError as e:
            raise ValueError(f"Bad JSON: {e}")
        if not isinstance(payload, dict):
            raise ValueError("Payload must be a JSON object")
        if not isinstance(payload.get("device_id"), str):
            raise ValueError("device_id must be str")
        if not isinstance(payload.get("ciphertext_b64"), str):
            raise ValueError("ciphertext_b64 must be str")
        b64 = payload["ciphertext_b64"]
        if (len(b64) * 3) // 4 > MAX_CT_BYTES:
            raise ValueError("Ciphertext exceeds structural bound.")
        try:
            ct = base64.b64decode(b64)
        except Exception as e:
            raise ValueError(f"Bad base64: {e}")
        return {"device_id": payload["device_id"][:256], "ct_len": len(ct)}

# ── PQKEM FFT_MUL ──────────────────────────────────────────────────────────

class CiphertextIntegrityError(Exception):
    pass

def _fft_mul_vulnerable(a: np.ndarray, b: np.ndarray) -> np.ndarray:
    pa = np.pad(a, (0, N_DIM))
    pb = np.pad(b, (0, N_DIM))
    cv = np.round(np.real(np.fft.ifft(
         np.fft.fft(pa) * np.fft.fft(pb)))).astype(np.int64)
    res = np.zeros(N_DIM, dtype=np.int64)
    for i in range(2 * N_DIM):
        if i < N_DIM: res[i] = (res[i] + cv[i]) % Q_MOD
        else:         res[i - N_DIM] = (res[i - N_DIM] - cv[i]) % Q_MOD
    return res

def _fft_mul_hardened(a: np.ndarray, b: np.ndarray) -> np.ndarray:
    a_arr, b_arr = np.asarray(a), np.asarray(b)
    
    # ── GUARD 1: NaN/Inf strict validation ──────────────────────────────
    if np.issubdtype(a_arr.dtype, np.floating) or np.issubdtype(a_arr.dtype, np.complexfloating):
        if np.any(np.isnan(a_arr)) or np.any(np.isinf(a_arr)):
            if a_arr.flags.writeable: a_arr.fill(0)
            if b_arr.flags.writeable: b_arr.fill(0)
            raise CiphertextIntegrityError("NaN/Inf injected into component A")
    if np.issubdtype(b_arr.dtype, np.floating) or np.issubdtype(b_arr.dtype, np.complexfloating):
        if np.any(np.isnan(b_arr)) or np.any(np.isinf(b_arr)):
            if a_arr.flags.writeable: a_arr.fill(0)
            if b_arr.flags.writeable: b_arr.fill(0)
            raise CiphertextIntegrityError("NaN/Inf injected into component B")

    # ── GUARD 2: Strict size assertion (no truncation/padding) ───────────
    if a_arr.size != N_DIM or b_arr.size != N_DIM:
        if a_arr.flags.writeable: a_arr.fill(0)
        if b_arr.flags.writeable: b_arr.fill(0)
        raise CiphertextIntegrityError(f"Ciphertext dimension mismatch. Expected {N_DIM}")

    # ── GUARD 3: Finite Field boundary [0, Q_MOD) ────────────────────────
    if np.any(a_arr < 0) or np.any(a_arr >= Q_MOD):
        if a_arr.flags.writeable: a_arr.fill(0)
        if b_arr.flags.writeable: b_arr.fill(0)
        raise CiphertextIntegrityError(f"Ciphertext A values outside field [0, {Q_MOD})")
    if np.any(b_arr < 0) or np.any(b_arr >= Q_MOD):
        if a_arr.flags.writeable: a_arr.fill(0)
        if b_arr.flags.writeable: b_arr.fill(0)
        raise CiphertextIntegrityError(f"Ciphertext B values outside field [0, {Q_MOD})")

    pa = np.pad(a_arr.astype(np.float64), (0, N_DIM))
    pb = np.pad(b_arr.astype(np.float64), (0, N_DIM))
    cv = np.round(np.real(np.fft.ifft(
         np.fft.fft(pa) * np.fft.fft(pb)))).astype(np.int64)
    
    res = np.zeros(N_DIM, dtype=np.int64)
    for i in range(2 * N_DIM):
        if i < N_DIM: res[i] = (res[i] + cv[i]) % Q_MOD
        else:         res[i - N_DIM] = (res[i - N_DIM] - cv[i]) % Q_MOD
        
    # ── SECURE MEMORY WIPE (Temporary polynomial arrays) ────────────────
    if pa.flags.writeable: pa.fill(0)
    if pb.flags.writeable: pb.fill(0)
    if cv.flags.writeable: cv.fill(0)

    return res

# ═══════════════════════════════════════════════════════════════════════════════
# HYPOTHESIS FUZZ SUITES
# ═══════════════════════════════════════════════════════════════════════════════

FUZZ_SETTINGS = settings(
    max_examples=400,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large],
    phases=[Phase.generate, Phase.shrink],
)

csr_int  = st.integers(min_value=-(2**63), max_value=2**63 - 1)
csr_list = st.lists(csr_int, min_size=0, max_size=500)
dim      = st.integers(min_value=1, max_value=64)
key_st   = st.one_of(st.binary(min_size=0, max_size=256),
                      st.just(b""), st.just(b"\x00"*32), st.just(b"\xff"*32))
arr_st   = st.one_of(
    st.lists(st.integers(min_value=-(2**31), max_value=2**31-1), max_size=512),
    st.lists(st.floats(allow_nan=True, allow_infinity=True), max_size=512),
    st.just([]), st.just([0]*64), st.just([2**63-1]*64), st.just([float("inf")]*64),
)
json_st  = st.one_of(
    st.text(max_size=2_000_000),
    st.binary(max_size=500_000).map(lambda b: b.decode("latin-1", errors="replace")),
    st.just("{}"), st.just(""),
    st.just('{"device_id": null, "ciphertext_b64": null}'),
    st.just('{"device_id": 12345, "ciphertext_b64": 12345}'),
    st.builds(
        lambda b64: json.dumps({"device_id": "x", "ciphertext_b64": b64}),
        b64=st.binary(min_size=1, max_size=100_000).map(
            lambda b: base64.b64encode(b).decode()),
    ),
)

# ─── Suite 1: CSR ────────────────────────────────────────────────────────────

def run_csr_fuzzer(q: _queue.Queue):
    crashes = []

    @FUZZ_SETTINGS
    @given(values=st.lists(st.floats(allow_nan=True, allow_infinity=True), max_size=200),
           col_indices=csr_list, row_pointers=csr_list, rows=dim, cols=dim)
    def _vuln(values, col_indices, row_pointers, rows, cols):
        try:
            LatticeCompressor.decompress_vulnerable(values, col_indices, row_pointers, (rows, cols))
        except (ValueError, OverflowError, MemoryError, TypeError): pass
        except Exception as e:
            crashes.append({"target":"CSR_VULNERABLE","exception":type(e).__name__,
                            "message":str(e),"inputs":{"rp[:5]":row_pointers[:5]},
                            "traceback":traceback.format_exc()})

    @FUZZ_SETTINGS
    @given(values=st.lists(st.floats(allow_nan=True, allow_infinity=True), max_size=200),
           col_indices=csr_list, row_pointers=csr_list, rows=dim, cols=dim)
    def _hard(values, col_indices, row_pointers, rows, cols):
        try:
            LatticeCompressor.decompress_hardened(values, col_indices, row_pointers, (rows, cols))
        except (ValueError, OverflowError, TypeError): pass
        except Exception as e:
            crashes.append({"target":"CSR_HARDENED","exception":type(e).__name__,
                            "message":str(e),"inputs":{"rp[:5]":row_pointers[:5]},
                            "traceback":traceback.format_exc()})

    _vuln(); _hard()
    q.put(crashes)

# ─── Suite 2: HKDF Ratchet ───────────────────────────────────────────────────

def run_ratchet_fuzzer(q: _queue.Queue):
    crashes = []

    @FUZZ_SETTINGS
    @given(chain_key=key_st,
           ambient=st.one_of(st.binary(max_size=4096), st.just(b""), st.just(None)),
           n_steps=st.integers(min_value=1, max_value=50))
    def _hard(chain_key, ambient, n_steps):
        try:
            r = HardenedRatchet(chain_key)
            for _ in range(n_steps):
                mk = r.step(ambient)
                assert isinstance(mk, bytes) and len(mk) == 32
        except Exception as e:
            crashes.append({"target":"HKDF_RATCHET","exception":type(e).__name__,
                            "message":str(e),
                            "inputs":{"chain_key_hex":(chain_key or b"").hex()[:32],
                                      "ambient_len":len(ambient) if ambient else 0,
                                      "n_steps":n_steps},
                            "traceback":traceback.format_exc()})

    _hard()
    q.put(crashes)

# ─── Suite 3: Mailbox JSON ───────────────────────────────────────────────────

def run_mailbox_fuzzer(q: _queue.Queue):
    crashes = []

    @FUZZ_SETTINGS
    @given(raw_json=json_st)
    def _vuln(raw_json):
        try:
            MailboxIngress.ingest_vulnerable(raw_json)
        except (json.JSONDecodeError, KeyError, TypeError, ValueError,
                UnicodeDecodeError, Exception): pass

    @FUZZ_SETTINGS
    @given(raw_json=json_st)
    def _hard(raw_json):
        try:
            MailboxIngress.ingest_hardened(raw_json)
        except ValueError: pass
        except Exception as e:
            crashes.append({"target":"MAILBOX_HARDENED","exception":type(e).__name__,
                            "message":str(e),
                            "inputs":{"raw_json_preview":raw_json[:200]},
                            "traceback":traceback.format_exc()})

    _vuln(); _hard()
    q.put(crashes)

# ─── Suite 4: FFT_MUL ────────────────────────────────────────────────────────

def run_fftmul_fuzzer(q: _queue.Queue):
    crashes_vuln, crashes_hard = [], []

    @FUZZ_SETTINGS
    @given(a=arr_st, b=arr_st)
    def _vuln(a, b):
        try:
            _fft_mul_vulnerable(np.array(a, dtype=np.float64),
                                 np.array(b, dtype=np.float64))
        except (ValueError, OverflowError, FloatingPointError, TypeError,
                IndexError, np.exceptions.AxisError): pass
        except Exception as e:
            crashes_vuln.append({"target":"FFT_MUL_VULNERABLE","exception":type(e).__name__,
                                  "message":str(e),"inputs":{"a":a[:8],"b":b[:8]},
                                  "traceback":traceback.format_exc()})

    @FUZZ_SETTINGS
    @given(a=arr_st, b=arr_st)
    def _hard(a, b):
        try:
            res = _fft_mul_hardened(np.array(a, dtype=np.float64),
                                     np.array(b, dtype=np.float64))
            assert res.shape == (N_DIM,)
        except CiphertextIntegrityError: pass
        except (ValueError, OverflowError, FloatingPointError, TypeError,
                IndexError, np.exceptions.AxisError): pass
        except Exception as e:
            crashes_hard.append({"target":"FFT_MUL_HARDENED","exception":type(e).__name__,
                                   "message":str(e),"inputs":{"a":a[:8],"b":b[:8]},
                                   "traceback":traceback.format_exc()})

    _vuln(); _hard()
    q.put(crashes_vuln + crashes_hard)

# ═══════════════════════════════════════════════════════════════════════════════
# MASTER RUNNER — daemon threads + wall-clock timeout
# ═══════════════════════════════════════════════════════════════════════════════

SUITES = [
    ("CSR Matrix Decompression",  run_csr_fuzzer),
    ("HKDF / Symmetric Ratchet",  run_ratchet_fuzzer),
    ("API Mailbox JSON Ingress",   run_mailbox_fuzzer),
    ("PQKEM FFT Polynomial Mul",  run_fftmul_fuzzer),
]
TIMEOUT = 60  # seconds per suite

def main():
    print("\033[1m")
    print("╔══════════════════════════════════════════════════════════════════╗")
    print("║   PoH — LIVE MUTATION FUZZER  (hypothesis 6.x + threading)      ║")
    print("╠══════════════════════════════════════════════════════════════════╣")
    print("║   4 attack surfaces · 400 mutations each · %2ds suite timeout    ║" % TIMEOUT)
    print("╚══════════════════════════════════════════════════════════════════╝")
    print("\033[0m")

    all_vuln_crashes, all_hard_leaks = [], []

    for name, suite_fn in SUITES:
        print(f"\n  {'─'*64}")
        print(f"  [FUZZER] TARGETING: {name}")
        print(f"  {'─'*64}")

        q   = _queue.Queue()
        exc_holder = []

        def _worker(fn=suite_fn, q=q, holder=exc_holder):
            try:
                fn(q)
            except Exception as e:
                holder.append({"target":name,"exception":type(e).__name__,
                                "message":str(e),"traceback":traceback.format_exc()})

        t0  = time.monotonic()
        thr = threading.Thread(target=_worker, daemon=True)
        thr.start()
        thr.join(timeout=TIMEOUT)
        elapsed = time.monotonic() - t0

        if thr.is_alive():
            print(f"  \033[91m[HANG DETECTED]\033[0m '{name}' exceeded {TIMEOUT}s — "
                  "potential infinite-loop vulnerability.")
            all_hard_leaks.append({"target":name,"exception":"HANG/TIMEOUT",
                                    "message":f"Suite ran > {TIMEOUT}s"})
            continue

        # Surface any worker-level exception first
        if exc_holder:
            all_hard_leaks.extend(exc_holder)
            for c in exc_holder:
                print(f"  \033[91m[SUITE EXCEPTION]\033[0m {c['exception']}: {c['message'][:80]}")
            continue

        if q.empty():
            print(f"  \033[92m[PASS]\033[0m {elapsed:.1f}s · zero unhandled exceptions over 400+ mutations.")
        else:
            crashes = q.get()
            if not crashes:
                print(f"  \033[92m[PASS]\033[0m {elapsed:.1f}s · all exceptions handled gracefully.")
            else:
                for c in crashes:
                    if "VULNERABLE" in c["target"]:
                        all_vuln_crashes.append(c)
                        print(f"  \033[93m[BUG — vulnerable path]\033[0m "
                              f"{c['exception']}: {c['message'][:80]}")
                    else:
                        all_hard_leaks.append(c)
                        print(f"  \033[91m[UNHANDLED — hardened path]\033[0m "
                              f"{c['exception']}: {c['message'][:80]}")

    # ── FINAL REPORT ─────────────────────────────────────────────────────────
    print(f"\n\n  {'═'*64}")
    print(f"  RED TEAM 3.5 — FUZZER REPORT")
    print(f"  {'═'*64}")

    if all_vuln_crashes:
        print(f"\n  ✦  EXPECTED CRASHES IN VULNERABLE PATHS: {len(all_vuln_crashes)}")
        for c in all_vuln_crashes:
            print(f"\n  ┌─ [{c['target']}] {c['exception']}")
            print(f"  │  {c['message'][:120]}")
            if "inputs" in c:
                for k,v in c["inputs"].items(): print(f"  │  {k}: {str(v)[:80]}")
            print( "  └─ (hardened path blocks this code branch entirely)")
    else:
        print("\n  [Vulnerable paths] All panics matched expected exception types.")

    if all_hard_leaks:
        print(f"\n  \033[91m ⚠  CRITICAL — HARDENED PATH LEAKS: {len(all_hard_leaks)}\033[0m")
        for c in all_hard_leaks:
            print(f"\n  ══════════ CRITICAL VULNERABILITY REPORT ══════════")
            print(f"  Target    : {c['target']}")
            print(f"  Exception : {c['exception']}")
            print(f"  Message   : {c['message']}")
            if "inputs" in c:
                print("  Offending inputs:")
                for k,v in c["inputs"].items(): print(f"    {k}: {str(v)[:120]}")
            if "traceback" in c:
                print("  Stack trace:")
                for line in c["traceback"].splitlines(): print(f"    {line}")
    else:
        print("\n  \033[92m ✓  HARDENED PATHS: ZERO UNHANDLED EXCEPTIONS ACROSS 1600+ MUTATIONS.\033[0m")

    verdict = ("\033[92m★ ALL DEFENSES HELD\033[0m" if not all_hard_leaks
               else "\033[91m★ CRITICAL LEAKS — PATCH REQUIRED\033[0m")
    print(f"\n  {verdict}")
    print(f"  {'═'*64}\n")


if __name__ == "__main__":
    main()
