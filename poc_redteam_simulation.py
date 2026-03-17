"""
Proof of Humanity — Red Team Live Simulation & Security Audit
Four async actors: Relay, Alice (Blue Team), Bob (Blue Team), Eve (Red Team).

MODULE 1: Localhost Network Topology  (asyncio queues, simulating TCP)
MODULE 2: Attack Vectors              (Replay, Desync Drop, Forged Injection)
MODULE 3: Repair & Healing Engine     (Skipped-Key Cache, Asymmetric Reset)
MODULE 4: Automated Security Audit    (Patch Report)

Architecture:
  Alice ──► Relay ──► [Eve MITM] ──► Bob
  Bob   ──────────────────────────► Alice  (reverse path, no MITM)
"""

import asyncio
import os
import json
import base64
import hashlib
import hmac
import time
import numpy as np
from typing import Optional
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305


# ──────────────────────────────────────────────────────────────────────────────
# GLOBAL AUDIT TRACKING
# ──────────────────────────────────────────────────────────────────────────────

AUDIT_LOG: list[str] = []
PATCH_LOG: list[dict] = []
SIM_START = time.perf_counter()

def log(actor: str, msg: str, level: str = "INFO"):
    colors = {
        "INFO":  "\033[37m",
        "SEND":  "\033[94m",
        "RECV":  "\033[92m",
        "WARN":  "\033[93m",
        "ATK":   "\033[91;1m",
        "BLOCK": "\033[91m",
        "HEAL":  "\033[95;1m",
        "AUDIT": "\033[96m",
    }
    c = colors.get(level, "\033[37m")
    R = "\033[0m"
    ts = f"{time.perf_counter() - SIM_START:5.2f}s"
    line = f"  [{ts}] [{actor:<5}] [{level:<5}] {msg}"
    print(c + line + R)
    AUDIT_LOG.append(f"[{level}] [{actor}] {msg}")


# Custom exceptions
class ReplayAttackError(Exception): pass
class DesyncError(Exception): pass
class ForgeryError(Exception): pass


# ──────────────────────────────────────────────────────────────────────────────
# LATTICE MATH (n=512 for simulation speed, architecture is n=2048 in prod)
# ──────────────────────────────────────────────────────────────────────────────

N_DIM  = 512
Q_MOD  = 12289   # NTT-friendly prime: 12289 ≡ 1 (mod 2·512) ✓
HALF_Q = Q_MOD // 2
ETA    = 1   # Keeps noise << HALF_Q/2 so KEM decoding is always correct


def hkdf_sha512(salt: bytes, ikm: bytes, info: bytes, length: int) -> bytes:
    salt = salt or b'\x00' * 64
    prk = hmac.new(salt, ikm, hashlib.sha512).digest()
    t, okm, i = b"", b"", 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha512).digest()
        okm += t
        i += 1
    return okm[:length]


class RqOps:
    @staticmethod
    def add(a, b):  return (a + b) % Q_MOD
    @staticmethod
    def sub(a, b):  return (a - b) % Q_MOD

    @staticmethod
    def mul(a: np.ndarray, b: np.ndarray) -> np.ndarray:
        pa = np.pad(a, (0, N_DIM))
        pb = np.pad(b, (0, N_DIM))
        cv = np.round(np.real(np.fft.ifft(
            np.fft.fft(pa) * np.fft.fft(pb)))).astype(np.int64)
        res = np.zeros(N_DIM, dtype=np.int64)
        for i in range(2 * N_DIM):
            if i < N_DIM: res[i]         = (res[i] + cv[i]) % Q_MOD
            else:         res[i - N_DIM] = (res[i - N_DIM] - cv[i]) % Q_MOD
        return res.astype(int)


class PQKEM:
    """512-dimensional Ring-LWE KEM (production uses n=2048)."""
    def __init__(self, seed: bytes = None):
        rng = np.random.default_rng(int.from_bytes(seed[:8], "little") if seed else None)
        self.sk = rng.integers(-ETA, ETA + 1, N_DIM)
        self.A  = rng.integers(0, Q_MOD, N_DIM)
        e       = rng.integers(-ETA, ETA + 1, N_DIM)
        self.t  = RqOps.add(RqOps.mul(self.A, self.sk), e)

    def export_pk(self) -> dict:
        return {"A": self.A.tolist(), "t": self.t.tolist()}

    def encap(self, peer_pk: dict) -> tuple[bytes, dict]:
        A = np.array(peer_pk["A"], dtype=int)
        t = np.array(peer_pk["t"], dtype=int)
        secret = os.urandom(32)
        bits = np.unpackbits(np.frombuffer(secret, dtype=np.uint8)).astype(int)
        m = np.zeros(N_DIM, dtype=int)
        m[:256] = bits * HALF_Q
        r  = np.random.randint(-ETA, ETA + 1, N_DIM)
        e1 = np.random.randint(-ETA, ETA + 1, N_DIM)
        e2 = np.random.randint(-ETA, ETA + 1, N_DIM)
        u = RqOps.add(RqOps.mul(A, r), e1)
        v = RqOps.add(RqOps.mul(t, r), RqOps.add(e2, m))
        return secret, {"u": u.tolist(), "v": v.tolist()}

    def decap(self, ct: dict) -> bytes:
        u = np.array(ct["u"], dtype=int)
        v = np.array(ct["v"], dtype=int)
        mn = RqOps.sub(v, RqOps.mul(u, self.sk))
        sh = (mn + (Q_MOD // 4)) % Q_MOD
        bits = (sh >= HALF_Q).astype(int)
        return np.packbits(bits[:256]).tobytes()


# ──────────────────────────────────────────────────────────────────────────────
# MODULE 3 — SYMMETRIC RATCHET + SKIPPED-KEY CACHE (Patch 1)
# ──────────────────────────────────────────────────────────────────────────────

MAX_SKIP = 20

class SymmetricRatchet:
    def __init__(self, chain_key: bytes):
        self.chain_key = chain_key
        self.counter   = 0
        # PATCH 1: Cache keys for messages that arrive out-of-order.
        # Without this, a single dropped packet permanently breaks the chain.
        self.skipped: dict[int, bytes] = {}

    def _derive(self) -> tuple[bytes, bytes]:
        out = hkdf_sha512(b"SYM_RATCHET_SALT", self.chain_key, b"POH_KDF", 64)
        return out[:32], out[32:]

    def step(self) -> tuple[bytes, int]:
        mk, nck = self._derive()
        self.chain_key = nck
        seq = self.counter
        self.counter += 1
        return mk, seq

    def advance_to(self, target_seq: int) -> bytes:
        """
        PATCH 1 (Out-of-Order Caching):
        If a later-numbered message arrives, we scan ahead,
        caching intermediate keys so the ratchet doesn't permanently desync.
        """
        if target_seq in self.skipped:
            return self.skipped.pop(target_seq)

        skipped = 0
        while self.counter < target_seq:
            if skipped >= MAX_SKIP:
                raise DesyncError(f"Ratchet skip limit ({MAX_SKIP}) exceeded.")
            mk, seq = self.step()
            self.skipped[seq] = mk
            skipped += 1
        mk, seq = self.step()
        if seq != target_seq:
            raise DesyncError(f"Ratchet counter mismatch: got {seq}, want {target_seq}")
        return mk


# ──────────────────────────────────────────────────────────────────────────────
# MODULE 2 — DOUBLE RATCHET SESSION
# ──────────────────────────────────────────────────────────────────────────────

class DoubleRatchetSession:
    # PATCH 2: After 2 MAC failures, auto-trigger healing exchange.
    MAC_FAIL_THRESHOLD = 2

    def __init__(self, root_key: bytes, kem: PQKEM, name: str):
        self.root_key  = root_key
        self.kem       = kem
        self.name      = name
        self.peer_pk: Optional[dict] = None
        self.send_r: Optional[SymmetricRatchet] = None
        self.recv_r: Optional[SymmetricRatchet] = None
        self.seen: set[int] = set()
        self.mac_fails = 0

    def _advance_root(self, secret: bytes, label: str) -> bytes:
        out = hkdf_sha512(b"ROOT_SALT", self.root_key + secret, label.encode(), 64)
        self.root_key = out[:32]
        return out[32:]   # chain seed

    def init_send(self, peer_pk: dict) -> dict:
        """Build outbound KEM header and initialise send ratchet."""
        self.peer_pk = peer_pk
        secret, ct   = self.kem.encap(peer_pk)
        chain_seed   = self._advance_root(secret, "CHAIN")
        self.send_r  = SymmetricRatchet(chain_seed)
        next_kem     = PQKEM()
        hdr = {"type": "KEM_HDR", "kem_ct": ct, "new_pk": next_kem.export_pk()}
        self.kem = next_kem
        return hdr

    def process_recv_hdr(self, hdr: dict):
        """Receive inbound KEM header, initialise receive ratchet."""
        secret     = self.kem.decap(hdr["kem_ct"])
        chain_seed = self._advance_root(secret, "CHAIN")
        self.recv_r = SymmetricRatchet(chain_seed)
        self.peer_pk = hdr["new_pk"]
        # Reset MAC counter since we have a fresh channel
        self.mac_fails = 0

    def encrypt(self, plaintext: bytes) -> dict:
        if not self.send_r:
            raise DesyncError("No send ratchet — must call init_send() first.")
        mk, seq = self.send_r.step()
        nonce   = os.urandom(12)
        ct      = ChaCha20Poly1305(mk).encrypt(nonce, plaintext, None)
        mk = b'\x00' * 32   # zero volatile key
        return {"type": "MSG", "seq": seq,
                "nonce": base64.b64encode(nonce).decode(),
                "ct":    base64.b64encode(ct).decode()}

    def decrypt(self, pkt: dict) -> bytes:
        """
        PATCH 1: Uses advance_to() for OOO resilience.
        PATCH 2: Counts MAC failures; raises DesyncError on threshold to
                 trigger the asymmetric reset (healing) protocol.
        """
        seq   = pkt["seq"]
        nonce = base64.b64decode(pkt["nonce"])
        ct    = base64.b64decode(pkt["ct"])

        # Replay trap (Patch 3)
        if seq in self.seen:
            raise ReplayAttackError(f"Replayed seq #{seq} detected and dropped!")

        if not self.recv_r:
            raise DesyncError("No receive ratchet — handshake not completed.")

        mk = self.recv_r.advance_to(seq)

        try:
            plaintext = ChaCha20Poly1305(mk).decrypt(nonce, ct, None)
            self.seen.add(seq)
            self.mac_fails = 0
            return plaintext
        except Exception:
            self.mac_fails += 1
            if self.mac_fails >= self.MAC_FAIL_THRESHOLD:
                raise DesyncError(
                    f"MAC failure threshold reached ({self.mac_fails}). "
                    "Auto-triggering Asymmetric Reset.")
            raise ForgeryError(
                f"ChaCha20-Poly1305 tag mismatch on seq #{seq}. "
                "Dropping forged payload.")
        finally:
            mk = b'\x00' * 32


# ──────────────────────────────────────────────────────────────────────────────
# MODULE 1 — ASYNC ACTORS
# ──────────────────────────────────────────────────────────────────────────────

async def actor_relay(alice_q: asyncio.Queue, to_eve_q: asyncio.Queue,
                      done: asyncio.Event):
    while not done.is_set():
        try:
            pkt = await asyncio.wait_for(alice_q.get(), timeout=0.2)
        except asyncio.TimeoutError:
            continue
        log("RELAY", f"Routing pkt type={pkt.get('type','?')} seq={pkt.get('seq','?')}", "INFO")
        await to_eve_q.put(pkt)


# ──────────────────────────────────────────────────────────────────────────────
# MODULE 2 — EVE (Red Team)
# ──────────────────────────────────────────────────────────────────────────────

async def actor_eve(from_relay_q: asyncio.Queue, to_bob_q: asyncio.Queue,
                    done: asyncio.Event):
    """
    MITM on the Relay→Bob path.  Applies one attack per data message.
    KEM handshake headers are forwarded untouched (so Bob can establish the channel).
    """
    data_msg_count = 0

    while not done.is_set():
        try:
            pkt = await asyncio.wait_for(from_relay_q.get(), timeout=0.2)
        except asyncio.TimeoutError:
            continue

        if pkt.get("type") == "KEM_HDR":
            log("EVE", "KEM header — forwarding untouched.", "WARN")
            await to_bob_q.put(pkt)
            continue

        attack_id = data_msg_count
        data_msg_count += 1

        # ── ATTACK 1: Replay ──────────────────────────────────────────────────
        if attack_id == 0:
            log("EVE", f"ATK-1 REPLAY: forwarding seq={pkt['seq']} now "
                       f"AND scheduling replay in 0.6s.", "ATK")
            await to_bob_q.put(pkt)      # legitimate delivery
            held = pkt
            async def fire_replay(p=held):
                await asyncio.sleep(0.6)
                log("EVE", f"ATK-1 REPLAY FIRING: re-injecting seq={p['seq']}.", "ATK")
                await to_bob_q.put(p)
            asyncio.create_task(fire_replay())

        # ── ATTACK 2: State Desync Drop ──────────────────────────────────────
        elif attack_id == 1:
            log("EVE", f"ATK-2 DESYNC DROP: seq={pkt['seq']} silently discarded.", "ATK")
            # Intentionally NOT forwarding — stresses Bob's OOO cache

        # ── ATTACK 3: Forged Injection ────────────────────────────────────────
        elif attack_id == 2:
            forged = dict(pkt)
            raw = base64.b64decode(forged["ct"])
            tampered = raw[:4] + bytes([b ^ 0xFF for b in raw[4:8]]) + raw[8:]
            forged["ct"] = base64.b64encode(tampered).decode()
            log("EVE", f"ATK-3 FORGED INJECTION: seq={pkt['seq']} bytes 4-7 flipped.", "ATK")
            await to_bob_q.put(forged)

        else:
            label = pkt.get('type', pkt.get('seq', '?'))
            log("EVE", f"Pass-through pkt={label}.", "WARN")
            await to_bob_q.put(pkt)


# ──────────────────────────────────────────────────────────────────────────────
# MODULE 3 — BOB (Blue Team) with Self-Healing
# ──────────────────────────────────────────────────────────────────────────────

async def actor_bob(bob_q: asyncio.Queue, bob_to_alice_q: asyncio.Queue,
                    session: DoubleRatchetSession, done: asyncio.Event):

    while not done.is_set():
        try:
            pkt = await asyncio.wait_for(bob_q.get(), timeout=0.2)
        except asyncio.TimeoutError:
            continue

        t = pkt.get("type")

        if t == "KEM_HDR":
            log("Bob", "Received KEM header. Initialising receive ratchet.", "RECV")
            session.process_recv_hdr(pkt)
            continue

        if t == "HEAL_ACK":
            log("Bob", "Received Alice's heal ACK. Rebuilding receive ratchet.", "HEAL")
            session.process_recv_hdr(pkt)
            continue

        seq = pkt.get("seq", "?")
        try:
            plain = session.decrypt(pkt)
            log("Bob", f"✓ Decrypted seq={seq}: '{plain.decode()}'", "RECV")
            PATCH_LOG.append({"event": f"seq={seq}", "result": "OK",
                              "note": "Clean delivery."})

        except ReplayAttackError as e:
            log("Bob", f"BLOCKED ✗ {e}", "BLOCK")
            PATCH_LOG.append({
                "attack":     "ATK-1 Replay",
                "triggered":  f"seq={seq}",
                "mitigation": "seen_seqs hashset blocks duplicate sequence numbers.",
                "outcome":    "BLOCKED ✓"
            })

        except ForgeryError as e:
            log("Bob", f"DROPPED ✗ {e}", "BLOCK")
            PATCH_LOG.append({
                "attack":     "ATK-3 Forged Injection",
                "triggered":  f"seq={seq}",
                "mitigation": "ChaCha20-Poly1305 AEAD tag rejected tampered ciphertext.",
                "outcome":    "DROPPED ✓"
            })

        except DesyncError as e:
            log("Bob", f"DESYNC ✗ {e}", "BLOCK")
            if "Asymmetric Reset" in str(e):
                # ── PATCH 2: Forced Asymmetric Reset (Self-Healing) ──────────
                log("Bob", "HEAL: Generating fresh KEM keypair. Sending reset to Alice.", "HEAL")
                fresh_kem = PQKEM()
                session.kem = fresh_kem
                heal_pkt = {"type": "HEAL_REQ", "pk": fresh_kem.export_pk()}
                await bob_to_alice_q.put(heal_pkt)
                PATCH_LOG.append({
                    "attack":     "ATK-2 Desync + ATK-3 MAC Threshold",
                    "triggered":  f"seq={seq}",
                    "mitigation": "Bob auto-generated a fresh 512D Ring-LWE KEM keypair "
                                  "and dispatched a HEAL_REQ to Alice, invalidating Eve's "
                                  "intercepted state entirely.",
                    "outcome":    "SELF-HEALED ✓"
                })


# ──────────────────────────────────────────────────────────────────────────────
# MODULE 1 — ALICE (PoH Daemon)
# ──────────────────────────────────────────────────────────────────────────────

async def actor_alice(alice_to_relay_q: asyncio.Queue,
                      bob_to_alice_q: asyncio.Queue,
                      session: DoubleRatchetSession,
                      bob_pk: dict,
                      done: asyncio.Event):

    messages = [
        b"MSG-0: Sensor fusion complete.",
        b"MSG-1: Provenance lattice signed.",
        b"MSG-2: Forwarding sealed manifest.",
        b"MSG-3: Finalising edit chain.",
        b"MSG-4: All systems nominal.",
    ]

    # Initiate KEM handshake
    hdr = session.init_send(bob_pk)
    log("Alice", "Sending KEM handshake header to Bob via Relay.", "SEND")
    await alice_to_relay_q.put(hdr)
    await asyncio.sleep(0.05)

    for msg in messages:
        # Check for a heal request from Bob before sending next message
        try:
            heal = bob_to_alice_q.get_nowait()
            if heal.get("type") == "HEAL_REQ":
                log("Alice", "Received Bob's HEAL_REQ. Responding with new KEM ACK.", "HEAL")
                # Alice re-issues KEM using Bob's brand-new public key
                ack_hdr = session.init_send(heal["pk"])
                ack_hdr["type"] = "HEAL_ACK"
                await alice_to_relay_q.put(ack_hdr)
                await asyncio.sleep(0.05)
        except asyncio.QueueEmpty:
            pass

        pkt = session.encrypt(msg)
        log("Alice", f"Sending seq={pkt['seq']}: {msg.decode()}", "SEND")
        await alice_to_relay_q.put(pkt)
        await asyncio.sleep(0.15)

    # Wait for Eve's delayed replay to fire
    await asyncio.sleep(0.8)
    done.set()
    log("Alice", "All messages dispatched. Setting DONE.", "INFO")


# ──────────────────────────────────────────────────────────────────────────────
# MODULE 4 — SECURITY AUDIT REPORT
# ──────────────────────────────────────────────────────────────────────────────

def print_audit_report():
    W = 70
    print("\n" + "╔" + "═"*W + "╗")
    print("║" + " PROOF-OF-HUMANITY — RED TEAM SECURITY AUDIT REPORT ".center(W) + "║")
    print("╠" + "═"*W + "╣")

    security_events = [e for e in PATCH_LOG if "attack" in e]
    if not security_events:
        print("║  No security events detected.".ljust(W+1) + "║")
    else:
        for idx, e in enumerate(security_events, 1):
            print(f"║  [{idx}] Attack Vector : {e['attack']}".ljust(W+1) + "║")
            print(f"║      Triggered At  : {e['triggered']}".ljust(W+1) + "║")
            for chunk in [e['mitigation'][i:i+66] for i in range(0, len(e['mitigation']), 66)]:
                print(f"║      Mitigation    : {chunk}".ljust(W+1) + "║")
            print(f"║      Outcome       : {e['outcome']}".ljust(W+1) + "║")
            if idx < len(security_events):
                print("║" + "─"*W + "║")

    print("╠" + "═"*W + "╣")
    patches = [
        "PATCH-1  SymmetricRatchet.advance_to(): skipped-key cache prevents",
        "         ratchet collapse when Eve drops a message (ATK-2).",
        "PATCH-2  DoubleRatchetSession.decrypt() MAC fail counter auto-triggers",
        "         fresh 512D Ring-LWE KEM healing exchange after threshold.",
        "PATCH-3  seen_seqs hashset rejects replayed sequence numbers (ATK-1).",
    ]
    print("║  PATCHES APPLIED:".ljust(W+1) + "║")
    for p in patches:
        print(f"║  {p}".ljust(W+1) + "║")

    print("╠" + "═"*W + "╣")
    flaws = [
        "THEORETICAL FLAW: KEM-based asymmetric ratcheting requires the",
        "  sender to always initiate. A dropped initial KEM header leaves",
        "  the receiver unable to decrypt any messages permanently unless",
        "  the HEAL_REQ back-channel fires. Eve can exploit this by only",
        "  targeting the first KEM header, blocking the session indefinitely.",
        "RECOMMENDATION: Deploy an X3DH-style pre-key bundle server so the",
        "  sender can always fetch a fresh signed pre-key without live contact.",
    ]
    print("║  THEORETICAL FLAW DISCOVERED:".ljust(W+1) + "║")
    for f in flaws:
        print(f"║  {f}".ljust(W+1) + "║")
    print("╚" + "═"*W + "╝\n")


# ──────────────────────────────────────────────────────────────────────────────
# SIMULATION RUNNER
# ──────────────────────────────────────────────────────────────────────────────

async def simulation():
    done = asyncio.Event()

    alice_kem = PQKEM()
    bob_kem   = PQKEM()
    ROOT_KEY  = hashlib.sha256(b"Shared_PreEstablished_Secret").digest()

    alice_sess = DoubleRatchetSession(ROOT_KEY, alice_kem, "Alice")
    bob_sess   = DoubleRatchetSession(ROOT_KEY, bob_kem,   "Bob")

    alice_to_relay = asyncio.Queue()
    relay_to_eve   = asyncio.Queue()
    eve_to_bob     = asyncio.Queue()
    bob_to_alice   = asyncio.Queue()

    log("SIM", "Network topology online. Launching all four actors.", "INFO")
    log("SIM", "Alice ──► Relay ──► [Eve MITM] ──► Bob", "INFO")
    print()

    await asyncio.gather(
        actor_alice(alice_to_relay, bob_to_alice, alice_sess, bob_kem.export_pk(), done),
        actor_relay(alice_to_relay, relay_to_eve, done),
        actor_eve  (relay_to_eve,   eve_to_bob,   done),
        actor_bob  (eve_to_bob,     bob_to_alice,  bob_sess,  done),
    )


def main():
    global SIM_START
    SIM_START = time.perf_counter()
    print("\033[1m")
    print("╔══════════════════════════════════════════════════════════════════╗")
    print("║  Proof of Humanity — Red Team Live Simulation                    ║")
    print("╠══════════════════════════════════════════════════════════════════╣")
    print("║  Topology : Alice ──► Relay ──► [Eve MITM] ──► Bob              ║")
    print("║  Attacks  : Replay | Desync Drop | Forged Injection               ║")
    print("║  Healing  : Skipped-Key Cache | Asymmetric KEM Reset              ║")
    print("╚══════════════════════════════════════════════════════════════════╝")
    print("\033[0m")

    asyncio.run(simulation())

    elapsed = time.perf_counter() - SIM_START
    log("SIM", f"Simulation complete in {elapsed:.2f}s.", "AUDIT")
    print_audit_report()


if __name__ == "__main__":
    main()
