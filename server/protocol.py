import hashlib
import hmac
import os
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

RAW = dict(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)

TICKET_LEN, COOKIE_LEN, MSG3_LEN, MSG4_LEN = 32, 16, 96, 80
SYN_LEN = 24
INFO = b"wrap-ses"
LABEL_T, LABEL_C, LABEL_D = b"ticket", b"cookie", b"device"

class Ops:
    """Operation counters."""
    def __init__(self):
        self.hmac = self.x25519 = self.rand = 0

    def as_tuple(self):
        return (self.hmac, self.x25519, self.rand)

    def delta(self, before):
        return tuple(a - b for a, b in zip(self.as_tuple(), before))

def _xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))

def _eq(a, b):
    return hmac.compare_digest(a, b)

def H(ops, key, *parts):
    ops.hmac += 1
    return hmac.new(key, b"".join(parts), hashlib.sha256).digest()

def x25519_public(ops, priv_bytes):
    ops.x25519 += 1
    return X25519PrivateKey.from_private_bytes(priv_bytes).public_key().public_bytes(**RAW)

def x25519_shared(ops, priv_bytes, peer_pub):
    ops.x25519 += 1
    return X25519PrivateKey.from_private_bytes(priv_bytes).exchange(X25519PublicKey.from_public_bytes(peer_pub))

def hkdf_wrap_sk(ops, ns, nd, z):
    """Extract + Expand(64 B): 3 HMAC computations. Returns (K_wrap, SK)."""
    prk = H(ops, ns + nd, z)
    t1 = H(ops, prk, INFO, b"\x01")
    t2 = H(ops, prk, t1, INFO, b"\x02")
    okm = t1 + t2
    return okm[:32], okm[32:64]

def derive_keys(mk):
    """MK_T, MK_C, MK_D. Computed once at start-up, not per run."""
    o = Ops()
    return H(o, mk, LABEL_T), H(o, mk, LABEL_C), H(o, mk, LABEL_D)

def device_key(mk, dev_id):
    """K_D = H(MK_D, ID); used at enrolment."""
    o = Ops()
    return H(o, derive_keys(mk)[2], dev_id)

class Server:
    """Stateless server: its only secret is MK; no per-device record exists."""

    def __init__(self, mk, window_s=30, clock=time.time, rng=os.urandom, replay_filter=True, filter_bits=1 << 14):
        assert len(mk) == 32 and filter_bits & (filter_bits - 1) == 0
        self.mk_t, self.mk_c, self.mk_d = derive_keys(mk)
        self.window_s, self.clock, self.rng = window_s, clock, rng
        self.ops = Ops()
        self.replay_filter, self.filter_bits = replay_filter, filter_bits
        self.replays_dropped = 0
        self._fw = None
        self._cur = bytearray(filter_bits // 8)
        self._prev = bytearray(filter_bits // 8)

    def _rand(self, n):
        self.ops.rand += 1
        return self.rng(n)

    def window(self):
        return int(self.clock() // self.window_s)

    def make_ticket(self, dev_id, counter):
        """T = s || b. Deterministic in (ID, c): 2 HMAC, no random value."""
        plain = dev_id + counter.to_bytes(4, "big")
        syn = H(self.ops, self.mk_t, b"s", plain)[:SYN_LEN]
        body = _xor(plain, H(self.ops, self.mk_t, b"e", syn)[:8])
        return syn + body

    def open_ticket(self, t):
        """Remove the mask (1 HMAC), recompute s from the body and compare (1 HMAC).
        Returns (ID, c), or None if the ticket is not one this server issued."""
        if len(t) != TICKET_LEN:
            return None
        syn, body = t[:SYN_LEN], t[SYN_LEN:]
        plain = _xor(body, H(self.ops, self.mk_t, b"e", syn)[:8])
        if not _eq(H(self.ops, self.mk_t, b"s", plain)[:SYN_LEN], syn):
            return None
        return plain[:4], int.from_bytes(plain[4:], "big")

    def verify_ticket(self, t):
        return self.open_ticket(t) is not None

    def cookie(self, t, w):
        return H(self.ops, self.mk_c, t, w.to_bytes(8, "big"))[:COOKIE_LEN]

    def _rotate_filter(self, w):
        if self._fw is None or w - self._fw >= 2:
            self._cur, self._prev = bytearray(len(self._cur)), bytearray(len(self._prev))
        elif w - self._fw == 1:
            self._cur, self._prev = bytearray(len(self._cur)), self._cur
        if self._fw is None or w > self._fw:
            self._fw = w

    def _slots(self, tag3):
        """Four bit positions from tag3, which is already pseudorandom: no extra crypto."""
        return [int.from_bytes(tag3[i:i + 4], "big") % self.filter_bits for i in (0, 4, 8, 12)]

    def _seen(self, tag3):
        return any(all(f[p >> 3] >> (p & 7) & 1 for p in self._slots(tag3)) for f in (self._cur, self._prev))

    def _remember(self, tag3):
        for p in self._slots(tag3):
            self._cur[p >> 3] |= 1 << (p & 7)

    def handle_msg1(self, m):
        """Message 1 -> message 2. Cost: 3 HMAC (ticket check 2, cookie 1)."""
        if len(m) != TICKET_LEN or not self.verify_ticket(m):
            return None
        return self.cookie(m, self.window())

    def handle_msg3(self, m):
        """Message 3 -> message 4 (and, for tests, the session key). Returns (reply, sk) or None."""
        if len(m) != MSG3_LEN:
            return None
        t, nd, x_pub, tag3 = m[:32], m[32:48], m[48:80], m[80:96]
        if self.replay_filter:
            self._rotate_filter(self.window())
            if self._seen(tag3):
                self.replays_dropped += 1
                return None
        opened = self.open_ticket(t)
        if opened is None:
            return None
        dev_id, c = opened
        kd = H(self.ops, self.mk_d, dev_id)
        w = self.window()
        ns = None
        for cand in (w, w - 1):
            n = self.cookie(t, cand)
            if _eq(H(self.ops, kd, b"\x03", n, nd, x_pub, t)[:16], tag3):
                ns = n
                break
        if ns is None:
            return None
        if self.replay_filter:
            self._remember(tag3)
        y = self._rand(32)
        y_pub = x25519_public(self.ops, y)
        try:
            z = x25519_shared(self.ops, y, x_pub)
        except ValueError:
            return None
        kwrap, sk = hkdf_wrap_sk(self.ops, ns, nd, z)
        t_next = self.make_ticket(dev_id, c + 1)
        c_masked = _xor(t_next, kwrap)
        tag4 = H(self.ops, kd, b"\x04", ns, nd, y_pub, c_masked, t)[:16]
        return y_pub + c_masked + tag4, sk

class Device:
    """Device side. Keeps K_D and the current ticket; the ticket is replaced only after tag4 verified."""

    def __init__(self, dev_id, kd, ticket, rng=os.urandom):
        self.id, self.kd, self.ticket, self.rng = dev_id, kd, ticket, rng
        self.ops = Ops()
        self._pending = None

    def msg1(self):
        return self.ticket

    def msg3(self, ns):
        nd = self.rng(16)
        x = self.rng(32)
        self.ops.rand += 2
        x_pub = x25519_public(self.ops, x)
        tag3 = H(self.ops, self.kd, b"\x03", ns, nd, x_pub, self.ticket)[:16]
        self._pending = (ns, nd, x)
        return self.ticket + nd + x_pub + tag3

    def on_msg4(self, m):
        """Verify tag4, derive keys, unmask the next ticket. Returns SK or None."""
        if len(m) != MSG4_LEN or self._pending is None:
            return None
        ns, nd, x = self._pending
        y_pub, c_masked, tag4 = m[:32], m[32:64], m[64:80]
        if not _eq(H(self.ops, self.kd, b"\x04", ns, nd, y_pub, c_masked, self.ticket)[:16], tag4):
            return None
        try:
            z = x25519_shared(self.ops, x, y_pub)
        except ValueError:
            return None
        kwrap, sk = hkdf_wrap_sk(self.ops, ns, nd, z)
        self.ticket = _xor(c_masked, kwrap)
        self._pending = None
        return sk

def enrol(server, dev_id, counter=0):
    """Enrolment: returns (K_D, T_0). The server forgets everything except MK."""
    o = Ops()
    return H(o, server.mk_d, dev_id), server.make_ticket(dev_id, counter)
