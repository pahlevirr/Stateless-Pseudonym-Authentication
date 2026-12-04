import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "benchmark", "server"))
import protocol as P

class Clock:
    def __init__(self, t=1_000_000.0):
        self.t = t

    def __call__(self):
        return self.t

class World:
    def __init__(self, n_devices, seed=1, window=30, replay_filter=True, filter_bits=1 << 14):
        self.rnd = random.Random(seed)
        self.mk = self.rnd.randbytes(32)
        self.clock = Clock()
        self.window, self.replay_filter, self.filter_bits = window, replay_filter, filter_bits
        self.server = P.Server(self.mk, window_s=window, clock=self.clock, rng=self._rng,
                               replay_filter=replay_filter, filter_bits=filter_bits)
        self.ids, self.devices = [], []
        for i in range(n_devices):
            dev_id = i.to_bytes(4, "big")
            kd, t0 = P.enrol(self.server, dev_id)
            self.ids.append(dev_id)
            self.devices.append(P.Device(dev_id, kd, t0, rng=self._rng))
        self.expected_counter = [0] * n_devices
        self.recent_m3 = []
        self.stats = dict(sessions=0, ok=0, gave_up=0, attempts=0, retried_sessions=0, key_mismatch=0, desync=0,
                          lost_updates=0, honest_rejections=0, honest_filter_drops=0, replays_sent=0,
                          replays_answered=0, replays_dropped=0, ticket_conflicts=0, server_restarts=0)
        self.ticket_owner = {}

    def _rng(self, n):
        return self.rnd.randbytes(n)

    def restart_server(self):
        """A new server process with the same master key: the replay filter is empty again."""
        self.server = P.Server(self.mk, window_s=self.window, clock=self.clock, rng=self._rng,
                               replay_filter=self.replay_filter, filter_bits=self.filter_bits)
        self.stats["server_restarts"] += 1

    def attacker_replay(self, k):
        """Replay k captured messages 3 that are still inside the cookie window."""
        horizon = self.clock.t - self.window
        self.recent_m3 = [(t, m) for (t, m) in self.recent_m3 if t >= horizon]
        for _ in range(k):
            if not self.recent_m3:
                return
            _, m3 = self.recent_m3[self.rnd.randrange(len(self.recent_m3))]
            self.stats["replays_sent"] += 1
            before = self.server.replays_dropped
            r = self.server.handle_msg3(m3)
            if r is not None:
                self.stats["replays_answered"] += 1
            if self.server.replays_dropped > before:
                self.stats["replays_dropped"] += 1

    def session(self, i, loss=0.0, dup=0.0, crash=0.0, max_attempts=8, timeout=0.4, observe=None):
        """One authentication of device i with retries. Returns True if it completed."""
        dev, srv, st, rnd = self.devices[i], self.server, self.stats, self.rnd
        st["sessions"] += 1
        attempts = 0
        for attempts in range(1, max_attempts + 1):
            self.clock.t += timeout if attempts > 1 else 0.0
            ticket = dev.msg1()
            if observe is not None:
                observe(i, attempts, ticket)
            if rnd.random() < loss:
                continue
            ns = srv.handle_msg1(ticket)
            if ns is None:
                st["honest_rejections"] += 1
                continue
            if rnd.random() < loss:
                continue
            m3 = dev.msg3(ns)
            self.recent_m3.append((self.clock.t, m3))
            if rnd.random() < loss:
                continue
            drops = srv.replays_dropped
            out = srv.handle_msg3(m3)
            if rnd.random() < dup and out is not None:
                srv.handle_msg3(m3)
            if out is None:
                st["honest_rejections"] += 1
                st["honest_filter_drops"] += srv.replays_dropped - drops
                continue
            reply, sk_srv = out
            if rnd.random() < loss:
                continue
            old = dev.ticket
            sk_dev = dev.on_msg4(reply)
            if sk_dev is None:
                continue
            if sk_dev != sk_srv:
                st["key_mismatch"] += 1
            if rnd.random() < crash:
                dev.ticket = old
                st["lost_updates"] += 1
            else:
                self.expected_counter[i] += 1
            saved = srv.ops.as_tuple()
            opened = srv.open_ticket(dev.ticket)
            srv.ops.hmac, srv.ops.x25519, srv.ops.rand = saved
            if opened != (self.ids[i], self.expected_counter[i]):
                st["desync"] += 1
            prev = self.ticket_owner.setdefault(dev.ticket, opened)
            if prev != opened:
                st["ticket_conflicts"] += 1
            st["ok"] += 1
            st["attempts"] += attempts
            if attempts > 1:
                st["retried_sessions"] += 1
            return True
        st["gave_up"] += 1
        st["attempts"] += attempts
        return False
