#!/usr/bin/env python3
import argparse
import csv
import os
import random
import signal
import socket
import sys
import time

import protocol as P

def load_or_create_mk(path):
    if os.path.exists(path):
        mk = open(path, "rb").read()
        assert len(mk) == 32, "mk.bin must hold exactly 32 bytes"
        return mk
    mk = os.urandom(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(mk)
    print(f"created new master key {path}")
    return mk

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=9000)
    ap.add_argument("--mk-file", default="mk.bin")
    ap.add_argument("--window", type=int, default=30, help="cookie window length in seconds")
    ap.add_argument("--loss-in", type=float, default=0.0, help="probability of dropping an incoming packet")
    ap.add_argument("--loss-out", type=float, default=0.0, help="probability of dropping a reply")
    ap.add_argument("--no-replay-filter", action="store_true", help="do not keep the replay filter")
    ap.add_argument("--filter-bits", type=int, default=1 << 14, help="bits per Bloom filter (power of two)")
    ap.add_argument("--log", default="../results/server_log.csv")
    ap.add_argument("--seed", type=int, default=None)
    a = ap.parse_args()

    rnd = random.Random(a.seed)
    srv = P.Server(load_or_create_mk(a.mk_file), window_s=a.window,
                   replay_filter=not a.no_replay_filter, filter_bits=a.filter_bits)
    os.makedirs(os.path.dirname(os.path.abspath(a.log)), exist_ok=True)
    new_file = not os.path.exists(a.log)
    logf = open(a.log, "a", newline="")
    log = csv.writer(logf)
    if new_file:
        log.writerow(["t_unix", "peer", "kind", "len_in", "accepted", "len_out", "hmac", "x25519", "rand", "proc_us", "dropped", "replay_dropped"])

    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((a.host, a.port))
    print(f"stateless server on udp/{a.port}, window {a.window}s, loss in/out {a.loss_in}/{a.loss_out}, "
          f"replay filter {'off' if a.no_replay_filter else str(2 * a.filter_bits // 8) + ' B'}. Ctrl-C to stop.")
    n = 0
    try:
        while True:
            data, peer = sock.recvfrom(2048)
            if rnd.random() < a.loss_in:
                log.writerow([f"{time.time():.6f}", peer[0], "?", len(data), 0, 0, 0, 0, 0, 0, "in", 0]); continue
            before = srv.ops.as_tuple()
            rd0 = srv.replays_dropped
            t0 = time.perf_counter_ns()
            if len(data) == P.TICKET_LEN:
                kind, out = "msg1", srv.handle_msg1(data)
            elif len(data) == P.MSG3_LEN:
                kind = "msg3"
                r = srv.handle_msg3(data)
                out = r[0] if r else None
            else:
                kind, out = "bad", None
            proc_us = (time.perf_counter_ns() - t0) / 1000
            d = srv.ops.delta(before)
            dropped = ""
            if out is not None:
                if rnd.random() < a.loss_out:
                    dropped = "out"
                else:
                    sock.sendto(out, peer)
            log.writerow([f"{time.time():.6f}", peer[0], kind, len(data), int(out is not None), len(out) if out else 0,
                          d[0], d[1], d[2], f"{proc_us:.1f}", dropped, srv.replays_dropped - rd0])
            n += 1
            logf.flush()
    except (KeyboardInterrupt, SystemExit):
        pass
    finally:
        logf.close()
        print(f"\nserved {n} requests; log in {a.log}")

if __name__ == "__main__":
    main()
