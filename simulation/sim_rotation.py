import argparse
import json
import os
import time
import zlib
from multiprocessing import Pool

from sim_common import World

HERE = os.path.dirname(os.path.abspath(__file__))

SCENARIOS = [
    dict(name="S1 ideal", desc="no faults", n=500, rounds=400, gap=0.05),
    dict(name="S2 loss 20%", desc="20% loss of each message, retry after 0.4 s", n=300, rounds=300, gap=0.2, loss=0.2),
    dict(name="S3 loss, duplicates, crashes", desc="20% loss, 10% duplicated message 3, 5% of updates lost by a crash", n=300, rounds=300, gap=0.2,
         loss=0.2, dup=0.1, crash=0.05),
    dict(name="S4 server restarts", desc="10% loss, the server restarts every 5000 sessions (filter emptied)", n=300, rounds=300, gap=0.2, loss=0.1,
         restart_every=5000),
    dict(name="S5 replay attacker, filter", desc="5 replays of captured messages 3 per session, replay filter on", n=300, rounds=300, gap=0.05,
         replay=5),
    dict(name="S6 replay attacker, plain", desc="5 replays per session, no replay filter", n=300, rounds=300, gap=0.05, replay=5, replay_filter=False),
    dict(name="S7 overload, 2 KB filters", desc="6000 accepted messages per window, 2 x 2 KB filters", n=300, rounds=300, gap=0.005, timeout=0.0),
    dict(name="S8 overload, 32 KB filters", desc="6000 accepted messages per window, 2 x 32 KB filters", n=300, rounds=300, gap=0.005, filter_bits=1 << 18, timeout=0.0),
    dict(name="S9 window boundaries", desc="20% loss, sessions spread over many cookie windows", n=300, rounds=300, gap=20.0, loss=0.2),
    dict(name="S10 long chains", desc="2 devices, 100000 rotations each, 10% loss", n=2, rounds=100000, gap=1.0, loss=0.1),
]

def run(cfg):
    t0 = time.time()
    w = World(cfg["n"], seed=zlib.crc32(cfg["name"].encode()) % 100_000, replay_filter=cfg.get("replay_filter", True), filter_bits=cfg.get("filter_bits", 1 << 14))
    rnd, since_restart = w.rnd, 0
    per_window = {}
    for _ in range(cfg["rounds"]):
        order = list(range(cfg["n"]))
        rnd.shuffle(order)
        for i in order:
            w.clock.t += rnd.expovariate(1.0 / cfg["gap"])
            ok_before = w.stats["ok"]
            w.session(i, loss=cfg.get("loss", 0.0), dup=cfg.get("dup", 0.0), crash=cfg.get("crash", 0.0), timeout=cfg.get("timeout", 0.4))
            k = int(w.clock.t // w.window)
            per_window[k] = per_window.get(k, 0) + (w.stats["ok"] - ok_before)
            if cfg.get("replay"):
                w.attacker_replay(cfg["replay"])
            since_restart += 1
            if cfg.get("restart_every") and since_restart >= cfg["restart_every"]:
                w.restart_server(); since_restart = 0
    st = dict(w.stats)
    st["max_counter"] = max(w.expected_counter)
    full = sorted(per_window.values())[1:-1] or sorted(per_window.values())
    st["accepted_per_window_median"] = full[len(full) // 2]
    st["seconds"] = round(time.time() - t0, 1)
    return cfg, st

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true", help="a tenth of the sessions, for a smoke test")
    a = ap.parse_args()
    scen = [dict(c) for c in SCENARIOS]
    if a.quick:
        for c in scen:
            c["rounds"] = max(5, c["rounds"] // 10)
    with Pool(min(len(scen), os.cpu_count() or 1)) as pool:
        res = pool.map(run, scen)
    os.makedirs(os.path.join(HERE, "results"), exist_ok=True)
    out = [dict(config=c, stats=s) for c, s in res]
    json.dump(out, open(os.path.join(HERE, "results", "rotation_results.json" if not a.quick else "rotation_quick.json"), "w"), indent=1)
    rows = ["| Scenario | Sessions | Completed | Attempts per session | Desync | Key mismatch | Ticket conflicts | Lost updates | Honest rejections | Replays answered / sent |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    for c, s in res:
        done = s["ok"] + s["gave_up"]
        rows.append(f"| {c['name']} | {s['sessions']} | {100 * s['ok'] / s['sessions']:.2f}% | {s['attempts'] / max(1, done):.2f} | {s['desync']} | {s['key_mismatch']} | "
                    f"{s['ticket_conflicts']} | {s['lost_updates']} | {s['honest_rejections']} | {s['replays_answered']} / {s['replays_sent']} |")
    md = "\n".join(rows) + "\n"
    open(os.path.join(HERE, "results", "rotation_results.md" if not a.quick else "rotation_quick.md"), "w").write(md)
    print(md)
    for c, s in res:
        print(c["name"], "|", c["desc"], "| max counter", s["max_counter"], "| completed sessions per window (median)", s["accepted_per_window_median"], "| filter drops of honest messages", s["honest_filter_drops"], "|", s["seconds"], "s")

if __name__ == "__main__":
    main()
