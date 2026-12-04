import json
import math
import os
from multiprocessing import Pool

from sim_common import World

HERE = os.path.dirname(os.path.abspath(__file__))
LOADS = [250, 500, 1000, 2000, 4000, 8000]
BITS = [1 << 14, 1 << 15, 1 << 16, 1 << 17]
WINDOWS = 20

def predicted(n, m, k=4, steps=200):
    """Average, over the position inside a window, of the chance that a fresh value hits a set position
    of the current filter (x*n inserted so far) or of the previous one (n inserted)."""
    f = lambda u: (1 - math.exp(-k * u / m)) ** k
    tot = 0.0
    for s in range(steps):
        x = (s + 0.5) / steps
        tot += 1 - (1 - f(x * n)) * (1 - f(n))
    return tot / steps

def run(args):
    n, m = args
    w = World(200, seed=n * 31 + m % 997, replay_filter=True, filter_bits=m)
    rnd = w.rnd
    gap = w.window / n
    sessions = n * (WINDOWS + 2)
    skip = 2 * n
    ok = drops = 0
    for s in range(sessions):
        w.clock.t += gap
        before = (w.stats["ok"], w.stats["honest_filter_drops"])
        w.session(rnd.randrange(200), timeout=0.0)
        if s >= skip:
            ok += w.stats["ok"] - before[0]
            drops += w.stats["honest_filter_drops"] - before[1]
    return dict(load=n, bits=m, measured=drops / max(1, ok + drops), predicted=predicted(n, m))

def main():
    jobs = [(n, m) for m in BITS for n in LOADS]
    with Pool(os.cpu_count() or 1) as pool:
        res = pool.map(run, jobs)
    os.makedirs(os.path.join(HERE, "results"), exist_ok=True)
    json.dump(res, open(os.path.join(HERE, "results", "filter_capacity.json"), "w"), indent=1)
    rows = ["| Messages per window | " + " | ".join(f"2 x {m // 8 // 1024} KB: measured / predicted" for m in BITS) + " |", "| --- |" + " --- |" * len(BITS)]
    for n in LOADS:
        cells = []
        for m in BITS:
            r = next(x for x in res if x["load"] == n and x["bits"] == m)
            cells.append(f"{100 * r['measured']:.3f}% / {100 * r['predicted']:.3f}%")
        rows.append(f"| {n} | " + " | ".join(cells) + " |")
    md = "\n".join(rows) + "\n"
    open(os.path.join(HERE, "results", "filter_capacity.md"), "w").write(md)
    print(md)

if __name__ == "__main__":
    main()
