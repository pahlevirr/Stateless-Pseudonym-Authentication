import argparse
import warnings
import hashlib
import hmac
import json
import math
import os
import time
from itertools import combinations

import numpy as np
from scipy import stats
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import roc_auc_score, roc_curve
from sklearn.neural_network import MLPClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import make_pipeline

from sim_common import World, P

warnings.filterwarnings("ignore", category=RuntimeWarning)
HERE = os.path.dirname(os.path.abspath(__file__))
POP = np.array([bin(i).count("1") for i in range(256)], dtype=np.uint8)

def collect(n_devices, per_device, seed):
    """Tickets presented in the first message of each session, in order, for every device (no loss)."""
    w = World(n_devices, seed=seed, replay_filter=False)
    seq = [[] for _ in range(n_devices)]
    rnd = w.rnd
    for _ in range(per_device):
        order = list(range(n_devices)); rnd.shuffle(order)
        for i in order:
            w.clock.t += 1.0
            w.session(i, observe=lambda d, a, t: seq[d].append(bytes(t)) if a == 1 else None)
    assert w.stats["desync"] == 0 and w.stats["ok"] == n_devices * per_device
    return np.array([[np.frombuffer(t, dtype=np.uint8) for t in s] for s in seq]), w

def leaky(T, bits, seed):
    """Weakened rotation: the first `bits` bits of every ticket are a constant of the device."""
    if bits == 0:
        return T
    rng = np.random.default_rng(seed)
    out = T.copy()
    nbytes = (bits + 7) // 8
    const = rng.integers(0, 256, size=(T.shape[0], nbytes), dtype=np.uint8)
    for b in range(nbytes):
        keep = 8 if (b + 1) * 8 <= bits else bits - b * 8
        mask = (0xFF << (8 - keep)) & 0xFF
        out[:, :, b] = (out[:, :, b] & (0xFF ^ mask)) | (const[:, None, b] & mask)
    return out

def static_pseudonym(T):
    return np.repeat(T[:, :1, :], T.shape[1], axis=1)

def pairs(T, n, rng, consecutive=True):
    D, S, _ = T.shape
    d = rng.integers(0, D, n)
    j = rng.integers(0, S - 1, n)
    k = j + 1 if consecutive else (j + rng.integers(1, S, n)) % S
    k = np.where(k == j, (j + 1) % S, k)
    pos = (T[d, j], T[d, k])
    d2 = (d + rng.integers(1, D, n)) % D
    j2 = rng.integers(0, S, n)
    neg = (T[d, j], T[d2, j2])
    A = np.vstack([pos[0], neg[0]]); B = np.vstack([pos[1], neg[1]])
    y = np.r_[np.ones(n, dtype=int), np.zeros(n, dtype=int)]
    return A, B, y

def feats(A, B):
    X = A ^ B
    ham = POP[X].sum(axis=1, dtype=np.int32)[:, None]
    eq = (A == B).sum(axis=1)[:, None]
    return np.hstack([A, B, X, ham, eq]).astype(np.float32)

def auc_ci(y, s, rng, reps=200):
    a = roc_auc_score(y, s)
    n = len(y); vals = []
    for _ in range(reps):
        idx = rng.integers(0, n, n)
        if y[idx].min() == y[idx].max():
            continue
        vals.append(roc_auc_score(y[idx], s[idx]))
    return a, float(np.percentile(vals, 2.5)), float(np.percentile(vals, 97.5))

def tpr_at_fpr(y, s, target=0.01):
    fpr, tpr, _ = roc_curve(y, s)
    return float(np.interp(target, fpr, tpr))

def train_attackers(Ttr, n_train, rng):
    A, B, y = pairs(Ttr, n_train, rng, consecutive=False)
    X = feats(A, B)
    hgb = HistGradientBoostingClassifier(max_iter=150, learning_rate=0.1, random_state=0).fit(X, y)
    mlp = make_pipeline(StandardScaler(), MLPClassifier((96, 48), max_iter=60, early_stopping=True, random_state=0)).fit(X, y)
    return dict(boosting=hgb, network=mlp)

def pair_game(Ttr, Tte, n_train, n_test, seed):
    rng = np.random.default_rng(seed)
    atk = train_attackers(Ttr, n_train, rng)
    A, B, y = pairs(Tte, n_test, rng, consecutive=True)
    X = feats(A, B)
    res = {}
    for name, m in atk.items():
        s = m.predict_proba(X)[:, 1]
        a, lo, hi = auc_ci(y, s, rng, 100)
        res[name] = dict(auc=round(a, 4), ci=[round(lo, 4), round(hi, 4)], tpr_at_fpr1=round(tpr_at_fpr(y, s), 4))
    s = atk["boosting"].predict_proba(X)[:, 1]
    fpr, tpr, _ = roc_curve(y, s)
    return res, atk, (fpr, tpr)

def tracking_game(Tte, atk, N, rounds, seed):
    rng = np.random.default_rng(seed)
    last = Tte[:N, 0, :].copy()
    hits = total = 0
    model = atk["boosting"]
    for r in range(1, min(rounds, Tte.shape[1])):
        order = rng.permutation(N)
        for d in order:
            new = Tte[d, r, :]
            cand = feats(last, np.repeat(new[None, :], N, axis=0))
            guess = int(np.argmax(model.predict_proba(cand)[:, 1]))
            hits += guess == d
            total += 1
            last[guess] = new
    return hits / total

def old_tickets(mk_t, n_dev, per_dev, iv_bits, rng):
    """T = iv || b || tag with b = (ID||c) xor H(MK_T, 'e'||iv)[:8]; the IV has only iv_bits bits of entropy."""
    out = []
    for d in range(n_dev):
        dev_id = d.to_bytes(4, "big")
        for c in range(1, per_dev + 1):
            iv = int(rng.integers(0, 1 << min(iv_bits, 62))) if iv_bits < 63 else int.from_bytes(rng.bytes(8), "big")
            iv = iv.to_bytes(8, "big")
            plain = dev_id + c.to_bytes(4, "big")
            body = bytes(a ^ b for a, b in zip(plain, hmac.new(mk_t, b"e" + iv, hashlib.sha256).digest()[:8]))
            out.append((iv, body, plain))
    return out

def collisions(tickets):
    by = {}
    for t in tickets:
        by.setdefault(t[0], []).append(t)
    pairs_n = leaks_ok = same_dev = 0
    exposed = 0
    for iv, lst in by.items():
        if len(lst) < 2:
            continue
        exposed += len(lst)
        for a, b in combinations(lst, 2):
            pairs_n += 1
            x = bytes(p ^ q for p, q in zip(a[1], b[1]))
            leaks_ok += x == bytes(p ^ q for p, q in zip(a[2], b[2]))
            same_dev += x[:4] == b"\x00\x00\x00\x00"
    return pairs_n, leaks_ok, same_dev, exposed

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true")
    a = ap.parse_args()
    q = a.quick
    t0 = time.time()
    R = {}
    os.makedirs(os.path.join(HERE, "results"), exist_ok=True)

    Ttr, _ = collect(300 if q else 1500, 20 if q else 40, seed=101)
    Tte, wte = collect(200 if q else 1000, 20 if q else 40, seed=202)
    print(f"collected tickets {Ttr.shape} and {Tte.shape} in {time.time() - t0:.0f}s", flush=True)
    ntr, nte = (20000, 20000) if q else (150000, 100000)

    R["A_pair_linking"] = {}
    curves = {}
    designs = [("final design", lambda T, s: T), ("static pseudonym", lambda T, s: static_pseudonym(T))] + \
              [(f"leak {b} bits", (lambda bb: (lambda T, s: leaky(T, bb, s)))(b)) for b in (4, 8, 16, 32)]
    atk_final = None
    for name, f in designs:
        res, atk, curve = pair_game(f(Ttr, 1), f(Tte, 2), ntr, nte, seed=7)
        R["A_pair_linking"][name] = res
        curves[name] = curve
        if name == "final design":
            atk_final = atk
        print("A", name, res, flush=True)

    N, rounds = (50, 15) if q else (100, 25)
    R["B_tracking"] = dict(devices=N, random_guess=1 / N)
    for name, f in [designs[0], designs[2], designs[1]]:
        res, atk, _ = pair_game(f(Ttr, 1), f(Tte, 2), ntr // 2, nte // 4, seed=11)
        R["B_tracking"][name] = round(tracking_game(f(Tte, 2), atk, N, rounds, seed=5), 4)
        print("B", name, R["B_tracking"][name], flush=True)

    w = World(200 if q else 500, seed=303, replay_filter=False)
    seen = {}
    shared_ticket_pairs = {"same_device": 0, "different_device": 0}
    sessions_retried = 0
    nsess = 2000 if q else 20000
    for s in range(nsess):
        i = w.rnd.randrange(len(w.devices))
        log = []
        w.clock.t += 1.0
        w.session(i, loss=0.2, observe=lambda d, at, t: log.append(bytes(t)))
        if len(log) > 1:
            sessions_retried += 1
        for t in set(log):
            owner = seen.setdefault(t, i)
            if owner != i:
                shared_ticket_pairs["different_device"] += 1
    R["C_retry"] = dict(sessions=nsess, share_with_a_repeated_ticket=round(sessions_retried / nsess, 4),
                        exact_match_false_links_between_devices=shared_ticket_pairs["different_device"])
    print("C", R["C_retry"], flush=True)

    rng = np.random.default_rng(9)
    mk_t = P.derive_keys(bytes(range(32)))[0]
    E = []
    dev_n, per = (200, 100) if q else (1000, 300)
    qn = dev_n * per
    for k in (16, 20, 24, 28, 32, 64):
        tk = old_tickets(mk_t, dev_n, per, k, rng)
        pn, leak_ok, same, exposed = collisions(tk)
        expected = qn * (qn - 1) / 2 / 2.0 ** k
        E.append(dict(iv_bits=k, tickets=qn, colliding_pairs=pn, expected=expected, body_xor_equals_plain_xor=leak_ok,
                      pairs_of_one_device=same, tickets_exposed=exposed))
        print("E", E[-1], flush=True)
    srv = P.Server(bytes(range(32)))
    syn = {}
    nsyn = 100000 if q else 1000000
    dup = 0
    for n in range(nsyn):
        t = srv.make_ticket((n // 4096).to_bytes(4, "big"), n % 4096)
        s = t[:P.SYN_LEN]
        if s in syn:
            dup += 1
        syn[s] = 1
    R["E_iv_collisions"] = dict(first_design=E, final_design=dict(tickets=nsyn, colliding_pairs_of_sigma=dup, expected=nsyn * (nsyn - 1) / 2 / 2.0 ** 192))
    print("E final", R["E_iv_collisions"]["final_design"], flush=True)

    flat = Tte.reshape(-1, 32)
    pvals = [stats.chisquare(np.bincount(flat[:, p], minlength=256)).pvalue for p in range(32)]
    bits = np.unpackbits(flat, axis=1).mean(axis=0)
    cons = Tte[:, 1:, :] ^ Tte[:, :-1, :]
    ham = POP[cons].sum(axis=2, dtype=np.int32).ravel()
    R["F_randomness"] = dict(tickets=int(flat.shape[0]), min_chi2_pvalue=float(min(pvals)), bonferroni_threshold=0.05 / 32,
                             bit_frequency_min=float(bits.min()), bit_frequency_max=float(bits.max()),
                             avalanche_mean_bits=float(ham.mean()), avalanche_sd_bits=float(ham.std()), expected_mean=128.0, expected_sd=8.0)
    print("F", R["F_randomness"], flush=True)
    ok = 0
    for d in range(50):
        for s in range(5):
            opened = wte.server.open_ticket(bytes(Tte[d, s].tobytes()))
            ok += opened is not None and opened[0] == wte.ids[d]
    R["G_attacker_with_ticket_key"] = dict(tickets=250, identifiers_recovered=ok)

    json.dump(R, open(os.path.join(HERE, "results", "unlinkability_results.json" if not q else "unlinkability_quick.json"), "w"), indent=1)
    make_figure(R, curves, q)
    write_md(R, q)
    print(f"done in {time.time() - t0:.0f}s")

def write_md(R, quick):
    from scipy import stats as st
    A = R["A_pair_linking"]
    rows = ["| Design | Boosting AUC (95% CI) | Network AUC | TPR at 1% FPR (boosting) |", "| --- | --- | --- | --- |"]
    for n, v in A.items():
        b, m = v["boosting"], v["network"]
        rows.append(f"| {n} | {b['auc']:.4f} ({b['ci'][0]:.4f} to {b['ci'][1]:.4f}) | {m['auc']:.4f} | {100 * b['tpr_at_fpr1']:.1f}% |")
    T = R["B_tracking"]; N = T["devices"]
    trows = ["| Design | Correct guesses | Success | Random guess | p-value against random |", "| --- | --- | --- | --- | --- |"]
    ntr = int(round(1 / T["random_guess"]))
    for n, v in T.items():
        if n in ("devices", "random_guess"):
            continue
        tot = (25 - 1 if not quick else 14) * N
        hits = int(round(v * tot))
        p = st.binomtest(hits, tot, 1 / N, alternative="greater").pvalue
        trows.append(f"| {n} | {hits} / {tot} | {100 * v:.2f}% | {100 / N:.2f}% | {p:.3g} |")
    E = R["E_iv_collisions"]
    erows = ["| Random IV bits k | Tickets | Colliding pairs observed | Birthday bound | Pairs whose body XOR equals the plaintext XOR |", "| --- | --- | --- | --- | --- |"]
    for e in E["first_design"]:
        erows.append(f"| {e['iv_bits']} | {e['tickets']:,} | {e['colliding_pairs']:,} | {e['expected']:.4g} | {e['body_xor_equals_plain_xor']:,} |")
    f = E["final_design"]; Fr = R["F_randomness"]; C = R["C_retry"]
    md = f"""## Pair-linking game (consecutive sessions, test devices unseen in training)

{chr(10).join(rows)}

## Tracking game ({N} interleaved devices)

{chr(10).join(trows)}

## Retry (exact ticket match, 20% loss)

{100 * C['share_with_a_repeated_ticket']:.1f}% of {C['sessions']:,} sessions presented a ticket again after a lost message, and every such repeat is linkable. False exact-match links between different devices: {C['exact_match_false_links_between_devices']}.

## IV collisions

{chr(10).join(erows)}

Final design: {f['colliding_pairs_of_sigma']} collisions of the 192-bit value in {f['tickets']:,} tickets (expected {f['expected']:.2g}).

## Randomness of the tickets ({Fr['tickets']:,} tickets)

Smallest chi-square p-value over the 32 byte positions {Fr['min_chi2_pvalue']:.3f} (Bonferroni threshold {Fr['bonferroni_threshold']:.4f}). Bit frequencies between {Fr['bit_frequency_min']:.4f} and {Fr['bit_frequency_max']:.4f}. Hamming distance between consecutive tickets of a device {Fr['avalanche_mean_bits']:.2f} +- {Fr['avalanche_sd_bits']:.2f} bits (ideal 128 +- 8).

## Attacker who holds the ticket key

{R['G_attacker_with_ticket_key']['identifiers_recovered']} of {R['G_attacker_with_ticket_key']['tickets']} identifiers recovered, as stated in the limitations.
"""
    open(os.path.join(HERE, "results", "unlinkability_results.md" if not quick else "unlinkability_quick.md"), "w").write(md)

def make_figure(R, curves, quick):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    plt.rcParams["font.family"] = "serif"
    fig, ax = plt.subplots(1, 2, figsize=(7.0, 2.6), dpi=300)
    for name, (fpr, tpr) in curves.items():
        if name in ("final design", "static pseudonym", "leak 4 bits", "leak 8 bits"):
            ax[0].plot(fpr, tpr, lw=1, label=name)
    ax[0].plot([0, 1], [0, 1], "k:", lw=0.6)
    ax[0].set_xlabel("false-positive rate"); ax[0].set_ylabel("true-positive rate"); ax[0].legend(fontsize=6)
    ax[0].set_title("(a) Pair-linking attack (boosting)", fontsize=7)
    E = R["E_iv_collisions"]["first_design"]
    ks = [e["iv_bits"] for e in E]
    q_ = E[0]["tickets"]
    kk = np.linspace(min(ks), max(ks), 100)
    ax[1].semilogy(kk, q_ * (q_ - 1) / 2 / 2.0 ** kk, "k--", lw=0.8, label=r"birthday bound $q^2/2^{k+1}$")
    seen = [(e["iv_bits"], e["colliding_pairs"]) for e in E if e["colliding_pairs"] > 0]
    ax[1].semilogy([k for k, _ in seen], [c for _, c in seen], "o", ms=3, label=f"observed, q = {q_:,} tickets")
    zero = [e["iv_bits"] for e in E if e["colliding_pairs"] == 0]
    ax[1].semilogy(zero, [1e-10] * len(zero), "v", ms=4, mfc="none", color="C0", label="none observed")
    ax[1].set_ylim(5e-11, 3e6)
    ax[1].text(16.5, 3e-9, "final design: no collision of the 192-bit\nvalue in 10$^6$ tickets (expected 10$^{-46}$)", fontsize=6)
    ax[1].set_xlabel("random IV bits k"); ax[1].set_ylabel("colliding ticket pairs"); ax[1].legend(fontsize=6, loc="upper right")
    ax[1].set_title("(b) IV collisions of the first design", fontsize=7)
    for a_ in ax:
        a_.tick_params(labelsize=6)
        for lab in (a_.xaxis.label, a_.yaxis.label):
            lab.set_size(7)
    fig.tight_layout()
    out = os.path.join(HERE, "results", "unlinkability_evaluation" + ("_quick" if quick else ""))
    fig.savefig(out + ".pdf"); fig.savefig(out + ".png")

if __name__ == "__main__":
    main()
