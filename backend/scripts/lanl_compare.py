"""Step 2 of the improved LANL experiment: compare ways of finding stolen accounts.

    python -m scripts.lanl_compare ~/Downloads/lanl_dev.npz                    # development, as often as you like
    python -m scripts.lanl_compare ~/Downloads/lanl_final.npz --final          # locked days, once, at the very end

Development goes forward in time: to judge day 8, a model may learn from days 1 to 7 only.
The final test uses the method that won in development, learns from days 1 to 9 and is judged on the days after that.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from app.movement.evaluation import average_precision, daily_list
from app.movement.generator import generate_domain_log
from app.movement.tracker import NAMES, OLD_CLUES, MovementTracker
from scripts.lanl_features import DEVELOPMENT_DAYS

GENERATED_SEEDS = range(700, 708)
MIN_ATTACKS = 5  # a model needs at least this many attack logins to learn from
MAX_NORMAL = 150_000
OLD = [NAMES.index(n) for n in OLD_CLUES]
ALL = list(range(len(NAMES)))


def generated():
    x, y = [], []
    for seed in GENERATED_SEEDS:
        tracker = MovementTracker()
        for time, account, source, target, method, ok, incident in generate_domain_log(seed):
            clues = tracker.update(time, account, source, target, method, ok)
            if time >= 86400:  # on the first day everything is new
                x.append(clues)
                y.append(incident is not None)
    return np.array(x, dtype=np.float32), np.array(y)


def linear():
    return make_pipeline(StandardScaler(), LogisticRegression(max_iter=3000, class_weight="balanced"))


def trees():
    return HistGradientBoostingClassifier(max_iter=150, learning_rate=0.06, max_leaf_nodes=15, min_samples_leaf=20, l2_regularization=1.0,
                                          class_weight="balanced", early_stopping=False, random_state=7)


# name -> (model, clues, learns from real days, learns from generated logs)
METHODS = {
    "Old clues, real logins": (linear, OLD, True, False),
    "New clues, generated logs only (linear)": (linear, ALL, False, True),
    "New clues, generated logs only (trees)": (trees, ALL, False, True),
    "New clues, real logins (linear)": (linear, ALL, True, False),
    "New clues, real logins (trees)": (trees, ALL, True, False),
    "New clues, real + generated (linear)": (linear, ALL, True, True),
    "New clues, real + generated (trees)": (trees, ALL, True, True),
}


def fit(method: str, x, y, made):
    build, clues, use_real, use_generated = METHODS[method]
    parts = []
    if use_real:
        rng = np.random.default_rng(7)
        normal = np.flatnonzero(~y)
        chosen = np.r_[np.flatnonzero(y), rng.choice(normal, min(len(normal), MAX_NORMAL), replace=False)]
        parts.append((x[chosen], y[chosen]))
    if use_generated:
        parts.append(made)
    model = build().fit(np.vstack([p[0] for p in parts])[:, clues], np.concatenate([p[1] for p in parts]))
    return lambda z: model.predict_proba(z[:, clues])[:, 1]


def judge(name, score, d, days, show):
    lists = {k: daily_list(score, d["source"], days, d["attack"], k) for k in show}
    ap = average_precision(score, d["attack"])
    cells = "".join(f"{r['attack_logins_found']:>6}/{r['attack_logins']:<4}{r['attack_groups_found']:>4}/{r['shown']:<5}" for r in lists.values())
    print(f"{name:42}{ap:8.3f}{lists[show[0]]['median_rank']:8.0f}  {cells}", flush=True)
    return {"average_precision": ap, "daily_lists": lists}


def header(show):
    print(f"\n{'':42}{'':16}  " + "".join(f"{f'--- top {k} a day ---':<20}" for k in show))
    print(f"{'Method':42}{'avg.prec':>8}{'rank':>8}  " + "".join(f"{'attacks':>8}{'right/shown':>12}" for _ in show))


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("file", type=Path)
    p.add_argument("--final", action="store_true")
    a = p.parse_args()
    choice_file, final_file = a.file.with_name("lanl_choice.json"), a.file.with_name("lanl_final_result.json")
    with np.load(a.file) as z:
        d = {k: z[k] for k in z.files}
    if list(d["names"]) != NAMES:
        raise SystemExit("This file was made with an older version. Run scripts.lanl_features again.")
    x, attack, day = d["x"], d["attack"], d["time"] // 86400 + 1
    if not a.final and day.max() > DEVELOPMENT_DAYS:
        raise SystemExit("This file contains the locked days. Use --final, but only when the model is finished.")
    print("Making generated logs with stolen-account attacks...")
    made = generated()
    print(f"{len(made[1]):,} generated logins, {made[1].sum()} of them attacks")
    show = (3, 10, 20)

    if a.final:
        if final_file.exists():
            raise SystemExit(f"The final test was already done: {final_file}. Running it again after changes would make the result worthless.")
        if not choice_file.exists():
            raise SystemExit("Run the development comparison first. It decides which method is tested here.")
        if day.max() <= DEVELOPMENT_DAYS or not attack[day > DEVELOPMENT_DAYS].any():
            raise SystemExit("This file has no attacks after the development days.")
        method = json.loads(choice_file.read_text())["method"]
        train, test = day <= DEVELOPMENT_DAYS, day > DEVELOPMENT_DAYS
        sub = {k: d[k][test] for k in ("source", "attack")}
        print(f"Final test of '{method}': learns from {attack[train].sum()} attack logins, judged on days {DEVELOPMENT_DAYS + 1} to {day.max()} "
              f"with {test.sum():,} logins and {attack[test].sum()} attacks")
        header(show)
        out = {"Rule: unfamiliar computer": judge("Rule: unfamiliar computer", x[test, NAMES.index("source_new")].astype(float), sub, day[test], show),
               method: judge(method, fit(method, x[train], attack[train], made)(x[test]), sub, day[test], show)}
        final_file.write_text(json.dumps(out, indent=2))
        print(f"\nThis is the result for your report. Saved to {final_file}")
        return

    test_days = [t for t in np.unique(day[attack]) if attack[day < t].sum() >= MIN_ATTACKS]
    if not test_days:
        raise SystemExit("There are too few attacks on different days to compare anything.")
    test = np.isin(day, test_days)
    print(f"Judged on day(s) {', '.join(map(str, test_days))}: {test.sum():,} logins, {attack[test].sum()} attacks. Each day is judged by models that saw only earlier days.")
    sub = {k: d[k][test] for k in ("source", "attack")}
    header(show)
    results = {"Rule: unfamiliar computer": judge("Rule: unfamiliar computer", x[test, NAMES.index("source_new")].astype(float), sub, day[test], show)}
    for name, (_, _, use_real, _) in METHODS.items():
        score = np.zeros(len(day))
        if use_real:
            for t in test_days:
                score[day == t] = fit(name, x[day < t], attack[day < t], made)(x[day == t])
        else:
            score[test] = fit(name, x[:0], attack[:0], made)(x[test])
        results[name] = judge(name, score[test], sub, day[test], show)
    # The choice is made by a rule fixed in advance: most attack logins in the top 10, then average precision.
    best = max(METHODS, key=lambda n: (results[n]["daily_lists"][10]["attack_logins_found"], results[n]["average_precision"]))
    print(f"\n{'Guessing at random':42}{attack[test].mean():8.5f}")
    print(f"\nBest method: {best}")
    print("rank = typical position of an attacked computer in its day's list, 1 is best, "
          f"out of about {results[best]['daily_lists'][10]['computers_per_day']:,.0f} computers a day.")
    print("attacks = attack logins on the list. right/shown = computers with an attack / computers shown.")
    (a.file.with_name("lanl_dev_result.json")).write_text(json.dumps({"test_days": [int(t) for t in test_days], "results": results}, indent=2))
    choice_file.write_text(json.dumps({"method": best}))


if __name__ == "__main__":
    main()
