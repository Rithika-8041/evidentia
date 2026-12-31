"""From login scores to a short daily list, and how good that list is.

An analyst looks at computers, not at single logins. Logins are therefore grouped by source computer and day, and each day only
the most suspicious groups are shown.
"""
from __future__ import annotations

import numpy as np
from sklearn.metrics import average_precision_score

TOP = 10  # a group's score is the sum of its ten strongest logins: several suspicious logins together count more than one


def group_scores(score: np.ndarray, source: np.ndarray, day: np.ndarray):
    """Return (group number of every login, score of every group, day of every group)."""
    _, group = np.unique(day.astype(np.int64) * 2**32 + source, return_inverse=True)
    order = np.lexsort((-score, group))
    g = group[order]
    starts = np.flatnonzero(np.r_[True, g[1:] != g[:-1]])
    rank = np.arange(len(g)) - np.repeat(starts, np.diff(np.r_[starts, len(g)]))
    total = np.bincount(g, weights=np.where(rank < TOP, score[order], 0.0))
    return group, total, day[order][starts]


def daily_list(score, source, day, attack, per_day: int) -> dict:
    """Quality of a list with the `per_day` most suspicious computers of each day."""
    group, total, group_day = group_scores(score, source, day)
    bad = np.bincount(group, weights=attack) > 0
    shown = np.zeros(len(total), dtype=bool)
    ranks: list[int] = []
    for d in np.unique(group_day):
        members = np.flatnonzero(group_day == d)
        ranked = members[np.argsort(-total[members], kind="stable")][:per_day]
        shown[ranked[total[ranked] > 0]] = True
        # Position in that day's list. Ties count against the method, so equal scores can't look like a good ranking.
        ranks += [int((total[members] >= total[g]).sum()) for g in members[bad[members]]]
    return {"attack_logins": int(attack.sum()), "attack_logins_found": int(attack[shown[group]].sum()), "attack_groups": int(bad.sum()),
            "attack_groups_found": int((bad & shown).sum()), "shown": int(shown.sum()), "days": int(len(np.unique(group_day))),
            "median_rank": float(np.median(ranks)) if ranks else None, "computers_per_day": float(len(total) / max(len(np.unique(group_day)), 1))}


def average_precision(score, attack) -> float:
    return float(average_precision_score(attack, score)) if attack.any() else float("nan")
