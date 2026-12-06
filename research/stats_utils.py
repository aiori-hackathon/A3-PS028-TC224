"""Deterministic pure-stdlib statistical utilities for PS-028 R1-R3 analysis."""

from __future__ import annotations

import math
import random
import statistics
from typing import Dict, List, Optional, Sequence, Tuple


def quantile_linear(sorted_vals: Sequence[float], q: float) -> float:
    """Computes linear-interpolated quantile (0 <= q <= 1) on non-empty sorted values."""
    n = len(sorted_vals)
    if n == 0:
        raise ValueError("Cannot compute quantile of empty sequence")
    if n == 1:
        return float(sorted_vals[0])
    pos = q * (n - 1)
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return float(sorted_vals[lo])
    frac = pos - lo
    return float(sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac)


def summarize_continuous(values: Sequence[float], total_eligible: int) -> Dict[str, Optional[float]]:
    """Computes distribution summary without coercing missing values to zero."""
    avail = len(values)
    missing = total_eligible - avail
    if avail == 0:
        return {
            "n_eligible": total_eligible,
            "n_available": 0,
            "n_missing": missing,
            "median": None,
            "mean": None,
            "sd": None,
            "iqr": None,
            "p05": None,
            "p25": None,
            "p75": None,
            "p95": None,
            "min": None,
            "max": None,
        }
    s = sorted(float(v) for v in values)
    p05 = quantile_linear(s, 0.05)
    p25 = quantile_linear(s, 0.25)
    med = quantile_linear(s, 0.50)
    p75 = quantile_linear(s, 0.75)
    p95 = quantile_linear(s, 0.95)
    mean_v = statistics.fmean(s)
    sd_v = statistics.stdev(s) if avail >= 2 else 0.0
    return {
        "n_eligible": total_eligible,
        "n_available": avail,
        "n_missing": missing,
        "median": round(med, 4),
        "mean": round(mean_v, 4),
        "sd": round(sd_v, 4),
        "iqr": round(p75 - p25, 4),
        "p05": round(p05, 4),
        "p25": round(p25, 4),
        "p75": round(p75, 4),
        "p95": round(p95, 4),
        "min": round(s[0], 4),
        "max": round(s[-1], 4),
    }


def wilson_ci(k: int, n: int, z: float = 1.959963984540054) -> Tuple[float, float, float]:
    """Returns (proportion, lower_95, upper_95) using Wilson score interval."""
    if n <= 0:
        raise ValueError("n must be positive for binomial CI")
    if k < 0 or k > n:
        raise ValueError(f"Invalid count k={k} for n={n}")
    p = k / n
    z2 = z * z
    denom = 1.0 + z2 / n
    center = (p + z2 / (2.0 * n)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + z2 / (4.0 * n)) / n)) / denom
    return p, max(0.0, center - half), min(1.0, center + half)


def newcombe_diff_ci(
    k1: int, n1: int, k2: int, n2: int, z: float = 1.959963984540054
) -> Tuple[float, float, float]:
    """
    Newcombe-Wilson 95% CI for proportion difference (p2 - p1),
    where group 1 is historical and group 2 is partner.
    """
    p1, l1, u1 = wilson_ci(k1, n1, z=z)
    p2, l2, u2 = wilson_ci(k2, n2, z=z)
    diff = p2 - p1
    lower = diff - math.sqrt((p2 - l2) ** 2 + (u1 - p1) ** 2)
    upper = diff + math.sqrt((u2 - p2) ** 2 + (p1 - l1) ** 2)
    return diff, max(-1.0, lower), min(1.0, upper)


def _log_comb(n: int, k: int) -> float:
    return math.lgamma(n + 1) - math.lgamma(k + 1) - math.lgamma(n - k + 1)


def fisher_exact_two_sided(a: int, b: int, c: int, d: int) -> float:
    """
    Exact two-sided Fisher's exact test p-value for 2x2 table [[a, b], [c, d]].
    Uses standard probability-ordering definition (sum of probabilities <= p_obs).
    """
    if min(a, b, c, d) < 0:
        raise ValueError("Contingency table counts must be non-negative")
    r1 = a + b
    r2 = c + d
    c1 = a + c
    n = r1 + r2
    if n == 0:
        return 1.0
    log_denom = _log_comb(n, c1)
    p_obs = math.exp(_log_comb(r1, a) + _log_comb(r2, c) - log_denom)
    lo = max(0, c1 - r2)
    hi = min(r1, c1)
    p_sum = 0.0
    for x in range(lo, hi + 1):
        p_x = math.exp(_log_comb(r1, x) + _log_comb(r2, c1 - x) - log_denom)
        if p_x <= p_obs * (1.0 + 1e-12):
            p_sum += p_x
    return min(1.0, p_sum)


def _two_sided_normal_tail(z_abs: float) -> Tuple[float, float]:
    """
    Numerically stable two-sided normal tail probability P(|Z| >= z_abs) and log10(p).
    Uses math.erfc for moderate z and asymptotic Mill's ratio in log space for extreme z.
    """
    if z_abs <= 0.0:
        return 1.0, 0.0
    if z_abs <= 25.0:
        p = math.erfc(z_abs / math.sqrt(2.0))
        p = min(1.0, max(p, 1e-323))
        return p, math.log10(p)
    # Log-space Mill's ratio: P(|Z| >= z) ~ 2 * phi(z) / z
    ln_p = math.log(2.0) - 0.5 * math.log(2.0 * math.pi) - 0.5 * z_abs * z_abs - math.log(z_abs)
    log10_p = ln_p / math.log(10.0)
    p = math.exp(ln_p) if ln_p > -700.0 else 0.0
    return p, log10_p


def mann_whitney_u_detailed(x: Sequence[float], y: Sequence[float]) -> Tuple[float, float, float, float]:
    """
    Computes two-sided Mann-Whitney U test (continuity-corrected normal approximation
    with tie correction) and Cliff's delta effect size (y vs x).
    Returns (u_stat_y, p_value, log10_p, cliffs_delta).
    """
    n1 = len(x)
    n2 = len(y)
    if n1 == 0 or n2 == 0:
        raise ValueError("Both samples must be non-empty for Mann-Whitney U")

    combined = [(float(v), 0) for v in x] + [(float(v), 1) for v in y]
    combined.sort(key=lambda t: t[0])

    n = n1 + n2
    ranks_y_sum = 0.0
    tie_correction_sum = 0.0
    i = 0
    while i < n:
        j = i + 1
        while j < n and combined[j][0] == combined[i][0]:
            j += 1
        t_len = j - i
        avg_rank = 0.5 * ((i + 1) + j)
        for k in range(i, j):
            if combined[k][1] == 1:
                ranks_y_sum += avg_rank
        if t_len > 1:
            tie_correction_sum += (t_len ** 3 - t_len)
        i = j

    u_y = ranks_y_sum - n2 * (n2 + 1) / 2.0
    u_x = n1 * n2 - u_y
    cliffs_delta = (u_y - u_x) / (n1 * n2)

    mu = n1 * n2 / 2.0
    var = (n1 * n2 / 12.0) * ((n + 1) - tie_correction_sum / (n * (n - 1))) if n > 1 else 0.0
    if var <= 0.0:
        return u_y, 1.0, 0.0, cliffs_delta
    z = (abs(u_y - mu) - 0.5) / math.sqrt(var) if abs(u_y - mu) > 0.5 else 0.0
    p_val, log10_p = _two_sided_normal_tail(z)
    return u_y, p_val, log10_p, cliffs_delta


def mann_whitney_u(x: Sequence[float], y: Sequence[float]) -> Tuple[float, float, float]:
    """Compatibility wrapper returning (u_stat_y, p_value, cliffs_delta)."""
    u_y, p_val, _, delta = mann_whitney_u_detailed(x, y)
    return u_y, p_val, delta


def hodges_lehmann_shift(x: Sequence[float], y: Sequence[float]) -> float:
    """Computes Hodges-Lehmann estimator: median of all pairwise differences (y_j - x_i)."""
    if not x or not y:
        raise ValueError("Both samples must be non-empty")
    diffs = sorted(float(yj) - float(xi) for xi in x for yj in y)
    return quantile_linear(diffs, 0.5)


def bootstrap_diff_ci(
    x: Sequence[float],
    y: Sequence[float],
    stat_fn,
    n_boot: int = 2000,
    seed: int = 20261203,
) -> Tuple[float, float, float]:
    """
    Fixed-seed nonparametric bootstrap 95% percentile CI for stat_fn(y) - stat_fn(x).
    Returns (observed_diff, ci_low, ci_high).
    """
    if not x or not y:
        raise ValueError("Both samples must be non-empty")
    obs = float(stat_fn(y)) - float(stat_fn(x))
    rng = random.Random(seed)
    n1 = len(x)
    n2 = len(y)
    boots: List[float] = []
    for _ in range(n_boot):
        bx = [x[rng.randrange(n1)] for _ in range(n1)]
        by = [y[rng.randrange(n2)] for _ in range(n2)]
        boots.append(float(stat_fn(by)) - float(stat_fn(bx)))
    boots.sort()
    return obs, quantile_linear(boots, 0.025), quantile_linear(boots, 0.975)


def cluster_bootstrap_proportion_diff_ci(
    clusters_1: Sequence[Tuple[int, int]],
    clusters_2: Sequence[Tuple[int, int]],
    n_boot: int = 2000,
    seed: int = 20261203,
) -> Tuple[float, float, float]:
    """
    Cluster-level bootstrap 95% CI for stream-level proportion difference (p2 - p1),
    resampling whole trials (each represented as (hits, total_streams_in_trial))
    to account for within-trial clustering of TCP streams.
    """
    tot1 = sum(t for _, t in clusters_1)
    tot2 = sum(t for _, t in clusters_2)
    if tot1 == 0 or tot2 == 0:
        raise ValueError("Cluster groups must have non-zero total streams")
    p1 = sum(h for h, _ in clusters_1) / tot1
    p2 = sum(h for h, _ in clusters_2) / tot2
    obs = p2 - p1

    rng = random.Random(seed)
    m1 = len(clusters_1)
    m2 = len(clusters_2)
    boots: List[float] = []
    for _ in range(n_boot):
        s1 = [clusters_1[rng.randrange(m1)] for _ in range(m1)]
        s2 = [clusters_2[rng.randrange(m2)] for _ in range(m2)]
        t1 = sum(t for _, t in s1)
        t2 = sum(t for _, t in s2)
        bp1 = sum(h for h, _ in s1) / t1 if t1 > 0 else 0.0
        bp2 = sum(h for h, _ in s2) / t2 if t2 > 0 else 0.0
        boots.append(bp2 - bp1)
    boots.sort()
    return obs, quantile_linear(boots, 0.025), quantile_linear(boots, 0.975)


def stratified_cluster_bootstrap_proportion_diff_ci(
    strata_clusters_1: Sequence[Sequence[Tuple[int, int]]],
    strata_clusters_2: Sequence[Sequence[Tuple[int, int]]],
    n_boot: int = 2000,
    seed: int = 20261203,
) -> Tuple[float, float, float]:
    """
    Browser-stratified, whole-trial cluster bootstrap 95% CI for stream-level
    proportion difference (p2 - p1), resampling whole trials independently within each stratum.
    """
    flat1 = [c for s in strata_clusters_1 for c in s]
    flat2 = [c for s in strata_clusters_2 for c in s]
    tot1 = sum(t for _, t in flat1)
    tot2 = sum(t for _, t in flat2)
    if tot1 == 0 or tot2 == 0:
        raise ValueError("Cluster strata must have non-zero total streams")
    obs = (sum(h for h, _ in flat2) / tot2) - (sum(h for h, _ in flat1) / tot1)

    rng = random.Random(seed)
    boots: List[float] = []
    for _ in range(n_boot):
        h1 = t1 = h2 = t2 = 0
        for st in strata_clusters_1:
            m = len(st)
            for _ in range(m):
                hi, ti = st[rng.randrange(m)]
                h1 += hi
                t1 += ti
        for st in strata_clusters_2:
            m = len(st)
            for _ in range(m):
                hi, ti = st[rng.randrange(m)]
                h2 += hi
                t2 += ti
        bp1 = h1 / t1 if t1 > 0 else 0.0
        bp2 = h2 / t2 if t2 > 0 else 0.0
        boots.append(bp2 - bp1)
    boots.sort()
    return obs, quantile_linear(boots, 0.025), quantile_linear(boots, 0.975)


def benjamini_hochberg(p_values: Sequence[float], total_hypotheses: Optional[int] = None) -> List[float]:
    """Computes Benjamini-Hochberg FDR-adjusted q-values preserving input order.

    If total_hypotheses is provided (>= len(p_values)), uses m = total_hypotheses
    for conservative adjustment when some eligible hypotheses are unavailable,
    without exposing placeholder p-values.
    """
    n_avail = len(p_values)
    if n_avail == 0:
        return []
    m = n_avail if total_hypotheses is None else max(n_avail, int(total_hypotheses))
    indexed = sorted(enumerate(p_values), key=lambda t: t[1])
    q_sorted = [0.0] * n_avail
    prev = 1.0
    for rank_idx in range(n_avail - 1, -1, -1):
        _, p = indexed[rank_idx]
        raw_q = p * m / (rank_idx + 1)
        prev = min(prev, raw_q)
        q_sorted[rank_idx] = min(1.0, prev)
    q_out = [0.0] * n_avail
    for rank_idx, (orig_idx, _) in enumerate(indexed):
        q_out[orig_idx] = q_sorted[rank_idx]
    return q_out


def stratified_bootstrap_diff_ci(
    strata_x: Sequence[Sequence[float]],
    strata_y: Sequence[Sequence[float]],
    stat_fn,
    n_boot: int = 2000,
    seed: int = 20261203,
) -> Tuple[float, float, float]:
    """
    Stratified fixed-seed bootstrap 95% CI for stat_fn(pooled_y) - stat_fn(pooled_x),
    resampling within each stratum independently to preserve the experimental matrix.
    """
    flat_x = [float(v) for s in strata_x for v in s]
    flat_y = [float(v) for s in strata_y for v in s]
    if not flat_x or not flat_y:
        raise ValueError("Stratified bootstrap requires non-empty pooled samples")
    obs = float(stat_fn(flat_y)) - float(stat_fn(flat_x))

    rng = random.Random(seed)
    boots: List[float] = []
    for _ in range(n_boot):
        bx: List[float] = []
        for s in strata_x:
            ns = len(s)
            if ns > 0:
                bx.extend(float(s[rng.randrange(ns)]) for _ in range(ns))
        by: List[float] = []
        for s in strata_y:
            ns = len(s)
            if ns > 0:
                by.extend(float(s[rng.randrange(ns)]) for _ in range(ns))
        boots.append(float(stat_fn(by)) - float(stat_fn(bx)))
    boots.sort()
    return obs, quantile_linear(boots, 0.025), quantile_linear(boots, 0.975)


def weighted_stratum_diff_ci(
    strata_x: Sequence[Sequence[float]],
    strata_y: Sequence[Sequence[float]],
    stat_fn,
    n_boot: int = 2000,
    seed: int = 20261203,
    allow_partial: bool = False,
) -> Tuple[Optional[float], Optional[float], Optional[float], int]:
    """
    Equal-stratum-weight average of within-stratum differences:
        mean_s [ stat_fn(y_s) - stat_fn(x_s) ]
    When allow_partial=False (fixed-stratum estimand), returns (None, None, None, k_valid)
    if any intended stratum is empty in either group, preventing silent weight renormalization.
    When allow_partial=True (available-strata estimand), averages over non-empty strata.
    """
    if len(strata_x) != len(strata_y) or len(strata_x) == 0:
        return None, None, None, 0

    valid_pairs = [
        ([float(v) for v in sx], [float(v) for v in sy])
        for sx, sy in zip(strata_x, strata_y)
        if sx and sy
    ]
    k = len(valid_pairs)
    if k == 0 or (not allow_partial and k < len(strata_x)):
        return None, None, None, k

    obs = sum(float(stat_fn(sy)) - float(stat_fn(sx)) for sx, sy in valid_pairs) / k
    rng = random.Random(seed)
    boots: List[float] = []
    for _ in range(n_boot):
        acc = 0.0
        for sx, sy in valid_pairs:
            nx, ny = len(sx), len(sy)
            bx = [sx[rng.randrange(nx)] for _ in range(nx)]
            by = [sy[rng.randrange(ny)] for _ in range(ny)]
            acc += float(stat_fn(by)) - float(stat_fn(bx))
        boots.append(acc / k)
    boots.sort()
    return obs, quantile_linear(boots, 0.025), quantile_linear(boots, 0.975), k


def format_p_value(p: float, log10_p: Optional[float] = None) -> str:
    """Formats p-value without rounding tiny probabilities to 0.0."""
    if p == 0.0 and log10_p is not None:
        return f"10^({log10_p:.2f})"
    if p < 1e-4:
        return f"{p:.3e}"
    return f"{p:.6f}"


def ecdf_coordinates(values: Sequence[float]) -> List[Dict[str, float]]:
    """
    Compute right-continuous empirical cumulative distribution function (ECDF)
    coordinates for usable finite observations: F_n(x) = count(X <= x) / n.

    Preserves ties (reporting one coordinate per distinct observed x with
    cumulative count <= x), genuine zeros, and negative values.
    """
    clean = [float(v) for v in values]
    for v in clean:
        if not math.isfinite(v):
            raise ValueError(f"ECDF requires finite observations; got {v!r}")
    n = len(clean)
    if n == 0:
        return []
    clean.sort()
    coords: List[Dict[str, float]] = []
    i = 0
    while i < n:
        x = clean[i]
        j = i + 1
        while j < n and clean[j] == x:
            j += 1
        coords.append({
            "x": x,
            "count_at_x": j - i,
            "cum_count": j,
            "ecdf_y": j / n,
            "n": n,
        })
        i = j
    return coords


def _binom_pmf(n: int, k: int, q: float) -> float:
    if k < 0 or k > n:
        return 0.0
    if q == 0.0:
        return 1.0 if k == 0 else 0.0
    if q == 1.0:
        return 1.0 if k == n else 0.0
    log_p = _log_comb(n, k) + k * math.log(q) + (n - k) * math.log(1.0 - q)
    return math.exp(log_p)


def order_statistic_quantile_ci(
    values: Sequence[float],
    q: float,
    confidence: float = 0.95,
) -> Tuple[Optional[float], Optional[float], Optional[float], str]:
    """
    Distribution-free exact binomial order-statistic confidence interval for
    population quantile Q_q. Never substitutes observed min/max when finite
    coverage is mathematically unavailable.

    Returns (low, high, achieved_coverage, ci_status).
    """
    if not (0.0 < q < 1.0):
        raise ValueError(f"Quantile q must be in (0, 1); got {q!r}")
    if not (0.0 < confidence < 1.0):
        raise ValueError(f"Confidence must be in (0, 1); got {confidence!r}")
    clean = sorted(float(v) for v in values)
    n = len(clean)
    if n == 0:
        return None, None, None, "UNAVAILABLE_EMPTY"
    if n == 1:
        return None, None, None, "UNBOUNDED_BOTH"

    alpha_half = 0.5 * (1.0 - confidence)
    pmfs = [_binom_pmf(n, k, q) for k in range(n + 1)]

    # Lower rank r (1-indexed): P(Bin(n, q) <= r - 1) <= alpha / 2
    cum_lo = 0.0
    lower_rank: Optional[int] = None
    for r in range(1, n + 1):
        cum_lo += pmfs[r - 1]
        if cum_lo <= alpha_half + 1e-12:
            lower_rank = r
        else:
            break

    # Upper rank s (1-indexed): P(Bin(n, q) >= s) <= alpha / 2
    cum_hi = 0.0
    upper_rank: Optional[int] = None
    for s in range(n, 0, -1):
        cum_hi += pmfs[s]
        if cum_hi <= alpha_half + 1e-12:
            upper_rank = s
        else:
            break

    if lower_rank is None and upper_rank is None:
        return None, None, None, "UNBOUNDED_BOTH"
    if lower_rank is None:
        cov = sum(pmfs[:upper_rank])
        return None, clean[upper_rank - 1], cov, "UNBOUNDED_LOWER"
    if upper_rank is None:
        cov = sum(pmfs[lower_rank:])
        return clean[lower_rank - 1], None, cov, "UNBOUNDED_UPPER"
    if lower_rank > upper_rank:
        return None, None, None, "UNBOUNDED_BOTH"
    cov = sum(pmfs[lower_rank:upper_rank])
    return clean[lower_rank - 1], clean[upper_rank - 1], cov, "BOUNDED"


def bootstrap_quantile_ci(
    values: Sequence[float],
    q: float,
    n_boot: int = 2000,
    seed: int = 20261203,
) -> Tuple[float, float, float]:
    """
    Fixed-seed nonparametric percentile bootstrap 95% CI for single-sample
    linear-interpolated quantile Q_q.
    """
    if not values:
        raise ValueError("Sample must be non-empty")
    clean = sorted(float(v) for v in values)
    obs = quantile_linear(clean, q)
    n = len(clean)
    rng = random.Random(seed)
    boots: List[float] = []
    for _ in range(n_boot):
        sample = sorted(clean[rng.randrange(n)] for _ in range(n))
        boots.append(quantile_linear(sample, q))
    boots.sort()
    return obs, quantile_linear(boots, 0.025), quantile_linear(boots, 0.975)
