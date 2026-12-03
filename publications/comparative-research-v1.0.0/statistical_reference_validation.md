# Statistical Implementation & Numerical Stability Validation

- Pure Python 3.12 stdlib implementation (`research/stats_utils.py`); `scipy`/`numpy` are not installed in this offline environment.
- **Mann-Whitney U**: Two-sided continuity-corrected normal approximation with tie correction; uses `math.erfc` for `|z| <= 25` and log-space Mill's ratio for `|z| > 25` to prevent cancellation/underflow.
- **Estimand separation**: Sample median difference (`median(Y) - median(X)`) is reported separately from Hodges-Lehmann location shift (`median(y_j - x_i)`).
- **Binomial & proportion diffs**: Wilson score 95% CI, Newcombe-Wilson 95% diff CI, exact two-sided Fisher test via `math.lgamma`, and BH-FDR across the 14 scenario x browser cells.
- **Resampling**: Fixed-seed (`seed=20261203`, `B=2000`) stratified bootstrap preserving the 14 scenario x browser strata for pooled metrics, and whole-trial cluster bootstrap for S5 stream composition.
