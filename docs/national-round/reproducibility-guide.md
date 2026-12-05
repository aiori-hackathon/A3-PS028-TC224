# Portable Scientific Reproducibility Guide

> [!IMPORTANT]
> **Access & Scope Distinction**:
> - **Offline analysis reproduction** re-runs deterministic Python scripts on already-acquired campaigns.
> - **Private partner evidence** (`ps028-jarvis-fa673da-20261203T075250Z`) and private N1.1/N1.2-C/N1.3/N1.4 bundles reside in access-controlled owner directories (`~/ps028-partner-imports/`, `~/ps028-private-evidence/`) and are **not** publicly downloadable; external researchers must substitute their own acquired campaign directories for `<PART_RAW>`, `<PART_DER>`, `<N11_DIR>`, and `<N12C_DIR>`.
> - **Independent live experimental acquisition** requires Ubuntu Linux namespaces, `sudo` helper deployment, and pinned browsers; see [`docs/PS028_REPRODUCIBILITY_RUNBOOK.md`](../PS028_REPRODUCIBILITY_RUNBOOK.md) and [`docs/phase-cd/partner_replication_runbook.md`](../phase-cd/partner_replication_runbook.md).

---

## 1. Environment & Dependencies
- **Python**: `3.12+` (pure standard library for all `research/` statistical and ECDF pipelines; `scipy`/`numpy` not required).
- **TShark**: `Wireshark / TShark 4.2.2` (required only for PCAP dissection in N1.1 / N1.2-C and live exports).
- **PNG Rasterization (Optional)**: `google-chrome --headless` (SVG figures are generated in pure Python).

---

## 2. Offline Verification & Reproduction Commands

### 2.1 Protected Checksum Verification
```bash
# Historical October PCAPs (280/280 OK)
sha256sum --strict -c lab/recovery/pcap_sha256_checksums.relative.txt

# Historical integrity manifest (705/705 OK)
sha256sum --strict -c lab/derived/phase-c/historical_integrity_before.sha256

# Immutable v1.0.0 scientific publication (37/37 OK)
(cd publications/comparative-research-v1.0.0 && sha256sum --strict -c SHA256SUMS)
```

### 2.2 Historical Publication & R1–R5 Pipeline
```bash
python3 -B research/analyze_replication.py \
  --historical-raw-dir lab/campaigns/ps028-a10-live-20261030-01 \
  --historical-derived-dir <HIST_DERIVED_DIR> \
  --partner-raw-dir <PARTNER_RAW_DIR> \
  --partner-derived-dir <PARTNER_DERIVED_DIR> \
  --output-dir <OUT_DIR> \
  --bootstrap-iters 2000 \
  --seed 20261203
```

### 2.3 N1.1 Correlated DNS Derivation (`ps028-n1.1-dns-v1`)
```bash
python3 -B -m research.derive_correlated_dns \
  --historical-raw lab/campaigns/ps028-a10-live-20261030-01 \
  --historical-derived <HIST_DERIVED_DIR> \
  --partner-raw <PARTNER_RAW_DIR> \
  --partner-derived <PARTNER_DERIVED_DIR> \
  --output-dir <N11_OUT_DIR>
```

### 2.4 N1.2-C TCP Stream Evidence Derivation (`ps028-tcp-stream-evidence-v1`)
```bash
python3 -B -m research.derive_tcp_stream_evidence \
  --historical-raw lab/campaigns/ps028-a10-live-20261030-01 \
  --historical-derived <HIST_DERIVED_DIR> \
  --partner-raw <PARTNER_RAW_DIR> \
  --partner-derived <PARTNER_DERIVED_DIR> \
  --n11-reference <N11_OUT_DIR>/trial_dns_metrics.csv \
  --s4-reference <S4_FORENSIC_DIR> \
  --output-dir <N12C_OUT_DIR>
```

### 2.5 N1.4-B1 Campaign Comparison
```bash
python3 -B -m lab.compare_campaigns \
  --baseline <HIST_DERIVED_DIR> \
  --partner <PARTNER_DERIVED_DIR> \
  --output-json <B1_OUT_DIR>/comparison.json \
  --output-md <B1_OUT_DIR>/comparison.md
```

### 2.6 N1.4-B2 Evidence-Aware Comparative Statistics
```bash
python3 -B research/analyze_replication.py \
  --historical-raw-dir lab/campaigns/ps028-a10-live-20261030-01 \
  --historical-derived-dir <HIST_DERIVED_DIR> \
  --partner-raw-dir <PARTNER_RAW_DIR> \
  --partner-derived-dir <PARTNER_DERIVED_DIR> \
  --n11-dir <N11_OUT_DIR> \
  --n12c-dir <N12C_OUT_DIR> \
  --output-dir <B2_OUT_DIR> \
  --bootstrap-iters 2000 \
  --seed 20261203
```

### 2.7 N1.4-B3 Distributional, Tail & Observation-Window Sensitivity
```bash
python3 -B research/analyze_replication.py \
  --historical-raw-dir lab/campaigns/ps028-a10-live-20261030-01 \
  --historical-derived-dir <HIST_DERIVED_DIR> \
  --partner-raw-dir <PARTNER_RAW_DIR> \
  --partner-derived-dir <PARTNER_DERIVED_DIR> \
  --n11-dir <N11_OUT_DIR> \
  --n12c-dir <N12C_OUT_DIR> \
  --output-dir <B3_OUT_DIR> \
  --bootstrap-iters 2000 \
  --seed 20261203 \
  --distributional
```

### 2.8 Regression Test Suite
```bash
python3 -B -m unittest \
  research.test_replication_analysis \
  lab.test_compare_campaigns \
  lab.test_c5_statistical_and_evidence_separation -v
```
Expected result on clean offline environment: `Ran 60 tests` (`59 passed`, `1` pre-existing controlled-topology skip in `test_live_network_ephemeral_port_0_prebinding_timeout_integration`, `0` failed, `0` errored).

---

## 3. Interpreting Failed or Inconclusive Outputs
- `INCONCLUSIVE` or `SUPPRESSED_HETEROGENEOUS_STRATA` or `UNBOUNDED_UPPER` (`null`) indicates that the underlying evidence does not support an inferential claim under the stated assumptions; it is a valid scientific output, not a pipeline failure to be bypassed.
