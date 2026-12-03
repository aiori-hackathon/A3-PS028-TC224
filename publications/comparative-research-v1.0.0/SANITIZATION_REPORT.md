# PS-028 v1.0.0 Publication Sanitization and Exclusion Report

## Excluded Artifacts (Retained in Protected Local Release Only)
1. **Partner raw captures & telemetry**: All `capture.pcap`, `result.json`, `browser.log`, `netlog.json`, and raw transfer archives.
2. **Trial-level ledger (`trial_level_comparative_metrics.csv`)**: Excluded to avoid publishing 560 individual trial IDs and per-trial PCAP SHA-256 digests from public Git tracking (retained in protected local release).
3. **Detailed provenance (`dataset_inventory_provenance.json`, `comparative_analysis_results.json`, `figure_provenance.json`)**: Excluded because they embed raw manifest SHA-256 digests, sanitized path prefixes, and source-file inventories tied to private acquisition directories. Replaced with `PUBLICATION_PROVENANCE.json`.

## Sanitization Decisions
- Removed all host filesystem paths, operator identifiers, individual partner trial IDs, and individual PCAP hashes.
- Preserved all aggregate scientific tables (`r1`, `r2`, `r3_binary`, `r3_timing`, `s5_trial`, `s5_stream`, `s5_causal`), all 9 SVG/PNG figures, `metric_comparability_report.json`, and the 17-section report **without altering any numerical observation or statistical estimate**.
- Partner approval obtained; aggregate scientific artifacts are approved for publication while private raw captures remain excluded.
