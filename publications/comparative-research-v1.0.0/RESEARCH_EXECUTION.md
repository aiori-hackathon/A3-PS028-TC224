# PS-028 R1-R4 Deterministic Execution Instructions

- **Runtime dependencies**: Python 3.12 (stdlib only) + `google-chrome` (headless SVG->PNG rasterization only).
- **Unit tests**: `python3 -m unittest research.test_replication_analysis -v`
- **Pipeline**: `python3 -B research/analyze_replication.py --historical-raw-dir <hist_raw> --historical-derived-dir <hist_derived> --partner-raw-dir <part_raw> --partner-derived-dir <part_derived> --output-dir <out_dir> --bootstrap-iters 2000 --seed 20261203`
