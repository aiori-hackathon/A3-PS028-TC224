# RACOG Reference Validation Client (RVC)

`RVC` is an independently implemented dual-stack plain-TCP connection-racing client used strictly as a controlled scientific validation instrument for RACOG v0.3.

## Design Rules

1. **Zero shared implementation with `reference_simulator.py`**: `client.py` and `variants.py` use only Python standard-library networking (`asyncio`, `socket`, `struct`, `time`, `json`) and NEVER import `research.racog.reference_simulator` or `research.racog.reference_policy`.
2. **Genuine wire behavior**: Issues real UDP DNS wire queries (`HTTPS`, `AAAA`, `A`), schedules real non-blocking `AF_INET`/`AF_INET6` `SOCK_STREAM` sockets on a monotonic clock, performs HTTP/1.1 `GET /` verification, cancels losing attempts, and emits structured JSONL logs for post-hoc validation comparison.
3. **Not a browser substitute**: `RVC` is a controlled ground-truth instrument, not a replacement for Chrome or Firefox.
