# Integration benchmarks

The baseline and candidate were measured on the same development laptop with the same isolated runner, Python 3.12.3, synthetic local gateway and five-second idle sample. The host also ran development workers. These single samples are sensitive to load and do not establish a production latency guarantee.

| Metric | Deployed-source baseline | Integration candidate |
| --- | ---: | ---: |
| Idle RSS, MiB | 85.8 | 86.0 |
| Sampled idle CPU, % | 0.0 | 0.4 |
| All static files, KiB | 242.7 | 255.2 |
| Machine info p50, ms | 18.5 | 15.5 |
| Execute true p50, ms | 130.0 | 101.5 |
| Dashboard server-side first load, ms | 48.9 | 44.6 |
| Topology refresh without remote hosts, ms | 104.3 | 95.2 |
| SQLite growth per 1,000 audit rows, KiB | 108.0 | 108.0 |

The five dashboard budget files total 256,444 bytes against the existing 262,144-byte limit. The benchmark counts every file in the static directory, which explains why its candidate total differs from the five-file budget.

The graph benchmark used synthetic peer data and nine browser samples per size. It measured the interval from the refresh click through rendering. The batching change reduced the 500-peer median from 4,291 ms to 1,899 ms in these runs. At 16 peers the medians were 183 ms and 509 ms. At 100 peers they were 254 ms and 522 ms. Concurrent load differed between runs, so the smaller results do not establish a regression or improvement. The 500-peer p95 after batching was 2,868 ms.

Run the local benchmark with a prepared test environment using the [isolated runner](../../scripts/isolated-tests.sh). The baseline log is `baseline-benchmark.log` and the candidate run is `validators/candidate-benchmark-final` in the private validation directory identified in the [journal](INTEGRATION-JOURNAL-2026-12-21.md). Graph runs are `graphbench-2` and `graphbench-3`. The script measures local API latency and excludes public ingress latency.
