# Batch and delegate-tree signing soak

`TestSoakBatchSigning` (`soak_test.go`, build tag `soak`) signs batches of the
committed golden vectors and a deterministic delegate tree continuously, from
several goroutines, for a caller-chosen duration. It is the long-running
counterpart to the rest of the suite, not a replacement for it: `go test -race`
proves the batch signing path and the pooled buffers in
[`internal/xdrcopy`](../internal/xdrcopy) are correct under contention for the
length of a short run, and `TestCopyConcurrentReuse` pins the short version of
the pool contract, while this test watches the steady state a service actually
runs in — no leaked goroutines, no unbounded heap, and no pool buffer handed to
two callers — round after round. The delegate-tree workload extends the same
assertions to the delegates arm, which allocates per node and holds a tree in
memory.

## What one round does

Every round, four goroutines call `AuthorizeBatch` over every group of golden
vectors that can share one call — the same network passphrase, expiration ledger
and ordered signer list — until one second of signing has passed. Each call
signs at least `-soak-batch` entries (default 16) by repeating a group's
vectors, so the same credential node is signed in several positions of one batch
at once: that is the shape a pooled buffer handed to two callers needs to show
itself.

In the same round, four more goroutines sign a deterministic three-level
delegate tree (15 delegates plus the top-level credential node, 16 signatures
per tree). Each iteration starts from a fresh copy of the unsigned entry, signs
every node with `AuthorizeEntry` and `ForAddress`, and compares the marshalled
result byte for byte with the bytes a single-threaded reference pass produced.
The unsigned vectors with no signing step (contract-credential records that
cannot be signed offline) are left out of the batch corpus; the delegate tree
covers that arm with real signatures.

After the workers join, and before the next round:

- every signed batch entry is compared byte for byte with its vector's recorded
  `signed_entry_xdr`, on every call, not a sample;
- every signed delegate tree is compared byte for byte with the single-threaded
  reference bytes;
- the in-memory batch corpus and the unsigned delegate tree are re-marshalled
  and compared with their recorded XDR, so a write through a caller's input is
  named as that rather than blamed on the signature;
- `runtime.GC()` runs, then `runtime.NumGoroutine` and
  `runtime.MemStats.HeapAlloc` are compared with the baseline taken after the
  first (warm-up) round.

One line goes to stdout per round, so CI logs carry the evidence. A real line
from the run below:

```text
soak: round 5: signed=664 trees=40 goroutines=2 (baseline 2, +0) heap=655704 B (baseline 628512, +27192 B) elapsed=12s
```

A breach of either tolerance stops the test on that round with the numbers it
broke, and a byte mismatch stops it naming the vector or tree and the first byte
that moved.

## Tolerances and why they are what they are

| Assertion  | Tolerance        | Measured in the run below                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| ---------- | ---------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Goroutines | baseline + 1     | delta exactly 0 in every measured round. `wg.Wait` returns when the last worker calls `Done`, not when it has left the scheduler, so one unit of slack keeps an exiting worker from flaking the run; a leaked worker is +4 and persists, and a leaked `AuthorizeBatch` goroutine is larger still, so both still trip it on the next round.                                                                                                                                                                  |
| Live heap  | baseline + 4 MiB | max delta +27,192 B (0.03 MiB) over the five measured rounds, min delta +21,536 B, with no upward trend. The headroom is GC retention: the buffers the pools happen to hold, goroutine stacks, the delegate tree and the test's own short-lived allocations. An absolute MiB figure is used rather than a percentage so a small baseline does not buy a small tolerance. A leak that retains even one signed entry or tree per round adds hundreds of kilobytes per round and crosses 4 MiB within the run. |

Both constants live in `soak_test.go` with the same reasoning in their comments.
`TestSoakBoundsCheckDetectsLeaks` asserts the bounds helper rejects a breach of
either tolerance, so the comparison itself cannot silently stop enforcing them.

## Negative control: a deliberate leak must fail

`-soak-inject-leak` makes the soak leak 5 MiB of live heap and two parked
goroutines after the warm-up round. It is the negative control for the
assertions: the run must fail on the first measured round. On 2026-12-21 the
command

```sh
go test -race -tags soak -run TestSoakBatchSigning -soak-duration 4s -soak-inject-leak -timeout 60s .
```

printed:

```text
soak: warm-up round 1: signed=664 trees=37 goroutines=2 (baseline) heap=633736 B (baseline)
soak: round 2: signed=664 trees=27 goroutines=4 (baseline 2, +2) heap=5878920 B (baseline 633736, +5245184 B) elapsed=4s
--- FAIL: TestSoakBatchSigning (4.46s)
    soak_test.go:664: soak: round 2: 4 goroutines, baseline 2, headroom 1: goroutines did not return to the baseline
FAIL
```

The flag is off in CI. It exists so the assertion is shown to fail, not only
shown to pass.

## The reported run

|                     |                                                                                        |
| ------------------- | -------------------------------------------------------------------------------------- |
| Date                | 2026-12-21                                                                             |
| Machine             | Linux amd64, 2 vCPU                                                                    |
| Go                  | `go1.27.5 linux/amd64`                                                                 |
| Command             | `go test -race -tags soak -run TestSoakBatchSigning -soak-duration 12s -timeout 90s .` |
| Result              | `PASS`, exit 0, `ok github.com/soroauth/soroauth-go 15.039s`                           |
| Rounds              | 6 (1 warm-up + 5 measured)                                                             |
| Entries signed      | 664 per round, every round; 3,984 in total                                             |
| Trees signed        | 32 to 40 per round; 209 in total                                                       |
| Baseline            | 2 goroutines, 628,512 B live heap                                                      |
| Goroutines observed | 2 in every measured round (delta 0, max 0)                                             |
| Heap observed       | 650,048 B to 655,704 B; max delta +27,192 B at round 5                                 |

This entry is a 12-second smoke run on the development machine; the scheduled
job in [`.github/workflows/fuzz.yml`](../.github/workflows/fuzz.yml) runs the
same test for its full ten-minute budget. The golden-vector byte check and the
delegate-tree byte check ran on every round. The heap stayed inside a 5.7 KB
band (650,048–655,704 B) for the measured rounds, and the goroutine count never
left its baseline.

## Reproduce it

```sh
make soak                # 2m local smoke, race detector on
make soak SOAKTIME=10m   # the nightly budget

# or directly, which is what the reported run above used:
go test -race -tags soak -run TestSoakBatchSigning -soak-duration 12s -timeout 90s .
```

`-timeout` must stay above `-soak-duration`: Go's default test timeout is 10m,
and the test would be killed just before a ten-minute soak finished. The `soak`
job in [`.github/workflows/fuzz.yml`](../.github/workflows/fuzz.yml) runs that
ten-minute command nightly, on every push to `main`, and on demand, with a
30-minute job timeout, and files an issue when it fails. `-soak-batch` raises or
lowers the minimum entries per call; without `-race` a round simply fits more
passes into its second, which is the only number on the line that changes.

## What it does not prove

The soak replays committed vectors and one fixed delegate tree: it can show that
the pools, the batch path and the delegates arm do not corrupt bytes or retain
memory over time, not that unseen inputs sign correctly. That is what the
[fuzz targets](fuzzing.md), the parity harnesses and the
[e2e suite](../e2e/README.md) are for. It is also not a performance gate — the
round lines are evidence, not benchmarks — and it does not prove anything about
the live network, which no offline test can.
