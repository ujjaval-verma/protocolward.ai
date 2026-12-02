# Architecture

Protocol Ward is a DNS resolver with a three-tier defence, built as one Go binary. This document describes the packages that exist today and those that are planned, the boundaries between them, and the data flow for a query.

## High-level diagram

```
 DNS client ──► internal/dataplane
                  │
                  ├─ decoy hit (internal/decoy; matched before the policy engine) ─► alert + configured block answer; never forwarded
                  │
                  ├─ internal/policy.Decide (allowlist, then blocklists)
                  │     ├─ block ─► configured block answer
                  │     └─ allow / miss ─► forward (internal/upstream, DoT)
                  │
                  └─ after a forward, if a classifier is configured: async classify
                        ├─ built-in pkg/detect (Assessor path) ─► flag only ─► log line + dashboard flags (internal/web)
                        └─ sibling process (internal/model) ─► verdict logged, never applied
```

## Tiers

### Tier 1: Blocklists and allowlists (fast path, in memory)

`internal/hostlist` parses hosts-format sources and compiles them into a hash-indexed suffix set. `internal/allowlist` wraps it for allowlist semantics. `internal/policy.Engine.Decide` checks the allowlist (precedence), then blocklists, and returns a typed `Decision`; `internal/dataplane` executes it. Decoys are matched by `internal/dataplane` *before* `Decide` runs, so an allowlist entry can never mask a decoy hit (Tier 3). Lists are whatever the operator configures. A curated, signed default bundle is planned.

### Tier 2: Behavioral detection (async, flag-only in beta)

When the fast path forwards a name, `dataplane.classifyAsync` asks a classifier for a verdict without delaying the answer. The classifier is either the built-in `pkg/detect` lexical detector (`model: {builtin: lexical}`) or a sibling process speaking newline-JSON over stdio through `internal/model`. The detector analyses each hostname that misses your lists today; timing and per-device history are coming soon. It does not score single-label names, local-use TLDs (`lan`, `local`, `home.arpa` and similar), reverse-DNS names or punycode labels. On the built-in path, `ward serve` also skips listed OS connectivity-probe zones (today `msftncsi.com`), which LAN clients poll on their own. Verdicts conform to `pkg/schema` and are **recorded and flagged, never enforced** in the beta. Enforcement is planned.

### Tier 3: Decoys

`internal/decoy` holds tripwire hostnames. `internal/dataplane` matches them before the policy engine runs. A hit is logged as a `policy: alert` line with the decoy ID and answered with the configured block response; the query is never forwarded, so the decoy name never reaches an upstream. No model runs. Decoys are kept out of every export (invariant 6).

## Packages that exist

| Package | Responsibility | Stable API? |
|---|---|---|
| `cmd/ward` | The `ward` binary: `serve`, `doctor`, `config export`, `update verify`, `eval`, `version` | — |
| `cmd/wardwasm` | `GOOS=js GOARCH=wasm` bridge exposing `ward.init/assess/decide/exportConfig` to the browser demos | — |
| `cmd/wardwasm/internal/demo` | Plain-Go, natively tested core of the WebAssembly demo | No |
| `cmd/wardtestmodel` | Deterministic test sibling for the classifier contract | — |
| `cmd/wardtestdot` | Test DNS-over-TLS upstream for the harness | — |
| `internal/dataplane` | DNS server; executes policy decisions; async classify fork | No |
| `internal/policy` | Deterministic, exhaustively cased decider (pure, no I/O) | No |
| `internal/hostlist` | Hosts-format parser and suffix-match set; in-memory constructor for the demo | No |
| `internal/allowlist` | Thin allowlist wrapper over `hostlist` | No |
| `internal/decoy` | Tripwire hostname set and alert attribution | No |
| `internal/config` | YAML loader and validation (no Viper) | No |
| `internal/configexport` | Decoy-free export document shared by the CLI and the WebAssembly demo (no `model:` stanza today) | No |
| `internal/upstream` | Pooled DNS-over-TLS upstream client (up to 16 connections) | No |
| `internal/model` | Sibling-process classifier adapter (spawn, stdio RPC, input sanitising) | No |
| `internal/update` | TUF metadata + cosign signature verification | No |
| `internal/obs` | `slog` JSON logger setup, a bounded asynchronous stdout writer, and test log capture | No |
| `internal/web` | Read-only dashboard and `/healthz` | No |
| `pkg/schema` | Typed verdicts, `Assessment`, `Reason` | **Yes, Apache-2.0** |
| `pkg/model` | `Classifier` and optional `Assessor` interfaces | **Yes, Apache-2.0** |
| `pkg/detect` | Lexical hostname detector (pure Go, stdlib only, wasm-safe) | **Yes, Apache-2.0** |

## Planned

| Package | Responsibility |
|---|---|
| `internal/feed` | Client for the signed, pull-only blocklist and model update channel (placeholder directory today) |
| `internal/relay` | Opt-in alert relay carrying alert metadata only (Pro; placeholder directory today) |
| `pkg/proxy` | Reverse-proxy primitives (placeholder directory today) |
| `internal/policy` runtime matcher | Learned blocks from verdicts (enforcement mode) |

## Data flow for one query

1. A query arrives at `internal/dataplane`, which folds the name with `hostlist.FoldName` (lowercase, one trailing dot stripped). This is the only fold on the decision path: the decoy set, policy engine and list matchers compare the folded name verbatim, and every log line (`policy:`, `query` and the upstream-failure lines) and the decision recorder report it. Only the block-response write-failure log folds on its own.
2. Decoy match (checked first, in the dataplane): emit `policy: alert` with the decoy ID, answer with the configured block response, never forward.
3. Otherwise the dataplane calls `policy.Engine.Decide(qname)`. Allowlist match: forward upstream and emit `policy: allowed`.
4. Blocklist match: answer with the configured block response and emit `policy: blocked` with list and rule.
5. Otherwise forward upstream over DoT. If a classifier is configured, classify asynchronously; with the built-in detector, a non-benign result is recorded as a dashboard flag with its score and reasons. The answer is never delayed or changed by the verdict in the beta.

Log lines are written to stdout by a background goroutine (`obs.AsyncWriter`), so a query never waits on stdout, even when the process reading it stops. A full queue drops new lines, counts them and reports them in an ERROR `log: lines dropped` line. The queue is 1 MiB by default, set by `log_buffer` in ward.yaml (256KiB to 16MiB), and WARN and ERROR lines have a quarter of it again as reserved room. The queue fills when the reader is slow or stopped, and also when a burst of queries is logged before the writer goroutine gets a turn, so a large enough burst drops lines even with a healthy reader. Sizing rule: a burst of N queries needs about N x 512 bytes of `log_buffer`, so 1MiB covers about 2,000 queries at once and 4MiB about 8,000. Peak memory under a full backlog is about 3 x `log_buffer`, kept until ward restarts. `ward serve` flushes the queue before it exits.

The running total of dropped lines is `log_dropped` on `/healthz`. It is a counter, not a health signal: `status` stays `ok`. It should stay 0. If it grows:

1. The ERROR `log: lines dropped` lines on stdout give `dropped` per burst and `dropped_total`, the total when each was written. If stdout itself is stalled, those lines appear only once the reader resumes, so `/healthz` is the signal to trust.
2. If the drops came in a burst of queries (a flood, a misbehaving client), raise `log_buffer` using the sizing rule, or set `log_level: warn` to stop the per-query info lines.
3. If it grows steadily without bursts, the process reading ward's stdout (journald, docker, a pipe) is slow or stopped. Check it.
4. Dropped lines are not recoverable. The dashboard keeps only the most recent decisions.

## Known limits (public beta)

- **Classification is bounded and can skip names.** At most 64 classifications run at once (`dataplane.classifyAsync`). Past that, a forwarded name is answered normally but not classified. Ward counts each drop and logs `policy: classify dropped` with a running `dropped_total` (the first drop at once, then at most once a minute). There is no queue: a dropped name can be classified the next time it is forwarded (clients cache answers, so that may be a while, and it can be dropped again). The running total is also `classify_dropped` on `/healthz`. It is a counter, not a health signal: `status` stays `ok`.
- **An external classifier handles one call at a time.** Sibling (`model.command`) classifiers are serialised in `internal/model`. A call still waiting for its turn when the classify timeout ends is skipped and counted the same way; it does not mark the adapter unavailable. Only a child failure (exit, malformed reply, IO error, or no reply within 4 s) does that: ward logs `policy: model unavailable` and stops classifying until `ward serve` is restarted. Answers are unaffected. `/healthz` then reports `classifier` as `unavailable`, as it does when a configured model failed to start (otherwise `ok`, or `none` with no classifier configured); `status` stays `ok`.
- **A sibling that stops replying is stopped.** A call that gets no reply within 4 s kills the sibling: ward logs `policy: model unavailable` with a remediation that says it did not reply, and stops classifying until `ward serve` is restarted. This includes the first request: the model must be ready to answer before it reads its first line. Answers are unaffected. Shutdown waits at most that long for it, and kills a sibling that does not exit within 2 s of its input closing. Only the process ward started is signalled: if `model.command` is a wrapper script, processes it started are not.
- **Shutdown finishes built-in classifications.** A built-in detector classification already started when ward stops runs to completion and its flag is recorded. Calls still waiting for an external (`model.command`) classifier are skipped and counted.
- **Upstream failover is one retry, with no health tracking.** A failed or slow query is retried once on the next resolver. Ward does not remember that a resolver is down, so a primary that neither answers nor refuses (blackholed or hung) costs up to half of `timeouts.query` each time round robin picks it.
- **A timeout drops one upstream connection.** A query that times out closes only the DoT connection it was using, and is not retried. Other pooled connections are unaffected. When no idle connection is left, the next query dials one: TCP plus TLS is 2 round trips (TLS 1.3) or 3 (TLS 1.2) before the query is sent. With a fallback configured that dial must fit in half of `timeouts.query`, so a slow but alive primary can time out, re-dial and time out again while the fallback answers.
- **At most 16 queries are in flight per upstream.** Each upstream has a pool of up to 16 DoT connections, one exchange on each. Further queries wait for a connection, and give up, unsent, when their attempt's share of `timeouts.query` ends; with a fallback configured, the fallback gets the rest of the budget.
- **Idle upstream connections are reaped only when the client is used.** Idle connections other than the most recently used one are closed after 10 s, but only at the next query: there is no background reaper, but the close itself runs in a short-lived goroutine and sends a close_notify bounded by 100 ms. On an idle client, up to 15 extra sockets that the upstream has already closed can linger in `CLOSE_WAIT` until then. The most recent idle connection is always kept. If the upstream silently vanished while it was idle (for example a NAT timeout), the next query on it waits until its deadline and is not retried, as before the pool.
- **No deduplication, short memory.** A name is assessed every time it is forwarded, and a repeat flag is recorded again. The dashboard keeps the 50 most recent flags in memory; they are lost on restart (the log keeps every `policy: classified` line).
- **`ward config export` omits the `model:` stanza.** A round-tripped export runs fast-path only until `model:` is added back. Decoys are unaffected (invariant 6).
- **The connectivity-probe skip lives in `ward serve` only.** `ward eval --builtin` and the WebAssembly demo still score `msftncsi.com` as malicious.

## Why this layout

- The boundaries follow the invariants (`docs/engineering/invariants.md`). Classifiers live behind `pkg/model` so they are swappable. The policy engine lives in `internal/` because its correctness is non-negotiable.
- `pkg/schema` is the contract between classifier output and deterministic Go control flow. A flipped label still has to map to a handler.
- One binary. The only exception is the optional model sibling process, which isolates a local model from the data plane (invariant 3).
