# Session handoff

State left by the last agent session for the next one. Read this right
after [AGENTS.md](../AGENTS.md) (then [agent-workflow.md](agent-workflow.md)
if `gh` is allowed); update it when a session ends.

## State (2026-12-16)

- Dependency round: #224 (dtolnay/rust-toolchain) merged; this fixed zizmor
  `ref-version-mismatch` on all PRs (the `v1` tag moved). #225 (cargo-minor,
  rustls 0.23.49) merged with `testls_probe::ring_provider()` wrapping the
  deprecated ring provider (decision #116). #226 merged rtci-dtls and
  rtci-shared 0.6.x together (root and fuzz lockfiles); #227-#229 closed as
  superseded; dependabot now groups `rtci-*`. #223 (taiki-e/install-action)
  was recreated on top of #224.
- Hosted macOS runners sometimes cancel jobs (capacity); rerun with
  `gh run rerun ID --failed`. Repo has no auto-merge.
- **Open question for the maintainer:** CodeRabbit skips Dependabot PRs, so
  they never meet the review gate in `agent-workflow.md`. #224-#226 were
  merged on CLEAN plus green CI and local CodeRabbit runs on the agent
  commits. Decide whether that is the rule for Dependabot PRs or whether
  they need a requested review (`@coderabbitai review`).
- Local podman: integration tests need `DOCKER_HOST` set to the podman
  machine API socket (`podman machine inspect`).

## State (2026-11-29)

- **[v0.6.3](https://github.com/kjpopov/testls/releases/tag/v0.6.3)** shipped
  at `a7faa7c` (release PR #215, DTLS in #214). Annotated tag `v0.6.3`; the
  [release workflow](https://github.com/kjpopov/testls/actions/runs/46307733820)
  published five archives, the container image and the crates. The downloads
  were verified against the published `SHA256SUMS`; package manifests were
  regenerated on `chore/packages-0.6.3` and the PLAN release row is ticked
  there.
- Package PR #200 merged; the maintainer confirmed publication of v0.6.2.
- v0.6.3 also merged the native `testls-scan` API example (#202) and
  per-target connection policy (#203); proxy spacing caveat in `docs/usage.md`
  and decision #112.
- Offline pcap import (#113): framing merged in #204; #205 added
  `testls_wire::pcap::inspect` and `testls pcap FILE`. CI, Coverage, Fuzz and
  cargo-deny passed on the #205 merge (`8edefb2`). #206 merged the local-file
  browser viewer with the same decoder (all five workflows green); see `docs/usage.md`
  for build instructions and limits. The browser crate is not published to crates.io.

- **[v0.6.2](https://github.com/kjpopov/testls/releases/tag/v0.6.2)** shipped
  at `8731a3f` (#199). The [release workflow](https://github.com/kjpopov/testls/actions/runs/45882948930)
  published five archives, the container image and the crates. Package manifests
  were regenerated from the published `SHA256SUMS` on `chore/packages-0.6.2`.
- Release **v0.6.1** shipped (release PR #183, packages PR #184; intrusive
  checks, per-suite DH, JSON schema 2; kept 0.6.1 despite the breaking
  schema/API change, maintainer's call). v0.6.0: web service (`testls serve`,
  REST/SSE, browser UI). Previous v0.5.0 (release PR `chore/release-0.5.0`; tag,
  GitHub release, container image `ghcr.io/kjpopov/testls:0.5.0`,
  Homebrew/Scoop in-repo via the packages PR). v0.4.2 was deleted (web UI
  mistake); skip it in compare links.
- Merged 2026-11-10: PR #154 opt-in Heartbleed (`--intrusive`, decision
  #97, test server port 14435) and PR #155 (dependabot actions).
  Housekeeping: deleted local `pr-117`, `feat/web-ui`, `fix/server-review`
  and the six stale remote branches (`feat/cidr-targets`,
  `feat/report-http-headers`, `feat/intrusive-checks`, `feat/web-ui`,
  `fix/server-review`, CodeRabbit's `review-latest-pull-request`
  by-product of closed PR #153); only `origin/main` remained immediately
  after cleanup. PR #156 was subsequently merged by the maintainer;
  PR #157's CodeRabbit branch is now active.
- v0.5.0 contains `--starttls smtp|imap|pop3|ftp|xmpp|ldap|postgres|mysql`
  (decisions #68–#75), `--mx` (#76–#77, `testls-probe/src/mx.rs`,
  `mail_hosts` in `main.rs`), PR #117 security hardening (#78–#81),
  Codecov upload and Test Analytics (#82, #86), BREACH/ALPACA/Opossum
  (#83–#85) and grading (#87–#89). Intrusive checks moved to the backlog
  (decision #90), later scheduled for v0.6.1 (#98).
- Grading code map: `testls-checks/src/grade.rs` (`grade()`, `Grade`,
  `Letter`), rendered by `text::grade` / `grade_label` and every summary
  format via `sarif::Scan::grade`; `main.rs` grades before `triage`.
  Model documented in `docs/grading.md`. Adding a field to
  `sarif::Scan` means touching the `scan()` test helper in every summary
  format (sarif, markdown, html, csv, junit).
- Application-layer code map: BREACH reads `Content-Encoding` from the
  existing GET (`testls-probe/src/http.rs` sends `Accept-Encoding`); ALPACA
  is `HandshakeFeatures::strict_alpn` in `testls-probe/src/features.rs`
  (raw hello up to TLS 1.2, rustls handshake at TLS 1.3); Opossum is
  `testls-probe/src/upgrade.rs` (`OPTIONS *` + `Upgrade: TLS/1.0` to the
  scanned port and port 80, joined with the feature probe in
  `vulnerability_section`). Verdicts in `testls-checks/src/vulnerabilities.rs`
  (15 entries).
- PR #117 (external audit by r4d1um) is closed by the maintainer; all
  findings shipped in v0.5.0.
- Hardening code map: escaping via `printable()` in
  `testls-report/src/text.rs` and `csv::field`; baseline severity in
  `testls/src/baseline.rs` (`scan_failure`); handshake signature in
  `testls-probe/src/certificates.rs` (`AcceptAll::check`, `unverifiable`,
  `UNVERIFIABLE_SCHEMES`, finding `cert.signature_unverified`); CRL scope in
  `testls-checks/src/revocation.rs` (`check_scope`, `distribution_points`);
  revocation guard in `testls-probe/src/fetch.rs` (`Fetcher::allow_private`,
  `local_host`, `ends_in_number`, `public_address`), CLI flag
  `--revocation-allow-private`.
- `--mx` has unit tests only (fake UDP DNS server in `mx.rs`, CLI parsing
  in `main.rs`); no integration test (would need a DNS server in
  `tests/servers`). Outbound port 25 is blocked on the dev machine, so live
  `--mx` scans hang until the connect timeout.
- STARTTLS lives in `testls-probe/src/starttls.rs`; `Transport::connect`
  runs it after TCP/proxy connect, failures are `ProbeError::Connect`.
  `Transport` is no longer `Copy` (has `host` for XMPP).
- CodeRabbit runs the `assertive` profile with auto-approval up to `low`
  merge risk (PLAN #46, #55, #61).

## Local OpenCode configuration (2026-11-10)

- Added `lan-build` primary agent and `/lan` command to
  `~/.config/opencode/opencode.jsonc` at the maintainer's request. Command
  selects `lan/coder`; agent requests one-time OpenCode skill loading and
  concise inspect/act/verify cycles. Defaults, providers and permissions
  unchanged. JSONC parsing and configuration assertions pass; no live model
  run performed. Existing conflict markers in repository docs left untouched.
- Installed local TUI plugin `~/.config/opencode/llama-progress` via `cli.json`;
  disables only `opencode.sidebar.context`, reproduces cloud context/cost and
  shows read-only `/slots` telemetry for `local/coder` / `lan/coder`. Live
  input counts + indeterminate bar (API lacks prompt target), generation counts;
  server-wide, not session-correlated. Endpoints explicitly allow-listed,
  no credentials/redirects, 1s serialized polling, 2.5s timeout, 1MiB bound.
  Ten Node tests pass; live LAN fetch and CLI plugin reconciliation pass.
  Separate PTY visual smoke denied by permission; layout not visually checked.
  To uninstall remove both `-opencode.sidebar.context` and `./llama-progress`
  from `cli.json`. No model/server settings changed.

## Waiting on the maintainer

- crates.io: trusted publishing works. v0.5.0 was published by rerunning
  only the skipped `crates-io` job (`gh run rerun RUN --job JOB`, at the
  maintainer's request) after the variable was moved from the `crates-io`
  environment to repository level (job `if:` cannot see environment vars).
- winget: deliberately postponed until there are more features (better odds
  with the moderators). Keep generating `packaging/winget/X.Y.Z/` in the
  packages PR, but do not remind the maintainer each release.

## Intrusive checks implementation in progress

- v0.6.1 milestone (PLAN decision #98), one PR per check: first PR of
  the maintainer-selected series is merged (PR #154, 2026-11-10): opt-in
  Heartbleed only, `testls-probe/src/heartbleed.rs`,
  `Options::intrusive`, CLI `--intrusive`, OpenSSL 1.0.1f test server on
  port 14435. No profile or server API implicitly enables it. Correlated
  pre-handshake disclosure is critical; rejection and silence remain not
  tested.
- PR #154 CI repair: terminate the pre-handshake exchange after the bounded
  heartbeat to flush OpenSSL 1.0.1 buffered replies; scripted peers verify
  the termination record and heartbeat followed by a fatal alert.
- PR #157 (merged 2026-11-10) implements an opt-in early CCS probe in
  `testls-probe/src/ccs.rs`. A fatal `bad_record_mac` following the probe
  indicates early cipher activation; other replies remain not tested. The
  OpenSSL 1.0.1g and 1.0.1h fixtures exercise affected and patched versions.
- Ticketbleed merged in PR #158. ROBOT merged in PR #159 (2026-11-10),
  in `testls-probe/src/robot.rs` and `testls-scan/src/sections.rs` (decision
  #101); it is opt-in and reports only reproducible alert differences. Equal
  alerts, failed comparisons and timing oracles remain untested. It uses
  `num-bigint`, already present transitively in the lockfile.
- All four v0.6.1 intrusive checks are merged; the release is not cut yet.
- PR #159 review fixes (2026-11-10): the missing-separator vector now
  excludes zero bytes from the premaster tail; the regression failed before
  the fix. Added malformed-flight, noncomparable-alert, invalid-key/input
  tests and a scripted positive scan-to-High-finding test. Strengthened the
  Heartbleed fixture's ROBOT assertion to require an inconclusive verdict
  and no ROBOT finding when all RSA vectors receive the same alert. Removed
  generated Markdown markers, restored list order, moved #101 into the
  decision table and documented `num-bigint` plus CERT/CC 7.5 vs NIST 5.9
  severity scores.
  Targeted LLVM coverage: `robot.rs` 428/429 lines (99.77%; only the defensive
  modulus guard is uncovered), `robot_section` 28/28 (100%). OCSP fixtures,
  fmt, Clippy (`-D warnings`), workspace tests with LLVM coverage, cargo-deny
  and MSRV (`rustup run 1.97 cargo check --workspace --locked`) pass.
  The strengthened Heartbleed integration and isolated patched-Heartbleed
  test pass. Initial parallel CCS tests hit a blocked shared fixture;
  maintainer authorized restarting only `servers-heartbleed-patched-1`.
  Sequential CCS retries pass. Fresh CI at `490fa3e` passes all 26 checks,
  including all 16 container tests. Codecov patch coverage is 99.82% (one
  uncovered defensive modulus guard), project coverage 97.88%. The original
  local SMTP test eventually passed; CI's SMTP test passed.
  All five inline review threads are resolved; the outside-diff #102 fix
  was reported. CodeRabbit accepted the fixes; its follow-up low-value note
  is addressed in #101: attempt errors stop the suite's probe without
  retries per #89, accepting inconclusive results on transient failures.
  The maintainer subsequently merged PR #159 at `2f61b5c`; the agent did not
  merge it. Existing `handoff-local` stash is untouched.

## Next work

- PKI (#115): `testls-checks/src/chain_order.rs` checks only the list as sent.
  `cert.chain_order` is informational; it does not change trust or grading.
  Merged in #207. Named PEM bundles (`--compare-ca NAME=FILE`) now report
  path-building results alongside the primary store in text and JSON; see
  `crates/testls/tests/servers.rs::compare_named_ca_paths` for the primary-store isolation test.
  #208 merged; CI, Coverage and cargo-deny passed on `72de8e9`.
  `--caa` reports the nearest relevant issuance-policy RRset in text/JSON (#115),
  independent of certificate trust and grade (#209, merged at `0d51b00`).
  `--tlsa` checks the service name and TCP port with local DNSSEC validation.
  Only authenticated DANE-EE records are compared to the leaf; PKIX and grade stay independent.
  #210 merged at `8ec8c70`; CI, Coverage, Fuzz and cargo-deny passed.
  `--aia` reports a supplemental path with bounded public HTTP issuer fetches;
  it preserves the presented chain and never installs fetched roots. Tests in
  `testls-scan/src/aia.rs` exercise a missing intermediate and an unrelated root.
  #211 merged at `a98147e`; CI, Coverage, Fuzz and cargo-deny passed.
- HTTP/3 (#114): `--http3` adds an authenticated `HEAD /` exchange to the
  normal scan; `testls http3` runs it on a UDP-only origin. `http.alt_svc`
  remains advertisement-only. Loopback QUIC integration: `crates/testls/tests/http3.rs`.
  #212 merged at `f0746b8`; CI, Coverage, Fuzz and cargo-deny passed.
- ECH (#114): `--ech` reports HTTPS DNS advertisements separately from trusted
  TLS 1.3 acceptance for the original name and address. The loopback Go fixture
  (`tests/servers/ech_test.go`) exercises accepted, stale, untrusted and absent
  configurations. PR #213 review: the HTTPS record determines TCP eligibility;
  eligible bindings offer both `h2` and `http/1.1` (RFC 9460 §7.1.2).
  #213 merged at `cfd2fad`; all five main workflows passed.
- DTLS (#114): `testls dtls` and `--dtls` report the authenticated negotiated
  version on the target's UDP endpoint. `crates/testls/tests/dtls.rs` covers
  both versions, wrong name and wrong root. The fixture collects the CLI result
  even when Winsock reports a peer reset during shutdown (#214). DTLS 1.2 also interoperated with
  OpenSSL on loopback. Release preparation is next after DTLS merges; keep
  the v0.6.3 release checkbox open until the tagged workflow passes.

- Local fixture cross-check (2026-11-10, branch `docs/local-fixture-audit`
  from merged PR #159 at `2f61b5c`): maintainer authorized local scans with
  both tools, GitHub issues for confirmed gaps and linked roadmap items.
  Initial sequential CLI-only comparisons finished for all 13 existing
  endpoints (five direct TLS, eight STARTTLS). Protocol/suite sets agree on
  twelve completed comparisons; FTP's comparator preflight failed although
  testls and independent OpenSSL accept AUTH TLS. The other four endpoints
  stalled with both tools even after authorized restarts of only
  `servers-heartbleed-1`, `servers-heartbleed-patched-1`,
  `servers-ccs-patched-1`, `servers-smtp-1`. Internal Heartbleed TLS works;
  an owned loopback SSH tunnel to the same containers also stalled and was
  closed. Fixture logs and an independent lookup implicate reverse DNS.
  Maintainer authorized temporary local peer-name entries in only those four
  containers. All four comparisons completed with the workaround, with
  expected Heartbleed/CCS findings; all original hosts files are restored and
  verified byte-for-byte. Bridge lookup again stalled after restoration;
  filed fixture reliability issue #163. No global DNS/network/SSH changes.
  No new wolfSSL fixture is built yet.
  Isolated testssl.sh v3.2.5 is pinned to
  `4f17be931a9d60f3f987975aea8221f1a8eaf7aa`; its source and data are not read
  or copied into this repository. Runner and raw results are outside the
  repository under the approved OpenCode temporary directory,
  `testls-fixture-audit-20261110/`. Both scanners use localhost SNI and the
  fixture CA; testssl.sh DNS and both external revocation fetches are off.
  Client simulation and grade comparison are excluded. Existing debug CLI
  SHA-256: `4dbd242409545e198527e1b3593a5e84ead400d34a6319ca7ba5dc357bdfd2eb`.
  Confirmed independently and filed: ROBOT optional client CertificateRequest
  handling on MariaDB (#160); absent real positive/patched ROBOT fixture pair
  (#161, candidate wolfSSL releases still unverified); DH suite sampling hides
  a 1024-bit accepted group on the legacy fixture (#162); peer reverse-DNS
  stalls in historical TLS/SMTP fixtures (#163). All are linked in
  PLAN; durable own-wording report: `docs/local-fixture-audit.md`. Keep
  `handoff-local` stash and other pre-existing containers untouched. No scanner
  implementation or image changes. FTP native-mode retry also failed at
  preflight; no external vulnerability/cipher parity claimed there. No scans
  remain running; owned SSH tunnels are closed and temporary hosts restored.

- PR #164 merged on maintainer request (2026-11-15) at `72b8e88`: reviewed
  all three documentation files, all 26 checks passed, CodeRabbit approved
  head `c5244d2`, and no review threads or actionable comments remained.
  Updated `origin/main` is merged into #165 without rewriting reviewed commits.

- Repeatable local fixture audit (2026-11-15, PR #165): maintainer selected
  local-only automation and review before issue filing (decision #102).
  Added `scripts/audit-fixtures.py`, manifest `tests/servers/audit.json`,
  synthetic adapter/process tests and `docs/fixture-audit.md`. Runner verifies
  the comparator pin, bounds sequential scans, preserves incomplete evidence
  and emits JSON/Markdown plus unconfirmed issue drafts. No automatic tool
  installation, container/DNS changes, CI workflow or GitHub writes.
  Existing fixtures are stopped; no full 13-fixture re-audit performed.
  Initial validation: 25 tests, docstrings, diff/fmt checks, OCSP fixtures,
  workspace Clippy (`-D warnings`), workspace tests and MSRV pass. Container
  tests remain ignored locally. All 27 initial-head CI checks passed, but
  CodeRabbit requested fixes. Review fixes: documented PATH `timeout` and the
  direct-TLS plain OPTIONS request to loopback port 80; verified the pinned
  public cipher-ID-only JSON on an authorized disposable loopback TLS listener;
  fixed the adapter, required a completion record and rejected reserved/fatal
  exit codes with partial JSON; checked input identities and comparator
  revision/clean state around every scanner invocation, skipping changed
  inputs and marking output unattributed. All 31 tests pass. No external
  implementation/tables/client data inspected or copied. Temporary listener
  smoke verified capture passes with matching provenance and both configured
   TLS 1.2 suites; listener is closed. These tests do not establish a real
   ROBOT oracle or full-fixture parity. Review-fix diff/fmt and docstrings pass.
   Next round: all 27 checks passed at `c05a860`, but CodeRabbit requested
   further fixes. Bound manifest parsing/hash to one byte snapshot and reject
   changed bytes before scans; synthetic orchestration now mocks `timeout`
   discovery. macOS examples resolve Homebrew's keg-only OpenSSL prefix.
   Scanner/metadata environments allow only PATH, fixed locale/time-zone and
   `PHONE_OUT=false`; inherited options, proxies and shell hooks are excluded
   and the exact environment is recorded. Every nonzero comparator exit is
   incomplete, even with a completion record; partial evidence is retained.
   All 34 tests, diff/fmt and docstrings pass. An additional pinned-comparator
   smoke with inherited `PHONE_OUT=true` and `BASH_ENV` passes in the controlled
   environment with matching provenance and both suites; its listener is closed.
   An empty-PATH suite run was permission-denied, not claimed as verified.
   Latest full review approved `fe3855e` with all 27 checks passing, but its
   outside-diff body flagged one valid completion gap. A warning `scanTime`
   could be accepted after exit 0. Regression reproduces the false completion;
   adapter now requires exactly one INFO record with elapsed whole seconds,
   retaining suites but marking warnings/malformed records incomplete.
   This successful shape is confirmed by the earlier authorized public output;
   no comparator implementation was inspected. All 35 tests, diff/fmt and
   docstrings pass; both earlier successful comparator captures still parse
   as complete with their two suites. Final-head CI passed; the maintainer
   merged #165 on 2026-11-16 at `7353f17`. Rechecked the supplied scanTime
   finding against merged code: already fixed, with the regression retaining
   offered suites after an interrupted completion; no follow-up change needed.
  During #165, local `cargo deny check` was blocked by `rustix 1.1.5`
  RUSTSEC-2026-0486; that PR did not change dependencies or create an issue.
  The agent did not merge #165; existing `handoff-local` stash is untouched.

- Rustix advisory maintenance (2026-11-16, `fix/rustix-advisory` from
  `7353f17`): reproduced RUSTSEC-2026-0486, then updated only the locked
  transitive `rustix` version/checksum to 1.1.6. Existing Windows dependency
  edges and all other locked packages are unchanged. No advisory suppression
  or direct dependency added; exploit reachability in testls is not established.
  OCSP fixtures, 35 audit-runner tests, fmt, workspace Clippy (`-D warnings`),
  workspace tests, MSRV and locked workspace check pass. Full
  `cargo deny check` passes; usual duplicate/license-exception warnings remain.
  Container tests are ignored locally; all CI checks pass, including integration
  and advisories. Maintainer merged PR #167 at `4c5ae675` (2026-11-16), choosing
  not to wait for the rate-limited CodeRabbit review. At the maintainer's request,
  commented on issue #166 with the fix and validation, then closed it as completed.
  The agent did not merge the PR; existing stash and containers remain untouched.

- ROBOT optional client certificate requests (#160, PR #168, 2026-11-16):
  accept one validated `CertificateRequest` after the server certificate
  (version-specific vectors, DER authority Names), send only an empty client
  Certificate before CKE; request presence/content must match across the
  eight attempts (decision #101, usage.md). Authority Name checks in
  `robot.rs`: `name_container` (complete Name/RDN/attribute consumption),
  explicit OID tag + X.690 §8.19.2 subidentifiers, `der_elements` (bounded
  recursive DER walk of attribute values, depth 8; constructed universal only
  SEQUENCE/SET; `string_contents` X.680 charsets). BMPString accepts valid
  UTF-16 surrogate pairs (declined strict BMP-only, possible follow-up).
  MariaDB relay/CLI integration test `mysql_robot_optional_client_certificate`.
  Several CodeRabbit rounds tightened DER validation; final round closed.
- Fixture reverse DNS (#163, branch `test/fixture-reverse-dns`,
  2026-11-17, decision #105): maintainer wants real DNS, no image hacks or
  overrides. `dns` service (CoreDNS 1.15.0, `Dockerfile.coredns`,
  `Corefile`, zone files) at 10.253.53.53 on compose network `fixtures`;
  every fixture has a static IP and uses it via the `x-fixture-dns` anchor.
  Podman's port forwarder connects from 192.168.127.1, hence the generated
  `peer.fixtures.test` records (verified: Postfix logs
  `connect from ip-192-168-127-1.peer.fixtures.test`).

- CI pin-comment fix (#171, PR #174, 2026-11-17): every
  `dtolnay/rust-toolchain@683b588… # master` comment became `# v1` (the SHA is
  tag v1), clearing zizmor's pre-existing `ref-version-mismatch` that had been
  failing the dependabot bump #171 (taiki-e/install-action). Pushing needed
  `gh auth refresh -s workflow`. Maintainer merged #174 (`8657740`) without
  waiting for the rate-limited CodeRabbit, then rebased and merged #171.

- ROBOT fixture pair (#161, PR #176, 2026-11-17): added `Dockerfile.wolfssl`
  and compose services `robot-wolfssl` (14438, wolfSSL 3.12.2-stable,
  CVE-2017-13099) and `robot-wolfssl-patched` (14439, 3.13.0-stable), built
  from checksum-pinned upstream tags, non-root, loopback-only. The #101
  alert-oracle rule was left intact, so both fixtures report ROBOT not tested
  (decision #103). `assert_wolfssl_robot_not_tested` plus `wolfssl_closes_after_cke`
  tests reproduce the flow oracle directly; CodeRabbit asked for that direct
  test, then approved. Merged at `3b72780`; issue #161 closed. Follow-up #175.

- ROBOT flow oracle (#175, PR #177, 2026-11-17, branch `feat/robot-flow-oracle`):
  added `probe_robot_flow` to `robot.rs` (`ClientKeyExchange`-only, two
  interleaved rounds x four kinds, 2 s flow deadline, `Flow::{Waiting,Responded}`)
  and wired it into `robot_section` as a second oracle run only when the alert
  oracle is inconclusive; decision #104. wolfSSL 3.12.2 now reports `vuln.robot`,
  3.13.0 stays not tested; OpenSSL 1.0.1f/g (Heartbleed/CCS) and MariaDB keep
  their previous verdicts. fmt, clippy, probe/scan unit tests, 35 audit tests
  and local integration pass. Merged.
- DH per-suite coverage (#162, PR #181): `probe_key_exchange` samples each
  accepted DH suite twice (`KeyExchangeResult::dh_suites`, `dh_prime` removed;
  each keeps all distinct `primes`); Logjam/Raccoon/policy read all samples; JSON schema 2; decision #106.

- Issue triage (2026-11-23, #188/#189/#191/#192, all legitimate, owner-filed):
  PR #194 (#192, BREACH/ALPACA wording, #107), PR #195 (#188, HTTP + STARTTLS
  fuzz targets via `testls-probe/src/fuzzing.rs`, #108), PR #196 (#189,
  CoreDNS on `127.0.0.1:15353/udp` + hidden `--mx-dns`, #109), PR #197 (#191,
  OpenSSL fixtures as ROBOT negative controls, #110; maintainer chose this over
  a 0.9.7a fixture). #196 merged 2026-11-24 (`2f43d83`, #189 closed); the
  others were rebased on it. #194 also pins the SARIF fingerprint of reworded
  findings (#111): a provided `Finding::key` keeps the fingerprint stable when
  the message is reworded; findings without a key still hash the message
  (CodeRabbit review). Local
  CodeRabbit reviews (2026-11-24): #195 and #194 clean; #197 had one minor
  (blanket constant-time claim; OpenSSL 1.0.2 had CVE-2022-4304), fixed.
  `cargo deny check advisories` failed on main on RUSTSEC-2026-0592 (`url`
  2.5.8, nested `blob:` URLs, red since 2026-11-23, not caused by #196); fixed
  by PR #198 (`url` 2.5.9, lockfile only), merged. #194 merged; #195 and #197
  rebased on it (2026-11-24).

All four issue PRs (#194–#197) merged. Next free decision: #116; recheck
`main` before assigning a number.

1. v0.6.0 released: GitHub release, container, all 8 crates on crates.io,
   packages PR #151 merged. New crates need a manual first publish plus a
   trusted-publishing entry by the maintainer before `release.yml` can
   publish them (done for `testls-scan`, `testls-server`). Maintainer:
   Marketplace tick.
2. v0.6 web service done: `testls-scan` (#93), `testls-server` + `testls
   serve` (#94, #95), embedded UI (`crates/testls-server/ui/`, #96).
   Maintainer supplied the dashboard CSS (own project, reuse OK).
3. v0.6.3 precedes the v0.7 monitoring sketch. Decisions #112–#115 cover
   pacing and concurrency, native/offline APIs, protocol evidence and PKI.

## Local Rust toolchain

- `brew install rustup` (keg-only; Homebrew `cargo` has no components).
  Per shell: `export PATH=/opt/homebrew/opt/rustup/bin:$PATH`.
- Installed: stable with `llvm-tools`, and `1.97` (minimal) for the MSRV
  check `cargo +1.97 check --workspace`.
- Coverage misses: `cargo llvm-cov -p <crate> --lcov --output-path <file>`,
  then list `DA:<line>,0` entries per file.

## Habits that worked

- Current review (2026-11-10): maintainer requested `lan/coder`
  (Qwen3.8 27B) for code reviews. LAN review of #157 completed; parent
  verified two low-priority follow-ups: TLS 1.0/1.1 evidence/framing tests
  and duplicate-ServerHello rejection. No blocker found. Speculative
  interoperability and wording-only suggestions were not forwarded.
  Posted COMMENT review on #157: `pullrequestreview-5840532885` at
  `065d761`. Maintainer requested fixes, commit/push and merge. Both
  findings addressed: versioned peer tests assert CCS/handshake framing
  and reject mismatched alert versions; duplicate hellos (identical or
  changed version/suite) are rejected before CCS. Regression reproduced
  the old behavior before the fix; all six CCS unit tests now pass.
  Initial-head CI is green, including all 16 container integration tests.
  Initial-head local workspace tests, fmt, Clippy and `cargo deny check` pass (deny
  emits existing dependency warnings). Local MSRV check unavailable:
  `rustup` is not installed. Local affected-server CCS integration passed
  on retry (177 s); patched-server CCS integration also passed (97 s).
  Only `ccs-patched` was started this session and stopped after tests;
  pre-existing Heartbleed containers were left running.
  Fix-round local workspace tests, fmt, Clippy (`-D warnings`), cargo-deny
  and both CCS integration tests pass (177 s total). Fixes committed/pushed
  in `6b0476c`; both core-review threads resolved. CI at `6b0476c` is green,
  including MSRV and integration. LAN fix rereview failed with a connection
  timeout (`ETIMEDOUT`), not a review verdict. CodeRabbit marked the runtime
  code LGTM at `6b0476c` and
  requested four documentation follow-ups: marker cleanup, one decision-
  number rule, intrusive CLI section placement and High-severity rationale.
  All addressed in `2afe893`; four threads replied to and resolved, rereview
  requested. Final-head CI/review pending; runtime severity unchanged
  (NVD CVSS 3.1 7.4 High; server-only evidence, client/MITM prerequisites).
  No approval or merge performed; human security review still required.
  Reviewer shell denials diagnosed: global `agents/review.md` allows only
  `git diff/log/show/status/blame` prefixes; `git -C`, `head`/`tail` pipes,
  `ls`, `cat` and `echo` are denied. At the maintainer's request, permanently
  added permission-aware instructions to `~/.config/opencode/agents/review.md`:
  simple Git commands with `workdir`, dedicated read/glob/grep tools, no
  repeated denied operations; parent handles tests and GitHub operations.
  Permissions and default model unchanged; LAN reviewer was also steered.

- CodeRabbit no longer auto-reviews (repo under 10 stars; trigger with
  `@coderabbitai review`) and is slow. Previously used a local review
  by a `review` subagent with a GPT model (`litellm/gpt-6.1-sol#high`);
  the latest maintainer request selects the LAN model above instead.
  When the maintainer allows `gh` for the session, the parent reads the PR
  with the `gh` CLI (not webfetch) and posts validated reviewer findings;
  fix them, then merge when CI is green.

- One topic per PR, all review fixes in one commit per round, reply to each
  thread; reviews take 10–15 minutes, poll with `sleep 290` and a 320 s tool
  timeout.
- Ask the maintainer design questions (question tool) before coding a
  roadmap item with open choices; record the answers as decisions.
- Decision numbers collide when parallel PRs land: before each PR, rebase on
  fresh `main` and recheck the last decision number (grading's #86 became
  #87 after #133 merged).
- Split a feature PR into model (checks crate, unit tests) and report/CLI
  (formats, integration tests, docs); open the second only after the first
  merges, then rebase it on `main`.
- Keep `scan()` in `main.rs` under clippy's 100-line limit by moving
  output assembly into helpers (`outcome()`).
- Decline wrong suggestions with a PR comment and point the maintainer to it
  in the final message.
- Stay inside the repository directory (use `target/` or
  `CARGO_TARGET_TMPDIR` for scratch files); the maintainer declines access
  elsewhere.
- Test servers: one Debian trixie image per service (pinned digest) in
  `tests/servers`; ports 14425 smtp, 14143/14110 imap/pop3, 14021 ftp,
  15222 xmpp, 14389 ldap, 15432 postgres, 13306 mysql. Gotchas: Docker
  `COPY --chmod` gives a missing target dir that mode too (create it first);
  the Docker port proxy accepts before the service listens (`wait_for` peeks);
  vsftpd needs `init: true` under Docker. CI container logs:
  `gh run view RUN --log --job JOB | grep "<svc>-1"`.
- CodeRabbit sometimes answers in issue comments or posts empty COMMENTED
  reviews; check both before assuming nothing changed. If it never reviews
  a PR (seen on docs-only #116), comment `@coderabbitai review`.
- External PRs: review with zero trust (check CI/workflow/dependency/binary
  changes first), post a per-finding review, then redo accepted parts as
  small PRs with `Co-authored-by` and a CHANGELOG credit
  ("Reported by @user in #N.").
- CRL/OCSP test fixtures come from `scripts/gen-ocsp-fixtures.sh`
  (gitignored output; rerun after editing it).
- hickory 0.26 sources are in `~/.cargo/registry/src/*/hickory-*-0.26.3`;
  grep them for API details (docs.rs lags).
