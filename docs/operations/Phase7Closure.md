# Evidence required to close Phase 7

Phase 7 closes when its Baseline controls have actual, retained acceptance
evidence. Passing software tests is necessary; a generated fixture or a
well-formed readiness record cannot substitute for deployment, human or custody
evidence. The [security foundation](../architecture/SecurityFoundation.md) and
[readiness record](Phase7Readiness.md) remain the governing implementation and
final gate documentation.

| Control | Implemented verification available | Evidence still required for closure |
| --- | --- | --- |
| `caPki` | Certificate/trust checks, mTLS refusal tests and lifecycle runbook | Actual issuance and protected custody, rotation/recovery/revocation records, physical Agent acceptance and relevant human admission |
| `signer` | Isolated mTLS signing host, journal, request/revocation controls and provider fixtures | Accepted deployed service/configuration/key lineage, actual provider authentication and independent approvals/custody |
| `immudbTls` | Authenticated TLS, dedicated-account, signed-state, receipt and restore verification | Accepted deployed trust/network/rotation settings, retained backup/restore and retention evidence |
| `wormAnchor` | Hash-linked receipts, export/checkpoint verification and pilot archival | Independently controlled immutable retention, object/version/hash and custody evidence; a mutable local copy or self-asserted flag is insufficient |
| `recovery` | Scoped component restores, generated native service tests, bounded input/process/resource contracts | One accepted complete recovery scope with code/configuration/secret/provider/PKI/identity continuity, human/Agent acceptance, failure/cleanup evidence and measured full RPO/RTO |

The [fixed public worker](IndependentPublicCleanup.md) tests distinguish
explicit cleanup by its live creator from automatic Docker removal after
creator death. The [idle pair trial](NativeServerPair.md#creator-loss-with-an-idle-pair)
adds a separate container creator, a surviving image owner and a read-only
observer. The [active service check](NativeServerPair.md#creator-loss-with-active-services)
also requires two fresh SQL and audit health responses across that exit.
Record service identity, exact lifetimes, complete exec histories, absence
and image cleanup as separate results. CI simulates Docker for these contracts.
Retain actual observations separately. The recovery row still requires
independent supervision, original receipt custody and cleanup of all dependent
service containers and images when their creator is lost. Local process-restart replay refusal
also does not authenticate independent anti-rollback custody of the operator disk.

Before each new sensitive operation, prepare the actual executable plan and its
revision/hash, exact already-retained input inventory, proposed reads/transfers,
target isolation, token/privilege scope, maximum duration, negative checks and
owned cleanup. Obtain the applicable current permission before accessing new
secrets, private PKI or privileged provider material. Consumed one-shot grants
do not renew themselves. Preserve completed original recovery evidence and
repeat only an operation needed for a new explicitly reviewed acceptance scope.

Final acceptance must identify the actual independent requester, approver and
deployer, the deployed revision and current successful CI/Sonar, time-valid
evidence for all five controls and a validated rollback plan. Independently
verify the referenced objects, hashes, retention and identities before setting
the corresponding controls to true and running the readiness verifier. Neither
an operator alias nor the assistant can stand in for a missing independent actor.

If any control or its authority remains unverified, retain the exact open item
and its next concrete action. Keep Phase 7 open and PR #2 draft/unmerged; do not
fabricate approvals, production readiness or a completed full-system recovery.


The required CI graph separates Windows process/publication tests from the
independent Windows policy/evidence checks. The original Windows execution job
keeps its 20-minute limit; a separate standard Windows job has a 10-minute
limit and the same pinned SDK/build prerequisites. Signed artifact/journal,
dependency/quality/readiness, expectation/Sonar CLI and Windows PowerShell 5.1
checks retain their original commands and shells. No verification is omitted,
softened or made conditional. Linux retains its 35-minute limit, and native
data/provider jobs retain their 20-minute and 15-minute limits. The legacy and
v2 Server pair checks run with provider/identity. A separate required retained
Server job keeps a 15-minute limit and runs strict and explicit historical
Server recovery, active-SQL cancellation and actual data-only COPY interruption.
Each native job restores its own pinned prerequisites; none depends on Sonar
credentials or an upstream execution result. Admission, restore, lifecycle and
cleanup checks remain required.

The final aggregate requires all ten execution jobs, including both source
peer jobs. A missing, failed, cancelled, skipped or extra job result is rejected.
Layout tests also reject removed/duplicated/softened moved checks, altered
bootstrap and changed deadlines. The split addresses observed exhaustion of
the former single Windows job's 20-minute budget; it does not relax a control,
change the repository visibility or Actions budget, or accept any deployment.


A separate required `native-original-recovery` job runs the generated original-purpose normal, admission-peer-loss and original-expiry profiles on the standard `ubuntu-24.04` runner with its own 15-minute limit. All previous jobs and limits remain. Independent prerequisites retain strict restore/audit/build checks. The repository is public; standard GitHub-hosted runner execution is free under [GitHub's public-repository rules](https://docs.github.com/en/actions/reference/runners/github-hosted-runners). No larger runner, artifact upload, budget or visibility change is introduced.

The three local generated native cases used identical working source hashes and passed 27 independent own-resource absence observations. Normal restored two PostgreSQL archives and immudb, then started/stopped Server twice with runtime login and backend refusal checks. Admission loss and original expiry blocked subsequent audit/Server execution; expiry measured 108789ms without renewal. These facts do not establish complete runtime/command/resource inventory, original release continuity or full-system recovery. Original backups and original private PKI were not opened by these cases.

The required `native-publication-faults` job runs the actual public publication
fault and retained owned-cleanup checks on a standard `ubuntu-24.04` runner
with a 15-minute limit. It prepares its own pinned Python image and SDK/build
prerequisites and does not rely on another job's cache. The aggregate requires
this job with its existing verification commands and deadlines. Generated publication fault evidence does not establish
original-service recovery, independent custody or Phase 7 completion.


CI #448 completed the six preceding retained Server scenarios, then exhausted
that job's unchanged 15-minute budget during the retained-entry original-clock
expiry scenario. The cancelled scenario is not accepted as passing. Its exact
command, including the absence of `-OriginalPurpose`, now runs once in the
existing original-purpose job. That job also retains its three separate
`-OriginalPurpose` profiles and all three external controller fault cases.
Both native jobs keep 15 minutes and the same independent pinned prerequisites.
The move preserves the distinct entry policy and 108-second expiry test.

CI #472 exceeded the 35-minute Linux quality limit during Sonar processing.
In CI #473 the Linux publisher passed in the retained Server job, but that
job exceeded 15 minutes during captured service use. Its following
controller-loss check was skipped. Neither run qualifies as a complete gate.

CI #473 also reached the 20-minute Windows TLS limit while checking the
generated archive pair. That check and its successors need a complete run.

The Linux publisher is back in the quality job. Two independent jobs
now share the work. `public-source-peer` runs the Linux source peer
suite. `windows-portable-peer` runs its Windows counterpart plus four
checks for retained runtime, guardian preparation, cleanup and SDK code.
Each uses a standard hosted runner, a 12-minute limit and a pinned read-only
checkout with credential persistence disabled. The other nine jobs keep
their time limits. The aggregate counts all ten execution jobs. Layout
tests reject omission, duplication, reassignment or soft failure.
