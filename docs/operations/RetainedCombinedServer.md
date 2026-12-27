# Generated retained PostgreSQL, audit and Server recovery

Run the explicit `v2-retained-server` or `v2-retained-historical-server`
profile of `tests/Fleetory.Tools.Tests/NativeServerPair.Tests.ps1` with the
configured Python executable. Both profiles use generated data and temporary
credentials/TLS only. They do not authorize reading original retained inputs,
private PKI, provider material, source VPS access or production token issuance.

On Ubuntu a private build can leave the probe DLLs readable only by their
owner, even after a later publish with a different umask. Docker copies
the public payload as root. The Server pair and audit image builders use
the same bounded tar writer for `Dockerfile` and `publish/`. On Linux,
GNU tar writes ustar and applies `--mode=go+rX` to the archive headers so UID 3322 can
traverse the directories and read the assemblies. The host files retain
their original permissions. The retained path still verifies the archive
against the frozen manifest and exact Dockerfile before building. Runtime
credentials and test keys stay outside this archive.

The four-input reader captures application/signer PostgreSQL dumps, the native
audit archive and a separate PostgreSQL event snapshot. Source paths are then
replaced; restores use the frozen captured bytes. The actual owned PostgreSQL
target and untagged audit image creator objects establish the audit child's
shared network namespace. Metadata copies cannot adopt resources. Cleanup uses
the native creation claims, removes child before parent, and disposes only the
owned untagged image. Shared base images are retained.

Before controller admission, an immutable collection freezes 27 configuration
values: 22 file contents and five credential intents. The domain-separated
configuration digest, actual PostgreSQL/audit/image IDs, compiled probe digest
and frozen input pins enter the controller projection. Raw configuration and
credential values stay in the private process/pipe. Each permitted file write
checks the frozen path/value before native dispatch; readback verifies its SHA,
mode 600, expected UID and one hard link. Modified and unknown slots are refused
before native access. The collection's setter must reject mutation.

The normal case restores both databases and audit, compares four known events
and five transactions, verifies fresh-target audit signatures, authenticates
both runtime roles over TLS/SCRAM, and checks bounded role privileges. Wrong
password and plaintext access fail for each role. A generic Server preflight
compares the separate snapshot to actual PostgreSQL rows and known audit values.
Both profiles reject a wrong snapshot pin, an altered known value and a
consistently re-derived snapshot that disagrees with PostgreSQL. In the
historical profile Server also compares the observation's snapshot digest,
source nonce and SHA-256 of the complete compact expectation JSON against its
own derivation before any database comparison. Changing each field alone
must fail. The test checks all three ports remain closed after each refusal
(three frames for strict, six for historical). This binds the comparison to
the supplied input without authenticating its origin. The application starts, becomes
healthy, stops and closes its listeners. Complete database inventories and audit
signatures are checked again after shutdown. Audit access is read-only.

The historical profile explicitly preserves one null context member. Strict
writer expectations must reject it; there is no automatic fallback or writer
admission. The extra audit sorted-set entry remains unreviewed. Neither profile
claims whole-keyspace validation or authorizes an issuer.

Six lifecycle cases cover completion, controller exit after resource acquisition,
lease expiry, exit after restore, expiry after restore, and child loss at the
runtime-inspection boundary. A fixed bounded work-status exchange checks the
held child identity before and after inspection, during observed native work and
before accepting its final result. No work dispatch follows the tested
inspection-boundary loss. The separate [in-flight SQL profile](RetainedInFlightSql.md)
checks an actual active generated query, native-client cancellation and reverse
cleanup after coordinator loss. It does not prove atomicity against arbitrary
in-flight operation interruption, unknown creation outcomes, native owner death,
Docker daemon failure or host loss.

The retained probe validates the bounded input before it reads the generated
configuration or builds the application. Five historical input mutations fail
at this point. The portable test uses a consistent control that reaches the
missing configuration and checks the failure type for each mutation. The
coherently changed snapshot still requires the actual PostgreSQL comparison.
The native test checks all three ports separately after each refusal.

The process loop waits up to 20 ms for the specific child to exit. It checks
the deadline, transfer state and observer again on wakeup. A call with pending
redirected I/O waits for the remaining transfers after exit. The final observation
can still reject the result. The 75-second work limit and all executable
identity checks apply throughout.

Expected configuration writes are 22 in the completed Server case, 12 in each
post-restore failure case and zero in the other three cases. Every case requires
two configuration drift refusals and one immutable-collection refusal. The
standalone coupled audit profile writes eight files per restored case. Required
legacy/v2 gates remain separate regressions; all existing job deadlines and
failure semantics are preserved.

Original release/configuration/provider/PKI continuity, independent WORM/custody
and actors, human login, physical Agent and full RPO/RTO remain separate open
requirements. These generated checks do not establish production readiness or
complete Phase 7. Keep PR #2 draft and unmerged until all Baseline requirements
have actual evidence.
