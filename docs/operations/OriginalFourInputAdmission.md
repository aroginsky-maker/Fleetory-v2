# Distinct existing four-input purpose

`historical/original_four_use.py` adds a trusted library purpose, `existing-original-four-private-consumer.v1`, around the existing closed retained-service reader. It does not change the generic reader's purpose, artifact categories, metadata checks, packet format or native callback API. The only shared ledger change is one fixed `original-four-use-` prefix; no wildcard or reset operation is added.

The trusted caller supplies the fixed root and exactly four typed artifact commitments: application PostgreSQL, signer PostgreSQL, immudb backup and audit export. The wire plan must match those independently supplied paths, lengths and hashes, plus the existing service-plan digest, current revision/image/probe/configuration, execution-inventory digest and actual held parent's identity digest. A report or PID cannot substitute for the held parent object. The policy file itself stays pinned throughout the live context. The inventory callback must belong to the trusted host and continuously check its real execution inventory; a serialized assertion is insufficient.

Before raw capture, a separate bounded exclusive attempt is created, sealed and flushed. The legacy consumed attempt is also retained. Each context is registered to its original process/thread and cannot be reconstructed from a copy or report. Capture and dispatch burn their attempts before checking liveness/inventory or performing I/O, so repairing a failed check cannot reopen the operation. Exactly the existing four frozen packets reach the trusted consumer, including the canonical four-event audit snapshot. File changes after capture cannot alter those packets.

The outer original monotonic and wall clocks begin before admission and keep the existing 108-second ceiling. No method renews them. The native caller must also preserve its existing target window75s, observed-call15s, ready lease5s and256 status-check ceiling. Parent loss, source/inventory drift, expiry, backwards time, category/root/runtime-binding changes and copied/fabricated/cross-thread contexts refuse use. Records remain consumed after closure; local records do not provide independent rollback resistance.

This library does not authenticate session consent, execution-inventory origin or native results and does not grant native launch, restoration or cleanup rights. Existing explicit consent for the retained four files is a separate prerequisite enforced by the trusted operator. It cannot be inferred from this plan, a generated test, a local JSON record or a passing report. Original resource custody remains with the actual live native creator and its complete replies.

The required Windows/Linux gate rehearses ten cases on generated inputs with an actual read-only held parent and real exclusive records. It checks pre-open refusals and exact frozen-packet transfer; it starts no native service and reads no original backups. The private native-consumer bridge, its exact generated native-target rehearsal, current accepted CI/source/probe/image/configuration binding and the protected original four-file execution plan remain required before opening the already-authorized originals. No original root, artifact names or byte pins are embedded in repository code.

Provider/identity inputs, original credentials or private PKI, live issuers and production tokens are excluded. Independent WORM/custody and real external actors, accepted original release/configuration continuity and full-system RPO/RTO remain separate open Baseline requirements. This purpose does not complete Phase7.


## Fixed private exchange integration

`retained_private_session.serve` owns the common capture/status/result/close exchange. The existing retained peer now uses this shared loop with its original factory; its header, four modes, command set, frame bounds and 256-status ceiling remain unchanged. A wire message cannot select a factory or new purpose. Only trusted host code supplies the use factory, actual held parent, source check and private I/O functions.

The distinct-purpose context now exposes its inner reader's actual held identity for the same bound frame. Fifteen exchange tests exercise both use factories with real generated admission and an actual held parent; private packet bytes stay in memory. The tests enforce unchanged frame schemas, exact four-packet transfer, nonce checks and refusal of factory selectors, status replay and result mismatch. This shared loop is not yet a new original-data peer entry point or a completed native-consumer bridge; neither generated exchange tests nor legacy wire compatibility authorize original input reads.

The original six exchange checks are joined by five admission-loss cases and
four checks for shared and distinct source callbacks. The live session checks
sources before and after a status read, including every idle polling interval.
When the source and inventory callbacks are the same object, the mandatory
inventory check in the current report covers that single poll. Distinct
callbacks both run even if they compare equal. The session rechecks the source on each poll. The entry still checks before capture, between
the envelope and the body, and before a live reply or final receipt. The
bound frame takes its owner identity from the same fresh report.

During the generated native service stage, the failure formatter distinguishes
the audit policy and pair fixture even when both throw on the same line.
It recognizes 63 fixed audit assertions and 12 fixed pair assertions by
matching the entire message, including its source prefix, with ordinal
comparison. A mismatched prefix, added character or unknown message yields
`unknown`. Only labels from the fixed lists reach the log. The formatter
never copies exception text, paths, packets or command arguments.
A label identifies the failed check. A combined work-window check can fail
for multiple reasons. The last client exit code can also reflect cleanup,
so it cannot identify the failed operation on its own.
The original 108-second admission and 75-second handoff budgets and 256
status checks still apply.

The two generated held-parent suites run beneath a live Python parent using the current interpreter and a bounded 45-second subprocess. This avoids treating the CI PowerShell installation as the trusted parent executable: CI434 refused its writable ancestor directories before admission. The child still opens and validates the actual parent image, birth identity and complete directory ancestry; no parent identity is mocked and no directory check is relaxed. This test-only parent has no native resource or secret authority.

## Separate actual private peer

The trusted host can call `Open-OriginalFourServiceUsePeer` with a separately supplied `ExpectedBinding`. The existing `Open-RetainedServiceUsePeer` and its five bootstrap CLI targets remain available with their original request/header/command shapes. Shared source-bound setup is a library callback selected by reviewed entry-point code; no wire field selects a factory, executable or new artifact category.

Before registering an original-purpose peer the host now checks the prepared
reply against the exact request. It verifies both bounded frames and their
nested plans, including the metadata digests, code references, runtime and
inventory commitments. It sends the verified binding bytes before the header
bytes. A malformed reply fails before registration. The generated envelope
cases in `RetainedPurposeCases.ps1` run from the existing lease test.

The host reconstructs the canonical identity from its own process ID, birth
token, platform and executable digest. The registration checks the live parent
again. The operator catalog must match the measured checkout revision. The
restored application revision stays bound to its own evidence. The policy,
original peer and both bootstrap files must agree with the catalog on disk.
The policy also has to match the trusted caller's commitment. Independent
approval and custody requirements remain open.

#### Executing the measured sources

The controller takes 46 Python digests from one public source snapshot. It
compares the returned catalog with that snapshot and the peer pins with the
preparation pins before transferring the interpreter lease. The independently
supplied policy digest must still match. Both children receive the same fixed
launcher under `-I -S -B -c`, the wrapper path and four separate SHA-256 values
in this order.

1. `original_four_source_bootstrap.py` selects the original-purpose entry.
2. `original_four_peer.py` runs the preparation or the private exchange.
3. `original_four_use.py` supplies the policy for the four commitments.
4. `retained_source_bootstrap.py` installs the source loaders.

A fifth argument concatenates the other 42 lowercase hex digests in the
fixed order in `Get-RetainedDependencyNames` and `bind_dependencies`. It must
contain exactly 2,688 characters. The arguments end with `--prepare` or the
ordered header and binding options. The controller bounds the quoted command
including the executable and terminating NUL to 32,767 UTF-16 units before
either start. The launcher leaves stdin untouched for the private protocol.

Before executing the wrapper, the child checks the paths, open file identities,
sizes and hashes of all 46 buffers. Each must be a regular single-link file
of 1 to 1,048,576 bytes. The aggregate limit is 8,388,608 bytes. This subset
is already part of the public catalog, which retains its 448-file ceiling.
The child creates the `historical` package without executing an initializer,
rejects preloaded project modules and keeps the project off the ordinary import
path. Deferred project imports compile the measured buffers. An unlisted
project import fails. The peer still compares the policy with the loaded
bytes and the file on disk. The parent rechecks sources and the live process
before sending the preparation input and each of the two peer frames.
The 108-second lifetime and 256-status limit are unchanged.

#### Starting the source catalog

Both controller profiles run the earlier catalog step from a smaller subset
of the same snapshot. The parent supplies the digest of
`retained_source_bootstrap.py` and 11 digests in one 704-character lowercase
hex argument. `Get-RetainedCatalogNames` and `catalog_files` fix their order.
The final argument is `catalog`. The catalog process cannot select its own
pins through stdin or through a previous reply.

The isolated loader verifies all 12 buffers before the bootstrap executes.
The bootstrap runs `historical/retained_code_catalog.py` as `__main__` from its
buffer with no extra arguments. The catalog still enumerates public file
names on disk and builds the plan from the request. The controller checks
each returned entry against its own snapshot. The catalog runs in the
repository and shares the held interpreter with the later calls.

#### Starting the ordinary service

The ordinary preparation and peer use 43 sources. Their bootstrap receives
its own digest and the same 42 dependency digests as the original-purpose
profile. The fixed entry is `historical/retained_service_peer.py`. The only
valid tails are `peer --prepare` and `peer --header-sha256 <digest>`. The
peer compiles its entry from the measured buffer and receives only the
arguments following `peer`. Catalog pins cannot stand in for service pins.
A preparation ticket retains its own copy of the selected pins. Before
writing the header, the parent rechecks all of them and verifies the live
process, its arguments and its pipes. No binding frame is added to this mode.
The direct wrapper CLI remains outside this guarantee.

The runtime profile JSON retains its separate digest check. These checks
do not establish the origin of the snapshot, interpreter, standard library,
native dependencies, original release or protected data.

`ExpectedBinding` must come from the trusted operator's independently checked protected records, rather than from a received selection as evidence of consent. Serialization and matching SHA-256 values establish byte commitments; they do not authenticate user permission, inventory origin, native results or resource custody. The current child inventory callback checks the live public source lease. The trusted native host must still bind and check the complete actual executable/command/resource inventory before original execution. An opaque native creator/client and complete create replies remain necessary for cleanup.

Eleven generated binding/bootstrap tests and three actual parent/child cases are mandatory on each OS. The latter transfer four generated packets, reject copied/replaced peer objects, observe actual child exit 37 and reject source-namespace drift. Their execution-inventory digest is a generated placeholder, not original execution evidence. On Linux the public PowerShell fixture is privately copied without changing shared installation permissions. No native target is invoked by these three transport cases.

This completes the separate private-channel entry, not the native target integration. The same generated PostgreSQL/immudb target must next exercise the new entry with a concrete host inventory before any already-consented original file is opened. Original credentials/PKI/provider/identity inputs are not added by this change.

## Native-host binding route under qualification

The native data-stage host accepts a separately supplied trusted `OriginalExpected` binding and selects the fixed original private entry. Before opening that peer it compares root/revision/image/probe/configuration against the host commitments and actual supplied image context. Missing fields or drift refuse use. The existing native target, result checks, original lifetime and owned cleanup remain shared. This branch still requires the concrete executable/command/resource inventory and generated same-target native rehearsal before original execution.

The mandatory `OriginalFourDataHostBinding.Tests.ps1` checks 24 refusals across normal, parent-loss and expiry modes. No peer is opened and no native target is called. The pre-existing 15 generated-callback root refusals remain mandatory. Windows fixture preparation resolves the temporary root before constructing metadata, preserving strict equality in the actual peer. A separate local regression passed all eight binding/bootstrap tests with a real distinct Windows 8.3 temporary-directory alias; the fix does not relax path checks.

## Observed native dispatch boundary

Observed Docker calls now parse only the fixed `exec` prefix, supported `-i`/`-d` flags and explicit `-e` entries. The target must have the canonical 64-hex shape; actual resource ownership remains separately established by the original live CWT/client/create reply. The general catalog has 14 programs. The generated service owner also permits a single fixed inventory command for its published probe. `dotnet` must enter `/tool/ServerBackendProbe.dll`; the shell branch accepts only the existing fixed configuration-write script. Environment purposes are limited to the actual HOME/encoding/TLS/app-name slots with fixed or bounded values; duplicate entries refuse use. These syntax checks never grant container, process or cleanup authority.

### Per-target command checks

Each generated target now opens a separate dispatch binding on its existing Docker client. The client obtains both IDs from the live creation records and checks that the audit namespace belongs to that PostgreSQL parent. PostgreSQL-only runs have no audit slot. The coordinator nonce belongs to this particular parent, while the capture nonce belongs to the fixture. The same executable lease can serve successive generated targets. A reused ID, coordinator nonce, copied binding, mismatched capture or overlapping target is refused. A service-use claim permits a single target.

The owner and client both check the exact target position, role, program, arguments, input presence and 15-second timeout. The client re-reads every live creation record in the pair just before publishing the executable lease or dispatching work. A changed audit ID blocks a PostgreSQL command and a changed PostgreSQL ID blocks an audit command. Readiness and utility calls take no input. PostgreSQL statements use strict UTF-8 mode or the fixed active SQL marker. Ordinary SQL carries an explicit purpose. The SQL producer checks the database, byte count and SHA-256 before requesting the first work confirmation. It retires a live allocation on any refusal. The observed client checks the exact packet again after both confirmations and before publishing the executable lease. A direct call without a registered owner, the original context or a matching SQL purpose cannot reach the native process. Immutable per-allocation entries cover role creation, each database creation, and each database inventory. The Server profile also binds the two credential changes to its existing generated slots and permits the SCRAM count. Only the restore interruption profile permits polling for its own lock. The client retains these commitments in memory and omits them from receipts. Any input refusal after the second confirmation retires the authorization for both roles, including a direct retry with a different command. A refusal before any dispatch is registered preserves its original cause without trying to revoke an absent binding.

At admission the client freezes byte lengths and SHA-256 digests for the two PostgreSQL dumps, the immudb archive, the selected configuration files and the audit administrator login. Only the generated profiles that supply these values can use them. Each fixed write needs the original allocation and a single-use role and argument vector recorded after both work confirmations. This distinguishes verification from restore even when both use the same archive. The existing early packet checks still apply. Before publishing the executable lease, the client compares the exact command and checks a private copy of stdin against the admission record. It sends that copy and clears it on return or failure. The owner exposes neither the digests nor the delivery intent in the work context or receipt. Variable probe inputs retain their own validation.

The portable delivery test uses generated bytes, simulated confirmations and an inert process boundary. It exercises 29 valid deliveries across four PostgreSQL restore profiles, two immudb modes, 22 file writes and one login. All 153 invalid cases must fail before the sink and leave the original request unusable. These checks do not authorize original data, prove full recovery or establish production readiness.

Historical comparison owners pin ten ordered project sources. The last entry selects the fixed Python source bootstrap. Each outer launch rechecks the measured set. Both the fenced worker and the independent controller or recovery coordinator enter through the same isolated `historical-observation` bootstrap as the owner, with `-I -S -B`. The owner holds and rechecks the interpreter and the ten sources. The bootstrap forces filesystem source loads again in each new interpreter. A missing or changed bootstrap blocks handoff. These checks do not authenticate the initial snapshot, interpreter distribution, standard library, native modules or the full runtime.

For retained service use, the PowerShell owner now selects the comparison hashes at the same time as the source snapshot. Before preparing a peer it checks the returned catalog digest, the operator revision and nonce, every listed file against that snapshot, and the ten required names in worker order. The application CI revision is a separate input. The Python preparer checks the length and SHA-256 of all fourteen service sources and three transport files against catalog entries before using those digests. Later disk measurements can refuse the handoff. They cannot replace the approved list.

The owner keeps the ordered hashes with the registered peer. A target with admission must match that live peer, repository, Python path, catalog digest and capture nonce after capture and before the result. A copied peer or incomplete admission pair fails. Standalone generated targets still measure their own comparison set. The ten-entry coordinator order remains unchanged.

#### Recovery owner before allocation

The PowerShell host checks the fixed ten arguments and the selected working
directory before starting the recovery owner. It uses the measured interpreter
digest for a native executable lease, rechecks the live owner around the ready
frame and again before allocation, and verifies the lease before accepting the
completion proof. There is no extra protocol frame. The existing 108-second
limit remains in force.

A close uses the registered handles and waits up to 3.5 seconds for the
original owner after closing input, including when native startup associated
a child and then failed. An unconfirmed exit blocks another open in the same
script scope until a retry confirms termination. Re-importing the helper
in that scope preserves a pending close. After exit, a retry releases only
resources whose disposal has yet to succeed. Run `HistoricalCoordinatorLease.Tests.ps1 -Python <canonical-path>`
and `HistoricalCoordinatorClose.Tests.ps1` for the generated pre-allocation
and cleanup controls. These do not establish independent custody, release
origin or survival of the PowerShell host itself.

#### Independent observations during recovery

The host can run the recovery owner and the independent observer at the same
time. Each owns its measured Python executable, process, pipes and cancellation
source. The supervisor command binds the mode to its allowed operation. The
host deadlines remain 108 seconds for recovery and 55 seconds for observation.
The observer rechecks the registered handles after inspecting storage and
before sending the first packet. It checks the held executable again before
accepting the final evidence. An observation consumes its single attempt
even when admission fails.

The host retries pending closes once at teardown and still closes the primary
owner if the observer fails. It cannot report cleanup as verified while a
close remains unresolved. The deadline for each exit check stays at 3.5 seconds.

On Windows and Linux, run `HistoricalOwnerOverlap.Tests.ps1 -Python <path>
-Scenario <case>` from the tools test directory. The three cases use real
Python children and generated observation data, with storage reads and removal
simulated. `controller-exit` interrupts the observer. `lease-expired`
checks refusal of late work. `handle-drift` substitutes a pipe after inspection
and requires zero outgoing frames. It also checks a rejected ready frame and
a changed launch mode. In each case the recovery owner must finish separately
before any allocation. This test establishes neither live storage custody
nor full recovery after host loss.

#### Generated service peer

For both generated rehearsals the controller holds one Python executable
from the catalog call through preparation and the long-lived peer. Only the
host can select the preparation profile. Both use the
[measured catalog](#starting-the-source-catalog). The [ordinary service](#starting-the-ordinary-service)
then prepares with `peer --prepare`. The distinct purpose uses
[the measured launcher](#executing-the-measured-sources) with `--prepare`.
All three commands require `-I -S -B` and an explicit working directory.
Each keeps its 20-second deadline. The input limits are 262144 and 184320 bytes
respectively and each output is capped at 262144 bytes. A start check compares
the registered process, bootstrap digest, command, working directory and input
pipe before writing the unmodified request. The controller supplies an absolute
directory for each child and leaves the process-wide directory untouched.

The controller verifies the prepared header and nested plan against the held
interpreter. The peer receives the same lease only after both short calls succeed
in order and the header, plan and working directory still match. An interrupted
call cannot be replayed. Before the first peer write the controller rechecks
the registered pipes, launch settings, bootstrap hash, frame bytes and plan
digest. For the distinct purpose the first write consumes the entire pair,
even on failure. The controller repeats these checks after sending the binding
and before sending the header. The child must confirm the selected plan and
header together with the existing process and code identities.

On Windows and Linux, `RetainedGeneratedLease.Tests.ps1 -Python <path>` exercises
startup failure before and after PID association, rejects an unbound observation,
and checks that eight substitutions produce zero writes. It sends one incomplete
synthetic frame, verifies refusal and blocks replay. It also checks closure of all
three pipes and the lease. A child whose exit remains unverified retains its
registration and lease for bounded cleanup. The 108-second cancellation, 3500 ms
exit wait and three-second drain limits remain in force.

A failed close keeps the same peer registered for cleanup. The next open
tries that peer once before any preparation. The controller checks exit
even if closing the input pipe fails. After confirmed exit and a completed
error drain it attempts every remaining release and reports concurrent
failures together. A retry touches only resources whose disposal failed.
It never queries a disposed process. The registration still rejects a copy
of the peer and any replacement handle. `RetainedServiceCleanup.Tests.ps1`
uses generated failures in both the early input and final disposal paths.
These retries require the same live host and convey no recovery authority
to another process.

The data-stage host releases its own claimed image and closes the peer in
that order. If either cleanup step fails, the host withholds the report.
It preserves the original operation error, followed by any image and peer
cleanup errors. `RetainedDataHostBoundary.Tests.ps1` checks six combinations
with in-memory doubles, including simultaneous failure of all three steps.

The Python isolation test checks all three short commands and both peer
commands, including rejection of ambient interpreter settings. The native
tests check the six short-lived pipes after preparation and compare both
lease references with the live peer after capture. They verify the same
peer handles, drain and lease after cleanup. For the distinct purpose they
also compare the first two frame digests in order on the registered pipe.

`RetainedPreparationCases.ps1` exercises three invalid controls, 48 profile
refusals, 21 interrupted starts, 72 closed handles and ten stage refusals.
`RetainedPurposeCases.ps1` checks 48 malformed or inconsistent envelopes.
A separate synthetic child receives only the binding after three pre-write
refusals. Changing the header blocks the second write and restoring the
bytes cannot reopen the transfer. The test verifies closure of all three
pipes and the lease.

The original-purpose tests also reject 15 invalid pin profiles before
launch. They mutate each of the 12 preparation arguments after start, check
closure of all 36 pipes and verify zero frame writes for 15 peer argument
substitutions. The launcher tests reject six faults per entry source, seven
malformed operations, each of the 42 wrong dependency digests, seven invalid
packed arguments, eight preloads, missing or changed dependency bytes and
an over-budget set with matching digests. Four successful cases preserve
arguments and binary input during preparation and exchange. Even when the
wrapper overwrites the remaining 45 files, a deferred two-level import sees
the measured value. Unlisted files and a package initializer stay unexecuted.
Isolation tests also exercise the direct and measured entries with ambient
Python settings. These tests use generated files only.

The catalog tests reject 15 invalid pin profiles before launch, mutate
each of nine arguments before stdin and check closure of all 27 pipes.
Isolated Python cases change each of the 12 sources, preload six modules,
supply six malformed digest vectors and try eleven invalid argument lists.
Two successful synthetic launches preserve the binary request and deferred
import value, including after replacement of all 11 dependency files.
The real catalog rejects invalid generated input without loading a site hook.

The ordinary service tests verify 15 invalid pin profiles, ten argument
changes before the preparation input, 30 closed pipes and eleven argument
changes before the peer header. Python tests change each of the 43 files,
reject six preloads, six malformed digest vectors and 16 invalid argument
lists, then exercise both operations with and without file replacement.

#### Direct inventory and audit children

For admitted runs the owner's registered peer also retains a separate ordered set
of ten source hashes from that same catalog. Six overlap the comparison set.
Standalone generated targets measure the four additional sources locally.
An admitted call cannot fall back to those local measurements.

The parent selects an explicit subset for each operation. Inventory SQL and
readback for either database use eight files. Historical build and observation
use four. Current observation uses three. These counts include the bootstrap.
The fixed Python entry runs under `-I -S -B -c` and checks the bootstrap before
executing its bytes. It checks every selected project source before entering
the target, then compiles from those same buffers. Inputs travel on stdin.
The argument list carries only the program, path, source manifest and fixed
operation selectors.

The target measures the comparison interpreter once with a 64 MiB limit.
Each direct child must match that digest through the native executable lease.
The generated fixture resolves the selected interpreter symlink before measurement.
The lease requires the resulting absolute path and checks the live image.
This establishes continuity from a local measurement. Release provenance,
the standard library and native dependencies still need separate evidence.

The child waits for a single byte of value 1 before entering the bootstrap.
The parent checks the observer, cancellation and the live lease before sending
that byte. It flushes the byte before writing the original binary packet
asynchronously, including for a request with no payload. The direct profile
clears the environment except for Windows SystemRoot and excludes both Docker
profiles. If start fails after association, cleanup confirms exit on the
original process and closes each redirected stream. Unconfirmed cleanup is
reported alongside the original failure and stage.

The owner checks its existing work window and the original peer before launch,
after starting the child and before writing stdin, at process observations and
before accepting the reply. Each call retains a ten-second timeout. These
checks do not add status frames or grant Docker authority. A loss between
observations can precede detection. An unconfirmed child exit or outstanding
transfer fails cleanup even if the operation was already cancelled.

Run `RetainedSqlPackets.Tests.ps1 -Python <absolute-interpreter-path>` to
check both inventory SQL streams against the fixed packet policy. The fixture
loads the actual data-tool helpers, checks byte identity at the SQL boundary
and refuses expired work without contacting PostgreSQL.
It also runs `RetainedDirectPython.Tests.ps1` for binary ordering through
1 MiB, profile mismatches, observer cancellation and premature exit.
Two generated children exercise the partial-start cleanup routine directly,
including a conflicting stream reader that must surface both failures.
The tests capture the native handles before cleanup and check that each one
closed. A Unix pipe may still advertise read or write capability after close.

The PostgreSQL work check still requires a live owner, elapsed time below
75 seconds, exactly one admitted request, no expired cleanup and fewer
than 256 status requests. The native pair diagnostic distinguishes a missing
or exited owner (`retained-work-window`), the deadline (`retained-work-deadline`),
admission state (`retained-work-admission`) and status exhaustion
(`retained-work-status-limit`). Only fixed labels enter the diagnostic.
A legacy window refusal alone cannot identify the failed condition.
Run `RetainedCoordinatorDispatch.Tests.ps1` to exercise all four reasons
through the PostgreSQL wrapper. Each refusal must precede status frames,
resource inspection and native dispatch. The fixture uses an inert peer.

Run `historical_audit_observation_tests.py -k test_owner_refuses_each_changed_pin_before_ready`
to exercise the owner with a generated nonce and no allocation. The control
receives the ready frame, terminates the coordinator and checks the exit and
cleanup proof. Changing the interpreter digest or any one of the ten source
digests must produce no ready frame and no proof. The test hashes the local
files itself. It cannot establish the provenance of a release interpreter.

Run `HistoricalAuditInputPins.Tests.ps1` once to include packet and peer cleanup.
`retained_source_bootstrap_tests.py` exercises replacement before entry and after
verification. It resolves the temporary directory before building the expected
paths, including when Windows uses a short directory name. A separate check
passes a noncanonical path to the same bootstrap file and requires refusal.
`retained_python_isolation_tests.py` checks the routing and ambient
environment. The rehearsals use generated inputs. Initial source provenance,
the Python installation, native dependencies, code executed before admission,
and full recovery still require separate evidence.

On startup the owner registers the child and its input stream before checking the handle and birth identity. Closing uses the registered objects and sends EOF even if stream publication failed just after launch. Closing blocks further work. After exit and completion of the stderr drain, the owner disposes both redirected read streams explicitly, including when the drain reported a fault. If exit is still unconfirmed after 3.5 seconds or stderr is still draining after three seconds, the same script scope retains the peer for another close. A new launch first retries one pending close and refuses to start while any remain. This state survives reloading the transport in that scope. It cannot survive loss of the owner process. There is no PID-based termination or extension of the work lease.

The PostgreSQL target clears each decoded packet array on return or exception, including partial decoding and cleanup failure. Observer disposal still runs if resource removal fails. These guarantees apply to those array objects while PowerShell can run its cleanup blocks. They do not cover encoded strings, other copies or abrupt process loss.

The receipt tests register the simulated holder and original stream references
through the last replay check. An unregistered send must leave the wire empty.
Each of the 53 cases checks input ownership and whether EOF was sent at the
expected stage.

The shared native runner retains both redirected readers and the input stream
used by a pending write. It disposes them after the existing bounded waits,
including when the observer refuses the result. A failed release still permits
the remaining releases. If the operation and cleanup both fail, the caller gets
both errors. An expected cancellation alone cannot account for this result.

Three generated child cases cover regular return, refusal after exit and
refusal during a blocked 2 MiB write. The checks require six output handles
and the blocked input handle to close. The live refusal also requires the
observed child to exit. These checks assume the owner itself survives.

The input-pin suite uses generated data and simulated failures to check the two startup windows, substituted handles, bounded cleanup and six packet failure paths. The packet tests keep references to all 21 decoded arrays across the cases and check every byte after exit. The separate generated transport prototype runs a real PowerShell parent and Python child, checks normal completion, rejects a child that exited with code 37 and refuses a code namespace change before native work. On each path the prototype captures the two distinct open OS handles behind stdout and stderr. It publishes success only after both handles report closed and the test has removed any generated canary. The Linux pipe can still report `CanRead` after disposal. Reaching EOF alone also leaves a handle open.

Inventory uses the generator's raw stdout including both terminal line breaks. Windows requires CRLF and exactly 50,247 bytes for Fleetory or 17,277 bytes for signer. Linux requires LF and 50,180 or 17,250 bytes respectively. Recheck all four outputs from the reviewed generator when the schema changes. Never accept the other platform's digest as a fallback.

Only the restore lock and data-only restore get their respective coordinator markers. The two-second observation stays independent and checks the bound parent and active SQL or restore markers before querying. Observed immuadmin work permits login, verification and restore. Probe JSON needs one exact capture fixture. Expectation commands bind the digest of the supplied bytes and the capture nonce, including deliberately altered test snapshots.

Allocation registers the original coordinator, holder, input and output handles, cancellation source, target stopwatch and process callback in the private client slot. Opening a pair consumes that registration. Before sending the ownership frame, the client binds the SHA-256 of the generated commitment and the running work lease once. The two work-status replies surrounding inspection must match that projection byte for byte in order. The client spends both confirmations on one delivery. During the call, only the registered observation callback can use the status path. Polls cannot authorize another command. The existing 256-request ceiling and time limits still apply. No extra frames are sent.

The generated target reports aggregate `nativeCoordinatorChecks` only. Expect two work confirmations per delivery, one resource check per bound ID per delivery, and one observer confirmation per successful poll. Inspection loss may leave one confirmed status with zero deliveries. External loss before projection leaves the projection flag false. Interrupted calls still count as attempts. The receipt compares the counters and their types with the closed client record. No handles, tokens or command contents are included.

Closing the scope records per-role attempt counts in `nativeDispatchChecks`. The counts must reconcile with the work total even for zero work and interrupted work. Completion compares the closed pair and counts against the live client before issuing a receipt. These checks cover generated work only. They do not authenticate software origin, inspect every SQL statement, authorize any original inputs or establish full recovery.

The existing mandatory native-process observation gate calls the shared command-shape and native-profile-forwarding tests. The latter extracts the real Linux forwarding branch, exercises 12 profile/failure-point/original-purpose combinations through an argv sink and reproduces the old scalar-splat error. Windows used a real Python argv sink. The isolated local Linux boundary check used an explicitly identified shell/PowerShell argv adapter because that cached image has no Python; actual Linux Python integration remains required in CI. Explicit array construction preserves `--original-purpose` as one argument.

The changed guard passed the normal generated native PostgreSQL/immudb/Server regression, with two PostgreSQL restores, audit four events/five transactions, two Server starts/stops and nine independent owned-resource absence checks. Earlier loss/expiry proofs predate this guard change and are not transferred to it automatically. Full input semantics, executable/runtime provenance and complete resource inventory remain open.

The PostgreSQL and audit dispatchers supply a literal role and compare the parsed Docker exec target directly with the ID obtained from their live opaque owner. Their role restricts the allowed programs and configuration slots. An owned ID elsewhere in argv or an environment value is insufficient. The mandatory process-observation gate runs the command catalog and actual dispatcher/backend-builder regressions on each OS.

| Boundary | Accepted cases | Refusal coverage |
| --- | --- | --- |
| Generated dispatch envelope | 38 calls and observer checks | 463 refusals plus 15 invalid bindings |
| Client and role accounting | 4 simulated native deliveries, including sequential targets | 65 refusals before delivery, with separate host receipt and interruption tests |
| Target position | 2 exact-target cases | 4 misplaced owned-ID cases |
| Role/program/slot dispatch, native calls stubbed | Role-appropriate PostgreSQL and audit calls | 4 cross-role program and 2 configuration-slot substitutions refused before native work |
| Actual dispatcher wiring, custody/native calls stubbed | 4 calls | 4 cross-role substitutions before native work; 2 old-membership mutants reproduced |
| Utility paths/options | 25 cases, including 19 configuration slots | 15 foreign path, option and signal cases |
| PostgreSQL utilities and daemon launch | 9 profiles: initdb, readiness, fast stop, 4 restores and 2 daemon launches | 102 changed, missing or extra arguments, including TLS/network settings |
| Actual backend builder, native calls stubbed | 2 launch/readiness profiles | Both builders must satisfy the command guard |
| immudb/immuadmin | 5 existing builders with exact Docker/environment/TLS/action argv | 75 argument mutations |
| ServerBackendProbe | 9 modes with fixed Docker/TLS prefix; only 2 expectation modes take pin/nonce argv | 24 mode, pin, nonce and extra-argument cases |
| Configuration/login private stdin | 22 file slots and 1 generated immuadmin login bound to the owner's immutable configuration | 92 changed/missing bytes, unknown-key and mutable-value-map cases refused before native dispatch |
| Restore private stdin | 4 captured-pin PostgreSQL/immudb verify/restore calls | 16 changed, wrong, missing bytes or missing-pin cases refused before native dispatch |
| psql | 5 profiles: 3 retained databases as postgres, late-refusal postgres probe, exact generated lock statement | 45 changed, missing or extra arguments |

These tests establish command-shape and dispatch regression boundaries. Restore archives are rechecked immediately before native dispatch against a read-only snapshot of the independently validated capture pins, including archive format and size. Synthetic-header tests establish byte/pin binding, not archive restore or source-origin acceptance. Configuration-file and immuadmin-login bytes are also compared at dispatch with the immutable owner configuration. These byte bindings do not authenticate SQL stdin or the original source of passwords/configuration, pin/nonce origin, daemon identity, original PKI, executable/transitive runtime provenance, live custody or independent cleanup. Those requirements retain separate acceptance evidence. Complete executable/command/resource inventory remains open before original backup execution; Phase 7 remains open.


### Generated external controller loss

`native_controller_loss.py` runs the existing generated original-purpose native
fixture in a surviving PowerShell owner. The Python controller owns only its
stdin write end; stdout/stderr remain connected to the root test harness. The
owner creates and removes its own PostgreSQL/immudb targets using the same live
CWT custody and original native client/create replies. No serialized IDs or
labels become removal authority.

The owner derives its actual OS parent, holds its original process handle and
birth/image observations, and admits only an opaque one-use pipe context. EOF,
unexpected input, parent exit or the original owner deadline revoke work;
neither rearming nor a new clock renews that context. These observations do not
authenticate the complete controller source/runtime origin.

The native fault is armed only after both recovery targets were created and
inspected, before native SQL/configuration work. The required Linux native job
tests EOF and termination of the root harness's actual held controller process.
The root harness holds a read-only OS observation handle for the owner, verifies
its terminal exit and independently checks eleven distinct absences. These cover
the six container IDs, both untagged image IDs and the three reserved image names.
Each failed inspection must identify the expected missing object. The observer
also checks payload removal and preservation of the shared PostgreSQL base image.
The owner
must refuse a late SQL request before dispatch and remove both targets once.
Portable process contracts also exercise live/EOF/unexpected-byte handling and
21 context, replay and sticky-loss refusals on Windows and Linux.

The owner checks the original parent handle, pipe and deadline on both sides
of the process birth read. When that read throws, a new observation of the
same live state must establish revocation before cancellation is reported.
A read error with a live controller propagates. A different birth token
remains an identity failure. The portable probe terminates its own actual
parent at three points, during normal polling, immediately before the birth
read, and between the read and the final admission check. Late work must
stay refused in all three cases.

After arming, the harness monitors the original read-only owner handle while
waiting for evidence. It reads the bounded output once more on owner exit to
catch a concurrent flush. A missing proof at exit fails immediately. After
arming, that failure reports cleanup-frame presence and one of 22 fixed
refusal labels or `unknown`. Only this error path seeks the original stderr
handle. It reads at most 8,193 bytes to enforce an 8 KiB limit. The first
line must match the generated failure format. An ambiguous marker, unknown
label, oversized log or read error yields `unknown`. The harness never
prints bytes from this stream. A cleanup frame alone cannot establish
cancellation, successful cleanup or the cause of the missing proof.

A live owner remains
subject to the existing 180-second proof window within the original worker
deadline. Neither the frame nor a timeout grants permission to remove resources.
A proof must still match the terminal output and pass all absence checks.

CI #460 reached the Linux death case and timed out waiting for the proof.
Its log cannot establish the owner's final state or the cause. The controlled
birth-read races reproduce missing proof on the previous implementation.
They are separate evidence from that incident.

In CI #500 the controller exited in the active SQL case. The harness saw
a cleanup frame after owner exit, but no final proof. The independent
absence checks did not run for that case. Its log does not establish a
cause. The generated handle tests are separate from that incident.

The existing 15-minute native job and fixture/native deadlines remain in force.
Run the focused native checks with `python3 -B
tests/Fleetory.Tools.Tests/native_controller_loss.py --powershell /path/to/pwsh
--case eof` and `--case death`, in the existing generated native fixture
environment. No original backups, retained credentials, PKI, provider or VPS are
used. These two cases cover pre-work loss. The active SQL case is described
separately below. Creator death, unknown create outcomes, full execution inventory,
original restoration and full-system RPO/RTO remain unverified. In particular,
`independentCreatorDeathCleanupVerified` and full recovery/Phase 7 flags remain
false. The existing normal, admission-loss and original-expiry jobs are retained.

A malformed test-controller request also revokes its pipe and waits for the
actual native owner; it must never kill that resource creator as a shortcut.
A failed root harness retains its public runtime and diagnostic directory when
owner exit/cleanup is unverified. Their retention is an explicit failure ledger,
not successful cleanup. A real child-process regression covers this path.


CI #443 for `11c9790` ended cancelled at the 35-minute strict-job boundary.
Six specialized jobs passed, but the second full .NET run was incomplete:
the log contains 1,043 completed Linux test executions, no native coverage
result and no submitted official Sonar analysis. This run is not accepted as a
complete code gate. No historic coverage percentage is assigned to it.

The actual Linux publication-fault check consumed 549 seconds in that run.
It now runs unchanged, with `--continuation-image --owned-cleanup`, in the
required `native-publication-faults` job. The job has its own pinned cold-runner
SDK/strict dependency-audit build, standard `ubuntu-24.04`, read-only repository
permission and a 15-minute limit. The 35-minute strict job and all existing
checks and deadlines remain. The [current CI graph](Phase7Closure.md) also
requires the independent Linux and Windows peer jobs. Layout tests reject omission,
soft failure, a larger runner or a changed publication deadline or bootstrap.

The repository remains public. Standard GitHub-hosted runners are free for
public repositories under the [GitHub Actions billing rules](https://docs.github.com/en/actions/concepts/billing-and-usage).
No artifact uploads, paid runners, visibility changes or billing-setting
changes are introduced; the Actions budget remains $0.


The first independent publication job in CI #444 exposed one implicit cold-runner
dependency: three initial fault cases passed, then the unchanged Docker preflight
refused the absent pinned Python base. The standalone job now explicitly pulls
`recovery_isolation.IMAGE` from its existing reviewed constant, with a 120-second
bound, before fault execution. It does not duplicate or replace the digest and
does not weaken local-endpoint, namespace, Engine-version or image checks. A
regression executes the actual workflow preparation against an empty image-cache
model, confirms preflight refusal before preparation and admission afterwards,
and rejects omitted, duplicated, floating-image or unbounded preparation.


CI #444's Linux pre-work EOF case passed (owner exit and ten absences), while
the death result was rejected by the verifier. A separate real-process Linux
reproduction showed EOF arriving after SIGKILL while the first parent exit
snapshot was still false; the same held parent subsequently reported exit.
The owner now refreshes its final snapshot from that original handle only after
owned target removal. This is a nonblocking observation, not a new admission or
deadline; sticky loss remains sticky and the required final parent-exit check
is retained. A portable actual-parent-death regression checks both snapshots and
refuses a final observation before loss. Generated native evidence is emitted in
bounded full form after validation so CI retains identities/source hashes and
actual cleanup results; mismatch diagnostics contain only fixed boolean names.


### Controller termination during an actually active SQL operation

The generated-only `sql-death` case uses the same owner and private four-packet
target. Its CWT context fixes `active-sql` at creation; wire metadata cannot
select a new executable, command or artifact category. The owner restores both
generated PostgreSQL databases and the four-event/five-transaction audit history,
then uses the existing fixed read-only `pg_sleep` query. It arms the external
fault only after observing that exact query in `pg_stat_activity` and holding
the original Docker-client process handle/birth. The root harness additionally
opens a read-only OS observation handle for that client before terminating only
its held controller. Original client exit, owner exit, late-work refusal, ten
own-resource absences, shared-base preservation and an unrelated real process
surviving the fault are required.

The internal comparison coordinator is not the injected victim; its
`coordinatorLost` flag must remain false. No work is admitted after external
loss. A final inspection uses the original custody context and unchanged cleanup
path. The original 660/600/108/75/15/5-second and status256 limits remain; no
deadline is renewed. The native original-purpose job requires all three
external EOF/death/active-SQL cases within its existing 15 minutes. The portable
pipe contracts now retain the previous refusals and add a wrong native-client
binding refusal before arming: three cases/21 refusals per OS.

The query observation proves that the fixed read-only statement was active;
it does not prove a post-loss database comparison. That flag, creator-death
cleanup, unknown-create recovery, complete execution origin, original recovery
and full-system/Phase7 flags remain false. The original four saved files,
retained credentials/PKI, source VPS, provider, issuer and production tokens
remain outside this generated rehearsal.


### Observed Docker executable and environment binding

Before the first Docker command in a generated retained profile, a separate
isolated Python process measures the locally selected CLI. Its only accepted
argument is `--docker-commitment`. It returns the canonical path, SHA-256 and
byte length of a regular file within the 64 MiB limit. It checks identity and
size around the bounded read without executing the file.

The owner resolves the client independently and compares its held bytes to
that record. The record cannot select a command. A private registration binds
the lease to the live state object and fixture UUID. A clone, drift, second
registration, substituted lease or closed attempt cannot authorize dispatch.
The slot stays unavailable during a call and a refusal cannot regenerate it.
Cleanup disposes only the registered lease. The original deadlines still apply.

The generated original-purpose inventory digest includes the client record
and fixture UUID. Controller loss before observed work must have a commitment
and a null execution description. Loss during SQL requires an exact match of
the held description and the commitment. The validator never opens the path
from a report. The portable commitment test uses inert files and a simulated
launcher to check refusals and successful reuse without starting Docker.

### Probe files in the generated service rehearsal

For the three retained service-use profiles, the native pair records the
full ServerBackendProbe publication immediately after publish. It keeps
the original manifest, its digest and the main DLL digest in a read-only
record on the Docker client owner. The initial pair build and the separate
owned audit build check the exact tar bytes they send to Docker. Both
require the fixed Dockerfile and all published files and directories.
The second build also compares the source before and after copying and
checks the staged copy against the original record.

These builds select Ustar explicitly and keep the 60-second deadline and
16 MiB output limit. The
validator accepts ordinary GNU and Ustar headers with short ASCII names
(up to 100 bytes including the prefix). It checks header sums, member types,
lengths, payload digests, padding and end blocks. Alternate names, duplicate
members, links, metadata extensions, missing members and trailing data stop
the build. The manifest does not attest to file owners, timestamps or modes.

The registered client retains the verified archive hash, live image context
and image ID. After the audit owner inspects its new container, the
coordinator projection includes both the publication and archive digests.
Before writing audit configuration or starting the probe inside that
container, two observed commands check the live filesystem.

* `find` reports the root, directories and files under `/tool` with NUL
  separators. The owner checks exact names, types, single links and sizes.
* `sha256sum --zero --` reads only the ordered manifest paths. The owner
  compares the complete NUL-terminated response byte for byte.

Each command requires the bound audit ID, exact arguments, no stdin,
empty stderr, successful exit and at most 65,536 bytes of stdout. The
client refuses an early probe launch or a repeated or reordered readback.
Other retained profiles keep their existing single-DLL check. The service
receipt covers `case.nativeProbeBundle` including both digests, the image ID,
file count and readback status. Loss before audit work reports zero checks
and no receipt. A completed readback proves the observed files at that
point. Publisher identity, runtime provenance, original recovery and
production authorization still require separate evidence.

### Binding the private channel to its two processes

For both profiles the controller compares the entire compact, sorted `bound`
frame before sending a capture request. The consumer must match the running
PowerShell process. The owner must match the observed Python child and the
digest of its leased executable. Both identities include the process ID,
birth kind and birth token. The code plan, file count, nonce, header and
profile-specific plan must also match the registered launch.

The controller consumes the capture attempt before writing. It checks the
payload envelope against the same consumer, nonce and plan before reading
the body. The body must match its declared byte count and SHA-256. A peer
that exits after writing may leave a readable body. The next status check
still requires a live process. Each status reply must echo the next sequence
number and the payload digest under the caller's cancellation token. A bad
reply or interrupted exchange blocks further capture, status and result
requests on that channel. These checks do not establish software provenance.

The in-memory frame suite changes 131 binding frames, 83 payload envelopes
and 36 status replies. It checks the stream position at refusal and blocks
1,012 subsequent attempts. The generated peer prototype resolves its own
temporary parent before creating the input directory so that the metadata,
expected path and launch use the same spelling even under a Windows short
path. The controller still refuses a noncanonical launch root.

### Result receipt for the observed Docker client

Both generated service-use profiles claim the live owner once before opening
the peer. The host verifies the executable commitment again after target
cleanup and before submitting the result. Each observed dispatch must have
one completed call and one resource inspection. A command may have several
process observations. For a successful run the coordinator must acknowledge
two checks per dispatch and one per observation. The admission peer also
checks both sides of capture, each allocation and final liveness. The existing
256 status checks, 108-second window and 184,320-byte frame limit still apply.

The host puts the held description in `case.nativeDockerExecutable` before it
serializes the result. The peer acknowledges the digest of those exact bytes.
The host compares the receipt and close frames to the peer's compact, sorted
JSON format before exposing a digest. Duplicate keys, substituted types and
unexpected fields invalidate the exchange. The peer must exit successfully
and its output must reach EOF within the original deadline.
The outer report repeats the same description and records the acknowledged
`completionResultSha256`. The peer treats the bytes as opaque. Its receipt
cannot attest to the origin of the client or authenticate the native result.

A failed comparison or a lost acknowledgement consumes the attempt. Loss
and expiry reports carry no completion digest. Before work they have no
execution description. During an observed SQL interruption, exactly one
dispatch may lack a return, and only after cancellation. Neither case
authorizes retries. The generated host test models the peer and target,
including a missing acknowledgement and attempts to replay the result.

### Executable lease and launch checks

The owner holds a `NativeExecutableLease` across observed calls. Windows
requires one `docker.exe` application, avoiding the separate Unix `docker` file
shipped beside Docker Desktop. The lease holds the executable without write or
delete sharing and holds its ancestor directories without delete sharing. Linux
holds the original descriptor, requires a single regular file, compares statx
device/inode identity and executes through that owner's `/proc/<pid>/fd/<fd>`.
Checks compare the held and selected file bytes under the existing 64-MiB file
ceiling. An unchanged pathname or digest alone cannot replace the held identity.

The shared native launcher validates the requested path against the live lease,
starts its process and checks its actual executable before sending stdin.
Linux reads the live `/proc/<child-pid>/exe` link directly and rejects a
query that takes a second or longer. This avoids enumerating a short-lived
process's modules. The absolute executable path must match, and a separate
`statx` of that same link must match the descriptor held by the owner.
The original process must still have a live handle before registration.
Missing, stale or unverifiable observations fail the operation. No command
is retried. A command that exits before verification can still be refused.

Only the original `Process` object is registered in a weak-table binding.
Copied objects and unrelated processes are refused even when a PID matches.
Active SQL and controller fault checks use this binding. Native client birth
and cancellation checks remain in force. The Linux fixture compares the live
`cat` file identity with both `cat` and `dash`, then checks that the query
rejects the same child after exit.

Both observed clients use a newly created private empty Docker configuration
and a fixed local Engine endpoint: the existing desktop Linux named pipe on
Windows or `/var/run/docker.sock` on Linux. The opt-in child environment is
cleared, retaining only `SystemRoot` when Windows needs it. It cannot be combined
with the existing classic-builder environment. Legacy default calls and the
separate classic-builder mode retain their behavior. The owner disposes its
lease after owned cleanup; it grants no container/image removal rights.

The mandatory process-observation entry runs real lease/shared-launcher tests
on both OSes, covering path/hash, copied/foreign/exited process, closed lease and
pathname replacement refusal. Actual child environment tests cover the new
mode, conflicting-mode refusal and the existing modes. Generated controller
evidence pins seventeen source files, including the live custody implementation,
pair, audit and PostgreSQL fixtures, shared launcher, lease, private runtime fixture
and failure diagnostic. The held public catalog has 446 files under the unchanged
448-file and 8 MiB limits.

This binds the tested Docker client to bytes selected by the trusted host. The
two local measurements do not establish independent release or build provenance. The native result
retains a description from the held lease (canonical path, SHA-256 and length),
with origin, cleanup authority and full inventory explicitly false. Unobserved
preparation/cleanup launch paths, interpreters, SDK/managed/native dependencies,
image/rootfs and accepted source/configuration/key continuity retain their own
inventory and origin requirements. Neither this lease nor a passing generated
test sets full runtime inventory, original execution, creator-death/unknown-create
recovery or Phase7 flags to true. Original backups, retained secrets/PKI, provider,
issuer, production tokens and source VPS remain outside these tests.

## Lost create response on the generated path

The portable `lost_receipt_tests.py` test drives the historical create gate on
loopback with a fixed local subprocess in place of the daemon. The peer records
a digest only after reading the expected request headers and body. A denied
request must leave no delivery marker. One complete response must produce both
the private held frame and the matching HTTP reply.

Eight additional requests reach the peer. The peer returns no bytes, a short
body, an unfinished chunk, a nonzero exit, stderr, a trailing byte, a warning
or an invalid ID. Each case must fail at its expected check with no held frame,
no release read and no public reply. The mutation permit stays consumed.

`LostReceipt.Tests.ps1` runs each of these eight cases in a separate Python
process. It accepts only the case-specific ASCII line, empty stderr and exit
code 41 within the fixed deadline. The callback then signals an unknown result
to the real in-memory custody class. The original client cannot retry, inspect,
remove, assert absence or confirm cleanup. Supplying an ID cannot turn this
state into a live claim. The claim remains unresolved.

These tests use generated data only. They neither contact Docker nor establish
whether a daemon created a resource. Recovery of a missing creation receipt and
independent cleanup after creator loss remain open.

## Held executable for the public SDK client

The public build client now reuses the shared NativeExecutableLease instead of a
separate read-only stream and initial pathname hash. Each actual image/SDK command
passes that live lease to the shared launcher, which verifies the selected bytes
and launched process before stdin. The fixed local endpoint, private empty config,
classic builder clean environment and 120-second native call ceiling remain.
The client closes its lease only after its original transaction unwinds; this
confers no new image/container cleanup authority. Both clean environment modes
support a lease, but they remain mutually exclusive and a leased call cannot use
the inherited default environment.

This is a prerequisite to the protected source-to-SDK output integration. It does
not replace the host dotnet publisher, validate a returned SDK probe bundle,
authenticate the initial Docker hash or historical release inputs, or admit any
original backup, retained secret or PKI. The SDK output/owner handoff and complete
runtime inventory remain open. Generated boundary replies and actual native
process tests are reported separately from a complete SDK/Server recovery run.

## One-use SDK reply handoff and closed archive bytes

The SDK transaction returns a PublicSdkOutputLease rather than an outputArchive
hashtable. Capture invokes the original fixed tar operation under the original
live image/container/client custody, snapshots the complete reply and consumes
that capture attempt before I/O. Complete requires confirmed SDK removal. Take
requires the same live image/controller and the original remaining SDK deadline;
it consumes the result even after refusal, copies its bytes once and clears the
held buffer. Image cleanup ends intake authority. Neither JSON nor a reconstructed
ID can import this lease. The owner must consume it inside the original image
callback before that image transaction closes.

The separate output byte policy accepts only bounded flat ordinary DLL/JSON/PDB
files, rejects links/extensions/aliases/checksum or padding damage/concatenated
streams, and validates the pinned net10 runtime configuration and closed JSON.
It preserves the SDK 64-MiB archive and target 15-MiB content ceilings. Permission
metadata is discarded: the existing target context writes ordinary files as0644.
These pure bytes confer no runtime or cleanup authority. Both OS workflow entries
require the archive policy tests without new jobs, weaker gates or larger limits.

Portable SDK reply tests use modeled native responses; the retained prototype
also exercised a real SDK build of frozen public92e036a sources and independent
owned-resource absences. That is not current-source release provenance. The
actual source-child to SDK to held publication/native-owner integration and host
Publish-NativeProbe replacement remain open, as do historical release/config/key
continuity and full recovery. Original backups/secrets/PKI remain outside this
change; no Phase7 closure or production readiness is inferred.

## Windows child image identity query

Windows leased launches query the executable through the original started process
SafeHandle with QueryFullProcessImageNameW, using Win32 path format. They no longer
wait for loader module enumeration to become available. The actual path must still
match the held executable before stdin. The selected bytes, ancestor locks and live
original Process weak-table binding remain mandatory. Neither platform extends
the operation timeout. Unexpected startup refusals report a fixed stage without
arguments, stdin or child output.

In CI 480, Linux refused the image query during the PostgreSQL data restore
interruption test. The stage alone cannot distinguish early process exit from an
unavailable module list. The live-image regression checks the path of a held
process, distinguishes its device and inode from a second executable, and
requires refusal after exit. It makes no claim that an early exit is recoverable.

CI451 Windows refused an earlier MainModule-based identity check; its old log
cannot identify the exact failed predicate. Ten local diagnostic repetitions did
not reproduce it. The replacement uses the Windows kernel process-image API;
CI452 at 064b50f passed both mandatory native-observation steps and all seven specialized jobs; its code/native logs and local Sonar were accepted separately from the failed Cloud computation. CI451 remains
rejected as a complete code gate and does not cover this working change.

API references: https://learn.microsoft.com/en-us/dotnet/api/system.diagnostics.process.mainmodule
and https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-queryfullprocessimagenamew

## Pinned SDK publication process

The trusted surviving worker can pass the original closed PublicSdkOutputLease
to PublicSdkPublicationChild.Open. Start requires independently committed SHA256
pins for the fixed bootstrap and an immutable public Python source frame. The
caller supplies the original executable lease callbacks; generated test pins do
not authorize production input. The child receives a fixed -I -S -B entry, clean
environment, reviewed source bytes over its original stdin, and no filesystem
project-import path. Filesystem pyc and cwd/PYTHONPATH cannot select project code.
The parent retains the original Process, argument/environment snapshot and clocks;
copied wrappers, serialized SDK metadata, changed launch requests, duplicate SDK
consumption and context replay are refused. No PID/name/label receipt imports a
native resource claim.

The code frame is bounded to 448 modules/8 MiB source/1 MiB per module and 12 MiB framed
JSON. Those are separate from the unchanged 448-file/8 MiB selected-code
inventory; it is not a full transitive runtime inventory. The publication bootstrap has a real independent 60-second exit bound,
including stalled input. Parent readiness remains 5 seconds and its original source
scope 420 seconds; no existing job or operation budget is enlarged. The peer checks
the closed SDK tar, exclusively creates bounded flat files, holds their actual
descriptors through one canonical context and acknowledges release only after EOF
and descriptor closure. Refusals preserve unknown/partial namespaces for the
original owner; they grant no cleanup or retry by path.

Windows/Linux component tests use modeled SDK native replies and generated code
pins. A separate retained public-only native rehearsal passed the actual closed
SDK object into the pinned child, held 58 files and produced a bounded context in
36.51seconds; its original SDK container and source image were independently absent.
It used frozen 92e036a inputs, with relevant probe build inputs unchanged at 064b50f;
it does not authenticate a historical or current deployed release. Its raw top-level
outputSha256 field is a manifest digest, not the SDK tar digest; the original report
is preserved with this correction in the protected receipt.

The source-parent transport, target native-image/readback/owner integration and
host Publish-NativeProbe replacement remain open. Runtime/native dependencies,
original four-input admission, historical release/config/key continuity, independent
custody/WORM and full recovery/RPO/RTO are not established by these checks. Original
backups, retained secrets/PKI and the VPS are untouched by this step.


## One-use SDK readback against the original publication

The private publication pipe now retains the original source-image context and
client objects. `RequireSource` accepts only those same references, and each pipe
operation rechecks their live custody claim. IDs, cloned dictionaries and new
client objects cannot substitute for that claim.

After the one-use context response, `VerifyReadback` accepts one bounded copy
archive and asks the same publication child to verify it against the files it
still holds open. The reply binds the copy digest and original manifest digest.
Premature attempts, replay, changed bytes, missing files, changed modes and
symlinks are refused. Neither a successful readback nor its JSON result grants
native resource ownership or proves historical release provenance.

The portable peer tests exercise real child processes with generated archives;
the managed tests use modeled SDK native replies and check that all four
readback branches actually execute. Both are mandatory in the existing Windows
and Linux jobs. Native source/SDK/target/schema integration remains a separately
recorded, outside-repository prototype; this component does not start services,
read original recovery inputs, establish a full runtime inventory or close
Phase 7.


## Original-owner native schema extraction

`Invoke-PublicOwnedRestoreSchema` takes the original live image context/client
and permits one attempt per context, including failed attempts. It creates one
originally claimed container from that image, verifies its stopped isolation
profile and runs only `dotnet /tool/ServerBackendProbe.dll restore-schema`.
The fixed profile has no network or mounts, a read-only root, UID/GID 3322,
cap-drop ALL, NNP, no restart, 256 MiB, one CPU, 64 PIDs and a 64 MiB private tmpfs.

Before start, the owner validates the raw UTF-8 inspection reply as an array
of exactly one object. JSON member names must be unique at every depth,
including escaped and case variants. The owner checks exact JSON types,
argument boundaries, stopped state, both image references, the complete
resource profile, empty mounts, links, inherited volumes and port bindings.
Network mode must be `none`. The network map can be empty or contain only
the `none` entry. A malformed or ambiguous inspection blocks start and SQL
delivery. The original create claim still requires cleanup and an absence
check. The portable tests exercise both the standalone owner and the
[verified target path](RetainedBuildRuntimePolicy.md#same-image-schema-handoff).
The schema binding and schema cleanup groups each run four pairs of cases.
The other five groups of eight run two batches of four. Each child receives
a separate pin for its part and the full ordered plan with the same eight
nonces. The parent checks each receipt and prints it immediately, so a
timeout leaves the last completed part visible. It then checks all eight
retained directories. Each process keeps its 45-second timeout. Worker
deadlines and CI job limits are unchanged.

The target window is 75 seconds. Each native operation has 15 seconds.
Stdout is limited to 262144 bytes. The shared native runner retains its 64 MiB
maximum and 1 MiB stderr limit. The
response must have exactly five unique fields, bounded SQL and false database,
HTTP and issuer flags. Parsing occurs once in the original SQL lease; plain SQL
and its digest cannot import native ownership or replace that lease.

The original worker keeps observing an outstanding schema creation for
up to the existing 15-second call limit. It records even a transient loss
of the controller. A full successful ID reply reaches the original custody
table before the worker checks liveness again. On controller loss or
unexpected creation diagnostics, the worker skips readiness and start.
It removes the known container and checks its absence with the original
context, store and client. A malformed reply gives no cleanup authority,
including when the controller disappears during that call. Unknown creation
outcomes and recovery after creator death remain open.

Early-refusal, modeled native-response and actual reduced
output-limit tests run in both existing OS jobs. The model never invokes Docker;
its copied executable is held only as a public identity fixture and not executed.
The scope of this gate ends with schema extraction.


## One-use native SQL handoff

The schema API returns `PublicOwnedSchemaLease`, bound to the same original live
image context, native container store and client. It captures the complete native
start reply inside the original guarded callback. Completion requires original
container removal and confirmed absence. `TakeSql` then returns bytes exactly
once to the same context/client while the original image and controller remain
live. The caller borrows the buffer until disposal, which clears it. A failed
claim cannot count as a completed transfer. Premature completion/take,
replay, malformed replies and failed claims
cannot be repaired. JSON copies and another context/store/client cannot import
the lease. The existing 75-second clock is retained and an independent monotonic
age prevents restarting that clock from extending the remaining allowance.

## Generated PostgreSQL and immudb archives

`GeneratedPairCapture` is an in-process helper for a trusted fixture worker.
Windows and Linux run `OwnedGeneratedPair.Tests.ps1` with modeled native replies.
The worker retains responsibility for fixed commands, live process and network
checks, input provenance, independent signed-state checks and resource cleanup.

1. Open one capture with the original image context, client, controller check
   and running owner clock. The 420-second outer limit includes elapsed time at
   entry. Each separate container pair still has a 75-second work window.
2. Capture the source PostgreSQL and audit streams in order under live claims.
   The helper checks exit status, header and size (64 to 262144 bytes). It
   requires quiet PostgreSQL stderr and the exact immuadmin 1.11.2 completion
   message for transactions 1 through 5. This profile is specific to generated
   fixtures. A different history requires its own validation.
3. Remove both source containers and confirm absence with the original client
   before sealing. Restore into distinct target claims. Pass each stream once
   through a synchronous callback. The worker rechecks its SHA-256 immediately
   before each native dispatch. A callback must throw on any failed operation.
   The helper checks the bytes again and clears the transfer buffers on return
   or failure. A failed handoff ends the attempt.
4. Confirm target cleanup and finish. Archive digests, Docker IDs and JSON
   receipts confer no replay or cleanup authority.

A separate local prototype used the SDK-built image with fresh PostgreSQL and
immudb containers. It verified matching contents across 18 tables and 24 rows,
four events in five signed transactions, a new target signing key and one
healthy Server start and stop. Its Docker orchestration remains outside the
repository. The portable gate exercises the handoff contract only.

The rehearsal used synthetic data. It did not read retained inputs or establish
global atomicity, historical release provenance, recovery after creator death,
a complete runtime inventory or production readiness. The original-data
admission requirements still apply.
