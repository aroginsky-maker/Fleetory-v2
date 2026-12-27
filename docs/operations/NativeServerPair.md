# Fresh coherent Server pair recovery

This generated-only controller exercises a nonempty PostgreSQL/immudb restore
before starting the native Server application. It reads no retained original
backup, credential, certificate, signing key or VPS state. Existing original
permissions are neither used nor renewed. Run
`tests/Fleetory.Tools.Tests/NativeServerPair.Tests.ps1` on PowerShell 7.3+ with
Docker and Python. CI runs the actual native fixture on Linux and the 15 packet
admission test methods on both Linux and Windows.

## Source and capture

`FreshPairModel` derives four event identities from a new fixture UUID, plus two
devices and two people. Events include apostrophes, a null target, a null context
and deliberately unsorted context keys. Fixed SQL literals use explicit escaping
and standard-conforming strings. The real current Platform/Core migrations are
generated offline; PostgreSQL receives 18 tables/23 rows including migration
history, four events and an empty outbox.

The source native probe reconstructs all four events from the actual PostgreSQL
rows using a verified runtime TLS login and a repeatable-read/read-only transaction.
It publishes them using the production `ImmudbAuditExportSink`, with a fresh,
database-scoped writer. A separate reader checks every key, all ten fields,
revision 1 and each key's transaction. The audit database has four transactions.
Before/after signed tips must remain stable, and the existing Fleetory P-256
verifier checks signatures against the generated public key.

Native `pg_dump` and `immuadmin hot-backup` produce both real artifacts. Source
PostgreSQL catalog/data/security inventory and cross-store signed readback are
repeated after capture and again after target operations. This is an observed
quiescent fixture window, not a globally atomic distributed snapshot.

`fleetory.fresh-native-server-pair.v1` is a distinct generated-only manifest.
It binds the fixture UUID, actual probe DLL hash, image/container identities,
measured PostgreSQL inventory hash, native cross-store point and exact artifact
lengths/digests. It contains no synthetic component approval graph or placeholder
artifact. `fresh_server_pair.py` accepts only a bounded private stdin packet, a
manifest SHA-256 and fixture UUID; it accepts no filesystem path or address.
Duplicate keys, nonfinite JSON, wrong scope/version, noncanonical identities,
mixed/mutated inputs, incorrect types, capture-point drift and unsafe sizes are
refused before either immutable captured packet is returned. Numeric zero and
boolean false remain distinct in capture records. The driver clears its original
byte arrays and restores only the captured packets. The payload-bearing response
must never be logged. A matching manifest pin is a byte binding, not authentication
of an external approver or an independently measured inventory.

## Targets and preflight

Two PostgreSQL containers each own a network-none namespace. Their respective
audit containers join only that namespace. All stores have UUID ownership guards,
no host mounts or published ports, read-only root, non-root identities, cap-drop
ALL, NNP, private tmpfs and fixed resource/core limits. A COPY-only image contains
the pinned immudb/immuadmin binaries and checked public probe payload, before
private material is generated. The actual in-container probe hash is checked.
Only the pair profile adds a fixed mode-0700, UID/GID-3322 16 MiB tmpfs at
`/run/fleetory-native` for the CA and Server secret directory. Its exact path,
size, ownership and noexec/nosuid/nodev options are runtime-validated; the older
audit profile still requires exactly its original two tmpfs mounts.

All database passwords, infrastructure TLS, separate Agent/Admin gateway CAs,
leaf keys and the state-signing key are freshly generated. Target users/passwords
are recreated. Bootstrap/restore authority stays in the fixture; Server receives
only its runtime login and the dedicated audit writer. The PostgreSQL restore
session authenticates as fresh postgres and selects the effective migrator role.
This is not a sandbox for arbitrary untrusted archive SQL. Native immudb restore
has no rollback assumption; a failed or deliberately drifted target is discarded.

The full PostgreSQL data/catalog/owner/ACL/default-ACL/role inventory must match
the captured source. Both stores must then match the same four-event point before
`StartAsync` can be called. `FreshPairPreflightException` is emitted only for
specific data mismatches; configuration, database authentication, TLS and arbitrary
process failures cannot count as successful negative tests.

The fixture changes each of the ten PostgreSQL audit fields individually. Each
change must cause a typed preflight refusal and leave all three Server ports
closed. PostgreSQL is cold-restored after each case. An extra target audit key
must also refuse startup; that audit target is destroyed and replaced from the
captured backup. These are derived test writes outside the accepted restore point.

## Native application lifecycle and limits

The actual Production Server builder uses its File provider, enabled gateways,
dedicated PostgreSQL/audit credentials and registered outbox worker. A new mode
supports the nonempty fixture; the older empty-table fixture is not used against
nonempty data. The host must start and stop normally, return exact live/ready
health responses, keep private paths absent on the public listener and close all
ports afterward. With an empty outbox it must leave PostgreSQL inventory, every
audit value/revision and the signed audit tip unchanged. Restarting both target
database processes and repeating the native application lifecycle must preserve
the same point. No enrollment, command, privileged mutation or human login occurs.

## Docker replies and cleanup

The creator builds one untagged image with `build --quiet`. It binds the original
build reply to the live client, fixture and archive, then verifies the returned
SHA-256 ID, build label, timestamps, layers, user and absence of tags and digests.
The audit child uses this image ID and the PostgreSQL parent's creation ID.
The three previously used image names remain reserved for absence checks.
The fixture never tags an image or removes one through these names.

Both the paired and standalone PostgreSQL v2 fixtures register each original
store before dispatch. Only one complete lowercase 64-digit ID terminated by
LF or CRLF, a successful exit and empty stderr admit a container. A lost or
ambiguous reply consumes the attempt. A lookup by name, a copied ledger or a
later supplied ID cannot recover it. The original owner checks live identity
before use and removes children before parents in reverse creation order.
A child of unknown status blocks removal of its dependent parent and image.
Unrelated confirmed stores can still be cleaned up. A previously replaced
audit target with verified absence is skipped. Removal consumes the claim
before dispatch and needs an exact acknowledgment and a separate absence check.

The fixture preserves the ledger on unresolved cleanup and suppresses the
success receipt. Its fault child deliberately fails after four stores. The
parent verifies all four IDs, the actual image ID, the three unused names and
payload absence. The portable `NativePairReceipts.Tests.ps1` suite simulates
lost replies after a successful side effect without allocating Docker resources.
The deadlines are unchanged. Explicit cleanup in these fixtures requires
a surviving creator.

## Creator loss with an idle pair

The separate expiry trial uses the two store profiles with their original
`--rm` and `exec /bin/sleep 3300` settings. Only the timers run. PostgreSQL,
immudb and the application stay stopped. This isolates Docker's handling of a
shared network namespace when the container creator dies. The trial uses no
original inputs, credentials or PKI.

1. A separate owner retains the original untagged audit image build claim.
   It starts a PowerShell child with redirected pipes and holds that process
   handle throughout the exchange. The greeting must match the child's PID
   and birth value before dispatch and again before termination. Windows uses
   UTC ticks. Linux uses the kernel start ticks in field 22 of the held
   process's `/proc/<pid>/stat` record. The owner sends a fresh UUIDv4 and
   two distinct image IDs.
2. The child validates the PostgreSQL parent before creating the audit child
   in its network namespace. Both original create replies must be admitted
   before the child can report readiness. A missing reply ends the attempt.
3. The owner validates the ready frame and inspects both container profiles.
   It terminates only its held child and verifies the exit code, empty stderr
   and absence of trailing output. Both containers must still be running
   with identical IDs, PIDs and start times on the second inspection.
   This active interval must finish in under 75 seconds.
4. Observation then continues passively for the full lifetime. Each container
   must have exactly one ordered create, start, die and destroy sequence for
   its session, name and ID. Require exit code zero and at least 3300 seconds
   from its own start to death. Refuse extra events, shortened lifetimes,
   malformed bytes, failed reads or remaining containers. The observer checks
   both IDs and both session labels. It has no removal authority.
5. The original build owner also checks the two names and only then removes
   its own image by receipt and verifies the base images. Neither a Docker
   event nor a subsequently discovered ID can replace a lost claim.

Use `measure_events` to report the two wall-clock intervals from the Docker
start event and from `State.StartedAt` to the same die event. Keep all values
as integer nanoseconds. The second interval can explain part of a shortfall.
The first determines the 3300-second result. Neither measures the monotonic
runtime of sleep. Even a zero exit code, a matching destroy event and an
independent absence check cannot override a short lifetime.

## Creator loss with active services

Use a separate generated pair and one fresh session. The image owner pins
the exact published probe and all base images. The creator uses the same
two create receipts and the audit profile with the private 0700 tmpfs.
`Start-ExpiryServices` verifies the DLL in the container before generating
test material. It uses the existing database initialization functions,
checks SQL and audit health and writes only the disposable database password
to an exclusive 0600 file in tmpfs. The observer needs no immudb login.

1. From the original creator, start one interactive exec without a TTY on
   the claimed audit container. Set `SSL_CERT_FILE=/tmp/ca.pem` and
   `SSL_CERT_DIR=/tmp/empty-ca-dir`. Run
   `dotnet /tool/ServerBackendProbe.dll --pair-expiry-observe`.
   Pass the inherited pipes to `Start-ExpiryObserver`. The executable and
   arguments come from the pinned launcher. Never accept a command from a frame.
2. The image owner runs `Invoke-ExpiryInterruption -Services`. Each request
   contains the stage and a fresh 32-character lowercase UUID without separators.
   Require the first response while the creator is alive. Check the creator's
   birth again, kill only that process and wait for its exit. Send the second
   challenge on the existing pipe and close the input. Require EOF after the
   second response, empty stderr and two unchanged container inspections.
   No new exec is permitted after the creator exits.
3. The probe keeps one PostgreSQL connection and one immudb pidfd open across
   both requests. Two SQL queries check the database, authenticated runtime role,
   TLS, backend PID and postmaster start time. Each audit health request is
   bracketed by checks on the pidfile, executable, kernel start ticks and pidfd.
   Reject any identity change, replay, extra bytes or timeout. The probe has
   30 seconds inside the overall active limit of 75 seconds.
4. The read-only observer uses `service_event_args` to project event names
   and exec IDs in Docker. Converting the action to text before splitting at
   the first colon keeps the command and arguments out of collected records.
   Preserve both histories and compare with each independently captured stream.
   For `observe_services`, supply counts, daemon positions and expected exit
   codes from the launcher. Require complete ordered exec triples. The final
   audit probe must finish after the creator exits. A missing daemon exit or
   an unexpected status rejects the history. Use separate absence checks by
   ID, label and exact name for each store. Preserve any refusal even if the
   original build owner subsequently verifies and removes its own image.

### Service shutdown before timer expiry

The two service launches under `Start-ExpiryServices` use fixed arguments for
`/usr/bin/timeout --foreground --preserve-status`. The creator starts these
supervisors in place of its two detached service commands. No new exec is
permitted after its loss. Normal pair launches retain their prior argv. Keep
the image pins, TLS environment, ownership checks, network isolation and
`--rm` with `exec /bin/sleep 3300` unchanged.

| Service | Signal | Delay from its exec start | Forced-stop deadline |
| --- | --- | ---: | ---: |
| immudb | TERM | 3100 s | 3115 s |
| PostgreSQL | INT | 3200 s | 3215 s |

The 75 s cap on startup leaves room for the audit process to exit first and
both processes to stop before either container expires. A timeout launcher
must verify the exact argv above with the corresponding service executable
and arguments. A launcher pinned to the old direct daemon starts cannot
authorize this variant. Record the supervisor index in the original launch
order. Its exit code is the child status reported by timeout. It does not
independently attest that a database flushed data.

Use `scheduled=True` for these histories. The verifier requires the supervisor
to report zero in the 15 s interval beginning at the signal deadline and
strictly before container death. An early zero, a late exit, status 137
or an additional caller-supplied teardown time fails. The older unsupervised
histories retain their original rules.

For a separate conservative runtime bound, use `verify_lifetimes` from
`native_lifetime_bounds.py` with both raw histories, trusted execution counts
and indices, and two `LifetimeSample` values in journal, audit order. A trusted
observer timestamps receipt of the complete projected start record, the
beginning of a fresh read-only running-state inspection and its completion
on the same monotonic clock as the enclosing observation. Project exactly
`id`, `nonce`, `name` without the initial slash, and boolean `running`. Keep
the original projected start line without LF. Require 3300 s from receipt
to request for each matching ID, in addition to the Docker event interval.
Late receipt or loss of the process before inspection can leave the lower
bound unproven. Do not extend the resource deadline, convert timestamps
across clocks or give the observer cleanup authority to force a pass.

For an observer using the native fixtures, start two independent bounded reads
with `capture_start` **before** launch. Use the same session and opening wall
timestamp as the trial. Each callback accepts the supplied Docker arguments
and returns the first complete line as bytes with LF. Limit stdout to 2049
bytes per line, enforce the existing startup deadline, and close the reader
without waiting for the full event window. Keep the audit image's `.build`
label separate from the containers' role-specific `.session` labels. Filtering
on a shared image label can pick up a short-lived build helper.

After receiving both original create IDs, schedule `capture_running` for each
receipt independently at `received_ns + 3300 * 10**9` on the same monotonic
clock. The bounded callback must perform a fresh inspection using exactly
the supplied arguments. An early call, a different identity, a stopped
container, a missing line or a failed read cannot establish the bound.
Pass both samples to `verify_lifetimes` with the complete histories.
A sample by itself is insufficient. Never reconstruct a receipt from
a history replay, a profile inspection or the engine's wall clock.

These are fixture contracts. The Linux timer tests signal inert child
processes over shortened test intervals. No test accelerates the accepted
3300 s lifetime or authorizes a full service-loss trial.

### Portable checks

Run from the repository root in PowerShell 7.3 or later with Python 3
(use `python3` on Linux).

```powershell
python -B ./tests/Fleetory.Tools.Tests/native_pair_expiry_tests.py
python -B ./tests/Fleetory.Tools.Tests/native_service_events_tests.py
python -B ./tests/Fleetory.Tools.Tests/native_lifetime_bounds_tests.py
# Linux only
python3 -B ./tests/Fleetory.Tools.Tests/native_service_timer_linux_tests.py
./tests/Fleetory.Tools.Tests/NativePairExpiryCreator.Tests.ps1
./tests/Fleetory.Tools.Tests/NativePairExpiryPipe.Tests.ps1
./tests/Fleetory.Tools.Tests/NativePairExpiryServices.Tests.ps1
./tests/Fleetory.Tools.Tests/NativeServiceTimers.Tests.ps1
```

CI uses simulated Docker replies and real PowerShell children. Retain separate
operator evidence for real service responses, lifetime, removal and image
cleanup. These tests leave simultaneous loss of the image owner, Docker or
the host and unknown create outcomes unresolved.

This controller verifies a generated nonempty pair and native application lifecycle.
It establishes neither original-v2 inventory compatibility nor original deployment
provenance, original credentials/PKI/provider/Agent restoration, a coordinated
original capture point, restored human/OIDC/MFA login, session-token revocation,
independent WORM/custody/approvals, whole-VPS loss or full RPO/RTO. Original data
requires a separate compatibility and scoped-authority review; this fresh manifest
cannot be relabelled as an original approval record. Phase 7 remains open.
