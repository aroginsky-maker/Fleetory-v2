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

Run the portable contracts from the repository root in PowerShell 7.3 or
later with Python 3 (use `python3` on Linux).

```powershell
python -B ./tests/Fleetory.Tools.Tests/native_pair_expiry_tests.py
./tests/Fleetory.Tools.Tests/NativePairExpiryCreator.Tests.ps1
./tests/Fleetory.Tools.Tests/NativePairExpiryPipe.Tests.ps1
```

These CI tests exercise ten event cases, fourteen creation scenarios with
replay refusals, three greeting refusals, seventeen pipe refusals and a real
local PowerShell child exit with simulated inspections. They allocate no Docker resources. A live
trial needs separate operator evidence for the full timers and final absence.
It cannot prove cleanup after loss of the image owner, daemon or host, or
recovery from an unknown create outcome with active services.

This controller verifies a generated nonempty pair and native application lifecycle.
It establishes neither original-v2 inventory compatibility nor original deployment
provenance, original credentials/PKI/provider/Agent restoration, a coordinated
original capture point, restored human/OIDC/MFA login, session-token revocation,
independent WORM/custody/approvals, whole-VPS loss or full RPO/RTO. Original data
requires a separate compatibility and scoped-authority review; this fresh manifest
cannot be relabelled as an original approval record. Phase 7 remains open.
