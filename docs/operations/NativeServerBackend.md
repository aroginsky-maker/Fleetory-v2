# Generated native Server database and audit acceptance

Run `tests/Fleetory.Tools.Tests/NativeServerBackend.Tests.ps1` after solution
restore. It publishes `eng/ServerBackendProbe`, constructs the production
`FleetoryApplication` with its File provider and nine fresh configuration slots,
and resolves actual services through application DI. Agent/Admin gateways remain
configured with separate generated root CAs; required OIDC and immudb export stay
enabled. The earlier component stages leave the HTTP host unstarted. The
[worker lifecycle stage](NativeOutboxWorker.md) starts/stops only the registered
exporter; the subsequent [HTTP host stage](NativeServerHost.md) starts and stops
the complete application in its loopback-only sandbox. OIDC login and issuer
remain unstarted. No retained data, PKI, passwords, provider share or VPS is read.

## PostgreSQL

The fixture generates migration SQL from both real EF `IMigrator` registrations
without opening a database. A local peer administrator applies it under a
NOLOGIN owner in a fresh database. The runtime LOGIN has schema USAGE, table
SELECT and INSERT on audit events/outbox, with no owner membership or database
CREATE/TEMP grant. Its fresh password is verified to use SCRAM-SHA-256.

Both scoped `PlatformDbContext` and `CoreDbContext` open their registered native
connections. Independent queries verify current/session role, database, TCP TLS
v1.2/v1.3 and access to their respective empty model tables. The actual registered
PostgreSQL health check passes before/after refusals. It only executes `SELECT 1`;
its health result is not an ACL readiness assertion.

The real `IAuditWriter` commits one audit event and one matching outbox entry.
An explicit caller-owned transaction rolls back both. Revoking outbox INSERT
causes a native `42501` after the event INSERT; independent administrator counts
must show that the event was also rolled back. Five more `42501` refusals cover
audit UPDATE/DELETE, schema creation, TEMP creation and SET ROLE to the owner.
Wrong password (`28P01`), wrong CA (native TLS authentication failure) and
plaintext HBA rejection (`28000`) complete nine database refusal cases. Arbitrary
exceptions, missing objects or network failure cannot pass as privilege denials.
Verified TLS and SCRAM use explicit GSS encryption Disable, as in the native
[Signer journal fixture](NativeSignerJournal.md).

## immudb

The actual registered `IAuditExportSink` uses HTTPS against a fresh immudb 1.11.2
database. Its administrator, dedicated writer and reader credentials are newly
generated; exact read/write or read-only database grants are independently
checked. Only the fixture control uses its administrator credential, through
bounded stdin packets. Tokens and passwords never enter Docker arguments or
environment variables. REST administration follows the published
[immudb schema](https://github.com/codenotary/immudb/blob/v1.11.0/pkg/api/schema/schema.proto).

The native sink publishes an event, repeats it, and refuses conflicting content
under the same event ID. An independent scan checks that exactly one audit key
exists; a separate read checks its single stored revision and
all ten event fields. Wrong password, read-only writer, unavailable configured
database and wrong CA are refused through their exact native categories.
Authentication/privilege negatives use a distinct event ID, so an already stored
event cannot conceal an unauthorized write. Five audit refusal cases are
separate from PostgreSQL checks. The additional
[native outbox pump acceptance](NativeOutboxPump.md) now exercises actual
PostgreSQL-to-immudb delivery, refusal, retry and deduplication. It does not claim
signed checkpoints, WORM or retained audit continuity.

The subsequent [native worker lifecycle](NativeOutboxWorker.md) checks automatic
delivery, failed claim/sink paths, degraded-to-healthy backlog, bounded shutdown,
post-stop enqueue and delivery after a new process starts. It adds two worker
events; this stage verifies four total immudb keys, all at revision one. The later
[native HTTP host acceptance](NativeServerHost.md) adds one more event and proves
actual application lifecycle, health response bodies, public-path filtering and
closure of all three listeners. The complete fixture finishes with five keys.

## Boundary and cleanup

The pinned PostgreSQL and worker images and the derived immudb fixture share
only the positively owned PostgreSQL
`network=none` namespace with loopback. There are no published ports or data
mounts. Each container has a read-only root, dropped capabilities,
no-new-privileges, non-root UID, private PID/IPC, core dumps disabled, CPU/memory/
PID limits and independent 3300-second PID1 expiry with AutoRemove. Separate
0700 tmpfs mounts hold data and private configuration; file slots are 0600.
Only managed public probe payload is mounted read-only into the worker.

The official immudb image has no shell for an independent expiry process. A
fresh untagged image copies only the immudb binary from the pinned upstream
image into the pinned ASP.NET runtime. The Dockerfile enters through stdin
with no host build context or credentials. Both base images must be present
and inspected by digest. The live builder must receive the original full
image ID from Docker. The fixture checks that ID, the UUID label, creation
time, user, layers and absence of tags and registry digests. It rejects
any of the three source images as a build result. After confirmed audit
container absence it removes the image by ID with `--no-prune` and
checks absence again. No source or runtime secrets enter image layers.

The fixture explicitly selects the classic builder for this COPY-only build:
the existing Linux Docker wrapper requires its temporary CLI config to remain
empty, whereas buildx stores state there. Its build-only transport forces the
public value `DOCKER_BUILDKIT=0` and preserves only that variable across sudo;
ordinary Docker/SSH requests retain their previous wrapper. The transport rejects
using this mode with a non-build verb or an empty request. It uses no BuildKit-only
instructions; the previous process setting is restored on exit.
The generated CA bundle and empty CA directory are scoped to the immudb process
as well as the native client, including the REST proxy's internal gRPC connection.
No host trust store or certificate-validation callback is changed.

The journal and Server fixtures retain the original quiet run replies for
PostgreSQL and the Server fixture also retains the immudb reply. Each ID
is bound to a single live owner, Docker client and store. An occupied name
prevents creation. Neither a name nor a label authorizes adoption. A lost
reply leaves the result unresolved, even if the resource expires. Cleanup
requires fresh inspection by ID and confirmed absence of each child before
removing its dependencies. Both immudb and the worker depend on PostgreSQL.
The worker also holds the public payload, and immudb holds the built image.
Independent cleanup branches still run after a failure. These checks do
not recover an image after loss of its live owner.

Portable tests reject 30 PostgreSQL, 23 worker and 21 immudb runtime mutations.
The standalone store suite checks 49 refusals, including missing replies,
aliased IDs, occupied names and out-of-order cleanup. The
[worker suite](NativeSignerBackend.md#worker-cleanup) checks a further 56.
Windows and Linux CI run the portable contracts. Linux also runs the native
fixture. Generated secret canaries must be absent from bounded probe output.
Startup waits for actual TLS health.

This is generated component acceptance, not original credential/PKI admission,
original HTTP/mTLS service admission, post-restore human login, current revocations,
common-point or VPS-loss recovery. Physical Agent trust, independent WORM/custody/
approvals and full RPO/RTO remain open. Phase 7 is incomplete; PR #2 is not merged.
