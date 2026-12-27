# Independent cleanup of fixed public test workers

The fixed `PublicCleanupGuard` owns a separate idle controller process and one
network-none public Python sleep container. The guardian remains alive when the
controller exits. It enforces a three-second test lease independently, then
removes only its own full immutable container ID after a fresh runtime check.
This profile is separate from the retained native publication controller and
does not extend the original-service recovery permission.

The trusted host supplies the repository and an already protected operator
directory. Sixty-three fixed public source inputs, the current Python executable
and the local Docker CLI are held and checked. The controller runs a fixed
entrypoint with `-I -B`, no caller command or argument vector. Before readiness,
the guardian obtains its actual owned process birth/image using a Windows Job
or Linux unreaped leader/pidfd fence. The controller checks its actual parent
and self through retained read-only OS process objects. The guardian retains
the sole stdin writer; EOF releases the otherwise idle controller.

Three exclusive-create, flushed records are retained: start before any controller
or container creation; ready after the exact successful Docker create reply and
fresh observation; cleanup before inspection/removal. A reused nonce, partial
record, failed write/flush, failed validation or lost response cannot retry or
reset that stage. The private record primitive is shared with the existing
eighteen consumed-attempt contracts. Windows directory ACLs, privileged
tampering, deletion/restoration of the ledger and independent anti-rollback
storage remain outside this local proof.

The guardian selects the already cached pinned public `recovery_isolation.IMAGE`,
resolves its immutable image ID and uses `--pull=never`. It supplies the name and
five labels binding nonce, profile, public source pins and real process
identities. It never adopts a name, caller-selected ID or wire receipt. Inspection
requires its complete create-returned ID, exact image ID/name/labels/creation
window and fixed runtime parameters. Only then can `container rm --force` receive
that ID. A bounded subsequent lookup must observe absence. Every Docker RPC has
bounded output and an eight-second timeout; failed or ambiguous calls stay
consumed. No broad prune, label/name sweep, foreign process signal or Docker
socket mount is used.

The fixed worker has UID/GID 65534, a read-only root, no network, mounts, ports or
credentials, ALL capabilities dropped, no-new-privileges, 64 MiB memory, 0.25 CPU,
32 PIDs, no restart and automatic removal. Its fixed command exits after thirty
seconds. The active action checks both wall and monotonic deadlines, refuses
clock rollback and has a bounded reaction window.

## Losing the actual creator

Run `python3 -B tests/Fleetory.Tools.Tests/native_public_cleanup_guard.py` from
the repository root with the pinned Python image cached and the ordinary
`artifacts` directory present. The existing Linux job runs the same entrypoint.
The fixture retains a separate start record for every attempt. Its observer
holds each original creator process through a Windows Job or an unreaped Linux
process group. It verifies the creator and controller identities, including
birth, image and Job membership or parentage, before terminating the creator.
It never signals a PID from a message.

| Interruption | What the observer must see | Durable records after exit |
| --- | --- | --- |
| Before the Docker run call | The fault hook stops before dispatch. No matching container or event is observed. | Start only |
| Lost reply | The hook withholds a complete successful reply from the guard. The guard refuses creation replay and cleanup before another native call. No ID is in the fault frame. | Start only |
| Before writing ready | The guard admits the original full reply and checks the live runtime. The hook interrupts entry to the ready record. | Start only |
| After writing ready | The regular unmodified entrypoint publishes the receipt. | Start and ready |

The first three interruptions run only in the fixture child. The observer
records file identities and lengths while the creator holds exclusive files.
It compares the same files after process exit, checks their contents and
checks again after the worker lifetime. All four cases require the actual
controller to exit. No case permits a cleanup record.

Each of the three workers must be running both before and after creator
death with the exact image, sandbox, process labels and nonce. A filtered
listing can identify a worker for observation only. The observer requires a
single ordered sequence of Docker create, start, die with exit code zero and
destroy for that full ID. The creator must exit between start and die. The
fixed 30-second sleeper must run for at least 29 seconds by Docker timestamps.
A missing or inconsistent sequence fails the test. An empty event history by
itself cannot establish that a call never occurred. The observer separately
checks absence by full ID and nonce, preservation of the cached base and an
unchanged independent 120-second sentinel. Only the sentinel owner explicitly
removes its own container using the original create and start replies.

All four cases share a 75-second work window. The short fixed sleeps fit
within the 3300-second ceiling. Neither the service lifetime nor any CI
timeout changes. The test records passive Docker removal separately from
confirmed guard cleanup. A missing reply stays unresolved. This exercise
does not establish recovery during an in-flight daemon operation, creation of
a dependent service pair, image disposal after creator loss, host or daemon
failure, paused workers or rollback-resistant custody.

Portable contracts require exact runtime fields, integer resource limits,
unknown/duplicate JSON key refusal, full IDs, canonical UUIDs, fixed launch
arguments, source-pin refusal, durable stage consumption, flush failures,
restart refusal, lost/wrong removal replies, pre-action flush failure, clock rollback and actual controller identity/EOF/parent
refusal on Windows and Linux. The mandatory Linux Docker gate verifies live
controller expiry, actual controller death, immutable-ID deletion, restart and
cleanup replay refusal, foreign-observation refusal without touching the
sentinel, and passive worker exit after actual guardian death. Local Docker
Desktop runs the same native fixture. Original inputs, private PKI, provider,
VPS and production credentials are never used.

This result closes only the fixed public-worker cleanup rehearsal. Integrating
the retained publication controller, real services, provider/PKI/revocation,
post-restore human login, physical Agent, complete RPO/RTO and independent
WORM/custody/approvals remains open. Phase 7 and draft PR #2 remain open.
