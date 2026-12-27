# Generated container metadata bound to held control

`audit_backend_binding.py` adds one consumed resource-intent attempt and one
consumed observation attempt to an existing identity-held control session.
Both attempt records are created exclusively and flushed before admitting
their inputs. A failed validation or publication cannot reuse the attempt.
The immutable intent includes the control nonce, revision and reservation
digest, one derived container name, three exact control labels, the existing
pinned synthetic Python image reference and its expected local image ID.
This is a separate generated metadata profile; it does not change the fixed
Python payload owner's protocol or grant creation authority.

An observation must match the full container ID separately returned by the
trusted caller's Docker create/run operation. The name, image ID, reference,
labels and fresh UTC creation time must also match. The profile requires the
fixed empty Python sleeper, UID/GID 65534, network none, read-only root,
capability drop, no-new-privileges, 64 MiB/0.25 CPU/32 PID limits, no mounts,
ports, devices, added capabilities, shared host namespaces or restart policy.
The native fixture requests selected inspect fields only, excluding environment
variables, logs and volume contents. Extra top-level metadata is refused.

Binding has a sixty-second wall-clock window and a separate monotonic deadline.
It records the input digest and observed identity in another immutable,
flushed file held by the control session. Both deadlines and the retained
control/record identities are checked again after publication. Expiry during
the final flush returns no accepted binding, even if that record exists.
Missing, partial, modified or unreadable records are unknown outcomes; they
are never interpreted as an empty resource set. Foreign files and consumed
records remain in place. The module has no Docker or deletion API.

Portable tests cover identity, labels, timing, isolation, strict input shape,
replay, write/flush failure, record modification and control-directory
replacement. A separate local Docker fixture creates two fresh empty
containers under three generated control sessions, binds one actual ID,
refuses the other container's observation under a foreign control session,
checks that the sentinel is unchanged, and independently verifies removal of
its two known IDs. An additional injected inspect failure checks removal of
one further fresh container using the smaller identity-only inspection path.
Fixture cleanup requires the original live client, successful Docker receipts
and independently checked identity fields. A binding report grants no cleanup
authority.

The native acknowledgement fixture separates container creation from start.
The original 30-second operation budget covers both calls, each capped at
15 seconds. Only a successful create with a single full ID and its line ending
can open the live scope. The client retains the full reply and a copy of the
intent before starting by that exact ID. A start timeout, an unexpected reply
or an expired budget blocks use while preserving the owner's cleanup path.
A missing, truncated or ambiguous create reply grants no removal authority.
The fixture never adopts a container by name, label or subsequent listing.

The original owner unwinds each container before its corresponding untagged
image, in reverse acquisition order, then removes the sentinel last. It checks
absence independently and preserves the cached base. CI #461 timed out in
the former combined launch and image cleanup failed. The actual outcome of
that launch and the state of its resources are unknown. These tests do not
prove cleanup after creator death or an unknown create outcome.

## Generated historical create frames

The historical create witness and its loopback gate report five possible
stages. The reader bounds each reply to 512 UTF-8 bytes before allocation.
The decoder requires a single flat JSON object, the exact case-sensitive
field set for that stage, and the expected sender PID. A repeated key,
including one repeated with a Unicode escape, fails the whole frame.
Integer fields stay integers. A string, boolean, exponent, fraction or
negative zero cannot stand in for a process ID or byte count.

The bound port must be usable and the negotiated API must be at least
1.48 and no higher than the client version. The gate must report a real JSON
`true` for stream exit. The witness retains the original PID and process
birth checks, session nonce, empty stdout requirement, and the original
release and disposal order. A truncated prefix encodes exactly 12 lower-case
hexadecimal bytes. A closed reply must encode its exact 64-character ID and
one LF or CRLF. The reader separately checks the original reply digest,
the earlier prefix when present, successful exit, empty stderr and EOF.
Both end-of-stream reads use the original witness deadline. Cancellation
at process exit prevents a successful close even if the wait completed.
The deadline is checked again before the caller accepts the result.

The coordinator and independent supervisor check stdout and stderr for
trailing bytes under the same deadline used for the process wait. A caller
may supply a shorter coordinator deadline. Expiry during either read or
before proof acceptance invalidates the result, even after a zero exit.
The native gate checks stdout under its existing 15-second drain deadline.
This interval starts before release and covers both process waits and the
stream copies. A lost requester does not interrupt that drain.

If opening a witness fails after the child exits, the parent reads at most
256 diagnostic characters under the existing opening deadline. Only a
complete, recognized line ending at EOF can supply the short refusal code.
The parent discards malformed and oversized diagnostics.

The portable suite round-trips seven valid frames through the witness writer
and bounded reader. It rejects 146 malformed or inconsistent frames with one
fixed error category. A separate in-memory transport checks three successful
closures, ten refusals, and rejection of all thirteen repeated completions.
The coordinator tests repeat five cases under both the default and an
explicit deadline. They accept an intact receipt and reject malformed proof,
trailing stdout or stderr, and cancellation immediately after the wait.
These fixtures simulate process exit and grant no permission to
adopt a resource, retry a create or infer removal from a missing reply.

The supplied Docker observation is validated metadata, not cryptographic
authentication of the client, daemon, image origin or continuous runtime state.
The report keeps those claims and legacy native owner integration false.
The shared cached upstream image is inspected; no built image/tag is created
or claimed. Image-build intents remain separate work. No archive, private key,
credential, endpoint or arbitrary command is admitted by this profile.

This closes the generated container-ID binding prerequisite only. The legacy
PowerShell/immudb owner still chooses its own payload/image namespaces. Its
readiness protocol, complete toolchain/execution continuity, actual resource
handoff and abrupt-owner-death backend cleanup must be integrated and checked
before original-data dispatch. The [application input snapshots](LegacyAuditInputPins.md)
and [held control identity](AuditControlIdentity.md) remain distinct evidence.
Full-system recovery, independent custody/WORM/signoff and Phase 7 completion
are not established by these tests.
