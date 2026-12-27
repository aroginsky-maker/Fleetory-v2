# Retained audit namespace custody

`eng/pilot/historical/RetainedAuditNamespace.ps1` defines a distinct coupled
resource profile for the combined PostgreSQL/audit/Server stage. The retained
PostgreSQL workflow uses it when an audit stage is present. The standalone
audit store keeps its separate network-none profile.

The child context holds an in-process identity link to the actual PostgreSQL
creator context/store and actual audit image creator context. Namespace and image
IDs are resolved through live native custody objects. Copied context dictionaries,
including upstream image/parent claims, are refused before another Docker call.
No manifest/container label/name can import or reconstruct these capabilities.

Before work, the helper checks the native parent's current inspection against
the existing fixed PostgreSQL runtime profile. The child uses the exact image ID
and the parent's container network namespace. It has no published ports or host
mounts, runs as 3322:3322 with read-only root, all capabilities dropped, no new
privileges, fixed CPU/memory/PID limits and three bounded private tmpfs slots.
Child runtime inspection checks the closed profile and exact tmpfs layout.

The shared journal and audit runtime check requires a running process with a
positive PID, no pause, restart or dead state, zero restarts and restart policy
`no` with zero retries. It checks both the configured entrypoint and command
and the launch path and arguments reported by Docker. For this pair the launch
is `/bin/sh -c 'exec /bin/sleep 3300'` with `AutoRemove` enabled. The shared
check also supports the separate 660-second profile. The journal and audit
boundary tests cover rejection of altered inspection fields.

Cleanup uses the child's own native creation claim and deliberately permits
cleanup after parent loss. It does not grant work after loss. Ordinary cleanup
removes child before parent and the owned untagged image last. Shared base images
are never removed. Unknown create outcomes grant no removal authority.

`NativeRetainedNamespace.Tests.ps1` runs four real Docker cases. Before each
fault or cleanup it resolves both IDs through live custody and checks the raw
bytes of `/proc/1/cmdline` in each container. It requires exactly `/bin/sleep`
and `3300`, each followed by a NUL byte. This direct PID 1 observation belongs
to the namespace fixture. The shared runtime check uses Docker inspection.

- `reverse-cleanup` removes the child and then the parent through their creator.
- `parent-removed` removes the parent through its creator and refuses further work.
- `parent-stopped` stops the parent with a live claim, refuses further work and
  confirms that Docker removed the parent. Both parent-loss cases retain
  child cleanup authority.
- `owner-live-auto-remove` keeps the creator alive. It stops the child and then
  the parent with `--timeout 0`. For each full ID it requires a successful empty
  container listing and a native inspection reply confirming absence. It closes
  the original claim before validating the stop acknowledgement so an unexpected
  reply cannot trigger a second removal of a confirmed absent container.

The fixture compares kernel network namespace identities, checks sixteen
copied-claim refusals before native calls and confirms removal of eight own
containers and one own image. The 240-second fixture deadline is unchanged.
The sleep process supplies the timer. Docker's `--rm` acts on container exit.
The forced stops exercise that behavior without waiting for natural expiry.
These cases establish neither a daemon-enforced deadline nor cleanup after
creator, daemon or host death. Image removal still requires the live owner.
The test builds a public image containing immudb, but does not start PostgreSQL,
immudb or Server services, restore data, generate/use credentials or read original
data/PKI/provider material. The provider CI job requires this additional test.

The [combined generated Server profiles](RetainedCombinedServer.md) now attach this
helper to the frozen four-input restore lifecycle. They add audit comparison,
configuration binding, temporary TLS/runtime authentication and actual Server
start/stop. The empty-container profile remains a separate resource-custody test.
Original sensitive work still requires concrete applicable authorization.
Phase 7 remains open.
