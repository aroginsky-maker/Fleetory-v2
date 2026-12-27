# Retained public source handles

The retained service admission peer holds ordinary, single-link public source
files and their directories before capturing the four input packets. It binds
identity, size, hash and mtime, retaining descriptor and pathname ctime views
independently. Every live check verifies those handles and re-enumerates the
fixed source namespace. A changed or additional source refuses admission with
a bounded typed frame before further native work.

For each live check the peer walks the current directories and checks every
source name. It computes the relative directory once per walk entry. A platform
with positioned reads uses the held descriptor at offset zero, without
duplicating it or changing its shared file position. A short read continues
from the first unread byte up to EOF or one byte beyond the declared size.
Platforms without `pread` retain the seek and duplicate path. An I/O error
never switches paths. Size, digest, handle and path checks still run for every
file. No bytes or directory results are cached across checks. The work, peer
and status limits remain 75 seconds, 108 seconds and 256 checks.

The catalog uses the existing HistoricalAuditInputPins source hashes. Its
namespace is eng/src, eight active root build inputs and ten literal runtime
helpers; build/cache directories are excluded. Wire metadata cannot choose a
root, command or extra source. The source plan has a 448-file/8-MiB ceiling.
The peer response and final receipt bind its exact plan hash and file count.
The default code snapshot digest and schema remain unchanged when optional
source pins are requested.

At the accepted d94cd0b base, generated Windows normal Server/PostgreSQL/immudb execution passed
with 415 held files and 223 live checks. Owner loss and original admission
expiry passed with 55 checks each and their own cleanup. Linux source-handle
and catalog tests passed 14/14 and 6/6. These prototype results are separate
from commit qualification; required CI runs both source test suites on both OS.

This is a held source-set boundary, not complete execution authentication.
The set excludes bytecode caches, external SDK/runtime/package inputs and
commands; the image build happens before this admission lease. Source origin,
full transitive execution, original-purpose executor readiness, coordinated
original recovery and Phase 7 completion remain unverified. No original
archives or existing secrets/private PKI were read for this validation.

A prior interrupted attempt left one fixture image after its four recorded
containers disappeared. That observation is not complete cleanup and does not
grant a new process authority to adopt or delete the image. All three fresh
runs reported cleanup and their recorded container/image IDs were independently
absent. General creator/daemon/host-loss recovery remains open.

## Source-only retained entry points

The retained peer preparation/consumer, source catalog, PostgreSQL inventory
and both observation paths start through one fixed wrapper under -I -S -B.
Before importing project modules it replaces filesystem SourceFileLoader code
loading with source compilation and refuses SourcelessFileLoader. Each of the
five entry keys maps to a literal script under the wrapper's own pilot root;
metadata cannot supply a file or root. The entry has a real __main__ module
identity and uses the standard SourceFileLoader module execution API. The
wrapper itself joins the private peer's separately pinned source set.

The bytecode control demonstrates that the isolation flags alone still read
a timestamp-valid cache. Eleven source-only tests per OS cover stale timestamp,
checked/unchecked hash and package caches, relative imports, sourceless refusal,
arbitrary entry refusal, interpreter flags, __main__ identity and actual SQL
inventory. Five existing ambient-site/isolation controls now exercise these
real wrapper entries. CI layout requires the new gate on both platforms.

This closes filesystem bytecode loading for these launch routes. It does not
authenticate the interpreter, frozen/builtin/zip/native modules, external
packages, or source execution provenance, and does not move the pre-admission
image/probe build under the source lease. Complete execution closure and the
fixed original-purpose operator remain open; source-only loading grants no
new data, secret, PKI or native-resource authority.

The [separate public build create policy](RetainedBuildRuntimePolicy.md) checks
only a closed SDK request. It does not supply live builder/witness custody or
prove SDK execution, offline publication, controller-loss cleanup or original
use. Historical/public-v1 limits and the default native gate remain fixed.

## Native executable checks

On Linux each executable check hashes both the held file and a fresh open
of its pathname. A worker hashes only the newly opened stream. The owning
thread hashes the held file and waits for the worker, including on error.
Both hashes must match the same commitment. The two descriptors and the
pathname must refer to the pinned regular file with one link and unchanged
size and ctime across each check. A later check reads all bytes again.

The launch path check, immediate pre-start check and post-exit check remain
separate. The process still starts through the held descriptor on Linux.
The complete PostgreSQL profile reports the same fixed refusal categories
as the service admission profile. Unknown text is never printed.
