# Separate public build create policy

The SDK build request has a separate `retained-public-offline-build.v1` policy.
It cannot be selected through the historical native gate's wire request. Each
policy refuses the other's body and namespace. Shared framing, authentication,
single-attempt consumption and response handling remain in the existing gate;
the historical default still uses its original values and image profile.

The SDK request fixes UID/GID 65534, network none, a read-only root, no added
capabilities or privileges, two CPUs, 2 GiB memory and 128 PIDs. Only the fixed
300-second timeout, five-second kill grace and build script can be requested.
The work/tmp tmpfs slots have fixed sizes, ownership and noexec/nosuid/nodev.
TMPDIR is fixed to the private /run/fleetory-build-tmp mount. There are no
host binds, devices, ports, arbitrary environment overrides or API operations
for start, exec or deletion. Invalid attempts cannot be repaired or replayed.

AutoRemove is deliberately false in this separate request profile: a future
live creator/witness must retain and inspect the actual exit record before its
own removal and absence verification. PID1 timeout alone does not prove cleanup.
This changes no historical/public-v1 limits or lifecycle behavior.

This module validates a request only. An image ID, nonce, context hash or matching
labels do not establish build provenance, original use or resource custody. No
SDK native entry point, creator, start or cleanup API is exposed. The new policy
must not be wired to native execution until the complete creator/witness path is
implemented and tested. SDK kernel isolation, offline restore/publish, exit and
controller-loss cleanup are not verified by these metadata tests.

The next live worker must own the entire input-image build and SDK lifecycle.
It must consume its original complete build/create replies, exact native client
and context objects, full IDs, readbacks and original deadlines. Moving a saved
image ID to another process cannot recreate the builder's cleanup rights. The
existing 16-MiB historical image context must remain fixed; the separately
bounded public context requires its own profile and custody before use.

The prepared public context contains source snapshot and signed package bytes
with a pinned SDK and no Dockerfile RUN step. That preparation did not create
an SDK container or publish an assembly. Source-origin authentication, the full
runtime/command/build inventory, the original-purpose owner and all external
Phase 7 requirements remain open. No original archives or service PKI were read.


## Separate live image custody

`PublicBuildImageCustody` retains a separate in-process claim table for public
build images, with an archive ceiling of exactly 64 MiB. `AuditImageCustody`
keeps its historical 16-MiB ceiling and public API. Both use the same internal
implementation; neither facade can retrieve or remove the other's live claim.
The SDK facade also binds the source context digest and pinned SDK reference
to the exact original context object and native client identity.

A build attempt is consumed before invoking the native operation. The complete
reply and a private copy of the input archive remain in the live claim. Changed
input, an incomplete ID response, copied objects and replay do not create new
authority. Removal is one attempt followed by exact native absence validation;
saved metadata cannot reconstruct ownership after process death.

The existing ownership regression exercises both facades, exact SDK archive
size and overflow, input mutation, foreign-client/context refusal, cross-facade
refusal and consumed unknown outcomes. These are synthetic native replies.
They do not prove an actual SDK build or independent cleanup after creator loss.
The independent worker that owns image build and the entire SDK lifecycle is
still required before native execution can be enabled.


## Trusted worker lifecycle APIs

The image transaction and SDK transaction now provide trusted in-process worker
APIs. The native client pins and holds its executable, creates an exclusive empty
Docker config, fixes the local endpoint, and uses an opt-in clean classic-builder
environment. It captures the actual policy and native function objects when
constructed; later ambient function replacement cannot redirect those callbacks.
Existing native-process callers keep their original environment.
The SDK client can bind once to the actual live public-image context and client.
It fixes create arguments, consumes creation/start/release/removal attempts and
refuses unknown IDs, arbitrary exec, foreign paths and repaired create requests.

SDK output lives in tmpfs. After publish, the fixed control script must mark
`/work/publish.ready` and wait on `/work/release`. The same worker reads only that
marker, captures `tar` bytes from `/work/output`, releases the FIFO once, observes
exit zero, and closes the container claim before the enclosing image transaction
closes its image claim. Unsupported Docker cp access to tmpfs is not exposed.
Both transactions retain their full native replies and use the original objects;
metadata and names cannot reconstruct those claims after the worker dies.

These APIs do not create a public native command entry point. A future launcher
must validate a closed no-RUN Dockerfile, fixed controls, bounded source/package
and trust inputs, freshness, and a trusted live byte intake before any build.
An arbitrary archive plus its supplied hash cannot authorize native work.
The independently surviving process and original-purpose admission still require
their own integration. General creator, daemon or host death is not covered.

Local prototypes exercised real offline publish and controller EOF/death/expiry
cleanup with pinned public inputs and strict signed-package/revocation checks.
Those operator records are separate from this commit's portable model tests.
They do not establish original release provenance, original-data execution,
production approvals or completion of Phase 7. Public vendor CRLs, certificates,
build artifacts, operator paths and one-use records are not repository inputs.


## Closed public context byte policy

`public_build/context.py` renders the no-RUN Dockerfile and fixed serial offline
restore/publish script, FIFO output handoff and strict NuGet trust configuration.
The SDK reference is a fixed digest. Source, package and public CRL byte sets
must exactly match the expected pins; the rendered tar is deterministic USTAR.
Validation compares the entire canonical archive, refusing changed controls,
extra headers, links, case aliases and appended bytes. Source/package counts,
individual sizes and the separate 64-MiB build-context ceiling are bounded.

`public_build/trust.py` fixes signatureValidationMode=require, the local-only
package source, reviewed repository signer fingerprints and owner set, with
allowUntrustedRoot=false. Public fingerprints carry no private key material.
CRL windows must be timezone-aware and retain more than 420 seconds of validity
at admission. This byte policy performs no cryptographic signature verification;
expected pins and verified CRL windows must come from trusted live intake.
The launcher must recheck freshness immediately before SDK start and enforce
its deadline independently. Those integrations remain required.

These are library APIs with no native commands, filesystem reader or execution
grant. A supplied manifest and matching archive cannot authenticate source
origin or authorize a build. Portable synthetic tests cover deterministic bytes,
control/trust changes, mismatched pins, stale/future CRLs and case aliases on
both CI platforms. They do not qualify original releases or restored services.

The SDK byte policies live in the `public_build` package. They do not extend the
legacy public cleanup controller's fixed 63-file source inventory or its command
namespace. The retained source catalog records this package independently.

The package uses Python's namespace-package mechanism, as the historical tools
already do; it has no `__init__.py` marker. The existing held-file reader refuses
that basename. Source-plan preflight now applies the same basename rules before
opening files, so an unsupported marker is rejected before a peer is started.
The source catalog regression holds the two nested SDK modules and preserves
the existing file-count, byte, link and reparse restrictions.


## Generated package signature inventory

Run `python -B ./tests/Fleetory.Tools.Tests/package_inventory_tests.py` from the
repository root. The Windows and Linux jobs require this step independently.
The fixtures build 35 ZIPs in memory. The root signature entries contain inert
names. The certificate observations are generated JSON. No NuGet cache, real
signatures, CRLs, trust store, Docker daemon or network are needed.

`package_review.inventory.review` takes independently held revision, tree,
readiness and window digests, reviewed CRL host names, both raw records, a map
of relative paths to immutable archive bytes and a bounded observation packet.
Verify both record digests before parsing. The window must reference the exact
readiness digest. Ignore its descriptive file path. Use the SDK intake package
rules, check the 35-entry inventory hash and byte total, then match the complete
path set, lengths and archive SHA-256 values before parsing any ZIP. The combined
archive limit is 64 MiB. Each input JSON packet is bounded to 1 MiB.

The reader checks directory and local headers, sizes, names, offsets and CRCs.
It accepts stored and raw deflate members, optional signed data descriptors and
a single optional modification-time extra field. It rejects aliases, links,
overlaps, gaps, ZIP64, ambiguous paths and missing or repeated signatures.
Each package may have up to 4,096 members and 256 MiB expanded data. The shared
expansion budget is 512 MiB. Exactly one stored root `.signature.p7s` entry
of 1 byte through 1 MiB is required. The mutable copy is cleared after hashing,
including on failure. The caller retains its original immutable input bytes.

For each distinct block hash, validate the generated observation shape, role
counts, UTC intervals and consistency of repeated certificate fingerprints.
Only a repository fingerprint in `public_build.trust.FINGERPRINTS` is marked
as a candidate. CRL strings use reviewed DNS hosts and simple HTTP(S) paths
ending in `.crl`. The generated profile permits com, org and net suffixes.
It rejects credentials, ports, query strings, fragments and encoded paths.
No address is fetched. The result contains only package names, archive and
block hashes, public certificate fields and explicit scope flags. A refusal
returns only its stage and the count already processed.

### Generated file ownership and process deadlines

The portable file and process checks run from the repository root with
`python -B ./tests/Fleetory.Tools.Tests/package_hold_tests.py` and
`python -B ./tests/Fleetory.Tools.Tests/package_deadline_tests.py`. Both
commands are mandatory on Linux and Windows.

The fixture creator starts the monotonic clock before constructing the
model. It exclusively creates a direct child of the process temp directory
named `fleetory-package-model-` followed by a fresh UUID in lowercase hex.
At creation it retains the root identity and the device and file IDs of
the 35 open outputs. The consumer has no cleanup authority. It checks the
readiness and window digests before taking any lease, then checks the
exact names and case of every member of this closed fixture tree. Only
the fixture tree is enumerated. Unknown entries, hard links, link or
reparse redirection, changed identities and mismatched sizes are refused.

`generated_hold.review_generated` keeps 71 directories and 35 read-only
files open through review. A bounded read of the pinned size plus one is
issued once per archive. Short or extra data fails. It compares path and
descriptor identities and checks the content digests. The same monotonic
origin applies to acquisition, inventory and release. A positive result
is returned only after the final checks and closure. Windows can deny a
replacement while the file is held. On POSIX a successful replacement by
identical bytes with the original modification time must still fail review.
These checks cannot rule out every transient change between observations.

The test starts an isolated Python worker with `-I -B -S`. It regenerates
the fixed archives and observations in memory. Only the creator identity
map is passed over stdin, bounded to 64 KiB with its digest supplied
separately. The path is derived from the generated nonce. The worker
returns the digest of the complete result after release. The parent
compares that digest with an independently assembled expectation.
A stale clock, changed frame or changed window cannot yield this digest.

The library enforces a cooperative 300-second ceiling. The process tests
use shorter limits measured from the same start. Both the parent and
the worker use at most 15 seconds. The failure cases shorten one side to
six seconds and stall the worker while all 35 files are held. The other
side observes the exit or terminates the child. The parent reaps the
child, checks the file is movable again and removes its own verified
temporary tree. Those deadline scenarios assume the creator survives. The separate
process-loss test below keeps a supervisor alive.

The generated worker is a test harness. A real pass requires a separately
approved entry point, isolation, held cache paths, an independent hard
deadline and a reviewed offline CMS decoder. Matching hashes do not
authenticate the supplied certificate descriptions. This model grants no
execution, publication or network authority and provides no verification
of signatures, timestamp provenance, trust chains or revocation.

### Generated CRL distribution point metadata

Run `python -B ./tests/Fleetory.Tools.Tests/package_crl_tests.py` from the
repository root with PowerShell available. Both CI platforms require this test.
It generates all DER in memory. A PowerShell child compiles the fixed reader
and test cases from source and returns only the generated addresses and counts.
The parent uses the bounded pipe helper below and checks the result while it
holds 35 generated packages. Creating the fixture and acquiring the hold both
consume the original 15-second test budget.

The reader accepts only a DER `[3] EXPLICIT Extensions` wrapper of at most
32,768 bytes with at most 32 distinct OIDs. Each encoded OID is at most
64 bytes. Each value is a primitive OCTET STRING of 1 to 8,192 bytes. An
explicit critical flag, including FALSE, is outside this profile. Exactly one
`2.5.29.31` is required. Other values remain opaque, even if they contain
identical bytes. Only fullName URI points are supported, up to eight points
and eight distinct addresses in total. Each address contains 1 to 512 visible
IA5 characters without spaces. The reader sorts the raw strings ordinally.
The package inventory separately enforces its host, scheme and path rules.

The generated suite checks 73 point cases, 46 extension cases and all 32
target positions. Six accepted address sets reach both certificate roles of
every package. For each of 22 invalid sets, the first repository entry must
fail with zero packages processed and the final timestamp entry with 34.
The harness supplies generated observations alongside the held files.
It does not extract a certificate from a package, parse CMS, use a certificate
store, fetch CRLs or establish signature validity, trust or revocation status.
No result authorizes execution or access to real credentials.

### Binding generated address records to held ZIPs

Run both required tests from the repository root on Windows and Linux.

```text
python -B ./tests/Fleetory.Tools.Tests/package_channel_tests.py
python -B ./tests/Fleetory.Tools.Tests/package_frame_tests.py
```

The frame test puts an inert binary record in the root signature slot of each
of 35 generated ZIPs. Under one file hold, the parent checks the archive pins,
extracts the records in package-name order with a shared expansion budget and
hashes each complete record. It sends the extracted bytes to one PowerShell
child. No package paths or file descriptors are sent. The child reads both
DER fields from those bytes and independently computes each record hash.

A single input starts with ASCII `FLEETORY-MODEL-1` and LF. Each record starts
with its one-byte index, from 0 through 34, then repository and timestamp
fields in that order. Each has a two-byte unsigned big-endian length and 1
to 1,024 bytes of DER. A valid reply has exactly 35 rows. Each row must match
the expected index, block hash and the two distinct role-specific addresses
generated by the creator. The original inventory then checks the observations
against the same held ZIPs. Tests exercise 70 role bindings and 48 malformed
or mismatched replies, including changes to the first and last rows.

The normal input limit is 65,536 bytes. Only the separate `-Batch` parser test
accepts up to 1 MiB. Its header is ASCII `FLEETORY-CASES-1` and LF. It carries
69 generated inputs with four-byte unsigned big-endian lengths, each at most
65,537 bytes so the parser can test a one-byte overrun. This test compiles the
reader once. The first three results must match independent JSON digests.
All other inputs must be refused. The child checks EOF before reporting any
result. The same reader also runs directly at the individual wire limits.

The test helper drains stdout and stderr concurrently with writing stdin. It
requires EOF, at most 16,384 bytes on stdout, empty stderr and a successful
exit before using any data. A frame refusal has exit code 41 and empty output.
Unexpected failures cannot be counted as expected parser refusals. All work
uses the caller's monotonic start and a maximum of 15 seconds. On timeout the
parent terminates only its direct child. Reaping that child and joining the
pipe threads share up to three seconds for cleanup. Test children have no
descendants. The harness checks that an explicitly inheritable parent file
stays private, a stalled child's partial reply is discarded, its process has
exited and an unrelated child remains usable.

This format exercises only the synthetic fixture. The two roles are assigned
by its creator. No CMS, certificate, trust chain, real cache or CRL is read.
Signature validation, revocation, authorization to execute, arbitrary process
trees and loss of the creator remain outside this test.

### Loss of the process that creates the ZIPs

Run `python -B ./tests/Fleetory.Tools.Tests/package_tree_tests.py` on Windows
or Linux. CI requires all 13 tests on both platforms. The supervisor owns
a fresh, empty UUID directory and keeps its original file identity. Only its
direct child creates the 35 generated ZIPs and their subdirectories. Before
allowing the child to hold them, the supervisor regenerates the expected
bytes independently and checks the complete directory layout and file contents.
It matches the child's root and file IDs against its own observations and
keeps all 106 identities, including those of the 71 directories.

The supervisor waits up to five seconds from the original start for the
child to confirm that all files are held. Tests cover a normal release,
termination of that exact child, expiry after six seconds with the pipe
still open and command EOF without a release request. The parent waits for
the expected exit and checks pipe closure and process termination before
cleanup. Each case must finish within 15 seconds of the same start.

Before deleting anything, the supervisor rechecks the closed tree against
its own inventory. It checks the remaining paths during removal, unlinks
only known files and removes empty directories in reverse order. It then
checks that the original root is absent. The nine negative tests cover a
missing or substituted creator map, missing directory IDs, another root
with identical bytes, changed content, an extra member, replacement of a
file or its parent, a hard link and a foreign root. Refusal must preserve
both the fixture and the neighbouring tree.

This rehearsal requires a trusted temp parent and exclusive access. It
does not cover loss of the supervisor, a partial tree before the supervisor
accepts it, unknown Docker create results, concurrent pathname replacement
or ID reuse. A failure during removal can leave partial state. Preserve it
for inspection. Never infer cleanup authority from a name or saved report.

## Live public input capture

The trusted host must check the live revision and tree and obtain a separate
tested checkout receipt. Pass its revision, tree and native source snapshot
SHA-256 as `intake.TestedCheckout`. The host reviews the complete public input
inventory and keeps the approved `selectionSha256` outside the input packet.
`describe_selection` measures a proposal without opening files. Accepting a
digest freshly computed from the same untrusted packet would defeat this check.

`public_build/intake.py` requires both `checkout` and `expected_selection_sha256`
as keyword arguments to `capture`. It reconstructs the tested snapshot using
the checked-in `eng/global.ci.json` bytes for the SDK control, including the
checkout's line endings. It separately binds the offline snapshot with the
fixed 55-byte generated `global.json`. No ambient SDK file is opened. Both
snapshots use native v2 path ordering and framing. The selection also binds the
project, SDK image, Dockerfile, build script, trust program, package paths,
versions, lengths and hashes, and CRL names, lengths, hashes and UTC windows.
Each package ID has one version. The SDK 10.0.405 profile requires
`microsoft.bcl.cryptography/10.0.16`. The package hash covers the actual
archive bytes. An assets record or SHA-512 sidecar alone cannot establish it.

Before measuring a selection or opening any input directory, the worker
checks each final source and package path with the USTAR header encoder.
A name longer than 100 ASCII bytes must split at a slash into a prefix of
at most 155 bytes and a remaining name of at most 100 bytes. This includes
the directory added by the build context. Package files have a flat layout
under `packages/`. The existing 240-byte relative source path limit also
applies. The worker refuses unrepresentable names without truncation or
additional headers.

A file path cannot also serve as a parent directory. Both the selection
and the context writer compare complete components without regard to case,
including ancestors several levels above a file. Similar names such as
`Example.cs` and `Example.csExtra` remain distinct. The checks accept both
LF and CRLF in the tracked CI SDK file. Switching between them changes
the reviewed selection. An ambient root `global.json` never supplies the
offline SDK bytes.

The complete selection is checked before any input opens. The public profile
allows at most 768 source entries and 8 MiB, 64 packages, 32 CRLs and a
64 MiB context. The retained-source limit remains 448 files. The three roots
must have distinct identities. Directory leases and non-inheritable file
handles stay live through context assembly. Capture checks the content and
identity of held files and their directories again before releasing them in
reverse order. Failure discards the context.

Only the original live object in the capturing process and thread can yield
the immutable context once. The 420-second clock starts before capture.
The one pre-start attempt is consumed before validation and rechecks CRL
freshness with 305 seconds required for the 300-second SDK step and its
margin. A report cannot reconstruct the live object, verify signatures or
revocation, establish original release provenance, or grant execution or
resource custody. The generated worker path below exercises this selection.
An independently authenticated selection for native execution is still required.

Portable tests cover simultaneous holds, replacement during assembly,
hardlinks, changed checkout or SDK controls, changed inputs with recomputed
file hashes, package version drift, CRL windows, deadlines, copied objects,
another thread and consumed failed attempts.

### Live source transport boundary

`public_build.peer.serve_capture` consumes an actual captured public-input object before writing a fixed 60-byte frame header and at most 64 MiB of immutable context bytes. A private one-byte request consumes the sole pre-SDK freshness attempt; replay, unknown commands, source expiry and broken output refuse the operation. No CLI accepts a report or hash as a permission grant.

The parent supplies two independently retained SHA-256 values. The isolated
Python child checks the input selection before it opens files. The .NET
transport checks the expected context digest against the header before it
allocates the body, then verifies every received byte. The child cannot set
either expected digest. A changed selection prevents the first frame.
A mismatched header stops the receiver before image creation.

The generated inventory test binds the checkout to the revision and tree
in the review inputs. It compares all 35 generated ZIP envelopes with the
flat package members in the expected context. The pinned .NET receiver
checks that context by digest and the source exits with code 0. Replacing
one package with a different envelope of equal length under the same pins
causes `Take` to return no context and the source to exit with code 37.
Both cases refuse a second read. Neither requests an SDK permit. This test
does not authenticate package signatures or establish revocation status.

`PublicBuildSourceTransport` measures from the caller's original running
stopwatch. It bounds the original start with monotonic timestamps at attachment
so a new child or a restarted stopwatch cannot renew the window. The total
deadline is at most 420 seconds. Capture, frame reads, the single permit
exchange and the final controller check must leave more than 305 seconds,
including 300 seconds for SDK work. At the full budget an elapsed 115 seconds
already refuses admission. A shorter total budget advances that cutoff.
For example, the transport test supplies 307 seconds total to keep its
two-second pre-start timeout. The Python intake enforces its own integer
monotonic deadline and CRL freshness independently.

After a permit, an outstanding read detects EOF or unexpected source output.
`Invoke-PublicBuildSourceTransaction` rechecks the source and upstream
controller before the one-use `BeginSdkUse` transition. That transition checks
the original clock again and makes the reserved time available within the
same total deadline. The SDK callback receives the original context, client and
combined liveness check. Failure before acquisition causes no native dispatch.
After acquisition the original image owner unwinds its live CWT custody before
the transport disposes the source-only child and records its exit code.

The mandatory Windows and Linux tests include seven Python peer cases, seven
PowerShell transport cases and seven source/image transaction cases. An eighth
Python test runs seven additional transactions through a real isolated Python
child and the .NET receiver. It covers normal handoff, invalid selection,
invalid context digest, late build completion, controller loss after the
permit, time spent in the final controller check and a restarted parent clock.
The test parent measures the Python executable and supplies the two hashes
separately from the generated input metadata. The child checks whether it
actually received a permit request in the timing and control cases. For a
rejected header, the source may still be writing the body when disposal stops
it. The receiver must report the digest refusal and observe child exit.

All native image replies in these transactions are simulated. No service or
SDK is started. The tests establish the source handoff and cleanup sequence.
They do not authenticate the complete runtime, original release, real package
signatures or revocation data, or prove recovery after creator death.

The generated peer-test parent resolves its own temporary root before passing it to the isolated child. This normalizes Windows short-name aliases and lexical parent segments while retaining the child's strict canonical root check; production reader path checks are unchanged. Child startup failures include bounded fixture stderr in test diagnostics.

Native SDK code must use the supplied `SourceAlive` callback throughout its lifecycle. The during-use source-death test verifies that this callback becomes false and original image custody still unwinds exactly once.

### Pinned launch of the generated source child

The surviving worker calls `Start-PinnedPublicBuildSource` with its live
`NativeExecutableLease` and original stopwatch. It retains that lease until
the transaction disposes its child. The worker must obtain the executable,
bootstrap, module frame, selection and context pins independently. The tests
measure generated fixtures locally. They establish continuity from those
measurements only. The raw process constructor remains a transport test seam
and cannot establish executable admission.

The launcher freezes the reviewed bootstrap and module frame before starting
Python with `-I -S -B -c`. It clears the environment except for SystemRoot
on Windows. The script selects the fixed source entry. The publication
entry retains its separate schema and 60-second deadline. The source entry
accepts exactly 14 project modules, checks each digest and imports them from
memory. The existing limits of 12 MiB per frame, 1 MiB per module and 8 MiB
of decoded code still apply. The interpreter distribution, standard library,
native dependencies and origin of the supplied pins require separate review.

The parent withholds the input descriptor until the original child returns
`FLTSRC01` and a SHA-256 digest over its actual interpreter arguments.
Those arguments include the bootstrap text, code and selection pins, the
generated root and a fresh challenge. The response binds this launch to its
private pipes. It cannot authenticate an untrusted program on its own.
Readiness has at most five seconds inside the original pre-SDK window. The
parent checks the same process handle, executable lease, controller, working
directory, argument list and environment before sending the descriptor,
after capture and at permit and liveness checks. A refusal consumes the
attempt. Only the original source child is stopped on launch failure.

The descriptor uses strict JSON bounded to 256 KiB, the existing public
catalog request limit. It names no command or script. The generated root
has fixed source, package and CRL subdirectories. The original standalone
test peer retains its 64 KiB fixture limit. Selection and context checks
and all file, byte and time bounds still apply.

Two additional Python tests cover the closed module set and the pinned
worker path on Windows and Linux. Four transactions exercise success, a
wrong selection, a wrong context and controller loss after image creation.
Fourteen launch controls include a copied process, a closed executable lease,
changed launch settings and a child started with a different challenge even
though the caller restored the original argument list. These cases use
generated inputs and simulated image replies. No actual SDK or recovery
authority follows from the handshake.

### Pinned source through SDK output

`Invoke-PinnedPublicBuildSdkTransaction` joins the existing source, image and
SDK transactions inside one trusted worker. It requires the original running
stopwatch and a pinned source transport. The worker retains the executable
lease and the native client until the transaction unwinds. The image and SDK
operations share one dispatch callback. Replacing that callback or its SDK
binding invalidates further work. Cleanup retains the original callback.

Creating and inspecting the SDK container takes time after the Python
permit. The parent checks again that more than 305 seconds remain in the
original 420-second window before start. The fixed SDK command still has
300 seconds. Controller and source checks continue through output delivery.
The start attempt is consumed before dispatch. Its response must have exit
code zero, the exact created ID with LF or CRLF, and empty stderr. An
ambiguous response cannot authorize another start. The existing creation
claim still controls removal. An unknown create yields no such claim.

After a successful release and exit, the worker removes the SDK container
and checks its absence before handing the live output lease to the consumer.
The consumer must take the output once while the original image is live
and return one Boolean true. A copied owner, an unused or discarded lease,
or a failed read cannot establish delivery. The transaction returns only
the bounded result and closes the image before disposing the source child.
Any failed cleanup prevents success.

The eleventh source peer test runs 16 transactions on both operating
systems with an actual pinned Python child and generated Docker replies.
It checks exact command order, a substituted clock or client, ambiguous
create, start and removal replies, a late start, loss of the source or
controller, a failed SDK exit, output handling and replay. A separate
attempt to repeat a truncated start must make no second dispatch.
These tests run no SDK container and publish no assembly. A real build,
verification of signed packages and fresh revocation evidence, and
independent recovery after owner death remain open.

### Pinned SDK publication and readback

The worker binds the live output to the original stopwatch before the
consumer runs. Opening a publication pipe ties delivery to that pipe.
Taking the bytes alone can no longer acknowledge publication. The peer
must return a context and verify one readback, acknowledge release and
exit with code zero. The worker checks the original controller and image
owner throughout use and again at handoff. Cleanup can still release the
peer after controller loss. The original 420-second scope, five-second
readiness and 60-second publication deadline continue to apply.

The generated publication fixture sorts modules by their dotted names
before encoding the frame. This keeps the digest stable for identical
source bytes across filesystems with different path ordering. Duplicate
module names abort the fixture. The source bytes remain unchanged, so
different line endings still produce different digests.

The source peer publication test drives eight transactions through both
pinned Python processes with generated SDK and readback archives. It
checks the manifest, deterministic context and receipt against the parent
fixture. It rejects a new clock, a copied owner, loss of the original
controller behind a replacement callback, omitted or corrupted readback,
and loss after release. Context and readback cannot be repeated. A clock
mismatch creates no publication. The other seven cases preserve the owned
namespace including on failure. The test checks all four files in each
before its temporary parent tears down the fixture.

In the output substitution case a second generated image and its SDK
transaction share the original publication clock. Both outputs contain
identical bytes. The publisher and the completed second output each
reject the first owner's context and client independently. The second
transaction verifies readback, receives release acknowledgement, exits
and confirms image removal before its callback reports success. The
first output is still unconsumed, so the worker rejects the handoff and
confirms removal of the first image. These checks use simulated Docker
replies. Production namespaces remain preserved. Real image readback and
release provenance require separate evidence.

### Generated target image and stopped copy

The publication peer can also build the target context from the open
bundle, the live control reservation and three validated base observations.
This path accepts the pinned runtime profile and base inventory. The peer
selects the fixed probe Dockerfile itself. The caller cannot supply a recipe
or switch to the raw readback path. The original deadlines still apply.

The worker checks the original client and a separate live target image
claim. The retained build input must match the exact USTAR returned by
the peer. Both inspections carry the full creation ID and the clock
interval of the corresponding owner call. The peer binds one untagged
image observation and verifies one stopped copy against the same image,
labels, user, isolation settings, resources and environment as the cleanup
guardian. The worker checks complete replies, including diagnostics.
Each observation and the copy readback have one attempt. Releasing the
peer before both target claims are closed prevents delivery.

Four groups of eight portable cases use real source and publication peers
and generated native replies. The model derives the copy in memory from
the returned USTAR and checks the four generated files against the open
publication. It exercises one successful transaction and 31 refusals.
Known resources unwind in reverse order with separate absence checks.
An incomplete creation reply gives no removal authority for that resource.
The model starts no target, runs no Docker command and admits no service
data.

### Target commands in the original worker

`New-PublicBuildDockerClient` retains the source build callback and its
original context. Only the active custody operation on the owning thread
can consume the source build, removal or absence call. The build checks
the original archive. Even a matching ID and a copy of the context cannot
authorize removal.

After the SDK container closes, `UseTarget` accepts the live publication,
pinned runtime profile and one trusted in-process consumer. The worker
checks the SDK session and container against the publication and inspects
the three fixed base references with the same executable lease, endpoint
and private configuration. Each observation must have exactly the fields
`id`, `layers` and `labels`. The worker adds the reference from its command
and preserves nested JSON for the peer. It refuses reused image and
container identities before assigning cleanup authority.

The peer supplies the entire target build archive. The worker uses fixed
arguments for the offline build, image and stopped container inspections,
and the copy from `/tool/.`. The copy never starts. The worker records loss
of the controller during a call, retains any complete creation reply for
cleanup and stops further use. Each target call has a 15 second limit.
The 75 second target bound cannot extend the 60 second publication window
or the original source and SDK clocks. Readback is limited to 16 MiB.

The consumer receives the live image context, original client and readback
receipt only after confirmed copy removal. It must return exactly one
Boolean true while ownership is still valid. Failed acknowledgement blocks
delivery even when a caller catches the exception. The worker removes the
target image and verifies its absence before releasing the publication.
It never retries creation or reconstructs a claim from metadata.

The mandatory Linux `public-source-peer` job runs the complete suite with
`python3 -B` and PowerShell directly from a pinned checkout. The fixture
reads `eng/global.ci.json` and generates its source and package inputs in
an isolated temporary directory. It does not need a build, a Docker daemon,
Sonar credentials or artifacts from another job. The PowerShell driver
retains its 45-second test limit. The Windows suite runs in
`windows-portable-peer` alongside the retained runtime, guardian preparation,
cleanup and SDK publication code checks. Both jobs are mandatory.

The eight command cases in `public_build_source_peer_tests.py` run the
source and publication peers with an inert executable and generated
process replies. They compare the command vectors with the Python guardian
and check base diagnostics, duplicate keys, reused identities, transient
loss during creation, false absence and an invalid acknowledgement.

Two further cases interrupt the controller callback during stopped container
inspection and during byte retrieval. The external callback returns to a
healthy state before the simulated native call completes. The original
source stays revoked. An interruption during inspection prevents the copy
request. An interruption during retrieval prevents delivery to the consumer.
Both cases require the exact refusal, removal and absence checks in reverse
order, and refusal of replay. This pair runs together under the existing
45-second driver limit. It leaves the eight-case partitions unchanged.

### Same-image schema handoff

The trusted worker may choose `UseSchema` in place of `UseTarget`. Both
consume the same single attempt, including failures. After verified
readback and confirmed copy removal, the worker uses the existing client,
private configuration, endpoint and clocks to create a network-free
`restore-schema` container from the exact target image ID. The returned ID
must differ from both the SDK container and the removed copy. A complete
new ID is retained for cleanup even on controller loss. A truncated ID
does not authorize removal. Every schema call has the same 15 second
deadline and a 256 KiB output limit.

The worker inspects the created profile before starting the probe. It
checks that the reply reports no database, HTTP host or issuer activity,
then removes the schema container and confirms its absence. Only then
does the consumer receive a fourth argument, the original SQL lease.
It must borrow the bytes once with `TakeSql` using the exact context and
client and return one Boolean true. The worker checks a successful
transfer and clears the borrowed buffer on success, refusal or exception.
Only a successful return through the original transaction after confirmed
image removal can acknowledge delivery. SQL is public metadata. This operation
does not authorize SQL execution.

The sixteen generated schema cases exercise real source and publication peers
with modeled native replies. They cover loss at create, short and reused
IDs, diagnostics, profile drift, duplicate SQL, refusal or failure of the
consumer, loss during start and a mismatched absence reply. Live Docker observations, independent cleanup after
creator loss and unknown creation outcomes remain open.

### Generated PostgreSQL initialization

`UseGeneratedPostgres(publication, profile)` is a third, mutually exclusive
entry on the held client. The same target attempt covers publication,
stopped-copy readback, schema extraction, and a disposable database.
`UseSchema` still grants only a single borrow of the SQL buffer. It cannot
select this path by returning a different receipt. The database path takes
no user SQL, executable, callback, connection parameters or credentials.

The transaction checks the original schema claim, source, client, running
clock and the exact `restore-schema` bytes before any database call.
The sole accepted SHA-256 digest remains
`07731dd6edf9caa00e5621ea372a37dfca3148aefd0f1e31a3c055f7bfcab79d`.
Do not normalize line endings. A migration change requires a fresh review
of the generated Linux output and table inventory.

Linux alone does not identify these bytes. The local generated fixture for
the accepted digest contains 14,970 bytes, including 31 CRLF pairs in
multiline migration SQL. CI #472's native Linux PostgreSQL fixture reported
`currentSchemaSqlSha256` equal to
`6514f53158c77c802a24df470de031bf3211d1c69982ac257ff860e57f77d6b7`.
A reconstructed 14,939-byte LF variant produced that digest and was refused
before PostgreSQL dispatch. The CI digest is diagnostic evidence only.
The actual public SDK path still needs a separately verified checkout,
input selection and measurement of the resulting SQL.

`OwnedGeneratedPostgres.Tests.ps1` uses small generated strings with
independently pinned UTF-8 bytes. It checks exact mixed endings, all LF,
all CRLF and a moved CR that preserves both byte count and line counts.
Mismatches must fail before image inspection or registration of a database
container. Each scenario checks direct SQL borrowing and database retry
on separate fresh leases. Testing them sequentially could let the first
refusal conceal an invalid second attempt.

The worker resolves a cached PostgreSQL 18.6 image by digest. It creates a
fresh, read-only, network-free container with three private tmpfs mounts.
The returned ID must be distinct from the SDK, copy and schema IDs. The
worker checks the stopped profile, the exact start acknowledgement and
the running profile before initialization and each database operation.
Host authentication is rejected. Local bootstrap uses peer authentication.
A single `psql` session switches to the non-login database owner
`fleetory_migrator` and reads the original bytes from stdin. The worker
checks the digest again before and after the call and clears that buffer
even on failure. A separate query checks the exact set of 18 application
tables, rejecting duplicate, incomplete or unexpected rows.

Only confirmed container removal, image closure and successful return to
the live publisher acknowledge delivery. The original 75-second target
deadline includes initialization. Each operation retains the 15-second
limit. A lost create reply grants no cleanup authority. The isolated tests
exercise generated replies, including a real peer exchange that refuses
unexpected SQL before reaching the database. They do not establish
live SDK publication, original-data recovery, controller-independent
cleanup after creator death, service integration, or production readiness.
