# Picocrypt NG PCV3 security contract

This maintainer document records the required PCV3 behavior and the
evidence used to review it. New encryption targets PCV3; supported legacy v1/v2
readers remain separate. Experimental PCV3 files have no compatibility promise.
The browser/WASM bridge creates PCV3 and reads supported PCV1/PCV2/PCV3 volumes
in memory. Its feature, size and resource limits are defined separately in
[`API.md`](../API.md#pcv3-operation-boundary).

## Threat model

The application processes attacker-controlled containers, filenames, archive
entries and filesystem races. Storage can fail during writing, closing,
publication or directory synchronization. Android document providers can reject
operations or expose unsupported descriptors. Cancellation can race publication.

The operating system, application binary, randomness source and endpoint while
credentials are in use must be trusted. Secret factors must have sufficient
entropy: known or predictable keyfiles permit offline guessing. PCV3 does not
provide sender identity, external rollback detection, protection after endpoint
compromise, or reliable erasure from SSDs, snapshots and backups. In-memory
zeroing limits the lifetime of owned buffers; it cannot erase copies made by
runtimes or external components.

The desktop keyfile generator creates a new private file and refuses to
replace an existing keyfile. Check permissions on keyfiles created by older
versions, especially in shared folders. If another person may have read one,
create a new factor and re-encrypt the affected data.

D1 provides a random-looking container with explicitly selected decoding. It
does not promise anonymity, hidden volumes, size hiding, plausible explanations
for filesystem metadata, or protection against coercion. Comments in ordinary
containers are plaintext metadata and must not be treated as secrets. D1 metadata,
including comments, is encrypted and has no pre-authentication comment preview.

The desktop may display a bounded Normal front-header comment and factor-policy
hint before decryption. Both are explicitly unverified claims and grant no
output, publication, archive or source-deletion authority. A confirmed comment
comes only from the current retained authenticated reader result; the preview is
never promoted. No released comment means the old preview is cleared. Reader
authentication is independent of subsequent publication durability. Exact
factor-policy diagnostics describe header requirements and selected counts, not
which password or keyfile content is wrong.

## Required properties and evidence

| Required property | Evidence that protects it |
| --- | --- |
| Every selected factor protects both D1 layers | Independent full-container vectors and changed, removed and reordered factor cases |
| Unknown parameters and impossible lengths fail before KDF or large allocation | Parser and admission negative cases through production entry points |
| Empty keyfiles are refused for new PCV3 output before KDF | Writer tests with an empty factor and an instrumented KDF boundary; legacy golden reads unchanged |
| Resource shortage never lowers the fixed Argon2id profiles | Admission refusal tests, plus a separate successful real-KDF run without skips |
| Ordinary plaintext appears only after complete authentication | Header, record, final-block, truncation and trailing-data mutations; no published plaintext on failure |
| Unverified Force requires separate consent and cannot become authenticated success | Consent lifecycle and typed-result tests, including cancellation and stale capability use |
| Publication cannot overwrite an existing or competing object | Real filesystem collision and path-substitution tests on each supported OS |
| A result refers to the exact output object | Held-descriptor transfer tests for Normal and D1, stdout and Android provider handoff |
| Source deletion follows the whole operation result | Warning, uncertain, indeterminate, split, archive and cleanup failure tests |
| Secrets and private staging have explicit owners | Cancellation, fault-injection and cleanup tests at real file/process/frontend boundaries |
| Legacy reading remains compatible | Uncached v1/v2 goldens, including keyfile-only deniability with an empty outer password |

The primitive choices, key sizes, domain separation and fixed KDF profiles are
preserved during architecture changes. A cryptographic defect requires a
separate design decision and independent review; a structural refactor is not
authorization to silently alter the construction.

## Recovery trust

`ForcePartial` means the file is not fully verified; data may be missing or
unverified. A damaged or missing final record can make the result incomplete
even when every emitted data range verifies. `ForceUnverified` means integrity
of the whole result is not confirmed; individual inner ranges or the final
record can still verify. Native forensic artifacts retain the exact range and
final states. Frontends must not infer specific missing or unverified bytes
from the whole-result outcome alone.

D1C selected without an outer-record anchor, or using an unauthenticated suite
hint, retains `raw-selected` provenance and the whole result remains unverified.
Later inner MAC success cannot promote that authority. Native paths use the
separate forensic artifact, preserve sources, and grant no ordinary plaintext,
auto-extraction or automatic parsing authority. The browser instead returns
recovered bytes in memory with code `10`, without the native artifact or a
per-range verification report. Those bytes remain untrusted and must not be
automatically opened or parsed. Unverified recovery requires separate consent
and an explicit physical role. Authenticated recovery may return an ordinary
result only under its complete verification contract.

Cryptographic authentication applies to semantic bytes. The systematic fast
RS path may leave parity-only damage unchecked; neither ordinary opening nor
strict `VerifyD1` promises authentication or a full scrub of every physical
byte. Ordinary D1 opening can leave the tail bootstrap unchecked; strict
verification checks both. The construction and frozen password profile are
defined in [Internals.md](../Internals.md#pcv3-cryptography); ownership and
verification report semantics are defined in
[API.md](../API.md#pcv3-operation-boundary).

## Publication and source retention

| Publication state | Result and allowed cleanup |
| --- | --- |
| Not published | No completed output; clean only temporary objects owned by this operation |
| Published durably | Output is available; deletion may be authorized only after every follow-up completes and only when requested by the user |
| Published, durability uncertain | Output remains available with a warning; preserve all sources |
| Publication indeterminate | No ordinary success, repeated publication, rollback or source deletion |

A nil error alone never authorizes source deletion. The common operation owns
that decision and must account for warnings and all follow-ups. Splitting keeps
the full container until every part has confirmed durable publication. A
successful copy to an Android provider proves the handoff completed, not the
durability of the provider's backing storage. Failed ciphertext handoff retains
the exact output for another destination; private plaintext has a separate
cleanup obligation.

## Filesystem ownership and limits

Native archive discovery retains immutable original directory identities through
CLI/glob selection and asynchronous desktop scanning. Enumeration and later
source opens validate this authority before reading bytes. Shared ancestor
metadata and canonical read-path growth are admitted against the operation's
budget before retention, including preprocessing, deletion manifests and mobile
handoff. Owners retire their charges after their consumers finish. Live directory
handles are bounded independently of the input count and tree depth.

An initial explicit readable file under a search-only parent may retain only its
original regular-file identity for compatibility. This exception is never used
to recapture folder/glob members after an anchored reopen fails. Same-inode writes
and mount changes remain outside the byte-snapshot guarantee described below.

Common ZIP extraction checks every file's ZIP checksum before publishing any
file or child directory. It retains the first observed identities of existing
and newly created directories and rechecks each component on reopen. Writes and
directory sync use the held immediate parent. Directory metadata is budgeted
and open handles are bounded independently of entry count and depth.

For 3.1 Normal and ordinary D1 archives, the authenticated registry commits to
the member names, kinds, lengths, recorded times and BLAKE3-256 file digests.
The full registry and its corresponding ZIP data are verified before export.
Creation validates the selected inputs independently of the ZIP it produced.
Explicit removal of originals requires a fresh authenticated check of the
retained encrypted archive and its registry. An accepted Android subset and
metadata or verification warnings preserve originals. A readback of local
files or SAF documents provides evidence about the destination observed at
that time. SAF export still reports uncertain storage durability.

Publication uses a native no-replace link or move where available. The
exclusive-copy fallback checks free space through the held destination
directory against the staged file's size before creating the final name.
It refuses existing names. An error after a public effect can leave
verified output, empty directories, or an incomplete
exclusive-copy output when exact rollback cannot be proven. Both legacy and
typed extraction report `publication-indeterminate` and
`ErrUnpackCleanupIncomplete` in that case. Public names are preserved
when safe removal cannot be proven. The copy error identifies the path of any
possible partial output. A sync failure with confirmed publication
is a distinct durability warning. On Linux and macOS, extraction stages data
in a held owner-private working directory and checks its custody before
publication and cleanup. The working directory stays on the destination
volume when custody can be established there. A verified fallback directory
has a separate space check, and cross-volume publication uses the existing
exclusive-copy path. On macOS, ZIP extraction, legacy file decryption, and
staging split chunks require `CGO_ENABLED=1` for native ACL checks. The ZIP
workspace must pass a durability barrier before accepting plaintext.
On Windows, ZIP cleanup verifies and deletes the file through one handle.
A possible unused empty workspace and a directory sync failure after its
removal are reported separately from unproven plaintext cleanup.

On Linux, custody checks rely on the kernel's POSIX mode and ACL mask on
supported local filesystems. The backend checks the filesystem through the
held directory handle before using that assumption. Network, FUSE, overlay
and unknown filesystems do not establish removal authority from mode bits.
ZIP may still publish to such a destination from a verified workspace.

Desktop source deletion remains off by default and requires a clean PCV3
encryption result with `SourceDeletionAllowed`. Legacy decryption keeps encrypted
sources, including split volumes. The deletion path removes only captured
sources and empty captured directories. Each removal checks the captured
identity and metadata through a held immediate parent. Unix deletion by name
requires a trusted namespace for that entry. Windows opens the entry relative
to the held parent and removes it through the verified handle. A refusal
preserves ready output and reports the deletion warning.
Cancellation stops further removal; missing-source success cannot hide a parent
close error. Every legacy recombination uses the prepared regular-file identities
and sizes, including its borrowed chunk-zero descriptor, independently of source
deletion. An earlier recombination snapshot supplied by a caller must agree
with preparation. Reads are
bounded to captured sizes and recheck metadata and chunk count before KDF; the
borrowed metadata stays immutable and budgeted and adds no retained per-chunk handles.
When the Unix chunk directory cannot authorize cleanup, legacy decryption
recombines into a verified temporary file. The temporary ciphertext must be
retired before the operation publishes plaintext.

On Linux and macOS, removing a legacy deniability layer writes the encrypted
inner volume to verified private staging. After authentication and any
recovery retry, legacy decryption closes and retires this temporary input
before publishing a file, extracting an archive, or transferring the sealed
stdout output.

Legacy file decryption verifies staging before writing plaintext. On Unix,
a shared destination uses a private workspace in a trusted directory on
the destination mount. Linux checks mount identity on both held parents,
including on bind mounts that share a device number. If that workspace
cannot be established, the operation stops before writing plaintext.
Legacy desktop and CLI decryption keep a completed result when the published
file and selected parent are verified and workspace retirement reports an
error. The cleanup warning accompanies the result. Uncertain output identity
or another operation failure still returns an error.

Original inputs must remain quiescent from selection through reading and any
requested deletion. Captured metadata is not a byte snapshot and cannot freeze
same-inode writes. On Unix, a held parent anchors path resolution. Its access
controls must also protect the entry because identity verification and
unlinking by name are separate operations. The same removal checks apply to
reserved sibling directories, legacy staging and auto-unzip archive cleanup.

On Unix, live cleanup and journal recovery check the held PCV3 directory's
identity, ownership, permissions and platform ACL before removing entries.
When cleanup cannot establish authority, it retains the uncertain entry and
reports incomplete cleanup. A 0700 directory allows access by processes with
the owner's UID. Cleanup requires a quiescent namespace with respect to those
processes and privileged writers. Recovery covers the names in the journal.

Generic recovery prepares and syncs a receipt in a verified private directory.
V1 removes the verified stage, syncs its directory, then seals the receipt
with an atomic rename and a directory sync. If the recorded name is missing
and retirement cannot be proven, recovery preserves the journal and other files.

V2 retains the original stage in its verified private workspace until the
receipt is sealed and synced. To recover a publication interrupted before
retirement began, it moves the matching recorded target back to the recorded
private name without replacement and syncs both directories. A preparation
for that workspace vetoes this target lookup. An unreadable preparation whose
workspace cannot be established also vetoes target lookup. An interrupted
two-name move preserves both links when their ownership is uncertain.

V2 can resume an unsealed preparation only while it can independently verify
the private stage and journal and match the full receipt. After sealing, a
retry can remove the recorded private stage with the original journal present.
The receipt never authorizes removing the destination file. Older receipts
remain evidence of a stage already retired.

A later pass revalidates the installed receipt, recorded directory identities,
and removal authority before retiring the matching journal and any verified
empty workspace. With a valid receipt and an absent workspace name, recovery
syncs the selected parent and retires the receipt. Confirming absence after a
restart requires a successful directory sync. An absent stage without recorded
proof remains incomplete.

When the no-replace fallback leaves both receipt names, recovery verifies
the recorded private preparation directory and the shared file identity
before removing the preparation link. It syncs the affected directories
before using the remaining receipt. Old single-link receipts remain readable.

Linux Desktop can finish a verified v1 retirement in the selected destination.
For v2 it can remove a verified terminal receipt when the workspace is already
absent. Existing v2 workspaces and output files stay outside desktop recovery
authority. Leased writes in shared sticky directories proceed independently of
other users' terminal receipts. Recovery preserves those receipts.

Native platform and performance validation remain separate review gates.

## Platform and review gates

Native targets are Windows, Linux, macOS and Android starting at Android
8/API 26, with `armeabi-v7a`, `arm64-v8a`, `x86` and `x86_64` APKs. Android
installation support does not guarantee sufficient memory for the fixed 1 GiB
KDF. Per-operation admission may refuse a supported device; 32-bit workspace
segmentation does not guarantee allocation under fragmentation.
Filesystem capabilities must be checked independently of the Android
API level. A path check followed by an ordinary replacing rename is not an
acceptable no-replace publication primitive.

Browser D1 reading requires explicit selection, and Force output remains
unverified. The site must use a fresh worker for each operation, terminate it on
every result or failure, and restore its UI on worker failure. Bounded address
space checks do not guarantee physical RAM; browser OOM may terminate a worker.
The separately deployed website requires checks of its actual built artifact.

Readiness requires real operations on Windows, Linux and macOS (including its
CGO branch), Android API 26 and a current API, and a physical ARM64 phone with
4–6 GiB RAM. Cross-platform creation/opening must compare the original bytes.
Cross-compilation and emulator results cannot replace physical or native OS
evidence. A skipped positive KDF test cannot satisfy a successful-KDF gate.

Review must identify the exact source revision or diff, applicable vectors,
commands and results, failures, expected skips, checks not run, and remaining
limitations. Measure KDF cost separately from file processing, throughput,
allocations and peak memory on the same hardware before and after changes.
Preserve the Reed-Solomon allocation guard and explain any reproducible
performance regression without weakening protection parameters.

The 2024 upstream audit covered commit `7e403a2`. Subsequent v2 changes and PCV3
have separate review scopes. Maintainer review records should identify the
exact cryptographic diff and reviewer. Publication is a separate action with
inspection of the exact outgoing history and artifacts.
