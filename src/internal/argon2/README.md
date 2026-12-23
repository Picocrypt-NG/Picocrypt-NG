# Maintained Argon2 copy

This package copies only `golang.org/x/crypto/argon2` at **v0.62.0**, with
the upstream BSD license in `LICENSE`. `UPSTREAM.json` records the original
SHA-256 of every copied file. BLAKE2b and CPU detection remain dependencies of
the pinned upstream modules; this is not a copy of the entire crypto module.

The differences from that source are limited to:

- `argon2.go`: clear the original typed workspace after all workers join and
  output extraction finishes; clear the initial hash, initialization block,
  and extraction block after their last use. Access blocks through the selected
  typed workspace. The internal `Key` and `IDKey` functions return an error
  and no key if allocation or release fails. Tests can inspect initialized
  blocks and check wiping before the original storage is released.
- `blake2b.go`: clear the local expansion buffer after its last use.
  Modified production files follow repository import grouping; an extra upstream
  blank line is removed for the repository formatter.
- `argon2_test.go`: pass nil for the private observer and check errors.
  The upstream known-answer values are unchanged.
- `workspace_32bit.go`: allocate independent, exact-capacity chunks of at most
  4 MiB on `arm` and `386`, avoiding a contiguous 1 GiB reservation. Other
  architectures retain a contiguous typed allocation through
  `workspace_contiguous.go`.
- `workspace_windows_386.go`: reserve and commit private Windows regions
  for the chunks. Return the reservations after wiping, including between
  sequential D1 derivations. Free partial allocations before returning an
  error. A failed release blocks new workspaces in this process.
  `workspace_heap.go` retains Go allocations on the other targets.
- `cleanup.go`, local workspace/cleanup tests, and provenance files: cleanup,
  regression tests, and maintenance information.

All upstream architecture-specific Go and assembly files are unchanged. The
algorithm, version, parameters, borrowed inputs, and independently allocated
output retain the upstream contract. Tests include the upstream frozen vectors
and independent comparisons against the pinned upstream public functions.

Cleanup uses typed `clear`, a noinline boundary, and `runtime.KeepAlive`, following
the shared `secret.SecureZero` pattern. This is best effort for the named buffers
on normal completion. It does not erase BLAKE2b internals, compression/assembly
scratch, registers, compiler/runtime copies, previous swap or dumps, or promise
cleanup after a panic, fatal OOM, process termination, or power loss.

Updating `golang.org/x/crypto` requires reviewing this copy against the new
upstream source, rebasing only these documented differences, and updating
`UPSTREAM.json`. Run the package vectors and cleanup/race checks, application
goldens and production KDF vectors, and supported-platform build lanes. Changes
to this maintained cryptographic code require human review before merge.
