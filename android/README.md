# Android App - Picocrypt-NG

This directory contains the Android app that integrates with the Go encryption backend.

## Building

For a Gradle Wrapper update, run `java .github/scripts/VerifyGradleDistribution.java`
from the repository root. It compares the effective distribution pin in
`gradle-wrapper.properties` with Gradle's published SHA-256. Android build
workflows also authenticate the wrapper JAR with Gradle's validation action.

### Prerequisites

1. **Go Mobile**: Use exactly Go 1.27.5 and install Go mobile bindings
   ```bash
   go install golang.org/x/mobile/cmd/gomobile@v0.0.0-20261210021432-8278c22f72ca
   go install golang.org/x/mobile/cmd/gobind@v0.0.0-20261210021432-8278c22f72ca
   mkdir -p "$(go env GOPATH | cut -d: -f1)/pkg/gomobile"
   ```

2. **Android SDK**: Ensure Android SDK is installed and `ANDROID_HOME` is set.
   - Requires the stable NDK `30.0.16248370` pin from `ndk-version.txt` (minimum API level 26,
     matching app's minSdk)
   - CI and recommended local builds use JDK 21
   - Android app and gomobile outputs include `armeabi-v7a`, `arm64-v8a`, `x86`, and `x86_64`

3. **Application ID**: The native Android app uses:
   ```text
   io.github.picocrypt_ng.picocrypt_ng
   ```

### Build Steps

1. **Build Go Mobile Bindings** (required before building Android app). From the repository root,
   the recommended command is:
   ```bash
   mise run android:gomobile
   ```
   To run the script directly instead:
   ```bash
   ./android/build-gomobile.sh
   ```
   The script requires exactly Go 1.27.5 and the exact NDK revision in `ndk-version.txt`. It verifies
   that `gomobile` and `gobind` match the `golang.org/x/mobile` version in `src/go.mod` and were built
   with Go 1.27.5 before generating `app/libs/picocrypt-mobile.aar`.
   After upgrading Go, reinstall the pinned gomobile and gobind tools with that
   compiler; cached mise binaries may still have been built with the previous
   Go version.
   The mise task selects these versions independently of the desktop development tools.

   Android's Go c-shared startup supplies an empty environment to the runtime. The build
   wrapper therefore compiles `madvdontneed=1` into `runtime.godebugDefault`, retaining the
   generated main package's other computed defaults. This returns retired Go heap pages
   immediately instead of leaving them resident under `MADV_FREE` before the next resource
   admission. Caller `GOMOBILE_LDFLAGS` remain intact; direct `runtime.godebugDefault` overrides
   in those flags or `GOFLAGS` are rejected. Since `-trimpath` omits linker flags from Go build
   metadata, each AAR library is checked for the exact merged default string in ELF read-only
   data and the matching Android architecture. This is an artifact tripwire, not proof that
   the runtime uses the setting; that also requires the pinned source checks and actual
   Android reclamation tests.

   This uses an internal linker target in the pinned Go toolchain. Before changing that pin,
   review the startup parser and reclamation implementation, then update and run
   `bash .github/scripts/test-android-gomobile-policy.sh` on Linux from the repository root.
   The check pins the relevant Go source, tests build-wrapper policy, and builds small host
   c-shared ELF controls; it does not validate Android execution or cryptographic behavior.

2. **Build Android App**:
   ```bash
   ./android/build-app
   ```
   Or use Android Studio/Gradle directly.

## Architecture

### Go Mobile Package (`src/mobile/`)

The Go mobile package exports (see `src/mobile/android.go`):
- `StartOperation()` - Reserves a new operation and returns its ID
- `DetectOperation(filePath)` - Determines whether a file should be encrypted or decrypted
- `StartPCV3(requestJSON, password)` - Starts PCV3 creation or reading in the background;
  creation accepts a single file, multiple files, or a folder, with optional compression
- `StartPCV3Staged(requestJSON, password, copies)` - Allows the Android owner to
  release its private input copies once Go has sealed the encrypted temporary ZIP
- `StartEncrypt(requestJSON, password)` - Retired compatibility entry point; clears the
  supplied password and returns `PCV3_UNSUPPORTED` without starting encryption
- `StartDecrypt(requestJSON, password)` - Starts decryption in the background
- `GetProgress(operationID)` - Returns `ProgressResult` with `Status`, `StatusCode`,
  `StatusSpeedMiBPerSecond`, `StatusETA`, `Progress`, `Info`, `InfoCode`, `InfoCurrent`,
  `InfoTotal`, `Done`, `Error`, and `Code`. `Status`, `Info`, and `Error` are retained as
  compatibility/diagnostic fields; Android display logic uses the stable codes and typed values.
  Successful legacy results additionally carry `LegacyVersion`,
  `CommentAuthenticity` and `LegacySecurityWarning`. Preview comments remain
  unverified; final header/comment trust never authenticates stale preview text.
- `GetDecryptionInfo(filePath)` - Reads a volume's header to report whether a password/keyfiles are
  required before the user commits to decrypting
- `CancelOperation(operationID)` - Cancels a running operation and returns its canonical terminal
  `ProgressResult`; an already-recorded success or failure wins over a late cancellation request

Passwords cross the bridge as `[]byte` so the Kotlin side can zero its transfer buffer after
use. `StartPCV3` clears the caller buffer and transfers an owned copy into the shared
credential lifecycle, which clears its owned byte buffers. Legacy decryption can still
create Go password strings that cannot be explicitly wiped; UI strings and runtime copies
are outside the owned-byte cleanup guarantee.

### Android Components (`app/src/main/.../picocrypt_ng/`)

Staging & bridge:
- **StagingService**: Copies the user's SAF selection (single file, multiple files, or a whole
  folder tree) into app-internal staging and produces a `StagedSelection`
  (`inputFiles`/`onlyFolders`/`onlyFiles`/`suggestedOutputName`) for the Go side
- **FileCopyService**: Legacy single-file copy into internal storage (used for the simple file case)
- **GoBridge**: Kotlin wrapper over the Go mobile bindings; serialises the selection to the request JSON
- **OperationManager**: Owns operation lifecycle, progress polling, and staging cleanup
- **OperationStatus**: Shared resource-backed renderer used by both Compose progress UI and the
  foreground notification; unknown status falls back to localized **Working**, and unknown or
  malformed detail is hidden
- **AppError** / **AppErrorText**: Stable-code error model and configuration-aware localized display
  boundary; raw Go/JVM details remain diagnostic rather than user-facing copy
- **SecureBytes**: Holds the password as a zeroable byte buffer

State & lifecycle:
- **MainViewModel** / **OperationViewModel**: UI state, form data, and progress exposed to Compose
- **FormData**: The selection model (kind + file lists) and form fields
- **OperationForegroundService** (`dataSync`): Hosts a running operation with a progress
  notification so it survives backgrounding; self-stops when the operation finishes
- **SettingsRepository**: SharedPreferences-backed setting holder for screenshot protection
  (`FLAG_SECURE`), exposed as a `StateFlow`

UI (`ui/components/`):
- **FileCard** / **PasswordCard** / **KeyfileCard** / **AdvancedCard** / **CommentsCard**: input cards
- **DecryptOptionsCard** / **DecryptionInfoCard**: decrypt-side options and header info
- **WorkButton**: starts the encrypt/decrypt operation
- **ProgressCard** / **ErrorDialog**: progress and error surfaces
- **PrivacyCard**: always-visible card with the screenshot-protection toggle

## Integration Flow

1. The user picks a single file, multiple files or a folder. For folders and
   multiple files, `StagingService` plans the selection and requests confirmation
   of any omissions or renaming before copying it into internal staging.
2. `DetectOperation()` / `GetDecryptionInfo()` run → Determine encrypt/decrypt mode and whether
   a password/keyfiles are required
3. UI updates → Shows the appropriate fields (encrypt vs. decrypt) for the detected operation
4. User fills the form and taps **WorkButton** → `OperationForegroundService` starts and the
   operation runs in the background (Go goroutine), with the password passed as zeroable `[]byte`
5. Progress is polled → stable status/detail codes and typed arguments pass through `GoBridge` to
   the shared `OperationStatus` renderer, so the UI and foreground notification show the same
   localized status and progress
6. Operation completes → The app shows the result and stops the service. Retained PCV3 output
   remains available for Save or confirmed Discard. Clearing the operation deletes owned staging.
   If the app cannot confirm the identity of a temporary input, it records a protection marker
   before allocating a fresh workspace. Once the marker is saved, the older copy stays in place,
   including after restart or if allocating the next workspace fails. Before staging primary
   inputs from a provider, the app also records custody. If the process stops with primary
   copies outstanding, the next process keeps their workspace in place and uses a new one.
   Provider keyfiles use separate temporary copies that startup cleanup can remove.
   The importer checks an available provider size against the bytes read and
   checks metadata again before publishing the private keyfile. A partial
   document or a conflicting size prevents adoption. If a previously reported
   size is unavailable on the second query, the importer also rejects the
   copy, even if the byte count matched. Retry when the provider can supply
   consistent metadata or select a complete local copy. If the provider never
   reports a size or an error, a normal end of stream alone cannot establish
   that a remote copy was complete.

### Folder contents and free space

The app counts virtual documents, missing names and missing MIME types during
the folder walk. The review shows affected names or the parent of an unnamed
item. Confirming applies only to the current plan. Cancelling leaves the form
without a runnable selection. An unfinished provider listing, an ambiguous
folder destination or a root containing only unsupported items stops the operation.

Empty directories are represented by their leaves and charged to the
selection's working-memory budget. An embedded `..` stays intact. The app preserves
representable file modification times supplied by the provider in the staged
ZIP. On export, pipes and sockets have no file timestamp, and the receiving
provider may set its own date even for regular files.

The initial internal-storage estimate for folders and multiple files is twice
the input size plus 16 MiB. The copy loop enforces the limit for unknown sizes.
The encrypted temporary ZIP first coexists with the private input copies, then
with the final volume. The native worker rechecks output space after releasing
the copies. Archive metadata, compression, error correction, quotas and changes
in available space can still affect the result. Provider originals stay in place.

If there is enough room for the final volume but conventional staging is
refused, a folder from Android's local storage provider can be encrypted
directly in Normal mode with compression off. This requires known file lengths
and a complete selection with no omitted or renamed documents. The app rereads
the catalog before and after transfer, checks each file during its read and
keeps the final volume private until transfer and archive checks succeed.
If a regular file read is blocked by storage, cancellation waits for that
read to return before cleanup can settle.

## Localization

Release builds package 30 application locales. The resource directories are base English (`values`), Russian
(`values-ru`), German (`values-de`), French (`values-fr`), Spanish (`values-es`), Simplified Chinese
(`values-b+zh+Hans`), Hindi (`values-hi`), Korean (`values-ko`), Arabic (`values-ar`),
Catalan (`values-ca`), Estonian (`values-et`), Finnish (`values-fi`), Italian (`values-it`),
Brazilian Portuguese (`values-pt-rBR`), Japanese (`values-ja`), Polish (`values-pl`), Ukrainian (`values-uk`),
Turkish (`values-tr`), Traditional Chinese (`values-b+zh+Hant`), Dutch (`values-nl`), Indonesian (`values-in`),
Persian (`values-fa`), Vietnamese (`values-vi`), European Portuguese (`values-pt-rPT`),
Czech (`values-cs`), Swedish (`values-sv`), Hebrew (`values-iw`), Bengali (`values-bn`),
Thai (`values-th`), and Romanian (`values-ro`).
Korean uses the generic `ko` language tag with contemporary neutral South Korean wording. AGP generates the locale configuration
from these resources with `androidResources.generateLocaleConfig = true` and
`androidResources.localeFilters`; `resources.properties` declares `unqualifiedResLocale=en`.

The generated release list is `en`, `ru`, `de`, `fr`, `es`, `zh-Hans`, `hi`, `ko`,
`ar`, `ca`, `et`, `fi`, `it`, `pt-BR`, `ja`, `pl`, `uk`, `tr`, `zh-Hant`, `nl`, `in`, `fa`, `vi`, `pt-PT`,
`cs`, `sv`, `iw`, `bn`, `th`, and `ro`. Debug-only
`en-XA`/`ar-XB` pseudolocales are excluded. There is no manual `locale_config.xml` and no in-app
locale picker: Android 13 and newer expose the system per-app selector, while older Android versions
follow the system locale. Before release, review the wording and verify rendering on a device.

## Notes

- Selections are staged under app-internal storage
  (`/data/data/io.github.picocrypt_ng.picocrypt_ng/files/picocrypt_files/`, folder/multi-file under
  `picocrypt_files/staging/`). Clearing the operation deletes owned staging and reports incomplete
  cleanup. File deletion does not guarantee physical erasure.
- Selection is **single-file XOR multi-file XOR folder**. Android's Storage Access Framework has no
  picker that selects files *and* folders together in one dialog (`OpenMultipleDocuments` = files
  only; `OpenDocumentTree` = exactly one folder), so a mixed "files + folder" selection is not
  offered. Workaround: put the items in one folder and choose **Folder**. The Go core already accepts
  a combined `inputFiles`/`onlyFolders`/`onlyFiles` list, so this is a SAF/UI limitation, not a core
  one. Additive mixed selection would require UI/staging changes
- Progress is polled every 500ms by the UI ViewModel while visible, and every 1s by the foreground
  service when the app is backgrounded
- Operations run in background threads (Go goroutines + Kotlin coroutines)
- The Go mobile AAR must be rebuilt whenever Go code changes, especially after an exported
  `src/mobile` method, type, or field changes; stale gomobile bindings will not contain the generated
  getters expected by Kotlin
- `build-gomobile.sh` builds the AAR with `-trimpath` (via `GOFLAGS`) and `-buildid=` (via
  `GOMOBILE_LDFLAGS`) so the native `.so` files don't embed local build paths or unstable Go build
  IDs, as required for reproducible / source-built F-Droid verification
- Permissions requested: `POST_NOTIFICATIONS`, `FOREGROUND_SERVICE`, `FOREGROUND_SERVICE_DATA_SYNC`
  (for the progress notification / long-running operations). No Google Play Services, Firebase, ads,
  or tracking (relevant for F-Droid/IzzyOnDroid inclusion, #155)
- Release artifacts disable Google's dependency-metadata blob via `dependenciesInfo { includeInApk =
  false; includeInBundle = false }` (transparency requirement for F-Droid/IzzyOnDroid)
- GitHub Actions builds and verifies unsigned release APKs without signing credentials.
  A separate job with a read-only GitHub token validates the exact source-bound artifact,
  then signs it offline with Android SDK tools using `ANDROID_KEYSTORE_BASE64`,
  `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS` and `ANDROID_KEY_PASSWORD`.
  Gradle never receives these secrets; signed APKs must match the pinned certificate
  before publication.
- F-Droid builds run release Gradle tasks without maintainer signing properties.
  Reproducible builds must match the official signed APKs after signature copying;
  an F-Droid 3.1 update requires those checks.
- Release builds produce per-ABI APKs for `armeabi-v7a`, `arm64-v8a`, `x86`, and `x86_64`,
  plus a universal fallback. Split versionCodes remain `base*10+offset`, with offsets
  `armeabi-v7a=1`, `arm64-v8a=2`, `x86=3`, and `x86_64=4`; the universal APK uses `base*10`.
  For 3.1 these codes are `301001`–`301004` and `301000`, respectively, so the universal
  APK can upgrade 3.0 per-ABI installations (`300001`–`300004`) without a downgrade.
  The next fdroiddata release must mirror all four offsets in `VercodeOperation` and verify
  its source-built APKs against the signed artifacts.
- The release workflow publishes five signed release APKs; PR workflow artifacts remain debug/testing-only

### PCV3 publication and document providers

Android 8.0/API 26 and one of the four packaged ABIs are the installation minimum.
Each operation checks fresh memory facts before its unchanged fixed KDF profile.
Splitting the 32-bit workspace into allocations of at most 4 MiB reduces the need
for one large contiguous region, but does not guarantee allocation under fragmentation.
The OS version does not establish filesystem publication support: creation probes
atomic no-replace behavior in the actual app-private output directory before the
KDF. Unsupported kernels, filesystems, or SELinux policies fail closed; an
ordinary rename after an existence check is never substituted.

Saving retained PCV3 output requires a provider that exposes a seekable regular
file descriptor in `rwt` mode. Pipes and other unsupported descriptors are refused
with `PCV3_OUTPUT_PROVIDER_UNSUPPORTED`; select another destination. A failed
ciphertext save retains the same encrypted result for retry without repeating the
KDF. Decrypted temporary plaintext remains subject to its one-shot cleanup policy.
Successful descriptor transfer confirms only the local transfer; it does not prove
that a remote provider durably stored or synchronized the document. Archive SAF
publication likewise reports durability uncertainty rather than durable storage.

For 3.1 registry archives from Normal and ordinary D1, the app verifies the full
archive before preparing a SAF export. It checks the destination identities
after transfer and reopens readable regular-file documents to compare their
bytes with the registry. A provider that cannot supply these observations,
or a mismatch, yields a warning. Cancelling during readback preserves the
acknowledged exports. Android reports interrupted verification if it has no
known mismatch to report. Keep the original encrypted archive until you have
checked the destination files. A separate warning reports original dates the
provider could not restore. The result dialog reports a match only when the
native snapshot explicitly confirms it. A match describes the contents at
readback time and does not guarantee durable storage. An observed mismatch
is an error even when the archive itself was authenticated. After a restart,
the v1 receipt retains a readback warning without its subtype. The app warns
that files may differ and tells the user to keep the encrypted archive.

### PCV3 request and retained-output limits

D1 encrypts comments inside the volume. Enabling D1 keeps any text already
entered. Switching back to Normal with a nonempty comment requires clearing
the comment or staying in D1. Dismissing the prompt keeps D1 and the text.
D1 comments are excluded from Android saved state and cannot be previewed
before authentication. Normal and legacy comments are plaintext metadata.

D1 creation preserves the separately selected Paranoid option. Both payload
suites use the [fixed D1C KDF construction](../Internals.md#pcv3-d1c); cipher
choice does not reduce its cost. The bridge shares the
[frozen Unicode-18 password profile](../Internals.md#pcv3-password-profile),
while legacy v1/v2 normalization is unchanged. Rebuild the gomobile AAR after
Go credential changes so the app contains the same rule. Recovery trust and
source retention follow the [security contract](../docs/SECURITY_CONTRACT.md#recovery-trust),
including the unverified whole-result status of raw-selected D1 output even
when inner ranges verify.

Android uses a bounded 4 MiB UTF-8 JSON request. The app sends file selections
through a revision-bound native receipt instead of embedding path lists in the
request. The receipt is bounded by the working-memory budget. Each path is
limited to 4,096 bytes. The JSON request also bounds the comment to 99,999 bytes
and allows up to 64 keyfiles. The legacy bridge request retains its limit of
4,096 paths per list. Creation checks transport limits before transferring form ownership.

An ordinary retained ciphertext or plaintext result offers Save and explicit, confirmed
Discard. A rejected destination keeps the result available and displays the save error.
Native plaintext transfer remains one-shot; only confirmed ciphertext save failure
allows retry. Foreground timeout stops the service promptly while process-owned
cancellation retains native and SAF cleanup custody until settlement.

ZIP preparation and SAF export share a 192 MiB accounting budget across Go and
Kotlin, with a separate check of fresh platform memory observations. The budget
covers retained metadata, paths and provider identities; it is not a process PSS
limit. Archive preparation owns its cancellation context after decryption ends,
and the active export continues supplying fresh memory observations. Resource
refusal preserves cleanup custody and does not offer a password retry.
