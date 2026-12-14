package pcv3

import (
	"Picocrypt-NG/internal/fileops"
	"Picocrypt-NG/internal/pcv3publication"
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestArchiveSAFManifestFromAuthenticatedArchiveIsCanonicalAndOneShot(t *testing.T) {
	handoff, stageParent, rawTarget := newNativeArchiveHandoffFixture(t)
	copyOfHandoff := *handoff

	begin := handoff.BeginSAF()
	if begin == nil || begin.Kind() != NativeArchiveSAFBeginSession ||
		begin.Session() == nil || begin.ReceiptArm() == nil || begin.Result() != nil {
		t.Fatalf("SAF begin = %#v; want session plus receipt arm and no terminal", begin)
	}
	expired := copyOfHandoff.BeginSAF()
	if expired == nil || expired.Kind() != NativeArchiveSAFBeginExpired ||
		expired.Session() != nil || expired.ReceiptArm() != nil || expired.Result() != nil {
		t.Fatalf("copied handoff begin = %#v; want closed expired variant", expired)
	}

	session := begin.Session()
	want := []struct {
		name      string
		parent    int
		directory bool
		size      int64
	}{
		{name: "root.txt", parent: -1, size: 35},
		{name: "docs", parent: -1, directory: true},
		{name: "readme.txt", parent: 1, size: 63},
	}
	if session.EntryCount() != len(want) {
		t.Fatalf("manifest entry count = %d; want %d", session.EntryCount(), len(want))
	}
	for index, expected := range want {
		entry := session.Entry(index)
		if entry == nil || entry.Name() != expected.name ||
			entry.ParentIndex() != expected.parent ||
			entry.IsDirectory() != expected.directory || entry.Size() != expected.size {
			t.Fatalf("manifest entry %d = %#v; want %#v", index, entry, expected)
		}
	}
	if session.Entry(-1) != nil || session.Entry(len(want)) != nil {
		t.Fatal("manifest exposed an out-of-range entry")
	}
	if step := session.Attempt(0); step == nil ||
		step.Kind() != NativeArchiveSAFStepRejected || session.AttemptedEver() {
		t.Fatalf("unarmed attempt = %#v attempted-ever=%v; want rejected without provider authority", step, session.AttemptedEver())
	}
	if step := session.ConfirmReceiptPersisted(begin.ReceiptArm()); step == nil ||
		step.Kind() != NativeArchiveSAFStepReady || step.NextIndex() != 0 {
		t.Fatalf("receipt arm = %#v; want ready entry zero", step)
	}
	if step := session.ConfirmReceiptPersisted(begin.ReceiptArm()); step == nil ||
		step.Kind() != NativeArchiveSAFStepRejected {
		t.Fatalf("duplicate receipt arm = %#v; want rejection", step)
	}

	terminal := session.Abort()
	if terminal == nil || terminal.State() != nativeArchiveSAFUnattemptedState(t) ||
		terminal.AttemptedEver() || !nativeCleanupMatches(t, terminal) {
		t.Fatalf("unattempted abort = %#v; want exact not-published cleanup", terminal)
	}
	assertNativeArchiveStage(t, stageParent, rawTarget, 0)
}

func TestArchiveSAFVerifiedPlaintextCannotAuthorizeD1Handoff(t *testing.T) {
	fixture := filepath.Join("..", "..", "..", "fileops", "testdata", "manifest", "store.bin")
	payload, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	parent := t.TempDir()
	target := filepath.Join(parent, "export.zip")
	stage, err := pcv3publication.Create(target, nil, pcv3publication.PolicyNoReplace)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stage.Cleanup() })
	var prefix fileops.ManifestPrefix
	if _, err := stage.File().Write(prefix.Body(payload)); err != nil {
		t.Fatal(err)
	}
	budget := fileops.NewZIPResourceBudget()
	manifest, err := prefix.Verify(t.Context(), stage.File(), budget)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = manifest.Close() })

	// A declared archive and valid registry alone carry no D1 authentication.
	plan := RecoveryOutputPlan{requiresManifest: true}
	begin := plan.BeginManifestArchiveSAF(t.Context(), stage, manifest)
	if begin.Kind() != NativeArchiveSAFBeginTerminal || begin.Session() != nil ||
		begin.Result().AttemptedEver() || budget.CurrentBytes() != 0 {
		t.Fatalf("plain registry granted a provider session or retained custody: %#v", begin)
	}
	assertNativeArchiveStage(t, parent, target, 0)
}

func TestArchiveSAFReadbackCancellationKeepsPublishedFilesAndKnownMismatch(t *testing.T) {
	for _, scenario := range []struct {
		name                string
		cancelFirst         bool
		mismatch            bool
		fullyRead           bool
		stalled             bool
		finish              bool
		staleWrite          bool
		closeFailed         bool
		partialClose        bool
		cancelBeforeAck     bool
		cancelBeforeClose   bool
		mismatchAfterCancel bool
		timedOut            bool
		rewriteTime         bool
	}{
		{name: "cancel before reopening", cancelFirst: true},
		{name: "abort before reopening"},
		{name: "cancel after mismatch", cancelFirst: true, mismatch: true},
		{name: "abort after mismatch", mismatch: true},
		{name: "cancel after every descriptor verified", cancelFirst: true, fullyRead: true},
		{name: "cancel during provider read", cancelFirst: true, stalled: true},
		{name: "abort during provider read", stalled: true},
		{name: "finish during provider read", stalled: true, finish: true},
		{name: "abort during provider read after a stale write attempt", stalled: true, staleWrite: true},
		{name: "abort before host confirms its descriptor close", closeFailed: true},
		{name: "partial export counts only the host-confirmed file", closeFailed: true, partialClose: true},
		{name: "cancellation does not discard an acknowledged partial close", closeFailed: true, partialClose: true, cancelBeforeAck: true},
		{name: "cancel before host confirms a successful close", cancelBeforeClose: true},
		{name: "record observed identity mismatch after cancellation", mismatchAfterCancel: true},
		{name: "deadline while provider is still reading", stalled: true, timedOut: true, finish: true},
		{name: "provider rewrites timestamp after closing", fullyRead: true, finish: true, rewriteTime: true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			fixture := filepath.Join("..", "..", "..", "fileops", "testdata", "manifest", "store.bin")
			payload, err := os.ReadFile(fixture)
			if err != nil {
				t.Fatal(err)
			}
			parent := t.TempDir()
			target := filepath.Join(parent, "export.zip")
			stage, err := pcv3publication.Create(target, nil, pcv3publication.PolicyNoReplace)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = stage.Cleanup() })
			var prefix fileops.ManifestPrefix
			defer prefix.Close()
			if _, err := stage.File().Write(prefix.Body(payload)); err != nil {
				t.Fatal(err)
			}
			manifest, err := prefix.Verify(t.Context(), stage.File(), fileops.NewZIPResourceBudget())
			if err != nil {
				t.Fatal(err)
			}
			// The input is already verified. Exercise the provider custody
			// transitions independently from the authenticated-volume reader.
			begin := beginNativeArchiveSAF(t.Context(), stage, manifest, nil)
			session := begin.Session()
			if session == nil || !session.RequiresReadback() || session.ConfirmReceiptPersisted(begin.ReceiptArm()).Kind() != NativeArchiveSAFStepReady {
				t.Fatal("could not arm a verified archive export")
			}
			t.Cleanup(func() { _ = session.Abort() })
			paths := make([]string, session.EntryCount())
			var rewrittenPath string
			confirmedFiles := 0
			for index := range session.EntryCount() {
				if session.Attempt(index).Kind() != NativeArchiveSAFStepAttempted {
					t.Fatalf("provider entry %d was refused", index)
				}
				if session.Entry(index).IsDirectory() {
					if session.AckDirectory(index).Kind() != NativeArchiveSAFStepReady {
						t.Fatalf("provider directory %d was not acknowledged", index)
					}
					continue
				}
				file, err := os.CreateTemp(parent, "provider-")
				if err != nil {
					t.Fatal(err)
				}
				paths[index] = file.Name()
				var writer io.WriteCloser = file
				if scenario.rewriteTime && session.Entry(index).Name() == "β.txt" {
					writer = nativeArchiveSAFTimestampWriter{File: file}
					rewrittenPath = file.Name()
				}
				if session.Write(index, writer).Kind() != NativeArchiveSAFStepReady {
					t.Fatalf("provider file %d did not finish writing", index)
				}
				if (scenario.partialClose && confirmedFiles == 0) || scenario.fullyRead {
					if scenario.cancelBeforeAck {
						session.Cancel()
					}
					if !session.ConfirmWriteClosed(index) || session.ConfirmWriteClosed(index) {
						t.Fatalf("provider close %d did not acknowledge exactly once", index)
					}
					confirmedFiles++
					if scenario.cancelBeforeAck {
						break
					}
				}
			}
			want := fileops.ReadbackCancelled
			if scenario.cancelBeforeClose {
				session.Cancel()
			}
			if scenario.closeFailed {
				want = fileops.ReadbackNotRequested
			} else if !session.ConfirmWritesClosed() {
				t.Fatal("completed writes could not be acknowledged by the host")
			}
			wantMetadataDifferences := session.state.archiveSummary.MetadataDifferences
			if scenario.rewriteTime {
				changed := time.Unix(1, 0)
				if err := os.Chtimes(rewrittenPath, changed, changed); err != nil {
					t.Fatal(err)
				}
				wantMetadataDifferences++
			}
			if scenario.mismatch {
				if !session.CheckDestination(0, nil, fileops.ReadbackMismatch) {
					t.Fatal("provider mismatch observation was rejected")
				}
				want = fileops.ReadbackMismatch
			}
			if scenario.mismatchAfterCancel {
				session.Cancel()
				if session.CheckDestination(0, nil, fileops.ReadbackMatch) ||
					!session.CheckDestination(0, nil, fileops.ReadbackMismatch) {
					t.Fatal("cancelled session must retain only the known mismatch")
				}
				want = fileops.ReadbackMismatch
			}
			var check <-chan bool
			if scenario.fullyRead || scenario.stalled {
				for index, path := range paths {
					if path == "" {
						if !session.CheckDestination(index, nil, fileops.ReadbackMatch) {
							t.Fatalf("destination directory %d was refused", index)
						}
						continue
					}
					file, err := os.Open(path)
					if err != nil {
						t.Fatal(err)
					}
					if scenario.stalled {
						timeout := nativeArchiveSAFReadbackTimeout
						if scenario.timedOut {
							timeout = 100 * time.Millisecond
						}
						check = startStalledArchiveReadback(t, session, index, file, timeout)
						break
					}
					if !session.CheckDestination(index, file, fileops.ReadbackNotRequested) {
						t.Fatalf("destination file %d was refused", index)
					}
				}
				if scenario.fullyRead {
					want = fileops.ReadbackMatch
				}
			}
			if scenario.timedOut {
				select {
				case recorded := <-check:
					if !recorded {
						t.Fatal("readback deadline did not record an unavailable observation")
					}
				case <-time.After(5 * time.Second):
					t.Fatal("readback deadline waited for the stalled provider")
				}
				check = nil
				want = fileops.ReadbackUnavailable
			}
			terminal := make(chan *NativeArchiveSAFResult, 1)
			wantState := fileops.UnpackStatePublishedDurabilityUncertain
			if scenario.staleWrite {
				if got := session.Attempt(0).Kind(); got != NativeArchiveSAFStepPoisoned {
					t.Fatalf("stale write attempt did not poison the session: %v", got)
				}
				wantState = fileops.UnpackStatePublicationIndeterminate
			}
			if scenario.closeFailed {
				wantState = fileops.UnpackStatePublicationIndeterminate
			}
			go func() {
				if scenario.finish {
					terminal <- session.Finish()
					return
				}
				if scenario.cancelFirst {
					session.Cancel()
				}
				terminal <- session.Abort()
			}()
			var result *NativeArchiveSAFResult
			select {
			case result = <-terminal:
			case <-time.After(5 * time.Second):
				t.Fatal("terminal result waited for the destination read")
			}
			if check != nil {
				select {
				case accepted := <-check:
					if accepted {
						t.Fatal("cancelled provider observation was accepted")
					}
				case <-time.After(5 * time.Second):
					t.Fatal("cancelled readback call did not return")
				}
			}
			summary := result.ArchiveSummary()
			wantExtracted := !scenario.staleWrite && !scenario.closeFailed
			wantPublishedFiles := 2
			if scenario.closeFailed {
				wantPublishedFiles = confirmedFiles
			}
			if result.State() != wantState || summary.Extracted != wantExtracted ||
				summary.PublishedFiles != wantPublishedFiles || summary.Readback != want {
				t.Fatalf("cancelling readback lost publication or readback evidence: state=%v summary=%+v", result.State(), summary)
			}
			if summary.MetadataDifferences != wantMetadataDifferences {
				t.Fatalf("destination timestamp differences = %d, want %d", summary.MetadataDifferences, wantMetadataDifferences)
			}
		})
	}
}

type nativeArchiveSAFTimestampWriter struct{ *os.File }

func (writer nativeArchiveSAFTimestampWriter) SetArchiveModTime(modified time.Time) error {
	return os.Chtimes(writer.Name(), modified, modified)
}

func startStalledArchiveReadback(t *testing.T, session *NativeArchiveSAFSession, index int, file *os.File, timeout time.Duration) <-chan bool {
	t.Helper()
	started, release := make(chan struct{}), make(chan struct{})
	check := make(chan bool, 1)
	t.Cleanup(func() {
		close(release)
		deadline := time.After(5 * time.Second)
		ticker := time.NewTicker(time.Millisecond)
		defer ticker.Stop()
		for len(nativeArchiveSAFReadbackSlot) != 0 {
			select {
			case <-ticker.C:
			case <-deadline:
				t.Fatal("detached destination read did not settle")
			}
		}
		if err := file.Close(); !errors.Is(err, os.ErrClosed) {
			t.Fatalf("worker did not close its descriptor: %v", err)
		}
	})
	go func() {
		check <- session.checkDestination(index, file, fileops.ReadbackNotRequested, timeout,
			func(context.Context, *os.File, []byte) fileops.ArchiveMemberReadback {
				close(started)
				<-release
				return fileops.ArchiveMemberReadback{Content: fileops.ReadbackMismatch}
			})
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("provider read did not start")
	}
	return check
}

func TestArchiveSAFManifestKeepsExplicitEmptyEntriesAndSynthesizesParents(t *testing.T) {
	archive := buildArchiveSAFZIP(t, []archiveSAFZIPEntry{
		{name: "empty/", directory: true},
		{name: "zero.txt"},
		{name: "nested/deep/payload.txt", data: []byte("payload")},
		{name: "nested/deep/explicit-empty/", directory: true},
	})
	handoff, _, _ := newArchiveSAFHandoffFromZIP(t, archive, false)
	begin := handoff.BeginSAF()
	if begin.Kind() != NativeArchiveSAFBeginSession {
		t.Fatalf("manifest begin kind = %v; want session", begin.Kind())
	}
	session := begin.Session()
	want := []struct {
		name      string
		parent    int
		directory bool
		size      int64
	}{
		{name: "empty", parent: -1, directory: true},
		{name: "zero.txt", parent: -1},
		{name: "nested", parent: -1, directory: true},
		{name: "deep", parent: 2, directory: true},
		{name: "payload.txt", parent: 3, size: 7},
		{name: "explicit-empty", parent: 3, directory: true},
	}
	if session.EntryCount() != len(want) {
		t.Fatalf("manifest entry count = %d; want %d", session.EntryCount(), len(want))
	}
	for index, expected := range want {
		entry := session.Entry(index)
		if entry == nil || entry.Name() != expected.name ||
			entry.ParentIndex() != expected.parent ||
			entry.IsDirectory() != expected.directory || entry.Size() != expected.size {
			t.Fatalf("manifest entry %d = %#v; want %#v", index, entry, expected)
		}
	}
	_ = session.Abort()
}

func TestArchiveSAFManifestRejectsUnsafePathsKindsAndCollisionsBeforeProviderAuthority(t *testing.T) {
	invalidPaths := []string{
		string([]byte{'a', 0xff}), "a\x00b", `docs\readme.txt`, "/absolute",
		"C:/absolute", "C:relative", "//server/share", "", ".", "..",
		"a//b", "a/./b", "a/../b", strings.Repeat("x", 256),
		strings.Repeat("a/", 128) + "a",
	}
	for _, name := range invalidPaths {
		t.Run(fmt.Sprintf("path_%x", []byte(name)), func(t *testing.T) {
			assertArchiveSAFManifestRejected(t, []*zip.File{syntheticArchiveSAFFile(name, 0, 0, 0)})
		})
	}

	specialModes := []os.FileMode{
		os.ModeSymlink | 0o777,
		os.ModeNamedPipe | 0o600,
		os.ModeDevice | 0o600,
		os.ModeSocket | 0o600,
	}
	for _, mode := range specialModes {
		t.Run("mode_"+mode.String(), func(t *testing.T) {
			assertArchiveSAFManifestRejected(t, []*zip.File{
				syntheticArchiveSAFFile("special", 0, 0, mode),
			})
		})
	}

	collisions := []struct {
		name  string
		files []*zip.File
	}{
		{
			name: "duplicate file",
			files: []*zip.File{
				syntheticArchiveSAFFile("same", 0, 0, 0),
				syntheticArchiveSAFFile("same", 0, 0, 0),
			},
		},
		{
			name: "duplicate explicit directory",
			files: []*zip.File{
				syntheticArchiveSAFFile("same/", 0, 0, os.ModeDir|0o700),
				syntheticArchiveSAFFile("same/", 0, 0, os.ModeDir|0o700),
			},
		},
		{
			name: "file replaces synthesized directory",
			files: []*zip.File{
				syntheticArchiveSAFFile("same/child", 0, 0, 0),
				syntheticArchiveSAFFile("same", 0, 0, 0),
			},
		},
		{
			name: "file is a later parent",
			files: []*zip.File{
				syntheticArchiveSAFFile("same", 0, 0, 0),
				syntheticArchiveSAFFile("same/child", 0, 0, 0),
			},
		},
	}
	for _, test := range collisions {
		t.Run(test.name, func(t *testing.T) {
			assertArchiveSAFManifestRejected(t, test.files)
		})
	}

	assertArchiveSAFManifestRejected(t, nil)
	assertArchiveSAFManifestRejected(t, []*zip.File{
		syntheticArchiveSAFFile("non-empty-directory/", 1, 1, os.ModeDir|0o700),
	})
}

func TestArchiveSAFManifestRejectsSlashSuffixedSpecialZIPKindsBeforeSession(t *testing.T) {
	specialModes := []os.FileMode{
		os.ModeSymlink | 0o777,
		os.ModeNamedPipe | 0o600,
		os.ModeDevice | 0o600,
		os.ModeSocket | 0o600,
	}
	for _, mode := range specialModes {
		t.Run(mode.String(), func(t *testing.T) {
			archive := buildArchiveSAFZIP(t, []archiveSAFZIPEntry{
				{name: "special/", mode: mode},
			})
			handoff, stageParent, rawTarget := newArchiveSAFHandoffFromZIP(t, archive, false)
			begin := handoff.BeginSAF()
			if begin == nil || begin.Kind() != NativeArchiveSAFBeginTerminal ||
				begin.Session() != nil || begin.ReceiptArm() != nil || begin.Result() == nil {
				t.Fatalf("slash-suffixed special begin = %#v; want terminal without authority", begin)
			}
			if result := begin.Result(); result.State() != nativeArchiveSAFUnattemptedState(t) ||
				result.AttemptedEver() || !nativeCleanupMatches(t, result) {
				t.Fatalf("slash-suffixed special result = %#v; want exact pre-attempt rejection", result)
			}
			assertNativeArchiveStage(t, stageParent, rawTarget, 0)
		})
	}
}

func TestArchiveSAFManifestEnforcesEntryPathAndSizeAggregateBounds(t *testing.T) {
	budget := fileops.NewZIPResourceBudget()
	if err := budget.Reserve(budget.LimitBytes() - 9<<20); err != nil {
		t.Fatal(err)
	}
	before := budget.CurrentBytes()
	files := make([]*zip.File, 1024)
	for index := range files {
		prefix := fmt.Sprintf("%05x", index)
		files[index] = syntheticArchiveSAFFile("a/"+prefix+strings.Repeat("x", 255-len(prefix)), 0, 0, 0)
	}
	manifest, charge, err := buildNativeArchiveSAFManifest(files, fileops.ZIPReadOptions{Budget: budget})
	if err == nil || manifest != nil || charge != 0 || budget.CurrentBytes() != before {
		t.Fatalf("path metadata exceeded working budget or leaked a charge: %v, %d, %v", manifest, charge, err)
	}

	assertArchiveSAFManifestRejected(t, []*zip.File{
		syntheticArchiveSAFFile("first", math.MaxInt64, 1, 0),
		syntheticArchiveSAFFile("second", 1, 1, 0),
	})
	assertArchiveSAFManifestRejected(t, []*zip.File{
		syntheticArchiveSAFFile("oversized", math.MaxUint64, 1, 0),
	})
}

type archiveSAFZIPEntry struct {
	name      string
	data      []byte
	directory bool
	mode      os.FileMode
	method    uint16
	modified  time.Time
}

func buildArchiveSAFZIP(t testing.TB, entries []archiveSAFZIPEntry) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := zip.NewWriter(&buffer)
	for _, entry := range entries {
		header := &zip.FileHeader{Name: entry.name, Method: entry.method, Modified: entry.modified}
		if header.Method == 0 {
			header.Method = zip.Store
		}
		mode := entry.mode
		if entry.directory {
			mode |= os.ModeDir | 0o700
			if !strings.HasSuffix(header.Name, "/") {
				header.Name += "/"
			}
		} else if mode == 0 {
			mode = 0o600
		}
		header.SetMode(mode)
		body, err := writer.CreateHeader(header)
		if err != nil {
			t.Fatalf("create ZIP entry %q: %v", entry.name, err)
		}
		if _, err := body.Write(entry.data); err != nil {
			t.Fatalf("write ZIP entry %q: %v", entry.name, err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close ZIP fixture: %v", err)
	}
	return buffer.Bytes()
}

func newArchiveSAFHandoffFromZIP(
	t testing.TB,
	archive []byte,
	journalWhenSupported bool,
) (*NativeArchiveHandoff, string, string) {
	t.Helper()
	parent := t.TempDir()
	target := filepath.Join(parent, "raw.zip")
	stage, err := pcv3publication.Create(target, nil, pcv3publication.PolicyNoReplace)
	if err != nil {
		t.Fatalf("create archive stage: %v", err)
	}
	// Journal identity is supported only on Linux/Android. Other hosts
	// execute the same SAF custody/cleanup paths without a crash journal;
	// unsupported journal requests have a separate fail-closed operation test.
	if journalWhenSupported && (runtime.GOOS == "linux" || runtime.GOOS == "android") {
		if err := stage.PersistCleanupJournal(); err != nil {
			_ = stage.Cleanup()
			t.Fatalf("persist archive stage journal: %v", err)
		}
	}
	if _, err := stage.File().Write(archive); err != nil {
		_ = stage.Cleanup()
		t.Fatalf("write archive stage: %v", err)
	}
	sink := &nativeReadSink{stage: stage}
	handoff := newNativeArchiveHandoff(newNormalCompletion(PayloadKindArchive, true), sink)
	if handoff == nil {
		_ = stage.Cleanup()
		t.Fatal("authenticated archive did not mint handoff")
	}
	t.Cleanup(func() { _ = handoff.Close() })
	return handoff, parent, target
}

func syntheticArchiveSAFFile(
	name string,
	uncompressed uint64,
	compressed uint64,
	mode os.FileMode,
) *zip.File {
	header := zip.FileHeader{
		Name:               name,
		UncompressedSize64: uncompressed,
		CompressedSize64:   compressed,
	}
	if mode == 0 {
		mode = 0o600
	}
	header.SetMode(mode)
	return &zip.File{FileHeader: header}
}

func assertArchiveSAFManifestRejected(t *testing.T, files []*zip.File) {
	t.Helper()
	if manifest, _, err := buildNativeArchiveSAFManifest(files, fileops.ZIPReadOptions{}); err == nil || manifest != nil {
		t.Fatalf("manifest = %#v, error %v; want closed rejection", manifest, err)
	}
}
