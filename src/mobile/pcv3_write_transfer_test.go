//go:build android || linux

package mobile

import (
	"Picocrypt-NG/internal/pcv3operation"
	"Picocrypt-NG/internal/volume"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"testing/synctest"
)

func TestPCV3MobileWriteKeepsCancellationWhenReleasingCopiesFails(t *testing.T) {
	dir := t.TempDir()
	source := writePCV3MobileFile(t, dir, "source.txt", "selected bytes")
	target := filepath.Join(dir, "output.pcv")
	operation := startPCV3Operation()
	defer cleanupOperation(operation.ID())
	released := false
	executePCV3WriteOperation(operation, &pcv3WriteRequest{
		selection: &providerSelection{},
		input: volume.EncryptInputRequest{
			InputFiles: []string{source}, OnlyFiles: []string{source}, OutputFile: target, PCV3: true, Compress: true,
			ReleaseStagedCopies: func() bool {
				released = true
				operation.Cancel()
				return false
			},
		},
	})
	snapshot := operation.Snapshot()
	if !released || snapshot.Stage() != "cancellation" || snapshot.PublicationAttempted() ||
		snapshot.WarningCount() != 1 || snapshot.WarningAt(0) != "cleanup-incomplete" {
		t.Fatalf("staged-copy failure lost cancellation or cleanup evidence: %s", pcv3MobileSnapshotText(snapshot))
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) || operation.Output() != nil {
		t.Fatal("cancelled preparation exposed an output", err)
	}
	if got, err := os.ReadFile(source); err != nil || string(got) != "selected bytes" {
		t.Fatal("cancelled preparation changed the source", err)
	}
}

func TestPCV3MobileWriteCleanupFailureKeepsPublishedOutput(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()
		source := writePCV3MobileFile(t, dir, "source.bin", "original bytes")
		target := filepath.Join(dir, "output.pcv")
		run := runPCV3WriteWithOptions
		t.Cleanup(func() { runPCV3WriteWithOptions = run })
		runPCV3WriteWithOptions = func(ctx context.Context, request *pcv3operation.WriteRequest, options pcv3operation.ExecutionOptions) *pcv3operation.Result {
			file := request.SourceFile
			result := run(ctx, request, options)
			if err := file.Close(); err != nil {
				t.Errorf("close borrowed file before worker cleanup: %v", err)
			}
			return result
		}

		start := StartPCV3(pcv3WriteTestEnvelope(
			"write-normal", "password", "none", "standard", false, "", source, target, nil,
		), []byte("public fixture password"))
		operation := start.Operation()
		if operation == nil {
			t.Fatalf("write start = %q", start.Code())
		}
		t.Cleanup(func() { cleanupOperation(operation.ID()) })
		synctest.Wait()

		snapshot := operation.Snapshot()
		if snapshot.PublicationState() != "published-durable" || snapshot.CompletionClass() != "warning" ||
			snapshot.WarningCount() != 1 || snapshot.WarningAt(0) != "cleanup-incomplete" {
			t.Fatalf("write cleanup snapshot = %s", pcv3MobileSnapshotText(snapshot))
		}
		if _, err := os.Stat(target); err != nil {
			t.Fatalf("published output disappeared on source cleanup failure: %v", err)
		}
		output := operation.Output()
		if output == nil {
			t.Fatal("cleanup warning lost the retained output")
		}
		if result := output.Discard(); result == nil || result.Code() != "discarded" {
			t.Fatalf("discard retained output: %#v", result)
		}
		if body, err := os.ReadFile(source); err != nil || string(body) != "original bytes" {
			t.Fatalf("source changed after output discard: %v", err)
		}
		if code := operation.Release(); code != "" {
			t.Fatalf("release = %q", code)
		}
	})
}

// TestPCV3MobileWriteNormalRoundTrip proves a volume created through the
// bridge write path decrypts byte-exact through the existing bridge read path,
// including the retained-output SAF FD transfer and the public comment.
// Protects on-disk compatibility of bridge-created volumes. Host-native
// success is not physical Android execution evidence.
func TestPCV3MobileWriteNormalRoundTrip(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		temp := t.TempDir()
		payload := []byte("bridge created this exact payload\x00\x01\x02")
		source := filepath.Join(temp, "plain.bin")
		if err := os.WriteFile(source, payload, 0o600); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(temp, "created.pcv")
		opened := pcv3MobileObserveDescriptors(t)

		password := []byte("correct horse battery staple")
		start := StartPCV3(
			pcv3WriteTestEnvelope(
				"write-normal", "password", "none", "standard", true,
				"bridge-created comment", source, target, nil,
			),
			password,
		)
		if start == nil || start.Code() != "" || start.Operation() == nil {
			t.Fatalf("write start = %#v", start)
		}
		if !allZero(password) {
			t.Fatal("caller password was not zeroed")
		}
		operation := start.Operation()
		t.Cleanup(func() { cleanupOperation(operation.ID()) })
		synctest.Wait()

		snapshot := operation.Snapshot()
		if snapshot.Outcome() != "success" || snapshot.Stage() != "none" ||
			snapshot.Code() != "PCV3_SUCCESS" || snapshot.Diagnostic() != "none" ||
			snapshot.CompletionClass() != "clean" || !snapshot.PublicationAttempted() ||
			snapshot.PublicationState() != "published-durable" ||
			snapshot.PublicationStage() != "none" ||
			snapshot.PublicationCode() != "PCV3_PUBLICATION_PUBLISHED_DURABLE" ||
			snapshot.WarningCount() != 0 || snapshot.ArchivePending() {
			t.Fatalf("creation snapshot = %s", pcv3MobileSnapshotText(snapshot))
		}
		output := operation.Output()
		if output == nil {
			t.Fatal("durable creation retained no output authority")
		}
		if code := operation.Release(); code != pcv3OperationReleaseDenied {
			t.Fatalf("release with live write output = %q", code)
		}

		originalCiphertext, err := os.ReadFile(target)
		if err != nil {
			t.Fatal(err)
		}
		// Unsupported transport must preserve the exact native output for retry.
		failed := output.SaveFD(-1)
		if failed == nil || failed.Code() != "save-failed" || failed.CleanupIncomplete() {
			t.Fatalf("failed transport = %#v", failed)
		}
		if operation.Output() == nil || operation.Release() != pcv3OperationReleaseDenied {
			t.Fatal("failed ciphertext save lost its retained authority")
		}
		// SAF transfer: the created volume moves to an Android-owned
		// descriptor, transferred as a duplicate like the SAF contract.
		savedName := filepath.Join(temp, "saved.pcv")
		saved, err := os.OpenFile(savedName, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = saved.Close() })
		savedFD := duplicateMobileTransferredFD(t, saved)
		savedResult := output.SaveFD(savedFD)
		if savedResult == nil || savedResult.Code() != "saved" || savedResult.CleanupIncomplete() {
			t.Fatalf("write output SaveFD = %#v", savedResult)
		}
		assertMobileTransferredFDClosed(t, savedFD)
		savedCiphertext, err := os.ReadFile(savedName)
		if err != nil || !bytes.Equal(savedCiphertext, originalCiphertext) {
			t.Fatalf("retry changed ciphertext: %v", err)
		}

		if savedResult == nil || savedResult.Code() != "saved" || savedResult.CleanupIncomplete() {
			t.Fatalf("write output SaveFD = %#v", savedResult)
		}
		if again := output.Discard(); again == nil || again.Code() != "expired" {
			t.Fatalf("reused write output = %#v; want one-shot expiration", again)
		}
		if _, err := os.Lstat(target); !os.IsNotExist(err) {
			t.Fatalf("saved created volume remained at staging target: %v", err)
		}
		if code := operation.Release(); code != "" {
			t.Fatalf("creation release = %q", code)
		}

		// The existing read path must decrypt the bridge-created volume
		// byte-exact, including its public comment.
		readTarget := filepath.Join(temp, "roundtrip.bin")
		readPassword := []byte("correct horse battery staple")
		read := StartPCV3(
			pcv3TestEnvelope("read-normal", "password", "none", savedName, readTarget, nil),
			readPassword,
		)
		if read == nil || read.Code() != "" || read.Operation() == nil {
			t.Fatalf("read start = %#v", read)
		}
		readOperation := read.Operation()
		t.Cleanup(func() { cleanupOperation(readOperation.ID()) })
		synctest.Wait()
		readSnapshot := readOperation.Snapshot()
		if readSnapshot.Outcome() != "success" || readSnapshot.CompletionClass() != "clean" {
			t.Fatalf("round-trip read snapshot = %s", pcv3MobileSnapshotText(readSnapshot))
		}
		if readSnapshot.AuthenticatedComment() != "bridge-created comment" {
			t.Fatalf("round-trip comment = %q", readSnapshot.AuthenticatedComment())
		}
		plaintext, err := os.ReadFile(readTarget)
		if err != nil {
			t.Fatalf("read round-trip plaintext: %v", err)
		}
		if !bytes.Equal(plaintext, payload) {
			t.Fatalf("round-trip plaintext = %x; want %x", plaintext, payload)
		}
		readOutput := readOperation.Output()
		if readOutput == nil {
			t.Fatal("round-trip read retained no output authority")
		}
		if discarded := readOutput.Discard(); discarded == nil || discarded.Code() != "discarded" {
			t.Fatalf("round-trip read output discard = %#v", discarded)
		}
		if code := readOperation.Release(); code != "" {
			t.Fatalf("round-trip read release = %q", code)
		}
		pcv3MobileRequireDescriptorsClosed(t, *opened)
	})
}

// TestPCV3MobileWriteD1KeyfilesOnlyRoundTrip proves bridge D1 creation runs
// the fixed paranoid suite, accepts keyfile-only credentials, retains the exact
// ciphertext through a failed transfer and a successful retry, and decrypts byte-exact through the existing read-d1 path.
// Protects D1 creation parity and the keyfile-only D1 policy.
func TestPCV3MobileWriteD1KeyfilesOnlyRoundTrip(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const note = "private D1 bridge note"
		temp := t.TempDir()
		payload := []byte("d1 keyfile-only bridge payload")
		source := filepath.Join(temp, "plain.bin")
		if err := os.WriteFile(source, payload, 0o600); err != nil {
			t.Fatal(err)
		}
		keyA := writePCV3MobileFile(t, temp, "a.key", "alpha")
		keyB := writePCV3MobileFile(t, temp, "b.key", "bravo")
		target := filepath.Join(temp, "volume.bin")
		opened := pcv3MobileObserveDescriptors(t)

		start := StartPCV3(
			pcv3WriteTestEnvelope(
				"write-d1", "keyfiles", "ordered", "paranoid", false,
				note, source, target, []string{keyA, keyB},
			),
			[]byte{},
		)
		if start == nil || start.Code() != "" || start.Operation() == nil {
			t.Fatalf("d1 write start = %#v", start)
		}
		operation := start.Operation()
		t.Cleanup(func() { cleanupOperation(operation.ID()) })
		synctest.Wait()

		snapshot := operation.Snapshot()
		if snapshot.Outcome() != "success" || snapshot.Stage() != "none" ||
			snapshot.Code() != "PCV3_SUCCESS" || snapshot.Diagnostic() != "none" ||
			snapshot.CompletionClass() != "clean" || !snapshot.PublicationAttempted() ||
			snapshot.PublicationState() != "published-durable" ||
			snapshot.WarningCount() != 0 || snapshot.ArchivePending() {
			t.Fatalf("d1 creation snapshot = %s", pcv3MobileSnapshotText(snapshot))
		}
		target = requirePCV3CiphertextRetry(t, operation, target)
		if code := operation.Release(); code != "" {
			t.Fatalf("d1 creation release = %q", code)
		}

		readTarget := filepath.Join(temp, "roundtrip.bin")
		read := StartPCV3(
			pcv3TestEnvelope("read-d1", "keyfiles", "ordered", target, readTarget, []string{keyA, keyB}),
			[]byte{},
		)
		if read == nil || read.Code() != "" || read.Operation() == nil {
			t.Fatalf("d1 read start = %#v", read)
		}
		readOperation := read.Operation()
		t.Cleanup(func() { cleanupOperation(readOperation.ID()) })
		synctest.Wait()
		readSnapshot := readOperation.Snapshot()
		if readSnapshot.Outcome() != "success" || readSnapshot.CompletionClass() != "clean" {
			t.Fatalf("d1 round-trip read snapshot = %s", pcv3MobileSnapshotText(readSnapshot))
		}
		if readSnapshot.AuthenticatedComment() != note {
			t.Fatal("D1 bridge lost the encrypted comment during transfer or retry")
		}
		plaintext, err := os.ReadFile(readTarget)
		if err != nil {
			t.Fatalf("read d1 round-trip plaintext: %v", err)
		}
		if !bytes.Equal(plaintext, payload) {
			t.Fatalf("d1 round-trip plaintext = %x; want %x", plaintext, payload)
		}
		readOutput := readOperation.Output()
		if readOutput == nil {
			t.Fatal("d1 round-trip read retained no output authority")
		}
		if discarded := readOutput.Discard(); discarded == nil || discarded.Code() != "discarded" {
			t.Fatalf("d1 round-trip read output discard = %#v", discarded)
		}
		if code := readOperation.Release(); code != "" {
			t.Fatalf("d1 round-trip read release = %q", code)
		}
		pcv3MobileRequireDescriptorsClosed(t, *opened)
	})
}

func requirePCV3CiphertextRetry(t *testing.T, operation *PCV3Operation, target string) string {
	t.Helper()
	original, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	output := operation.Output()
	if output == nil {
		t.Fatal("created ciphertext has no retained output")
	}
	failed := output.SaveFD(-1)
	if failed.Code() != "save-failed" || failed.CleanupIncomplete() || operation.Output() == nil {
		t.Fatalf("failed save lost ciphertext capability: %v", failed)
	}
	savedName := target + ".saved"
	saved, err := os.Create(savedName)
	if err != nil {
		t.Fatal(err)
	}
	defer saved.Close()
	fd := duplicateMobileTransferredFD(t, saved)
	result := output.SaveFD(fd)
	assertMobileTransferredFDClosed(t, fd)
	if result.Code() != "saved" || result.CleanupIncomplete() {
		t.Fatalf("retry = %v", result)
	}
	copied, err := os.ReadFile(savedName)
	if err != nil || !bytes.Equal(copied, original) {
		t.Fatalf("ciphertext changed: %v", err)
	}
	if output.Discard().Code() != "expired" || operation.Output() != nil {
		t.Fatal("consumed output reused")
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatalf("internal output retained: %v", err)
	}
	return savedName
}

// Exercises real bridge archive creation, ciphertext retry, and shared archive
// extraction. The independent file bytes catch encrypting the encrypted ZIP
// staging bytes instead of its decrypted logical reader.
func TestPCV3MobileFolderWriteRetainsArchiveAndExtractsOriginalBytes(t *testing.T) {
	for _, selection := range []mobileFolderCase{
		{name: "files and empty leaf", files: true},
		{name: "only empty leaf"},
		{name: "empty root", emptyRoot: true},
		{name: "release staged copies", files: true, staged: true},
		{name: "cleanup refused", files: true, staged: true, refuseCleanup: true},
	} {
		t.Run(selection.name, func(t *testing.T) { testMobileFolderRoundTrip(t, selection) })
	}
}

type mobileFolderCase struct {
	name                                    string
	files, emptyRoot, staged, refuseCleanup bool
}

func TestApprovedProviderSubsetKeepsCiphertextSaveAndRetry(t *testing.T) {
	for _, mode := range []string{"write-normal", "write-d1"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				dir := t.TempDir()
				file := writePCV3MobileFile(t, dir, "accepted", "abc")
				target := filepath.Join(dir, "created.pcv")
				selection := BeginPCV3Selection(12, 2, false)
				defer selection.Close()
				if !selection.Skip(12, 1) || !selection.Record(12, 2, 0, file, "accepted", false, false, -1, false, 0) ||
					!selection.Approve(12, true) || !selection.Write(12, 2, []byte("abc")) ||
					!finishProviderSelectionFixture(t, selection, 12, 2, 3, file) || !selection.Seal(12) {
					t.Fatal("approved subset refused")
				}
				var wire map[string]any
				if err := json.Unmarshal([]byte(pcv3WriteTestEnvelope(mode, "password", "none", "standard", false, "", file, target, nil)), &wire); err != nil {
					t.Fatal(err)
				}
				wire["inputFiles"], wire["onlyFiles"], wire["onlyFolders"], wire["compress"] = []string{file}, []string{file}, []string{}, false
				encoded, err := json.Marshal(wire)
				if err != nil {
					t.Fatal(err)
				}
				released := 0
				start := StartPCV3WithSelection(string(encoded), []byte("public fixture"), testStagedCopies(func() bool {
					released++
					return os.Remove(file) == nil
				}), selection, 12)
				op := start.Operation()
				if op == nil {
					t.Fatalf("refused approved subset: %s", start.Code())
				}
				defer cleanupOperation(op.ID())
				synctest.Wait()
				snap := op.Snapshot()
				if released != 1 || snap.CompletionClass() != "warning" || snap.WarningCount() != 1 || snap.WarningAt(0) != "archive-subset" {
					t.Fatalf("release count %d, subset presentation %s", released, pcv3MobileSnapshotText(snap))
				}
				saved := requirePCV3CiphertextRetry(t, op, target)
				if op.Release() != "" {
					t.Fatal("cannot release saved output")
				}
				switch mode {
				case "write-normal":
					requireMobileManifestSAFExport(t, "read-normal", saved, dir, "")
					requireMobileManifestSAFExport(t, "read-normal", saved, t.TempDir(), "archive-readback-cancelled")
				case "write-d1":
					requireMobileManifestSAFExport(t, "read-d1", saved, dir, "archive-readback-mismatch")
				}
			})
		})
	}
}

// Exercise the real read worker, one-shot archive action and transferred
// provider descriptor for both supported manifest volume routes.
func requireMobileManifestSAFExport(t *testing.T, mode, source, dir, wantWarning string) {
	t.Helper()
	privateTarget := filepath.Join(dir, "unpublished.zip")
	read := StartPCV3(pcv3TestEnvelope(mode, "password", "none", source, privateTarget, nil), []byte("public fixture"))
	op := read.Operation()
	if op == nil {
		t.Fatalf("read refused: %q", read.Code())
	}
	defer cleanupOperation(op.ID())
	synctest.Wait()
	archive := op.Archive()
	if archive == nil || !op.Snapshot().ArchivePending() || op.Snapshot().ArchiveReadbackMatched() || op.Output() != nil {
		t.Fatalf("declared manifest exposed an ordinary output: %s", pcv3MobileSnapshotText(op.Snapshot()))
	}
	begin := archive.BeginSAF()
	session := begin.Session()
	if session == nil || session.EntryCount() != 1 || !session.RequiresReadback() {
		t.Fatalf("archive preparation: kind %q, code %q", begin.Kind(), begin.Code())
	}
	defer session.Abort()
	entry := session.Entry(0)
	if entry == nil || entry.Name() != "accepted" || entry.IsDirectory() || entry.Size() != 3 {
		t.Fatalf("unexpected verified selection: %#v", entry)
	}
	if session.ConfirmCrashReceiptPersisted(begin.Snapshot().RestoredReceipt()).Kind() != "ready" ||
		session.Attempt(0).Kind() != "attempted" {
		t.Fatal("provider authority unavailable after receipt persistence")
	}
	provider, err := os.Create(filepath.Join(dir, "restored"))
	if err != nil {
		t.Fatal(err)
	}
	defer provider.Close()
	if step := session.WriteFD(0, duplicateMobileTransferredFD(t, provider)); step.Kind() != "ready" {
		t.Fatalf("provider write: %q", step.Kind())
	}
	if got, err := os.ReadFile(provider.Name()); err != nil || string(got) != "abc" {
		t.Fatalf("provider received %q before readback, want the archived bytes: %v", got, err)
	}
	if err := provider.Close(); err != nil {
		t.Fatal(err)
	}
	if !session.CheckDestination(0, -1, "write-closed") || !session.CheckDestination(-1, -1, "writes-closed") {
		t.Fatal("host write closure was refused")
	}
	want := "abc"
	if wantWarning == "archive-readback-mismatch" {
		want = "xyz"
		if err := os.WriteFile(provider.Name(), []byte(want), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var terminal *PCV3Snapshot
	if wantWarning == "archive-readback-cancelled" {
		session.Cancel()
		terminal = session.Abort()
	} else {
		reopened, err := os.Open(provider.Name())
		if err != nil {
			t.Fatal(err)
		}
		defer reopened.Close()
		if !session.CheckDestination(0, duplicateMobileTransferredFD(t, reopened), "read") {
			t.Fatal("destination check was refused")
		}
		terminal = session.Finish()
	}
	warnings := make([]string, 0, terminal.WarningCount())
	for i := range terminal.WarningCount() {
		warnings = append(warnings, terminal.WarningAt(i))
	}
	if terminal.ArchiveReadbackMatched() != (wantWarning == "") {
		t.Fatalf("destination match must require completed readback, warning %q", wantWarning)
	}
	if wantWarning == "archive-readback-mismatch" {
		// V1 retains the warning, but not its subtype. Android must treat this
		// restored warning as a possible mismatch, never a successful check.
		restored := RestorePCV3Receipt(terminal.RestoredReceipt()).Snapshot()
		if restored == nil || restored.ArchiveReadbackMatched() ||
			restored.WarningAt(restored.WarningCount()-1) != "archive-readback" {
			t.Fatal("restoring a mismatch lost the readback warning or claimed a match")
		}
	}
	if terminal.CompletionClass() != "durability-uncertain" || !slices.Contains(warnings, "archive-subset") ||
		slices.Contains(warnings, "archive-readback-cancelled") != (wantWarning == "archive-readback-cancelled") ||
		slices.Contains(warnings, "archive-readback-mismatch") != (wantWarning == "archive-readback-mismatch") ||
		slices.Contains(warnings, "archive-readback") {
		t.Fatalf("export lost publication or approved subset evidence: %s", pcv3MobileSnapshotText(terminal))
	}
	got, err := os.ReadFile(provider.Name())
	if err != nil || string(got) != want {
		t.Fatalf("restored bytes differ: %q, %v", got, err)
	}
	if _, err := os.Stat(privateTarget); !os.IsNotExist(err) {
		t.Fatalf("private archive was published: %v", err)
	}
	if _, err := os.Stat(source); err != nil {
		t.Fatalf("original ciphertext lost: %v", err)
	}
}

func testMobileFolderRoundTrip(t *testing.T, selection mobileFolderCase) {
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()
		tree := filepath.Join(dir, "tree")
		empty := tree
		if !selection.emptyRoot {
			empty = filepath.Join(tree, "nested", "empty")
		}
		if err := os.MkdirAll(empty, 0o700); err != nil {
			t.Fatal(err)
		}
		var inputs []string
		var files []struct{ name, body string }
		if selection.files {
			files = []struct{ name, body string }{{"a..txt", "first original plaintext"}, {"a.txt", "second original plaintext"}}
			for _, file := range files {
				inputs = append(inputs, writePCV3MobileFile(t, tree, file.name, file.body))
			}
		}
		inputs = append(inputs, empty)
		target := filepath.Join(dir, "created.pcv")
		var wire map[string]any
		if err := json.Unmarshal([]byte(pcv3WriteTestEnvelope("write-normal", "password", "none", "standard", false, "", inputs[0], target, nil)), &wire); err != nil {
			t.Fatal(err)
		}
		wire["inputFiles"] = inputs
		wire["onlyFiles"] = []string{}
		wire["onlyFolders"] = []string{tree}
		wire["compress"] = true
		encoded, err := json.Marshal(wire)
		if err != nil {
			t.Fatal(err)
		}
		password := []byte("folder test password")
		var start *PCV3StartResult
		releases := 0
		if selection.staged {
			start = StartPCV3Staged(string(encoded), password, testStagedCopies(func() bool {
				releases++
				if _, err := os.Stat(target); !os.IsNotExist(err) {
					t.Errorf("output before retiring staging: %v", err)
				}
				return !selection.refuseCleanup && os.RemoveAll(tree) == nil
			}))
		} else {
			start = StartPCV3(string(encoded), password)
		}
		if start.Code() != "" || start.Operation() == nil {
			t.Fatalf("start=%v", start)
		}
		if !allZero(password) {
			t.Fatal("caller credential retained")
		}
		operation := start.Operation()
		defer cleanupOperation(operation.ID())
		synctest.Wait()
		if selection.refuseCleanup {
			snapshot := operation.Snapshot()
			if releases != 1 || snapshot.PublicationAttempted() || operation.Output() != nil ||
				snapshot.Outcome() != "operation-failed" || snapshot.WarningCount() != 1 || snapshot.WarningAt(0) != "cleanup-incomplete" {
				t.Fatalf("cleanup refusal: releases=%d, %s", releases, pcv3MobileSnapshotText(snapshot))
			}
			if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 || entries[0].Name() != "tree" {
				t.Fatalf("refusal changed input or left partial output: %v, %v", entries, err)
			}
			return
		}
		if selection.staged {
			if _, err := os.Stat(tree); !os.IsNotExist(err) || releases != 1 {
				t.Fatalf("staging still present after %d releases: %v", releases, err)
			}
		}
		if snapshot := operation.Snapshot(); snapshot.CompletionClass() != "clean" {
			t.Fatalf("write=%s", pcv3MobileSnapshotText(snapshot))
		}
		saved := requirePCV3CiphertextRetry(t, operation, target)
		if operation.Release() != "" {
			t.Fatal("write release refused")
		}
		source, err := os.Open(saved)
		if err != nil {
			t.Fatal(err)
		}
		defer source.Close()
		result := pcv3operation.Run(context.Background(), &pcv3operation.Request{
			Mode: pcv3operation.ModeReadNormal, Source: source, Target: filepath.Join(dir, "decoded"),
			Factors: &pcv3operation.FactorRequest{Mode: pcv3operation.CredentialModePasswordOnly, KeyfileMode: pcv3operation.KeyfileModeNone, ExpectedPolicy: pcv3operation.FactorPolicyPasswordOnly, Password: []byte("folder test password")},
		})
		follow := result.ArchiveFollowUp()
		if follow == nil {
			t.Fatalf("archive not authenticated: %v", result)
		}
		defer follow.Close()
		destination := filepath.Join(dir, "extracted")
		if err := os.Mkdir(destination, 0o700); err != nil {
			t.Fatal(err)
		}
		root, err := os.OpenRoot(destination)
		if err != nil {
			t.Fatal(err)
		}
		defer root.Close()
		extracted := follow.Extract(context.Background(), root)
		if extracted.CompletionClass() != pcv3operation.CompletionClean {
			t.Fatalf("extract=%v", extracted)
		}
		relative, err := filepath.Rel(dir, empty)
		if err != nil {
			t.Fatal(err)
		}
		if entries, err := os.ReadDir(filepath.Join(destination, relative)); err != nil || len(entries) != 0 {
			t.Fatalf("restored empty directory: %v, %v", entries, err)
		}
		for _, file := range files {
			if !selection.staged {
				if original, err := os.ReadFile(filepath.Join(tree, file.name)); err != nil || string(original) != file.body {
					t.Fatalf("ordinary StartPCV3 must preserve the source: %v", err)
				}
			}
			got, err := os.ReadFile(filepath.Join(destination, "tree", file.name))
			if err != nil || string(got) != file.body {
				t.Fatalf("extracted %s differs: %v", file.name, err)
			}
		}
	})
}
