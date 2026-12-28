package ui

import (
	"Picocrypt-NG/internal/app"
	"Picocrypt-NG/internal/fileops"
	"Picocrypt-NG/internal/pcv3operation"
	"Picocrypt-NG/internal/volume"
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/test"
)

func TestZipAndEncryptDroppedSelectionRoundTrip(t *testing.T) {
	for _, deniable := range []bool{false, true} {
		name := "Normal"
		if deniable {
			name = "D1"
		}
		t.Run(name, func(t *testing.T) { testZipAndEncryptDroppedSelectionRoundTrip(t, deniable) })
	}
}

func testZipAndEncryptDroppedSelectionRoundTrip(t *testing.T, deniable bool) {
	const privateNote = "D1 archive note available only after verification"
	fyneApp := newTestFyneApp(t)
	a := createUIReadyDropTestApp(t, fyneApp)
	dir := t.TempDir()
	folder := filepath.Join(dir, "folder")
	const emptyLeaf = "folder/empty/nested"
	if err := os.MkdirAll(filepath.Join(dir, filepath.FromSlash(emptyLeaf)), 0o700); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"top.txt": "top-level content", "folder/inner.txt": "nested content"}
	var wantUnpackedBytes int64
	for name, content := range want {
		wantUnpackedBytes += int64(len(content))
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	keyDir := t.TempDir()
	keyPaths := []string{filepath.Join(keyDir, "second.factor"), filepath.Join(keyDir, "first.factor")}
	for index, keyPath := range keyPaths {
		if err := os.WriteFile(keyPath, []byte{byte(index), 0x37, 0xc4, 0x82}, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	fyne.DoAndWait(func() { a.onDrop([]string{filepath.Join(dir, "top.txt"), folder}) })
	waitForDropProcessing(t, a)
	var input operationInput
	var captureErr error
	fyne.DoAndWait(func() {
		a.State.Password = "public ZIP regression password"
		a.State.CPassword = a.State.Password
		a.State.Keyfiles = keyPaths
		a.State.Compress = true
		if deniable {
			if !a.advancedOpen {
				test.Tap(a.advancedToggleBtn)
			}
			test.Tap(a.deniabilityCheck)
			if a.commentsEntry.Disabled() {
				t.Fatal("D1 archive comment entry is disabled")
			}
			a.commentsEntry.SetText(privateNote)
		}
		a.State.Paranoid = deniable
		a.State.KeyfileOrdered = deniable
		input, captureErr = a.captureOperationInput(a.State.Snapshot())
	})
	if captureErr != nil {
		t.Fatal(captureErr)
	}
	result := a.runCapturedOperation(context.Background(), executeVolumeOperation, nil, input)
	requireNativePCV3Operation(t, result)

	ciphertext, err := os.ReadFile(input.outputFile)
	if err != nil {
		t.Fatal(err)
	}
	if deniable && bytes.Contains(ciphertext, []byte(privateNote)) {
		t.Fatal("D1 archive contains its plaintext comment")
	}
	for _, tc := range []struct {
		name      string
		autoUnzip bool
		sameLevel bool
	}{
		{name: "KeepZIP"},
		{name: "AutoUnzip", autoUnzip: true},
		{name: "AutoUnzipSameLevel", autoUnzip: true, sameLevel: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			outputParent := t.TempDir()
			readOutput := filepath.Join(outputParent, "decrypted.zip")
			const occupiedOutput = "existing destination must survive the refused operation"
			if !tc.autoUnzip {
				if err := os.WriteFile(readOutput, []byte(occupiedOutput), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			fyne.DoAndWait(func() { a.onDrop([]string{input.outputFile}) })
			waitForDropProcessing(t, a)
			fyne.DoAndWait(func() {
				if deniable {
					if !a.advancedOpen {
						test.Tap(a.advancedToggleBtn)
					}
					button := findPCV3Button(a.advancedContainer, tr("pcv3.format.d1_action", "Open as PCV3 D1"))
					if button == nil {
						t.Fatal("created D1 volume has no explicit open action")
					}
					test.Tap(button)
				}
				snap := a.State.UISnapshot()
				if deniable && (snap.Comments != "" || a.commentsEntry.Text != "") {
					t.Fatal("D1 showed a comment before authentication")
				}
				if snap.PCV3Route != app.PCV3RouteReady || snap.PCV3Action != app.PCV3ActionDecrypt || a.passwordEntry.Disabled() {
					t.Fatalf("created volume did not open ready for GUI decryption: %v/%v", snap.PCV3Route, snap.PCV3Action)
				}
				ticket, _, ready := a.State.PCV3ReadyOutputSelection()
				if !ready || !a.State.SetPCV3OutputForReady(ticket, readOutput) {
					t.Fatal("choose decrypted output")
				}
				a.passwordEntry.SetText("public ZIP regression password")
				test.Tap(a.keyfileEditBtn)
				a.onDrop(keyPaths)
				if a.keyfileOrderCheck.Checked != deniable {
					test.Tap(a.keyfileOrderCheck)
				}
				a.keyfileModal.Hide()
				a.State.ShowKeyfile = false
				if !a.advancedOpen {
					test.Tap(a.advancedToggleBtn)
				}
				if a.autoUnzipCheck == nil || a.autoUnzipCheck.Disabled() || a.sameLevelCheck == nil {
					t.Fatal("ordinary PCV3 decryption does not expose enabled archive options")
				}
				if a.autoUnzipCheck.Checked || a.sameLevelCheck.Checked || !a.sameLevelCheck.Disabled() {
					t.Fatal("opening an archive must default to keeping ZIP with Same level disabled")
				}
				if tc.autoUnzip {
					test.Tap(a.autoUnzipCheck)
					if a.sameLevelCheck.Disabled() {
						t.Fatal("Auto unzip did not enable Same level")
					}
					if tc.sameLevel {
						test.Tap(a.sameLevelCheck)
					}
					if a.verifyRestoredCheck == nil || a.verifyRestoredCheck.Disabled() {
						t.Fatal("verified readback unavailable on archive extraction")
					}
					test.Tap(a.verifyRestoredCheck)
				}
				if a.startButton.Disabled() {
					t.Fatal("GUI did not enable decryption after entering both factors")
				}
				if !tc.autoUnzip {
					test.Tap(a.startButton)
					if a.State.IsWorking() || a.State.UISnapshot().PCV3Route != app.PCV3RouteReady {
						t.Fatal("occupied destination started or consumed the operation")
					}
					if a.statusLabel.link.Text != tr("status.pcv3_output_exists", "PCV3 output already exists. Choose a different name.") ||
						!a.configurationForm.Visible() || !a.operationFooter.Visible() {
						t.Fatal("occupied destination did not leave a visible error and editable form")
					}
				}
			})
			if !tc.autoUnzip {
				if got, err := os.ReadFile(readOutput); err != nil || string(got) != occupiedOutput {
					t.Fatalf("refused operation changed the existing destination: %v", err)
				}
				// Retry the same destination after releasing the test-owned file.
				// A picker change would clear the stale status before this regression.
				if err := os.Remove(readOutput); err != nil {
					t.Fatal(err)
				}
			}
			fyne.DoAndWait(func() { test.Tap(a.startButton) })
			a.workers.wait()
			fyne.DoAndWait(func() {})
			read := a.pcv3Result
			requireNativePCV3Publication(t, read)
			if deniable && read.AuthenticatedComment() != privateNote {
				t.Fatal("verified D1 archive did not return its original comment")
			}
			fyne.DoAndWait(func() {
				if !a.pcv3Container.Visible() || a.configurationForm.Visible() || a.operationFooter.Visible() {
					t.Fatal("PCV3 result still shows inactive inputs or the stale preflight error footer")
				}
				if tc.autoUnzip {
					summary := a.pcv3ArchiveSummary
					// The registry includes every directory, not just empty leaves.
					if summary == nil || summary.Files != 2 || summary.Directories != 3 || summary.UnpackedBytes != wantUnpackedBytes {
						t.Errorf("real decryption did not review the authenticated archive's exact contents: %+v", summary)
					}
					if status := read.ArchiveSummary(); status.Readback != fileops.ReadbackMatch || status.EmptyDirectories != 1 || status.PublishedFiles != 2 {
						t.Fatal("restored verification evidence missing", status)
					}
				} else if a.pcv3ArchiveSummary != nil {
					t.Fatalf("keeping ZIP unexpectedly requested archive extraction review: %+v", a.pcv3ArchiveSummary)
				}
			})
			recovered := make(map[string]string, len(want))
			if !tc.autoUnzip {
				archive, err := zip.OpenReader(readOutput)
				if err != nil {
					t.Fatalf("open authenticated ZIP: %v", err)
				}
				defer archive.Close()
				if info, err := fs.Stat(archive, emptyLeaf); err != nil || !info.IsDir() {
					t.Fatalf("archived empty directory: %v, %v", info, err)
				}
				for _, entry := range archive.File {
					if entry.FileInfo().IsDir() {
						continue
					}
					reader, err := entry.Open()
					if err != nil {
						t.Fatal(err)
					}
					got, readErr := io.ReadAll(reader)
					closeErr := reader.Close()
					content, exists := want[entry.Name]
					_, duplicate := recovered[entry.Name]
					if readErr != nil || closeErr != nil || !exists || duplicate || string(got) != content {
						t.Fatalf("ZIP entry %q differs from the source or repeats", entry.Name)
					}
					recovered[entry.Name] = string(got)
				}
				entries, err := os.ReadDir(outputParent)
				if err != nil || len(entries) != 1 || entries[0].Name() != "decrypted.zip" {
					t.Fatalf("keep ZIP created extra plaintext or staging output: %v", err)
				}
			} else {
				extracted := outputParent
				if !tc.sameLevel {
					extracted = filepath.Join(outputParent, "decrypted")
					entries, err := os.ReadDir(outputParent)
					if err != nil || len(entries) != 1 || entries[0].Name() != "decrypted" || !entries[0].IsDir() {
						t.Fatalf("Auto unzip did not create only the requested extraction folder: %v", err)
					}
				}
				if _, err := os.Lstat(readOutput); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("automatic extraction left a published ZIP: %v", err)
				}
				if info, err := os.Lstat(filepath.Join(extracted, filepath.FromSlash(emptyLeaf))); err != nil || !info.IsDir() {
					t.Fatalf("restored empty directory: %v, %v", info, err)
				}
				if err := filepath.WalkDir(extracted, func(path string, entry fs.DirEntry, walkErr error) error {
					if walkErr != nil {
						return walkErr
					}
					if entry.IsDir() {
						return nil
					}
					if !entry.Type().IsRegular() {
						t.Fatalf("extraction created a non-regular file: %s", path)
					}
					name, err := filepath.Rel(extracted, path)
					if err != nil {
						return err
					}
					name = filepath.ToSlash(name)
					got, err := os.ReadFile(path)
					if err != nil {
						return err
					}
					content, exists := want[name]
					if !exists || string(got) != content {
						t.Fatalf("extracted entry %q differs from the source", name)
					}
					recovered[name] = string(got)
					return nil
				}); err != nil {
					t.Fatal(err)
				}
			}
			if len(recovered) != len(want) {
				t.Fatalf("recovered %d files; want %d", len(recovered), len(want))
			}
			for name, content := range want {
				got, err := os.ReadFile(filepath.Join(dir, name))
				if err != nil || string(got) != content || recovered[name] != content {
					t.Fatalf("original or recovered file %q changed", name)
				}
			}
			if got, err := os.ReadFile(input.outputFile); err != nil || !bytes.Equal(got, ciphertext) {
				t.Fatalf("archive operation changed or removed its ciphertext: %v", err)
			}
			if _, err := os.Stat(input.inputFile); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("proposed archive name must not become a plaintext temporary file: %v", err)
			}
			fyne.DoAndWait(func() {
				a.resetUI()
				snap := a.State.UISnapshot()
				if !a.configurationForm.Visible() || !a.operationFooter.Visible() || a.pcv3Result != nil || snap.PCV3Result.CompletionClass() != pcv3operation.CompletionUnknown {
					t.Fatal("reset did not restore the operation form and footer")
				}
				if !nativeUIDirectorySyncSupported(t, t.TempDir()) {
					// Reset releases the result; it must retain the process-lifetime
					// cleanup warning without retaining the old completion surface.
					wantText := nativePCV3CleanupDurabilityTitle + "\n" + nativePCV3CleanupDurabilityText
					if snap.PCV3CleanupIncomplete || !snap.PCV3CleanupDurabilityUncertain || !a.pcv3Container.Visible() || pcv3RenderedText(a.pcv3Container) != wantText {
						t.Fatal("reset lost the persistent native cleanup warning or retained the old result")
					}
				} else if snap.PCV3CleanupIncomplete || snap.PCV3CleanupDurabilityUncertain || a.pcv3Container.Visible() {
					t.Fatal("reset retained a warning after proven cleanup")
				}
			})
		})
	}
}

func TestArchiveDeletionOnlyConsumesDirectoriesRepresentedByTheSelection(t *testing.T) {
	requireNativePCV3DeletionSupport(t)
	for _, tc := range []struct {
		name                string
		addAfterScan        bool
		addAfterPublication bool
		emptyRoot           bool
	}{
		{name: "captured empty leaf"},
		{name: "additional empty directory after selection", addAfterScan: true},
		{name: "additional empty directory between publication and cleanup", addAfterPublication: true},
		{name: "empty selected root", emptyRoot: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := createUIReadyDropTestApp(t, newTestFyneApp(t))
			dir := t.TempDir()
			root := filepath.Join(dir, "notes")
			if err := os.Mkdir(root, 0o700); err != nil {
				t.Fatal(err)
			}
			if !tc.emptyRoot {
				if err := os.MkdirAll(filepath.Join(root, "encoded", "leaf"), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(root, "note.txt"), []byte("original"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			fyne.DoAndWait(func() { a.onDrop([]string{root}) })
			waitForDropProcessing(t, a)
			late := filepath.Join(root, "not-in-archive")
			if tc.addAfterScan {
				if err := os.Mkdir(late, 0); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.Chmod(late, 0o700) })
			}
			var in operationInput
			var captureErr error
			fyne.DoAndWait(func() {
				a.State.Password = "public archive fixture"
				a.State.CPassword = a.State.Password
				a.State.Delete = true
				in, captureErr = a.captureOperationInput(a.State.Snapshot())
			})
			if captureErr != nil {
				t.Fatal(captureErr)
			}
			execute := func(ctx context.Context, input operationInput, reporter volume.ProgressReporter) operationResult {
				result := executeVolumeOperation(ctx, input, reporter)
				if tc.addAfterPublication {
					if err := os.Mkdir(late, 0o700); err != nil {
						t.Fatal(err)
					}
				}
				return result
			}
			result := a.runCapturedOperation(t.Context(), execute, nil, in)
			if tc.addAfterScan {
				if result.err == nil || result.completed || result.pcv3.SourceDeletionAllowed() {
					t.Fatal("changed selection authorized removal")
				}
				if _, err := os.Lstat(in.outputFile); !os.IsNotExist(err) {
					t.Fatal("published incomplete selection")
				}
				for _, name := range []string{"encoded", "note.txt", "not-in-archive"} {
					if _, err := os.Lstat(filepath.Join(root, name)); err != nil {
						t.Fatal("deleted source after selection changed", err)
					}
				}
				return
			}
			requireNativePCV3Operation(t, result)
			if !result.pcv3.SourceDeletionAllowed() || result.deleteFailed != tc.addAfterPublication {
				t.Fatalf("durable publication deletion authority=%t cleanup warning=%t", result.pcv3.SourceDeletionAllowed(), result.deleteFailed)
			}
			if tc.addAfterPublication {
				info, err := os.Lstat(late)
				if err != nil || !info.IsDir() {
					t.Fatal("cleanup removed a directory missing from the archived selection")
				}
				for _, name := range []string{"encoded", "note.txt"} {
					if _, err := os.Lstat(filepath.Join(root, name)); !os.IsNotExist(err) {
						t.Fatalf("archived source %s not removed: %v", name, err)
					}
				}
			} else if _, err := os.Lstat(root); !os.IsNotExist(err) {
				t.Fatalf("failed to remove all archived sources: %v", err)
			}
		})
	}
}
