package ui

import (
	"Picocrypt-NG/internal/app"
	"os"
	"path/filepath"
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/test"
)

func TestReplacingSelectionRemasksBothPasswordFields(t *testing.T) {
	a := createUIReadyDropTestApp(t, newTestFyneApp(t))
	dir := t.TempDir()
	for _, name := range []string{"a.txt", "b.txt"} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
		fyne.DoAndWait(func() { a.onDrop([]string{path}) })
		waitForDropProcessing(t, a)
		fyne.DoAndWait(func() {
			if !a.passwordEntry.Password || !a.cPasswordEntry.Password || !a.State.IsPasswordHidden() ||
				a.showHideBtn.ToolTip() != passwordVisibilityLabel(app.PasswordModeHidden) {
				t.Errorf("%s: selection must begin with both empty fields masked", name)
			}
			test.Tap(a.showHideBtn)
			if a.passwordEntry.Password || a.cPasswordEntry.Password || a.State.IsPasswordHidden() {
				t.Errorf("%s: Show must unmask both fields on the first click", name)
			}
		})
	}
}

func TestCompressTogglePreservesSelectedOutputName(t *testing.T) {
	for _, tc := range []struct {
		name   string
		files  []string
		custom bool
	}{
		{"zip", []string{"photos.zip"}, false},
		{"multiple", []string{"a", "b"}, false},
		{"ordinary custom name", []string{"note.txt"}, true},
		{"custom ZIP name", []string{"photos.zip"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := createUIReadyDropTestApp(t, newTestFyneApp(t))
			dir := t.TempDir()
			var paths []string
			for _, name := range tc.files {
				path := filepath.Join(dir, name)
				if err := os.WriteFile(path, []byte("selection"), 0o600); err != nil {
					t.Fatal(err)
				}
				paths = append(paths, path)
			}
			fyne.DoAndWait(func() { a.onDrop(paths) })
			waitForDropProcessing(t, a)
			if tc.custom {
				fyne.DoAndWait(func() { test.Tap(a.changeBtn) })
				selectLegacyOutputDestination(t, a, "alternative")
			}
			fyne.DoAndWait(func() {
				before := a.State.OutputFile
				if tc.custom && filepath.Base(before) != "alternative"+filepath.Ext(paths[0])+".pcv" {
					t.Errorf("picker output %q", before)
				}
				if !a.advancedOpen {
					test.Tap(a.advancedToggleBtn)
				}
				test.Tap(a.compressCheck)
				if !a.State.Compress {
					t.Error("compress control did not turn on")
				}
				test.Tap(a.compressCheck)
				if a.State.Compress || a.State.OutputFile != before {
					t.Errorf("turning compression off changed output %q to %q", before, a.State.OutputFile)
				}
			})
		})
	}
}

func TestRecursiveStartIgnoresFormerArchiveTarget(t *testing.T) {
	a := createUIReadyDropTestApp(t, newTestFyneApp(t))
	dir := t.TempDir()
	folder := filepath.Join(dir, "notes")
	if err := os.Mkdir(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"a.txt", "b.txt"} {
		if err := os.WriteFile(filepath.Join(folder, name), []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	empty := filepath.Join(folder, "empty")
	if err := os.Mkdir(empty, 0o700); err != nil {
		t.Fatal(err)
	}
	previous := filepath.Join(dir, "backup.zip.pcv")
	if err := os.WriteFile(previous, []byte("previous"), 0o600); err != nil {
		t.Fatal(err)
	}
	fyne.DoAndWait(func() { a.onDrop([]string{folder}) })
	waitForDropProcessing(t, a)
	fyne.DoAndWait(func() { test.Tap(a.changeBtn) })
	selectLegacyOutputDestination(t, a, "backup")
	if a.State.UISnapshot().OutputFile != previous {
		t.Fatal("fixture did not select the occupied archive target")
	}
	fyne.DoAndWait(func() {
		if !a.advancedOpen {
			test.Tap(a.advancedToggleBtn)
		}
		test.Tap(a.recursivelyCheck)
		a.passwordEntry.SetText("public-test")
		a.cPasswordEntry.SetText("public-test")
		if !a.State.Recursively || a.startButton.Disabled() || a.State.UISnapshot().AllFileCount != 2 {
			t.Error("recursive operation not ready")
			return
		}
		test.Tap(a.startButton)
	})
	a.workers.wait()
	for _, name := range []string{"a.txt", "b.txt"} {
		if _, err := os.Stat(filepath.Join(folder, name+".pcv")); err != nil {
			t.Errorf("missing recursive output for %s: %v", name, err)
		}
	}
	if _, err := os.Lstat(empty + ".pcv"); !os.IsNotExist(err) {
		t.Fatalf("recursive mode treated an empty folder as a plaintext file: %v", err)
	}
	if data, err := os.ReadFile(previous); err != nil || string(data) != "previous" {
		t.Fatal("old archive target changed")
	}
}

func TestSplitReadinessMatchesActualEncryption(t *testing.T) {
	for _, tc := range []struct {
		name, size string
		disable    bool
	}{{"inactive stale size", "0", true}, {"active padded size", " 2 ", false}} {
		t.Run(tc.name, func(t *testing.T) {
			a := createUIReadyDropTestApp(t, newTestFyneApp(t))
			input := filepath.Join(t.TempDir(), "note.txt")
			if err := os.WriteFile(input, []byte("plain test input"), 0o600); err != nil {
				t.Fatal(err)
			}
			fyne.DoAndWait(func() { a.onDrop([]string{input}) })
			waitForDropProcessing(t, a)
			fyne.DoAndWait(func() {
				if !a.advancedOpen {
					test.Tap(a.advancedToggleBtn)
				}
				a.splitSizeEntry.SetText(tc.size)
				if tc.disable {
					test.Tap(a.splitCheck)
				}
				a.passwordEntry.SetText("public-test")
				a.cPasswordEntry.SetText("public-test")
				if a.State.Split == tc.disable || a.startButton.Disabled() {
					t.Error("unexpected split or readiness state")
					return
				}
				test.Tap(a.startButton)
			})
			a.workers.wait()
			out := input + ".pcv"
			if !tc.disable {
				out += ".0"
			}
			if _, err := os.Stat(out); err != nil {
				t.Fatalf("enabled Start did not produce expected output: %v", err)
			}
		})
	}
}

func TestEncryptedOutputNamePickedWhileCompressingIsReversible(t *testing.T) {
	a := createUIReadyDropTestApp(t, newTestFyneApp(t))
	dir := t.TempDir()
	input := filepath.Join(dir, "note.txt")
	if err := os.WriteFile(input, []byte("note"), 0o600); err != nil {
		t.Fatal(err)
	}
	fyne.DoAndWait(func() { a.onDrop([]string{input}) })
	waitForDropProcessing(t, a)
	fyne.DoAndWait(func() {
		if !a.advancedOpen {
			test.Tap(a.advancedToggleBtn)
		}
		test.Tap(a.compressCheck)
		test.Tap(a.changeBtn)
	})
	// The picker treats the last extension as replaceable. The preceding dotted
	// part is the user's chosen stem, even when it happens to end in ".txt".
	selectLegacyOutputDestination(t, a, "alternative.txt.backup")
	fyne.DoAndWait(func() {
		packed := filepath.Join(dir, "alternative.txt.zip.pcv")
		if a.State.OutputFile != packed {
			t.Errorf("compressed selection = %s", a.State.OutputFile)
		}
		test.Tap(a.compressCheck)
		if want := filepath.Join(dir, "alternative.txt.txt.pcv"); a.State.OutputFile != want {
			t.Errorf("plain-file selection = %s, want %s", a.State.OutputFile, want)
		}
		test.Tap(a.compressCheck)
		if a.State.OutputFile != packed {
			t.Errorf("re-enabled compression = %s, want %s", a.State.OutputFile, packed)
		}
	})
}
