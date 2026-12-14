package mobile

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"testing/synctest"
)

// The Android multi-picker can return a single raw input. Its local basename
// must only meet the ZIP path policy if the subsequent write requests an archive.
func TestPCV3MobileMultiPickerSingleFileKeepsRawInputAvailable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires an Android-style filesystem accepting a colon in the basename")
	}
	for _, tc := range []struct {
		name     string
		compress bool
	}{
		{name: "compressed request refused before transfer", compress: true},
		{name: "raw creation"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				dir := t.TempDir()
				const name, contents = "a:b.txt", "abc"
				path := writePCV3MobileFile(t, dir, name, contents)
				selection := BeginPCV3Selection(1, 1, false)
				defer selection.Close()
				if !selection.Record(1, 1, 0, path, name, false, false, 3, false, 0) ||
					!selection.Approve(1, false) || !selection.Write(1, 1, []byte(contents)) ||
					!finishProviderSelectionFixture(t, selection, 1, 1, 3, path) || !selection.Seal(1) {
					t.Fatal("the raw selection was refused before choosing an operation")
				}
				if selection.CanCompress(1) {
					t.Fatal("preflight permitted a nonportable archive path")
				}
				target := filepath.Join(t.TempDir(), "volume.pcv")
				var wire map[string]any
				if err := json.Unmarshal([]byte(pcv3WriteTestEnvelope("write-normal", "password", "none", "standard", false, "", path, target, nil)), &wire); err != nil {
					t.Fatal(err)
				}
				wire["inputFiles"], wire["onlyFiles"], wire["onlyFolders"], wire["compress"] = []string{path}, []string{path}, []string{}, tc.compress
				encoded, err := json.Marshal(wire)
				if err != nil {
					t.Fatal(err)
				}
				password := []byte("public fixture")
				start := StartPCV3WithSelection(string(encoded), password, nil, selection, 1)
				if !allZero(password) {
					t.Fatal("start retained the transferred password")
				}
				if tc.compress {
					if start.Operation() != nil || start.Code() != pcv3BridgeInputUnavailable {
						t.Fatalf("archive request crossed the preflight boundary: %q", start.Code())
					}
					if _, err := os.Lstat(target); !os.IsNotExist(err) {
						t.Fatalf("refused archive created output: %v", err)
					}
					return
				}
				op := start.Operation()
				if op == nil {
					t.Fatalf("raw request refused: %q", start.Code())
				}
				defer cleanupOperation(op.ID())
				synctest.Wait()
				if snap := op.Snapshot(); snap.CompletionClass() != "clean" || op.Output() == nil {
					t.Fatalf("raw creation failed: %s", pcv3MobileSnapshotText(snap))
				}
			})
		})
	}
}
