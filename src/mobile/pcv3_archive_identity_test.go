package mobile

import (
	"Picocrypt-NG/internal/pcv3operation"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
)

func finishProviderSelectionFixture(t *testing.T, selection *PCV3Selection, revision, row, size int64, path string) bool {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if identity := stagedNodeIdentity(info); identity != "" {
		return selection.Finish(revision, row, size, identity)
	}
	// Non-Linux hosts exercise the same receipt checks with native Go identity.
	return selection.finish(revision, row, size, func(current os.FileInfo) bool { return os.SameFile(info, current) })
}

func TestMobileSingleProviderDisplayNameIsValidatedOnlyWhenArchived(t *testing.T) {
	for _, tc := range []struct {
		name               string
		compress, portable bool
	}{
		{name: "a:b.pcv"},
		{name: "a:b.pcv", compress: true},
		{},
		{compress: true},
		{name: "valid.pcv", compress: true, portable: true},
	} {
		path := writePCV3MobileFile(t, t.TempDir(), "input_file.pcv", "fixture")
		selection := BeginPCV3Selection(1, 1, true)
		defer selection.Close()
		if !selection.Record(1, 1, 0, path, tc.name, false, false, 7, false, 0) ||
			!selection.Approve(1, false) || !selection.Write(1, 1, []byte("fixture")) ||
			!finishProviderSelectionFixture(t, selection, 1, 1, 7, path) || !selection.Seal(1) {
			t.Fatal("display name refused before archive mode was selected")
		}
		if selection.CanCompress(1) != tc.portable || selection.CanCompress(2) {
			t.Fatalf("bad preflight for provider name %q", tc.name)
		}
		bound := selection.take(1)
		if bound == nil {
			t.Fatal("sealed single selection was lost")
		}
		matched := bound.matches(pcv3Envelope{source: path, create: true, compress: tc.compress})
		bound.close()
		if matched != (!tc.compress || tc.portable) {
			t.Fatalf("provider name %q accepted=%t with compression=%t", tc.name, matched, tc.compress)
		}
	}
}

func TestMobileDirectoryEntriesMustBeEmptyLeavesOfTheSelectedFolder(t *testing.T) {
	dir := t.TempDir()
	tree := filepath.Join(dir, "tree")
	other := filepath.Join(dir, "other")
	for _, path := range []string{tree, other} {
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	file := writePCV3MobileFile(t, tree, "unlisted", "untouched")
	target := filepath.Join(dir, "target.pcv")
	for _, tc := range []struct {
		name    string
		source  string
		folders []string
	}{
		{"unlisted children", tree, []string{tree}},
		{"outside root", other, []string{tree}},
		{"bare directory", other, []string{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var wire map[string]any
			if err := json.Unmarshal([]byte(pcv3WriteTestEnvelope("write-normal", "password", "none", "standard", false, "", tc.source, target, nil)), &wire); err != nil {
				t.Fatal(err)
			}
			wire["inputFiles"], wire["onlyFolders"], wire["onlyFiles"], wire["compress"] = []string{tc.source}, tc.folders, []string{}, false
			encoded, err := json.Marshal(wire)
			if err != nil {
				t.Fatal(err)
			}
			password := []byte("public fixture")
			start := StartPCV3(string(encoded), password)
			if start.Operation() != nil || start.Code() != pcv3BridgeInputUnavailable || !allZero(password) {
				t.Fatalf("unexpected directory accepted: %v", start)
			}
			if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("rejected selection created output: %v", err)
			}
			if raw, err := os.ReadFile(file); err != nil || string(raw) != "untouched" {
				t.Fatalf("unlisted source changed: %v", err)
			}
		})
	}
}

func TestProviderSelectionChecksNamesInTheirArchivePath(t *testing.T) {
	dir := t.TempDir()
	topLevel := BeginPCV3Selection(1, 2, false)
	defer topLevel.Close()
	if topLevel.Record(1, 1, 0, filepath.Join(dir, "a:b.txt"), "a:b.txt", false, false, 3, false, 0) {
		t.Fatal("accepted a drive-prefixed top-level archive name")
	}

	folder := BeginPCV3Selection(1, 2, false)
	defer folder.Close()
	root := filepath.Join(dir, "photos")
	if !folder.Record(1, 1, 0, root, "photos", true, false, -1, false, 0) {
		t.Fatal("refused the archive directory")
	}
	if !folder.Record(1, 2, 1, filepath.Join(root, "a:b.txt"), "a:b.txt", false, false, 3, false, 0) {
		t.Fatal("refused a nested name whose full ZIP path has no drive prefix")
	}
}

func TestProviderSelectionKeepsPresentYearOneTime(t *testing.T) {
	root := filepath.Join(t.TempDir(), "tree")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	known := writePCV3MobileFile(t, root, "known", "abc")
	absent := writePCV3MobileFile(t, root, "absent", "abc")
	selection := BeginPCV3Selection(1, 3, false)
	defer selection.Close()
	const earliestMillis = -62_135_596_800_000
	if !selection.Record(1, 1, 0, root, "tree", true, false, -1, true, earliestMillis) ||
		!selection.Record(1, 2, 1, known, "known", false, false, 3, true, earliestMillis) ||
		!selection.Record(1, 3, 1, absent, "absent", false, false, 3, false, 0) ||
		!selection.Approve(1, false) || !finishProviderSelectionFixture(t, selection, 1, 1, 0, root) {
		t.Fatal("provider selection rejected the lower timestamp bound")
	}
	for i, path := range []string{known, absent} {
		row := int64(i) + 2
		if !selection.Write(1, row, []byte("abc")) || !finishProviderSelectionFixture(t, selection, 1, row, 3, path) {
			t.Fatal("provider file did not settle")
		}
	}
	if !selection.Seal(1) {
		t.Fatal("selection could not be sealed")
	}
	transfer := selection.take(1)
	if transfer == nil {
		t.Fatal("sealed transfer is unavailable")
	}
	defer transfer.close()
	directoryTime, ok := transfer.evidence.Directories[root]
	file := transfer.evidence.Files[known]
	if !ok || directoryTime.UnixMilli() != earliestMillis || !file.HasTime ||
		file.Modified.UnixMilli() != earliestMillis || transfer.evidence.Files[absent].HasTime {
		t.Fatal("provider evidence conflated the earliest timestamp with no timestamp")
	}
}

// Keyfile opening happens after selection capture and before the asynchronous
// input preparation. This boundary mutation tests the actual mobile start and
// preparation paths without a timing race or a synthetic archive reader.
func TestPCV3MobileArchiveRejectsInputReplacementAfterStart(t *testing.T) {
	for _, kind := range []string{"symlink", "regular"} {
		t.Run(kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				dir := t.TempDir()
				first := writePCV3MobileFile(t, dir, "first", "stable first input")
				selected := writePCV3MobileFile(t, dir, "selected", "selected contents")
				foreign := writePCV3MobileFile(t, dir, "foreign", "unintended secret")
				keyfile := writePCV3MobileFile(t, dir, "keyfile", "public test keyfile")
				target := filepath.Join(dir, "out.pcv")
				oldOpen := openPCV3Existing
				openPCV3Existing = func(path string) (*os.File, error) {
					if path == keyfile {
						if err := os.Rename(selected, selected+".selected"); err != nil {
							return nil, err
						}
						var err error
						if kind == "symlink" {
							err = os.Symlink(foreign, selected)
						} else {
							err = os.WriteFile(selected, []byte("unintended secret"), 0o600)
						}
						if err != nil {
							return nil, err
						}
					}
					return oldOpen(path)
				}
				t.Cleanup(func() { openPCV3Existing = oldOpen })
				deriving := false
				oldWrite := runPCV3WriteWithOptions
				runPCV3WriteWithOptions = func(ctx context.Context, request *pcv3operation.WriteRequest, options pcv3operation.ExecutionOptions) *pcv3operation.Result {
					report := request.Reporter
					request.Reporter = func(status pcv3operation.Status) error {
						if status.Code() == pcv3operation.StatusDerivingKey {
							deriving = true
							return errors.New("test refuses KDF for replaced selection")
						}
						if report != nil {
							return report(status)
						}
						return nil
					}
					return oldWrite(ctx, request, options)
				}
				t.Cleanup(func() { runPCV3WriteWithOptions = oldWrite })
				wire := pcv3WriteTestEnvelope("write-normal", "password-and-keyfiles", "ordered", "standard", false, "", first, target, []string{keyfile})
				wire = strings.TrimSuffix(wire, "}") + fmt.Sprintf(`,"inputFiles":[%q,%q],"onlyFiles":[%q,%q],"onlyFolders":[],"compress":false}`, first, selected, first, selected)
				password := []byte("public-test-password")
				start := StartPCV3(wire, password)
				if start == nil || start.Code() != "" || start.Operation() == nil {
					t.Fatalf("valid collection start refused: %#v", start)
				}
				operation := start.Operation()
				t.Cleanup(func() { cleanupOperation(operation.ID()) })
				synctest.Wait()
				snapshot := operation.Snapshot()
				if deriving || snapshot.Outcome() != "operation-failed" || operation.Output() != nil {
					t.Fatalf("replaced input reached KDF/output: deriving=%v snapshot=%s", deriving, pcv3MobileSnapshotText(snapshot))
				}
				if !allZero(password) {
					t.Fatal("caller password retained after rejected preparation")
				}
				for path, want := range map[string]string{selected + ".selected": "selected contents", selected: "unintended secret", foreign: "unintended secret", first: "stable first input", keyfile: "public test keyfile"} {
					got, err := os.ReadFile(path)
					if err != nil || string(got) != want {
						t.Fatalf("protected input %s changed: %q, %v", path, got, err)
					}
				}
				entries, err := os.ReadDir(dir)
				if err != nil || len(entries) != 5 {
					t.Fatalf("failure left output/stage or removed source: %v, %v", entries, err)
				}
			})
		})
	}
}

type testStagedCopies func() bool

func (release testStagedCopies) ReleaseCopies() bool { return release() }

func TestCompactProviderEnvelopeStartsArchiveAboveLegacyPathLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const count = 4097
		const revision = 7
		dir := t.TempDir()
		s := BeginPCV3Selection(revision, count, false)
		if s == nil {
			t.Fatal("provider selection refused")
		}
		defer s.Close()
		paths := make([]string, count)
		for i := range paths {
			name := fmt.Sprintf("file-%05d", i)
			paths[i] = writePCV3MobileFile(t, dir, name, "")
			if !s.Record(revision, int64(i+1), 0, paths[i], name, false, false, 0, false, 0) {
				t.Fatalf("provider entry %d refused", i)
			}
		}
		if !s.Approve(revision, false) {
			t.Fatal("exact selection refused")
		}
		for i, path := range paths {
			if !finishProviderSelectionFixture(t, s, revision, int64(i+1), 0, path) {
				t.Fatalf("provider entry %d could not be sealed", i)
			}
		}
		if !s.Seal(revision) {
			t.Fatal("selection seal refused")
		}
		target := filepath.Join(dir, "archive.pcv")
		wire := strings.Replace(pcv3WriteTestEnvelope("write-normal", "password", "none", "standard", false, "", paths[0], target, nil), `"version":1`, `"version":2`, 1)
		wire = strings.TrimSuffix(wire, "}") + `,"compress":false}`
		if result := StartPCV3(wire, []byte("public fixture")); result.Operation() != nil || result.Code() != pcv3BridgeInputUnavailable {
			t.Fatal("compact request ran without provider ownership")
		}
		for _, bad := range []string{
			strings.Replace(wire, `"compress":false`, `"inputFiles":[]`, 1),
			strings.Replace(wire, `"compress":false`, `"compress":"false"`, 1),
			strings.TrimSuffix(wire, "}") + `,"onlyFiles":[]}`,
		} {
			if result := StartPCV3(bad, []byte("public fixture")); result.Operation() != nil || result.Code() != pcv3BridgeInvalidRequest {
				t.Fatal("invalid compact envelope crossed request validation")
			}
		}
		var released bool
		start := StartPCV3WithSelection(wire, []byte("public fixture"), testStagedCopies(func() bool {
			released = true
			return false // Stop after a complete archive plan and spool, before KDF.
		}), s, revision)
		op := start.Operation()
		if op == nil || start.Code() != "" {
			t.Fatalf("compact selection did not reach the worker: %q", start.Code())
		}
		defer cleanupOperation(op.ID())
		synctest.Wait()
		if !released || op.Snapshot().PublicationAttempted() {
			t.Fatal("selection did not reach the staged copy handoff, or published too early")
		}
		if replay := StartPCV3WithSelection(wire, []byte("public fixture"), nil, s, revision); replay.Operation() != nil || replay.Code() != pcv3BridgeInputUnavailable {
			t.Fatal("consumed selection admitted a duplicate compact request")
		}
	})
}

func TestProviderSelectionRefusesUnconfirmedOrUnfinishedRows(t *testing.T) {
	file := writePCV3MobileFile(t, t.TempDir(), "accepted", "abc")
	for _, tc := range []string{"stale consent", "no consent", "missing row", "missing bytes", "wrong row", "late write", "duplicate", "oversize", "different path", "bad parent", "duplicate path", "all omitted"} {
		t.Run(tc, func(t *testing.T) {
			s := BeginPCV3Selection(7, 2, false)
			defer s.Close()
			if tc == "all omitted" {
				if !s.Skip(7, 1) || !s.Skip(7, 2) {
					t.Fatal("could not register both omissions")
				}
				if s.Approve(7, true) {
					t.Fatal("all omitted selection accepted")
				}
				return
			}
			if tc == "different path" || tc == "bad parent" {
				name := "accepted"
				var parent int64
				if tc == "bad parent" {
					parent = 1
				} else {
					name = "different"
				}
				if s.Record(7, 1, parent, file, name, false, false, 3, false, 0) {
					t.Fatal("unapproved source binding")
				}
				return
			}
			if !s.Record(7, 1, 0, file, "accepted", false, false, 3, false, 0) {
				t.Fatal("could not record input")
			}
			if tc == "duplicate path" {
				if s.Record(7, 2, 0, file, "accepted", false, false, 3, false, 0) {
					t.Fatal("duplicate path accepted")
				}
				return
			}
			if tc != "missing row" && !s.Skip(7, 2) {
				t.Fatal("could not register omission")
			}
			rev := int64(7)
			if tc == "stale consent" {
				rev++
			}
			ok := s.Approve(rev, tc != "no consent")
			switch tc {
			case "stale consent", "no consent", "missing row":
				if ok || tc == "missing row" && s.Skip(7, 2) || s.Approve(7, true) {
					t.Fatal("missing or stale approval was reusable")
				}
				return
			}
			if !ok {
				t.Fatal("confirmed selection refused")
			}
			switch tc {
			case "wrong row":
				ok = s.Write(7, 2, []byte("abc"))
			case "oversize":
				ok = s.Write(7, 1, make([]byte, 65537))
			case "missing bytes":
				ok = finishProviderSelectionFixture(t, s, 7, 1, 3, file)
			default:
				if !s.Write(7, 1, []byte("abc")) || !finishProviderSelectionFixture(t, s, 7, 1, 3, file) {
					t.Fatal("first transfer failed")
				}
				if tc == "duplicate" {
					ok = finishProviderSelectionFixture(t, s, 7, 1, 3, file)
				} else {
					ok = s.Write(7, 1, []byte("a"))
				}
			}
			if ok {
				t.Fatal("invalid transfer accepted")
			}
			switch tc {
			case "wrong row", "oversize":
				if s.Write(7, 1, []byte("abc")) {
					t.Fatal("rejected write left a usable receipt")
				}
			case "missing bytes":
				// Finish has already closed the fingerprint writer. An
				// unsuccessful retry would not prove it closed the receipt.
				if s.slot.data != nil {
					t.Fatal("failed finish retained the receipt")
				}
			}
			if s.Seal(7) {
				t.Fatal("failed transfer could be sealed")
			}
		})
	}
}

func TestProviderSelectionRejectsSubstitutedBytesBeforeAcknowledgement(t *testing.T) {
	for _, mode := range []string{"write-normal", "write-d1"} {
		for _, mutation := range []string{"in place", "replacement", "stale revision", "different selection", "unsealed", "missing owner", "confirmed"} {
			t.Run(mode+"/"+mutation, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					dir := t.TempDir()
					root := filepath.Join(dir, "tree")
					if err := os.Mkdir(root, 0o700); err != nil {
						t.Fatal(err)
					}
					a := writePCV3MobileFile(t, root, "one", "abc")
					b := writePCV3MobileFile(t, root, "two", "abc")
					info, err := os.Stat(a)
					if err != nil {
						t.Fatal(err)
					}
					s := BeginPCV3Selection(7, 3, false)
					defer s.Close()
					if !s.Record(7, 1, 0, root, "tree", true, false, -1, true, 0) ||
						!s.Record(7, 2, 1, a, "one", false, false, -1, true, -1) ||
						!s.Record(7, 3, 1, b, "two", false, false, 3, false, 0) ||
						!s.Approve(7, false) || !finishProviderSelectionFixture(t, s, 7, 1, 0, root) {
						t.Fatal("tree submission refused")
					}
					for i, path := range []string{a, b} {
						row := int64(i) + 2
						borrowed := []byte("abc")
						if !s.Write(7, row, borrowed) || !allZero(borrowed) || !finishProviderSelectionFixture(t, s, 7, row, 3, path) {
							t.Fatal("provider stream not consumed")
						}
					}
					if mutation != "unsealed" && !s.Seal(7) {
						t.Fatal("could not seal exact transfer")
					}
					target := filepath.Join(dir, "out.pcv")
					rev := int64(7)
					paths := []string{b, a}
					switch mutation {
					case "in place", "replacement":
						if mutation == "replacement" {
							if err = os.Rename(a, a+".old"); err != nil {
								t.Fatal(err)
							}
						}
						body := "xyz"
						if mutation == "replacement" {
							body = "abc"
						}
						if err = os.WriteFile(a, []byte(body), 0o600); err != nil {
							t.Fatal(err)
						}
						if err = os.Chtimes(a, info.ModTime(), info.ModTime()); err != nil {
							t.Fatal(err)
						}
					case "stale revision":
						rev++
					case "different selection":
						paths = []string{b, b}
					case "missing owner":
						s = nil
					}
					wire := pcv3WriteTestEnvelope(mode, "password", "none", "standard", false, "", paths[0], target, nil)
					wire = strings.TrimSuffix(wire, "}") + fmt.Sprintf(`,"inputFiles":[%q,%q],"onlyFiles":[],"onlyFolders":[%q],"compress":false}`, paths[0], paths[1], root)
					password := []byte("public fixture")
					releases := 0
					coreWrites := 0
					run := runPCV3WriteWithOptions
					runPCV3WriteWithOptions = func(context.Context, *pcv3operation.WriteRequest, pcv3operation.ExecutionOptions) *pcv3operation.Result {
						coreWrites++
						return nil
					}
					t.Cleanup(func() { runPCV3WriteWithOptions = run })
					start := StartPCV3WithSelection(wire, password, testStagedCopies(func() bool {
						releases++
						if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
							t.Error("early publication")
						}
						return false // keep both fixtures, never enter the KDF
					}), s, rev)
					if !allZero(password) {
						t.Fatal("caller credential retained")
					}
					op := start.Operation()
					if mutation == "in place" || mutation == "confirmed" {
						if op == nil || start.Code() != "" {
							t.Fatalf("unexpected start refusal %q", start.Code())
						}
						defer cleanupOperation(op.ID())
						synctest.Wait()
						snap := op.Snapshot()
						if snap.Outcome() != "operation-failed" || snap.PublicationAttempted() || op.Output() != nil {
							t.Fatal("refusal reached publication")
						}
						if coreWrites != 0 || snap.Stage() != "input-io" {
							t.Fatalf("input refusal reached core or reported the wrong stage: calls=%d stage=%q", coreWrites, snap.Stage())
						}
						if mutation == "confirmed" && (snap.WarningCount() != 1 || snap.WarningAt(0) != "cleanup-incomplete") {
							t.Fatalf("refused staged-copy cleanup lost its warning: %s", pcv3MobileSnapshotText(snap))
						}
					} else if op != nil || start.Code() != pcv3BridgeInputUnavailable {
						if op != nil {
							defer cleanupOperation(op.ID())
							synctest.Wait()
						}
						t.Fatalf("invalid input did not refuse synchronously: %q, operation=%t", start.Code(), op != nil)
					}
					if mutation == "unsealed" && s.Seal(7) {
						t.Fatal("refused start left a sealable receipt")
					}
					if releases != 0 && mutation != "confirmed" || mutation == "confirmed" && releases != 1 {
						t.Fatalf("release count %d", releases)
					}
					if _, err := os.Stat(target); !os.IsNotExist(err) {
						t.Fatal("unauthorized output")
					}
					if start := StartPCV3WithSelection(wire, []byte("public fixture"), nil, s, 7); start.Operation() != nil || start.Code() == "" {
						t.Fatal("selection reused")
					}
					if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
						t.Fatal("residual output or missing tree")
					}
				})
			})
		}
	}
}
