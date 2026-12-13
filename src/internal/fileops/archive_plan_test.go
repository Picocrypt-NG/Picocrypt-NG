package fileops

import (
	"Picocrypt-NG/internal/legacyprogress"
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/zeebo/blake3"
)

// A microsecond-resolution time survives the native Windows and BSD setters.
const archivePlatformFixtureNanos = 123456000

func selectedTree(t *testing.T, compressed bool) ArchiveSelection {
	t.Helper()
	parent := t.TempDir()
	root := filepath.Join(parent, "docs")
	empty := filepath.Join(root, "empty")
	if err := os.MkdirAll(empty, 0o700); err != nil {
		t.Fatal(err)
	}
	a := filepath.Join(root, "β.txt")
	zero := filepath.Join(parent, "zero")
	if err := os.WriteFile(a, []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(zero, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	stamp := time.Unix(981173107, archivePlatformFixtureNanos)
	for _, name := range []string{root, a, empty, zero} {
		if err := os.Chtimes(name, stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}
	selection := ArchiveSelection{ZipOptions: ZipOptions{RootDir: parent, Compress: compressed, Budget: NewZIPResourceBudget()}, Folders: []string{root}, Direct: []string{zero}}
	// Explicit entry first, intentionally different from archive order.
	for _, selected := range []string{zero, root} {
		err := WalkZIPInputCandidates(t.Context(), selected, selection.Budget, func(c ZIPInputCandidate, err error) error {
			if err != nil {
				return err
			}
			if c.Info.IsDir() && !c.IsEmptyDirectory() {
				return nil
			}
			identity, err := c.Capture(false)
			if err != nil {
				return err
			}
			selection.Files = append(selection.Files, c.Path)
			selection.InputIdentities = append(selection.InputIdentities, identity)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return selection
}

func TestArchivePlanExactLengthAndIndependentDigests(t *testing.T) {
	for _, codec := range []string{"store", "deflate"} {
		t.Run(codec, func(t *testing.T) {
			sel := selectedTree(t, codec == "deflate")
			if sel.Compress {
				sel.Evidence = &ArchiveEvidence{Subset: true}
			}
			plan, err := PlanArchive(t.Context(), sel)
			if err != nil {
				t.Fatal(err)
			}
			defer plan.Close()
			n, known, err := plan.ExactLength()
			if err != nil || known == sel.Compress {
				t.Fatal("length availability", err)
			}
			var b bytes.Buffer
			if err = plan.WriteToContext(t.Context(), &b); err != nil {
				t.Fatal(err)
			}
			if known && uint64(b.Len()) != n {
				t.Fatalf("logical length declared %d, wrote %d", n, b.Len())
			}
			valid := archiveVector(t, "platform-"+codec)
			// Descriptors and compressed bytes vary by writer. All fixed
			// metadata, the initial plan and the actual digests must match.
			if !bytes.Equal(b.Bytes()[:56], valid[:56]) || !bytes.Equal(b.Bytes()[b.Len()-309:b.Len()-56], valid[len(valid)-309:len(valid)-56]) {
				t.Fatal("independent selection vector differs")
			}
			if err = plan.WriteToContext(t.Context(), io.Discard); err == nil {
				t.Fatal("replayed a closed selection")
			}
			v, err := VerifyArchive(t.Context(), bytes.NewReader(b.Bytes()), int64(b.Len()), sel.Budget)
			if err != nil {
				t.Fatal(err)
			}
			if err = v.Close(); err != nil {
				t.Fatal(err)
			}
			if err = plan.Close(); err != nil || sel.Budget.CurrentBytes() != 0 {
				t.Fatal("plan reservation leaked", err)
			}
		})
	}
}

func TestArchivePlanReconcilesFolderLinksUnderTheDiscoveryPolicy(t *testing.T) {
	sel := selectedTree(t, false)
	root := sel.Folders[0]
	alias := filepath.Join(root, "alias")
	if err := os.Symlink("β.txt", alias); err != nil {
		t.Skipf("symlinks are unavailable: %v", err)
	}
	for name, target := range map[string]string{"directory-link": ".", "dangling-link": "missing"} {
		if err := os.Symlink(target, filepath.Join(root, name)); err != nil {
			t.Fatal(err)
		}
	}
	plan, err := PlanArchive(t.Context(), sel)
	if err != nil {
		t.Fatal("the unchanged eligible selection was refused", err)
	}
	if err := errors.Join(plan.WriteToContext(t.Context(), io.Discard), plan.Close()); err != nil {
		t.Fatal(err)
	}
	sel.FollowSymlinks = true
	if _, err := PlanArchive(t.Context(), sel); !errors.Is(err, ErrArchiveSelectionChanged) {
		t.Fatal("a new eligible link was silently ignored", err)
	}
	id, err := CaptureZIPInput(alias, true)
	if err != nil {
		t.Fatal(err)
	}
	sel.Files = append([]string{alias}, sel.Files...)
	sel.InputIdentities = append([]ZIPInputIdentity{id}, sel.InputIdentities...)
	plan, err = PlanArchive(t.Context(), sel)
	if err != nil {
		t.Fatal("an explicitly followed link was refused", err)
	}
	defer plan.Close()
	stamp := time.Unix(981173107, archivePlatformFixtureNanos)
	if e := plan.entries[0]; e.name != "docs" || !e.modified.Equal(stamp) {
		t.Fatal("visiting a followed link first erased the selected directory's timestamp", e.name, e.modified)
	}
}

func TestArchivePlanRejectsReplacedDirectFileAfterItsTransfer(t *testing.T) {
	dir := t.TempDir()
	first, second := filepath.Join(dir, "first"), filepath.Join(dir, "second")
	for _, name := range []string{first, second} {
		if err := os.WriteFile(name, []byte("fixture"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	files := []string{first, second}
	identities, err := CaptureZIPInputs(files, nil)
	if err != nil {
		t.Fatal(err)
	}
	changed := false
	sel := ArchiveSelection{Direct: files, ZipOptions: ZipOptions{
		Files: files, InputIdentities: identities, RootDir: dir, Budget: NewZIPResourceBudget(),
		Transfer: func(_ float32, step legacyprogress.Detail, _ legacyprogress.Status) {
			if changed || step.Current != 2 {
				return
			}
			if err := os.Rename(first, first+"-old"); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(first, []byte("fixture"), 0o600); err != nil {
				t.Fatal(err)
			}
			changed = true
		},
	}}
	plan, err := PlanArchive(t.Context(), sel)
	if err != nil {
		t.Fatal(err)
	}
	defer plan.Close()
	if err = plan.WriteToContext(t.Context(), io.Discard); !changed || !errors.Is(err, ErrArchiveSelectionChanged) {
		t.Fatal("replaced input was not caught after the transfer", err)
	}
}

func TestArchivePlanPreservesEarliestReportedTimeSeparatelyFromAbsence(t *testing.T) {
	sel := selectedTree(t, false)
	root := sel.Folders[0]
	earliest := time.Date(1, time.January, 1, 0, 0, 0, 0, time.UTC)
	sel.Evidence = &ArchiveEvidence{
		Files: map[string]ArchiveFingerprint{
			filepath.Join(root, "β.txt"): {Size: 3, Digest: blake3.Sum256([]byte("abc")), Modified: earliest, HasTime: true},
			sel.Direct[0]:                {Digest: blake3.Sum256(nil)},
		},
		Directories: map[string]time.Time{root: earliest},
	}
	plan, err := PlanArchive(t.Context(), sel)
	if err != nil {
		t.Fatal(err)
	}
	defer plan.Close()
	var body bytes.Buffer
	if err := plan.WriteToContext(t.Context(), &body); err != nil {
		t.Fatal(err)
	}
	archive, err := VerifyArchive(t.Context(), bytes.NewReader(body.Bytes()), int64(body.Len()), NewZIPResourceBudget())
	if err != nil {
		t.Fatal(err)
	}
	defer archive.Close()
	for i, wantName := range []string{"docs", "docs/empty", "docs/β.txt", "zero"} {
		wantTime := i == 0 || i == 2
		if got := archive.entries[i]; got.name != wantName || archive.StageMemberHasTime(i) != wantTime ||
			wantTime && !archive.StageMemberTime(i).Equal(earliest) {
			t.Fatalf("member %q: time present=%t, time=%v; want present=%t", got.name, got.hasTime, got.modified, wantTime)
		}
	}
}

func TestArchivePlanRejectsChangeBeforeClosing(t *testing.T) {
	for _, change := range []string{"grow", "shrink", "missing", "new child", "empty changed", "mtime", "staged digest", "staged length", "staged omission", "staged timestamp", "unchanged evidence", "error at last byte"} {
		t.Run(change, func(t *testing.T) {
			sel := selectedTree(t, false)
			path := filepath.Join(sel.Folders[0], "β.txt")
			switch change {
			case "staged digest", "staged length", "staged omission", "staged timestamp", "unchanged evidence":
				member := ArchiveFingerprint{Size: 3, Digest: blake3.Sum256([]byte("abc")), Modified: time.Unix(0, 0).UTC()}
				sel.Evidence = &ArchiveEvidence{Files: map[string]ArchiveFingerprint{path: member, sel.Direct[0]: {Digest: blake3.Sum256(nil)}}}
				switch change {
				case "staged digest":
					member.Digest[0] ^= 1
				case "staged length":
					member.Size--
				case "staged timestamp":
					member.Modified = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
				}
				sel.Evidence.Files[path] = member
				if change == "staged omission" {
					delete(sel.Evidence.Files, path)
				}
			}
			plan, err := PlanArchive(t.Context(), sel)
			if change == "staged timestamp" && !errors.Is(err, ErrInvalidArchiveManifest) {
				t.Fatal("planning did not reject a timestamp outside the registry range", err)
			}
			if err == nil {
				defer plan.Close()
				dst := io.Discard
				switch change {
				case "grow":
					err = os.WriteFile(path, []byte("abcd"), 0o600)
				case "shrink":
					err = os.WriteFile(path, []byte("ab"), 0o600)
				case "missing":
					err = os.Remove(path)
				case "new child":
					err = os.WriteFile(filepath.Join(sel.Folders[0], "late"), nil, 0o600)
				case "empty changed":
					err = os.WriteFile(filepath.Join(sel.Folders[0], "empty", "late"), nil, 0o600)
				case "mtime":
					err = os.Chtimes(path, time.Now(), time.Now())
				case "error at last byte":
					n, ok, e := plan.ExactLength()
					if e != nil || !ok {
						t.Fatal(e)
					}
					dst = &shortArchiveSink{left: n - 1}
				}
				if err != nil {
					t.Fatal(err)
				}
				err = plan.WriteToContext(t.Context(), dst)
				if e := plan.Close(); e != nil {
					t.Fatal(e)
				}
			}
			if change == "unchanged evidence" {
				if err != nil {
					t.Fatal("valid evidence was rejected", err)
				}
			} else if err == nil {
				t.Fatal("sealed incomplete output")
			}
			if change == "error at last byte" && !errors.Is(err, io.ErrClosedPipe) {
				t.Fatal(err)
			}
			if sel.Budget.CurrentBytes() != 0 {
				t.Fatal("reservation leaked")
			}
		})
	}
}

type shortArchiveSink struct{ left uint64 }

func (s *shortArchiveSink) Write(b []byte) (int, error) {
	if s.left < uint64(len(b)) {
		return int(s.left), io.ErrClosedPipe
	}
	s.left -= uint64(len(b))
	return len(b), nil
}

func TestArchivePlanEmptyRootAndCancellation(t *testing.T) {
	sel := selectedTree(t, false)
	sel.Folders = []string{filepath.Join(sel.Folders[0], "empty")}
	sel.RootDir = filepath.Dir(sel.Folders[0])
	sel.Direct = nil
	sel.Files = sel.Files[1:2]
	sel.InputIdentities = sel.InputIdentities[1:2]
	for _, cancelled := range []bool{false, true} {
		plan, err := PlanArchive(t.Context(), sel)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		if cancelled {
			cancel()
		}
		var b bytes.Buffer
		err = plan.WriteToContext(ctx, &b)
		cancel()
		if e := plan.Close(); e != nil {
			t.Fatal(e)
		}
		if cancelled {
			if !errors.Is(err, context.Canceled) || b.Len() != 0 {
				t.Fatal("cancelled plan started", err)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		v, err := VerifyArchive(t.Context(), bytes.NewReader(b.Bytes()), int64(b.Len()), sel.Budget)
		if err != nil {
			t.Fatal(err)
		}
		z, err := zip.NewReader(bytes.NewReader(b.Bytes()[56:]), v.zipSize)
		if err != nil || len(z.File) != 1 || z.File[0].Name != "empty/" || v.Summary().EmptyDirectories != 1 {
			t.Fatal("empty folder lost", err)
		}
		if err = v.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
