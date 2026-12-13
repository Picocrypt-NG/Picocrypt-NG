package fileops

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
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

func TestArchivePlanRejectsChangeBeforeClosing(t *testing.T) {
	for _, change := range []string{"grow", "shrink", "missing", "new child", "empty changed", "mtime", "staged digest", "staged length", "staged omission", "error at last byte"} {
		t.Run(change, func(t *testing.T) {
			sel := selectedTree(t, false)
			path := filepath.Join(sel.Folders[0], "β.txt")
			if change == "staged digest" || change == "staged length" || change == "staged omission" {
				sel.Evidence = &ArchiveEvidence{Files: map[string]ArchiveFingerprint{path: {Size: 3}, sel.Direct[0]: {Size: 0}}}
				if change == "staged length" {
					sel.Evidence.Files[path] = ArchiveFingerprint{Size: 2}
				}
				if change == "staged omission" {
					delete(sel.Evidence.Files, path)
				}
			}
			plan, err := PlanArchive(t.Context(), sel)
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
			if err == nil {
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
