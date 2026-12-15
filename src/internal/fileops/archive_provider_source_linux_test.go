package fileops

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type providerArchiveWriterFunc func([]byte) (int, error)

func (write providerArchiveWriterFunc) Write(b []byte) (int, error) { return write(b) }

func TestProviderArchiveChecksTimestampAtReportedPrecision(t *testing.T) {
	name := filepath.Join(t.TempDir(), "document")
	if err := os.WriteFile(name, []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	stamp := time.UnixMilli(1700000123456)
	if err := os.Chtimes(name, stamp, stamp); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name        string
		reported    time.Time
		coarse      bool
		wantChanged bool
	}{
		{"older provider reports the same second", time.Unix(1700000123, 0), true, false},
		{"older provider reports a different second", time.Unix(1700000122, 0), true, true},
		{"millisecond provider reports an exact second", time.Unix(1700000123, 0), false, true},
		{"older provider supplies a precise timestamp", time.UnixMilli(1700000123455), true, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			verified := 0
			plan, err := PlanProviderArchive(t.Context(), NewZIPResourceBudget(), &ProviderArchiveSource{
				Members: []ProviderArchiveMember{
					{Name: "tree", Row: 1, Directory: true},
					{Name: "tree/document", Row: 2, Size: 3, Modified: test.reported, HasTime: true},
				},
				Open: func(int64) (*os.File, error) { return os.Open(name) },
				Verify: func() bool {
					verified++
					return true
				},
				Cancel:           func() {},
				WholeSecondTimes: test.coarse,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer plan.Close()
			err = plan.WriteToContext(t.Context(), io.Discard)
			if test.wantChanged {
				if !errors.Is(err, ErrArchiveSelectionChanged) || verified != 1 {
					t.Fatalf("changed file did not stop the archive: error=%v proofs=%d", err, verified)
				}
			} else if err != nil || verified != 2 {
				t.Fatalf("unchanged file did not reach a verified archive: error=%v proofs=%d", err, verified)
			}
		})
	}
}

func TestProviderArchiveRejectsFileChangedWithSizeAndMtimeRestored(t *testing.T) {
	name := filepath.Join(t.TempDir(), "document")
	original := bytes.Repeat([]byte{1}, 2*archiveBufferSize)
	if err := os.WriteFile(name, original, 0o600); err != nil {
		t.Fatal(err)
	}
	stamp := time.UnixMilli(1700000123456)
	if err := os.Chtimes(name, stamp, stamp); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(name)
	if err != nil {
		t.Fatal(err)
	}
	budget := NewZIPResourceBudget()
	opened, changed := false, false
	verifyCalls := 0
	plan, err := PlanProviderArchive(t.Context(), budget, &ProviderArchiveSource{
		Members: []ProviderArchiveMember{
			{Name: "tree", Row: 1, Directory: true},
			{Name: "tree/document", Row: 2, Size: int64(len(original)), Modified: stamp.Truncate(time.Second), HasTime: true},
		},
		Open: func(int64) (*os.File, error) {
			opened = true
			return os.Open(name)
		},
		Verify: func() bool {
			verifyCalls++
			return true
		},
		Cancel:           func() {},
		WholeSecondTimes: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	err = plan.WriteToContext(t.Context(), providerArchiveWriterFunc(func(b []byte) (int, error) {
		if opened && !changed {
			// A member write already passed the initial fstat. Rewrite bytes
			// and restore mtime so size/mtime alone cannot stop publication.
			file, err := os.OpenFile(name, os.O_WRONLY, 0)
			if err != nil {
				return 0, err
			}
			_, err = file.WriteAt([]byte{2}, int64(len(original)-1))
			if err = errors.Join(err, file.Close(), os.Chtimes(name, stamp, stamp)); err != nil {
				return 0, err
			}
			changed = true
		}
		return io.Discard.Write(b)
	}))
	if !changed || verifyCalls != 1 || !errors.Is(err, ErrArchiveSelectionChanged) {
		t.Fatalf("changed=%t proof calls=%d write=%v", changed, verifyCalls, err)
	}
	after, err := os.Stat(name)
	if err != nil || after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) {
		t.Fatalf("fixture did not preserve size and mtime: %v", err)
	}
	if err = plan.Close(); err != nil || budget.CurrentBytes() != 0 {
		t.Fatalf("failed provider archive retained working budget: %d bytes, %v", budget.CurrentBytes(), err)
	}
}
