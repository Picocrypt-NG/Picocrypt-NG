package volume

import (
	"Picocrypt-NG/internal/fileops"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestStagedZIPAdmissionRequiresFreshOutputSpace(t *testing.T) {
	dir := t.TempDir()
	spool, err := os.CreateTemp(dir, "owned-zip")
	if err != nil {
		t.Fatal(err)
	}
	defer spool.Close()
	req := &EncryptRequest{
		PCV3: true, Deniability: true, ReedSolomon: true,
		OutputFile: filepath.Join(dir, "target.pcv"),
		releaseStagedCopies: func() bool {
			t.Fatal("disk admission cannot release input copies")
			return false
		},
	}
	// No final ciphertext exists during this phase. Even a very small
	// workspace is a hard limit on the bytes the encrypted ZIP can consume.
	if budget, err := admittedTemporaryZIPExtent(req, 1024); err != nil || budget != 1024 {
		t.Fatalf("unexpected spool budget: %d, %v", budget, err)
	}
	prepared := &PreparedEncryptInput{file: spool, length: 1}
	if err := admitStagedArchiveOutput(req, prepared); err != nil {
		t.Fatalf("small final output refused: %v", err)
	}
	if err := spool.Close(); err != nil {
		t.Fatal(err)
	}
	if err := admitStagedArchiveOutput(req, prepared); err == nil {
		t.Fatal("unavailable post-release measurement admitted the final output")
	}
	req.Split = true
	if _, err := admittedTemporaryZIPExtent(req, 1024); !errors.Is(err, ErrTemporaryZIPDiskAdmission) {
		t.Fatalf("a split must never reuse the two-phase mobile budget: %v", err)
	}
}

// Literal one-byte geometry catches omitted simultaneous temporary/final space,
// missing split overlap, and the legacy inner+deniability wrapper overlap.
func TestTemporaryZIPAdmissionCountsSimultaneousStorage(t *testing.T) {
	for _, tc := range []struct {
		name       string
		req        EncryptRequest
		free, want uint64
	}{
		{"normal", EncryptRequest{PCV3: true}, 2362, 17},
		// 2345 bytes of ciphertext plus the 17-byte spool. The current
		// part's staged and final copies overlap until its publication.
		{"single part", EncryptRequest{PCV3: true, Split: true, ChunkSize: 1, ChunkUnit: fileops.SplitUnitTotal}, 7052, 17},
		{"two parts", EncryptRequest{PCV3: true, Split: true, ChunkSize: 2, ChunkUnit: fileops.SplitUnitTotal}, 5879, 17},
		{"short last part", EncryptRequest{PCV3: true, Split: true, ChunkSize: 1, ChunkUnit: fileops.SplitUnitKiB}, 5434, 17},
		{"d1 standard", EncryptRequest{PCV3: true, Deniability: true}, 3082, 17},
		{"d1 paranoid", EncryptRequest{PCV3: true, Deniability: true, Paranoid: true}, 3082, 17},
		{"legacy", EncryptRequest{}, 807, 17},
		{"legacy wrapper", EncryptRequest{Deniability: true}, 1677, 17},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, e := admittedTemporaryZIPExtent(&tc.req, tc.free)
			if e != nil || got != tc.want {
				t.Fatalf("admission=%d/%v want %d", got, e, tc.want)
			}
			below, e := admittedTemporaryZIPExtent(&tc.req, tc.free-1)
			if e == nil && below >= tc.want {
				t.Fatalf("one byte beyond budget admitted: %d", below)
			}
		})
	}
}
