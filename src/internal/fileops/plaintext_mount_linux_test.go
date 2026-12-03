package fileops

import (
	"os"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func TestPlaintextWorkspaceRejectsDifferentMountOnSameDevice(t *testing.T) {
	target, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	info, err := target.Stat()
	if err != nil {
		t.Fatal(err)
	}
	targetStat := info.Sys().(*syscall.Stat_t)
	candidate := t.TempDir()
	info, err = os.Stat(candidate)
	if err != nil {
		t.Fatal(err)
	}
	if info.Sys().(*syscall.Stat_t).Dev != targetStat.Dev {
		t.Fatal("test directories must be on the same filesystem")
	}

	original := plaintextMountStat
	t.Cleanup(func() { plaintextMountStat = original })
	for _, row := range []struct {
		name        string
		mask        uint32
		candidateID uint64
		want        bool
	}{
		{name: "same mount", mask: unix.STATX_MNT_ID, candidateID: 1, want: true},
		{name: "different bind mount", mask: unix.STATX_MNT_ID, candidateID: 2},
		{name: "mount identity unavailable", candidateID: 1},
	} {
		t.Run(row.name, func(t *testing.T) {
			plaintextMountStat = func(fd int, path string, flags, mask int, st *unix.Statx_t) error {
				if path != "" || flags != unix.AT_EMPTY_PATH || mask != unix.STATX_MNT_ID {
					t.Fatal("mount identity must be queried through held descriptors")
				}
				st.Mask = row.mask
				st.Mnt_id = row.candidateID
				if fd == int(target.Fd()) {
					st.Mnt_id = 1
				}
				return nil
			}
			root, parent := openPlaintextWorkspaceParent(candidate, target, targetStat)
			if root != nil {
				defer root.Close()
				defer parent.Close()
			}
			if got := root != nil; got != row.want {
				t.Fatalf("use candidate parent = %v, want %v", got, row.want)
			}
		})
	}
}
