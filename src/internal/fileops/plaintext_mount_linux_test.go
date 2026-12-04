package fileops

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func TestPlaintextStageFollowsSelectedLinkToTrustedWorkspaceMount(t *testing.T) {
	links := t.TempDir()
	targets, err := os.MkdirTemp("/dev/shm", "picocrypt-plaintext-test-")
	if err != nil {
		t.Skipf("second filesystem unavailable: %v", err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(targets); err != nil {
			t.Error(err)
		}
	})
	linkParent, err := os.Stat(links)
	if err != nil {
		t.Fatal(err)
	}
	targetParent, err := os.Stat(targets)
	if err != nil {
		t.Fatal(err)
	}
	if linkParent.Sys().(*syscall.Stat_t).Dev == targetParent.Sys().(*syscall.Stat_t).Dev {
		t.Skip("selected link and resolved directory are on the same filesystem")
	}
	t.Setenv("TMPDIR", links)
	shared := filepath.Join(targets, "shared")
	if err := os.Mkdir(shared, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(shared, 0o770); err != nil {
		t.Fatal(err)
	}

	for _, name := range []string{"stable", "retargeted"} {
		t.Run(name, func(t *testing.T) {
			link := filepath.Join(links, name)
			if err := os.Symlink(shared, link); err != nil {
				t.Fatal(err)
			}
			output := name + ".out"
			stage, err := CreatePlaintextSiblingTemp(filepath.Join(link, output))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := stage.Cleanup(); err != nil {
					t.Error(err)
				}
			})
			workspaceParent, err := os.Stat(filepath.Dir(filepath.Dir(stage.Path())))
			if err != nil || !os.SameFile(workspaceParent, targetParent) {
				t.Fatalf("workspace %q is outside the trusted target ancestor: %v", stage.Path(), err)
			}
			data := []byte("complete plaintext")
			if _, err := stage.File().Write(data); err != nil {
				t.Fatal(err)
			}
			if name == "retargeted" {
				if err := os.Remove(link); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(links, link); err != nil {
					t.Fatal(err)
				}
				if err := stage.Commit(); err == nil {
					t.Fatal("published after the selected destination changed")
				}
				for _, dir := range []string{shared, link} {
					if _, err := os.Lstat(filepath.Join(dir, output)); !errors.Is(err, os.ErrNotExist) {
						t.Fatalf("unexpected output under %q: %v", dir, err)
					}
				}
				return
			}
			if err := stage.Commit(); err != nil {
				t.Fatal(err)
			}
			requireUnpackFileBytes(t, filepath.Join(shared, output), data)
		})
	}
}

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
