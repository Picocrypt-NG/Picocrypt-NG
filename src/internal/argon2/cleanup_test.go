package argon2

import (
	"bytes"
	"encoding/hex"
	"testing"

	upstream "golang.org/x/crypto/argon2"
)

func TestDerivationClearsOriginalWorkspaceAfterExtractingKey(t *testing.T) {
	for _, tc := range []struct {
		name    string
		threads uint8
		blocks  uint32
		want    string
	}{
		{"single_lane", 1, 64, "655ad15eac652dc59f7170a7332bf49b8469be1fdb9c28bb"},
		{"multiple_lanes_and_memory_rounding", 3, 60, "4a15b31aec7c2590b87d1f520be7d96f56658172deaa3079"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			passwordBacking := []byte("password:borrowed tail")
			saltBacking := []byte("somesalt:borrowed tail")
			passwordBefore := bytes.Clone(passwordBacking)
			saltBefore := bytes.Clone(saltBacking)
			want, err := hex.DecodeString(tc.want)
			if err != nil {
				t.Fatal(err)
			}
			passes := uint32(1)
			if tc.threads == 3 {
				passes = 2
			}
			checked := false
			key, err := deriveKey(argon2id, passwordBacking[:8], saltBacking[:8], nil, nil, passes, 64, tc.threads, uint32(len(want)), func(workspace blockWorkspace) func() {
				if *workspace.at(0) == (block{}) {
					t.Fatal("observer did not see the initialized workspace")
				}
				return func() {
					checked = true
					for i := range tc.blocks {
						if *workspace.at(i) != (block{}) {
							t.Fatalf("original workspace block %d remains nonzero before release", i)
						}
					}
					// The extracted key must survive changes to the wiped workspace.
					workspace.at(tc.blocks - 1)[0] = 1
					wipeBlocks(workspace)
				}
			})
			if err != nil || !checked || !bytes.Equal(key, want) {
				t.Fatalf("derivation or workspace cleanup failed: %v", err)
			}
			if !bytes.Equal(passwordBacking, passwordBefore) || !bytes.Equal(saltBacking, saltBefore) {
				t.Error("derivation changed borrowed password or salt backing storage")
			}
		})
	}
}

func TestInitBlocksClearsInitialHashAfterItsLastUse(t *testing.T) {
	h0 := initHash([]byte("password"), []byte("somesalt"), nil, nil, 1, 64, 2, 32, argon2id)
	if h0 == ([72]byte{}) {
		t.Fatal("initial hash unexpectedly empty")
	}
	workspace := testWorkspace(t, 64)
	initBlocks(workspace, &h0, 64, 2)
	if *workspace.at(0) == (block{}) || *workspace.at(32) == (block{}) {
		t.Error("initial hash was cleared before all lane blocks were initialized")
	}
	if h0 != ([72]byte{}) {
		t.Error("initial hash remains nonzero after block initialization")
	}
}

func TestPublicKeysMatchUpstreamAtMemoryAndOutputBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name    string
		memory  uint32
		threads uint8
		keyLen  uint32
	}{
		{"minimum_memory", 0, 1, 1},
		{"rounded_memory", 65, 3, 32},
		{"full_blake2b_output", 64, 4, 64},
		{"extended_output", 257, 8, 65},
		{"multiple_output_blocks", 64, 2, 128},
	} {
		t.Run(tc.name, func(t *testing.T) {
			password, salt := []byte("password"), []byte("somesalt")
			if got, err := IDKey(password, salt, 2, tc.memory, tc.threads, tc.keyLen); err != nil || !bytes.Equal(got, upstream.IDKey(password, salt, 2, tc.memory, tc.threads, tc.keyLen)) {
				t.Errorf("IDKey diverged from upstream: %v", err)
			}
			if got, err := Key(password, salt, 2, tc.memory, tc.threads, tc.keyLen); err != nil || !bytes.Equal(got, upstream.Key(password, salt, 2, tc.memory, tc.threads, tc.keyLen)) {
				t.Errorf("Key diverged from upstream: %v", err)
			}
		})
	}
}

func testWorkspace(t *testing.T, memory uint32) blockWorkspace {
	t.Helper()
	workspace, err := newWorkspace(memory)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		wipeBlocks(workspace)
		if err := workspace.release(); err != nil {
			t.Error(err)
		}
	})
	return workspace
}
