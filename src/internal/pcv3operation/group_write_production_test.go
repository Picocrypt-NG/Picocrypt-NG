//go:build pcv3_production_kdf

package pcv3operation

import (
	pcencoding "Picocrypt-NG/internal/encoding"
	"Picocrypt-NG/internal/pcv3operation/internal/pcv3"
	"Picocrypt-NG/internal/pcv3publication"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestNormalGroupProductionStandaloneReadAndRecovery(t *testing.T) {
	for _, test := range []struct {
		name    string
		suite   Suite
		profile byte
	}{
		{"Standard", SuiteStandard, 4},
		{"Paranoid combined RS", SuiteParanoid, 5},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			request := groupWriteRequest(t, dir, test.suite, "one", "two")
			keyfiles := []string{}
			if test.suite == SuiteParanoid {
				request.PayloadBodyRS = true
				for _, name := range []string{"red", "blue"} {
					path := filepath.Join(dir, name)
					if err := os.WriteFile(path, []byte(name), 0o600); err != nil {
						t.Fatal(err)
					}
					keyfiles = append(keyfiles, path)
				}
			}
			factors := func() *FactorRequest {
				f := NewSelectedFactorRequest([]byte("Cafe\u0301"), len(keyfiles) != 0, true)
				for _, path := range keyfiles {
					file, err := os.Open(path)
					if err != nil {
						t.Fatal(err)
					}
					f.Keyfiles = append(f.Keyfiles, OwnKeyfileReader(file))
				}
				return f
			}
			_ = request.Factors.Close()
			request.Factors = factors()
			admit := &operationTestAdmitter{grant: true}
			out := runNormalGroupWithSeams(t.Context(), request, operationSeams{admitter: admit})
			if out.Saved != 2 || out.FailedAt != -1 || out.Result.CompletionClass() != CompletionClean ||
				out.Result.SourceDeletionAllowed() || admit.calls != 1 {
				t.Fatalf("group=%+v stage=%v diagnostic=%v KDF=%d", out, out.Result.Stage(), out.Result.Diagnostic(), admit.calls)
			}
			first := readGroupFile(t, filepath.Join(dir, "one.pcv"))
			second := readGroupFile(t, filepath.Join(dir, "two.pcv"))
			// Literal systematic RS64 lane positions, independent of the codec.
			const profile = 16 + 192 + 35
			const salt = 16 + 192 + 40
			if first[profile] != test.profile || second[profile] != test.profile ||
				!bytes.Equal(first[salt:salt+16], second[salt:salt+16]) ||
				bytes.Equal(first[32:64], second[32:64]) || bytes.Equal(first[212:228], second[212:228]) ||
				bytes.Equal(first[16+384+32:16+384+64], second[16+384+32:16+384+64]) {
				t.Fatal("members did not share exactly the group profile and salt with fresh IDs, nonces and wraps")
			}
			if err := os.Remove(filepath.Join(dir, "one.pcv")); err != nil {
				t.Fatal(err)
			}
			for _, mode := range []Mode{ModeReadNormal, ModeRecoverNormal} {
				source, err := os.Open(filepath.Join(dir, "two.pcv"))
				if err != nil {
					t.Fatal(err)
				}
				target := filepath.Join(t.TempDir(), "out")
				readAdmit := &operationTestAdmitter{grant: true}
				read := runWithSeams(t.Context(), &Request{Mode: mode, Source: source, Target: target, Factors: factors()}, operationSeams{admitter: readAdmit})
				// The native recovery bridge releases comments for D1 only.
				wantComment := ""
				if mode == ModeReadNormal {
					wantComment = "public group comment"
				}
				if read.CompletionClass() != CompletionClean || read.SourceDeletionAllowed() || readAdmit.calls != 1 || read.AuthenticatedComment() != wantComment {
					t.Fatalf("standalone mode %d: result=%v stage=%v KDF=%d", mode, read, read.Stage(), readAdmit.calls)
				}
				requireOperationFileBytes(t, target, []byte("test input two"))
			}
			memoryAdmit := &operationTestAdmitter{grant: true}
			memory, err := pcv3.RunMemoryRead(t.Context(), &pcv3.MemoryReadRequest{
				Source: second, Factors: factors(), Admitter: memoryAdmit, Mode: pcv3.MemoryReadNormal, MaxOutputBytes: 64,
			})
			if memory == nil {
				t.Fatalf("no in-memory result: %v", err)
			}
			defer memory.Close()
			if err != nil || memory.Outcome() != OutcomeSuccess || memoryAdmit.calls != 1 || string(memory.Bytes()) != "test input two" || memory.AuthenticatedComment() != "public group comment" {
				t.Fatalf("in-memory group read: err %v, outcome %v, KDF %d", err, memory.Outcome(), memoryAdmit.calls)
			}
		})
	}
}

func readGroupFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestNormalGroupProductionCancellationAndFreshRetry(t *testing.T) {
	dir := t.TempDir()
	request := groupWriteRequest(t, dir, SuiteStandard, "one", "two", "three")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	publishing := 0
	request.Reporter = func(status Status) error {
		if status.Code() == StatusPublishing {
			publishing++
			if publishing == 2 {
				cancel()
			}
		}
		return nil
	}
	admit := &operationTestAdmitter{grant: true}
	out := runNormalGroupWithSeams(ctx, request, operationSeams{admitter: admit})
	if publishing != 2 || out.Saved != 1 || out.FailedAt != 1 || !errors.Is(out.Result, context.Canceled) ||
		out.Result.SourceDeletionAllowed() || admit.calls != 1 {
		t.Fatalf("cancelled group=%+v, publishing=%d KDF=%d", out, publishing, admit.calls)
	}
	assertGroupDirectory(t, dir, "one", "two", "three", "one.pcv")
	for _, name := range []string{"one", "two", "three"} {
		requireOperationFileBytes(t, filepath.Join(dir, name), []byte("test input "+name))
	}
	first := readGroupFile(t, filepath.Join(dir, "one.pcv"))
	retry := groupWriteRequest(t, dir, SuiteStandard, "two", "three")
	out = runNormalGroupWithSeams(t.Context(), retry, operationSeams{admitter: admit})
	if out.Saved != 2 || out.FailedAt != -1 || out.Result.CompletionClass() != CompletionClean || admit.calls != 2 {
		t.Fatalf("retry=%+v KDF=%d", out, admit.calls)
	}
	requireOperationFileBytes(t, filepath.Join(dir, "one.pcv"), first)
	assertGroupDirectory(t, dir, "one", "two", "three", "one.pcv", "two.pcv", "three.pcv")
	second := readGroupFile(t, filepath.Join(dir, "two.pcv"))
	const salt = 16 + 192 + 40
	if bytes.Equal(first[salt:salt+16], second[salt:salt+16]) {
		t.Fatal("retry resumed the original group")
	}
	codecs, err := pcencoding.NewRSCodecs()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"wrong password", "different policy", "other group", "independent profile", "final record"} {
		t.Run(name, func(t *testing.T) {
			changed := bytes.Clone(first)
			factors := NewSelectedFactorRequest([]byte("Café"), false, false)
			wantKDF := 1
			switch name {
			case "wrong password":
				factors.Password[0] ^= 1
			case "different policy":
				_ = factors.Close()
				factors = NewSelectedFactorRequest(nil, true, true)
				factors.Keyfiles = []*KeyfileReader{OwnKeyfileReader(io.NopCloser(bytes.NewBufferString("public sample keyfile")))}
				wantKDF = 0
			case "final record":
				changed[len(changed)-1008-1] ^= 1
			default:
				// Rewrite both public capsule tuples and their RS parity.
				// Structural acceptance alone must never authorize output.
				for _, offset := range []int{16, len(changed) - 1008} {
					lane := changed[offset+192 : offset+384]
					if name == "other group" {
						copy(lane[40:56], second[salt:salt+16])
					} else {
						lane[35] = 1
					}
					if err := pcencoding.EncodeInto(lane, codecs.RS64, bytes.Clone(lane[:64])); err != nil {
						t.Fatal(err)
					}
				}
			}
			parent := t.TempDir()
			src := filepath.Join(parent, "input.pcv")
			if err := os.WriteFile(src, changed, 0o600); err != nil {
				t.Fatal(err)
			}
			source, err := os.Open(src)
			if err != nil {
				t.Fatal(err)
			}
			readAdmit := &operationTestAdmitter{grant: true}
			read := runWithSeams(t.Context(), &Request{Mode: ModeReadNormal, Source: source, Target: filepath.Join(parent, "out"), Factors: factors}, operationSeams{admitter: readAdmit})
			if read.PublicationAttempted() || read.CompletionClass() == CompletionClean ||
				read.AuthenticatedComment() != "" || read.SourceDeletionAllowed() || readAdmit.calls != wantKDF {
				t.Fatalf("unchallenged result %v, stage %v, KDF %d", read, read.Stage(), readAdmit.calls)
			}
			assertGroupDirectory(t, parent, "input.pcv")
		})
	}
}

func TestNormalGroupProductionLateConflictPreservesPublishedAndExistingOutputs(t *testing.T) {
	for _, conflict := range []struct {
		name string
		when StatusCode
	}{
		{"stage admission", StatusPreparingInput},
		{"publication", StatusPublishing},
	} {
		t.Run(conflict.name, func(t *testing.T) {
			dir := t.TempDir()
			request := groupWriteRequest(t, dir, SuiteStandard, "one", "two", "three")
			calls := 0
			request.Reporter = func(status Status) error {
				if status.Code() == conflict.when {
					calls++
					if calls == 2 {
						return os.WriteFile(filepath.Join(dir, "two.pcv"), []byte("existing"), 0o600)
					}
				}
				return nil
			}
			out := runNormalGroupWithSeams(t.Context(), request, operationSeams{admitter: &operationTestAdmitter{grant: true}})
			if calls != 2 || out.Saved != 1 || out.FailedAt != 1 ||
				out.LastPublication.PublicationState() != pcv3publication.StatePublishedDurable ||
				out.Result.PublicationCode() != pcv3publication.CodeDestinationExists || out.Result.SourceDeletionAllowed() {
				t.Fatalf("occupied group member=%+v, callbacks=%d", out, calls)
			}
			requireOperationFileBytes(t, filepath.Join(dir, "two.pcv"), []byte("existing"))
			assertGroupDirectory(t, dir, "one", "two", "three", "one.pcv", "two.pcv")
		})
	}
}

// Make cancellation observable as soon as the first atomic publication
// creates its destination, without racing a second goroutine.
type cancelAfterGroupPublication struct {
	context.Context
	cancel context.CancelFunc
	target string
}

func (ctx cancelAfterGroupPublication) Err() error {
	if _, err := os.Lstat(ctx.target); err == nil {
		ctx.cancel()
	}
	return ctx.Context.Err()
}

func TestNormalGroupProductionCancellationKeepsLastPublication(t *testing.T) {
	dir := t.TempDir()
	request := groupWriteRequest(t, dir, SuiteStandard, "one", "two")
	lifetime, cancel := context.WithCancel(t.Context())
	defer cancel()
	ctx := cancelAfterGroupPublication{Context: lifetime, cancel: cancel, target: filepath.Join(dir, "one.pcv")}
	out := runNormalGroupWithSeams(ctx, request, operationSeams{admitter: &operationTestAdmitter{grant: true}})
	if out.Saved != 1 || out.FailedAt != -1 || !errors.Is(out.Result, context.Canceled) ||
		out.LastPublication.PublicationState() != pcv3publication.StatePublishedDurable ||
		out.LastPublication.SourceDeletionAllowed() {
		t.Fatalf("group lost publication on cancellation: saved=%d stopped=%d result=%v last=%v",
			out.Saved, out.FailedAt, out.Result, out.LastPublication)
	}
	assertGroupDirectory(t, dir, "one", "two", "one.pcv")
}

func TestNormalGroupProductionRetainsLinkedKeyfileIdentityAfterRename(t *testing.T) {
	if !linuxDesktopCleanupSupported() {
		t.Skip("requires Linux desktop stage recovery")
	}
	dir := t.TempDir()
	request := groupWriteRequest(t, dir, SuiteStandard, "one", "two")
	keyfile := filepath.Join(dir, "factor")
	selected := filepath.Join(dir, "selected-factor")
	renamed := filepath.Join(dir, "moved-factor")
	unrelated := filepath.Join(t.TempDir(), "unrelated")
	content := []byte("public keyfile fixture")
	if err := os.WriteFile(keyfile, content, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(unrelated, []byte("unrelated fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(keyfile, selected); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(selected)
	if err != nil {
		t.Fatal(err)
	}
	_ = request.Factors.Close()
	request.Factors = NewSelectedFactorRequest([]byte("Café"), true, false)
	request.Factors.Keyfiles = []*KeyfileReader{OwnKeyfileReader(file)}
	request.Reporter = func(status Status) error {
		if status.Code() == StatusDerivingKey {
			if err := os.Rename(keyfile, renamed); err != nil {
				return err
			}
			return os.Symlink(unrelated, keyfile)
		}
		return nil
	}
	admit := &operationTestAdmitter{grant: true}
	out := runNormalGroupWithSeams(t.Context(), request, operationSeams{admitter: admit})
	if out.Saved != 2 || out.FailedAt != -1 || out.Result.CompletionClass() != CompletionClean ||
		out.Result.SourceDeletionAllowed() || admit.calls != 1 {
		t.Fatalf("group lost the renamed keyfile identity: stage=%v saved=%d failedAt=%d admissions=%d warnings=%v",
			out.Result.Stage(), out.Saved, out.FailedAt, admit.calls, out.Result.Warnings())
	}
	requireOperationFileBytes(t, renamed, content)
	requireOperationFileBytes(t, unrelated, []byte("unrelated fixture"))
	if linked, err := os.Readlink(selected); err != nil || linked != keyfile {
		t.Fatalf("selected keyfile link changed: %q, %v", linked, err)
	}
	if linked, err := os.Readlink(keyfile); err != nil || linked != unrelated {
		t.Fatalf("replacement keyfile link changed: %q, %v", linked, err)
	}
	assertGroupDirectory(t, dir, "one", "two", "one.pcv", "two.pcv", "moved-factor", "selected-factor", "factor")
}
