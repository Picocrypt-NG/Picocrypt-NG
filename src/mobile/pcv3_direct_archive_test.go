//go:build android || linux

package mobile

import (
	"Picocrypt-NG/internal/pcv3operation"
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zeebo/blake3"
	"golang.org/x/sys/unix"
)

type testDirectArchiveSource struct {
	open   func(int64) int64
	verify func() bool
	cancel func()
}

func (source testDirectArchiveSource) Open(row int64) int64 { return source.open(row) }
func (source testDirectArchiveSource) Verify() bool         { return source.verify() }
func (source testDirectArchiveSource) Cancel()              { source.cancel() }

func makeDirectArchiveSelection(t *testing.T, dir string, size int64, modified time.Time) (*PCV3Selection, string) {
	t.Helper()
	root := filepath.Join(dir, "unmaterialized", "tree")
	name := filepath.Join(root, "data")
	selection := BeginPCV3Selection(1, 3, false)
	t.Cleanup(selection.Close)
	if !selection.Record(1, 1, 0, root, "tree", true, false, -1, false, 0) ||
		!selection.Record(1, 2, 1, filepath.Join(root, "empty"), "empty", true, false, -1, false, 0) ||
		!selection.Record(1, 3, 1, name, "data", false, false, size, true, modified.UnixMilli()) ||
		!selection.Approve(1, false) {
		t.Fatal("folder catalog was not accepted")
	}
	return selection, name
}

func directArchiveTestEnvelope(mode, name, target string, compress bool) string {
	wire := strings.Replace(pcv3WriteTestEnvelope(mode, "password", "none", "standard", false, "", name, target, nil), `"version":1`, `"version":2`, 1)
	return strings.TrimSuffix(wire, "}") + fmt.Sprintf(`,"compress":%t}`, compress)
}

func TestPCV3MobileDirectStorePublishesAfterCatalogAndRestoresArchive(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir, outputDir := t.TempDir(), t.TempDir()
		target := filepath.Join(outputDir, "output.pcv")
		data := bytes.Repeat([]byte("provider-fixture\n"), 1<<19)
		provider := writePCV3MobileFile(t, dir, "original", string(data))
		modified := time.UnixMilli(1700000123456)
		if err := os.Chtimes(provider, modified, modified); err != nil {
			t.Fatal(err)
		}
		selection, name := makeDirectArchiveSelection(t, dir, int64(len(data)), modified)
		finalVerify := make(chan struct{})
		finishVerify := make(chan struct{})
		verifyCalls, fd := 0, int64(-1)
		source := testDirectArchiveSource{
			open: func(row int64) int64 {
				if row != 3 || verifyCalls != 1 || fd != -1 {
					t.Errorf("provider open out of order: row=%d verify=%d fd=%d", row, verifyCalls, fd)
					return -1
				}
				file, err := os.Open(provider)
				if err != nil {
					t.Error(err)
					return -1
				}
				defer file.Close()
				if _, err := file.Seek(17, io.SeekStart); err != nil {
					t.Error(err)
					return -1
				}
				fd = duplicateMobileTransferredFD(t, file)
				return fd
			},
			verify: func() bool {
				verifyCalls++
				if verifyCalls == 2 {
					close(finalVerify)
					<-finishVerify
				}
				return true
			},
			cancel: func() { t.Error("completed producer was cancelled") },
		}
		if !selection.SealDirect(1, source, false) {
			t.Fatal("direct folder could not be sealed")
		}
		pass := []byte("public fixture")
		start := StartPCV3WithSelection(directArchiveTestEnvelope("write-normal", name, target, false), pass, nil, selection, 1)
		op := start.Operation()
		if op == nil || !allZero(pass) {
			t.Fatalf("direct write start: %q, password zeroed=%t", start.Code(), allZero(pass))
		}
		t.Cleanup(func() { cleanupOperation(op.ID()) })
		synctest.Wait()
		select {
		case <-finalVerify:
			defer func() {
				if finishVerify != nil {
					close(finishVerify)
				}
			}()
		default:
			t.Fatalf("producer did not reach final catalog proof: %s", pcv3MobileSnapshotText(op.Snapshot()))
		}
		assertMobileTransferredFDClosed(t, fd)
		if op.Output() != nil || op.Snapshot().PublicationAttempted() {
			t.Fatal("ciphertext became available before catalog proof")
		}
		if _, err := os.Stat(target); !os.IsNotExist(err) {
			t.Fatalf("target appeared before catalog proof: %v", err)
		}
		var payloadStages int
		var stageBytes, diskBytes int64
		err := filepath.WalkDir(outputDir, func(_ string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() {
				return err
			}
			info, err := entry.Info()
			if err != nil {
				return err
			}
			if info.Size() > int64(len(data))/2 {
				payloadStages++
				stageBytes = info.Size()
			}
			diskBytes += info.Sys().(*syscall.Stat_t).Blocks * 512
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if payloadStages != 1 {
			t.Fatalf("expected one payload-sized private ciphertext stage, found %d", payloadStages)
		}
		if _, err := os.Lstat(filepath.Dir(filepath.Dir(name))); !os.IsNotExist(err) {
			t.Fatalf("virtual catalog acquired a filesystem path: %v", err)
		}
		t.Logf("provider input %d bytes, live private stage %d bytes, app output directory allocated %d bytes during final catalog proof", len(data), stageBytes, diskBytes)
		close(finishVerify)
		finishVerify = nil
		synctest.Wait()
		if verifyCalls != 2 || op.Snapshot().PublicationState() != "published-durable" {
			t.Fatalf("direct write proof=%d snapshot=%s", verifyCalls, pcv3MobileSnapshotText(op.Snapshot()))
		}
		saved := requirePCV3CiphertextRetry(t, op, target)
		if op.Release() != "" {
			t.Fatal("direct write release refused")
		}
		ciphertext, err := os.Open(saved)
		if err != nil {
			t.Fatal(err)
		}
		defer ciphertext.Close()
		result := pcv3operation.Run(t.Context(), &pcv3operation.Request{
			Mode: pcv3operation.ModeReadNormal, Source: ciphertext, Target: filepath.Join(dir, "decoded"),
			Factors: pcv3operation.NewPinnedFactorRequest(pcv3operation.FactorPolicyPasswordOnly, pcv3operation.KeyfileModeNone, []byte("public fixture")),
		})
		follow := result.ArchiveFollowUp()
		if follow == nil {
			t.Fatalf("Normal archive is unreadable: %v", result)
		}
		defer follow.Close()
		destination := t.TempDir()
		restored, err := os.OpenRoot(destination)
		if err != nil {
			t.Fatal(err)
		}
		defer restored.Close()
		if extracted := follow.Extract(t.Context(), restored); extracted.CompletionClass() != pcv3operation.CompletionClean {
			t.Fatalf("direct archive extraction failed: %v", extracted)
		}
		got, err := os.ReadFile(filepath.Join(destination, "tree", "data"))
		if err != nil || fmt.Sprintf("%x", blake3.Sum256(got)) != "971e23e93df2649eaa04396adfbf10300d28d7632912b5c43ef957c4bf42463f" {
			t.Fatalf("restored payload digest differs: %v", err)
		}
		if info, err := os.Stat(filepath.Join(destination, "tree", "empty")); err != nil || !info.IsDir() {
			t.Fatalf("empty selected directory was lost: %v", err)
		}
		if original, err := os.ReadFile(provider); err != nil || !bytes.Equal(original, data) {
			t.Fatalf("provider original changed: %v", err)
		}
	})
}

func TestPCV3MobileDirectStoreWithholdsOutputOnIncompleteProof(t *testing.T) {
	for _, failure := range []string{"catalog changed", "cancel blocked verify", "pipe", "descriptor overflow"} {
		t.Run(failure, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				dir, outputDir := t.TempDir(), t.TempDir()
				target := filepath.Join(outputDir, "output.pcv")
				provider := writePCV3MobileFile(t, dir, "original", "abc")
				modified := time.UnixMilli(1700000123456)
				if err := os.Chtimes(provider, modified, modified); err != nil {
					t.Fatal(err)
				}
				selection, name := makeDirectArchiveSelection(t, dir, 3, modified)
				started, cancelled := make(chan struct{}), make(chan struct{})
				fd, verifyCalls := int64(-1), 0
				source := testDirectArchiveSource{
					open: func(row int64) int64 {
						if row != 3 || verifyCalls != 1 {
							t.Errorf("unexpected provider open row=%d verify=%d", row, verifyCalls)
							return -1
						}
						if failure == "pipe" {
							read, write, err := os.Pipe()
							if err != nil {
								t.Error(err)
								return -1
							}
							defer write.Close()
							defer read.Close()
							fd = duplicateMobileTransferredFD(t, read)
						} else {
							file, err := os.Open(provider)
							if err != nil {
								t.Error(err)
								return -1
							}
							defer file.Close()
							fd = duplicateMobileTransferredFD(t, file)
						}
						if failure == "descriptor overflow" {
							return fd + 1<<32
						}
						return fd
					},
					verify: func() bool {
						verifyCalls++
						if failure == "cancel blocked verify" {
							close(started)
							<-cancelled
						}
						if failure == "catalog changed" && verifyCalls == 2 {
							writePCV3MobileFile(t, dir, "added", "unexpected")
						}
						entries, err := os.ReadDir(dir)
						return err == nil && len(entries) == 1 && entries[0].Name() == "original"
					},
					cancel: func() { close(cancelled) },
				}
				if !selection.SealDirect(1, source, false) {
					t.Fatal("direct selection could not be sealed")
				}
				start := StartPCV3WithSelection(directArchiveTestEnvelope("write-normal", name, target, false), []byte("public fixture"), nil, selection, 1)
				op := start.Operation()
				if op == nil {
					t.Fatalf("write start = %q", start.Code())
				}
				t.Cleanup(func() { cleanupOperation(op.ID()) })
				synctest.Wait()
				if failure == "cancel blocked verify" {
					select {
					case <-started:
						op.Cancel()
						synctest.Wait()
					default:
						t.Fatalf("did not reach provider Verify: %s", pcv3MobileSnapshotText(op.Snapshot()))
					}
				}
				wantStage := "input-io"
				if failure == "cancel blocked verify" {
					wantStage = "cancellation"
				}
				snapshot := op.Snapshot()
				if snapshot.Stage() != wantStage || snapshot.PublicationAttempted() || op.Output() != nil {
					t.Fatalf("direct write lost failure or exposed an output: %s", pcv3MobileSnapshotText(snapshot))
				}
				if entries, err := os.ReadDir(outputDir); err != nil || len(entries) != 0 {
					t.Fatalf("failed direct write left private artifacts: %v, %v", entries, err)
				}
				if fd > 0 {
					if failure == "descriptor overflow" {
						if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err != nil {
							t.Fatalf("out-of-range value closed its truncated fd: %v", err)
						}
						_ = unix.Close(int(fd))
					} else {
						assertMobileTransferredFDClosed(t, fd)
					}
				}
				if got, err := os.ReadFile(provider); err != nil || string(got) != "abc" {
					t.Fatalf("provider original was changed: %v", err)
				}
			})
		})
	}
}

func TestPCV3MobileDirectSealRejectsNonStoreOrNonCompactStart(t *testing.T) {
	for _, invalid := range []string{"D1", "Deflate", "noncompact", "release copies"} {
		t.Run(invalid, func(t *testing.T) {
			dir := t.TempDir()
			target := filepath.Join(dir, "output.pcv")
			selection, name := makeDirectArchiveSelection(t, dir, 1, time.Unix(1, 0))
			source := testDirectArchiveSource{
				open:   func(int64) int64 { t.Error("invalid start opened a provider row"); return -1 },
				verify: func() bool { t.Error("invalid start verified a provider catalog"); return false },
				cancel: func() { t.Error("invalid start cancelled a provider callback") },
			}
			if !selection.SealDirect(1, source, false) {
				t.Fatal("direct selection could not be sealed")
			}
			mode := "write-normal"
			if invalid == "D1" {
				mode = "write-d1"
			}
			wire := directArchiveTestEnvelope(mode, name, target, invalid == "Deflate")
			var copies PCV3StagedCopies
			if invalid == "noncompact" {
				wire = pcv3WriteTestEnvelope(mode, "password", "none", "standard", false, "", name, target, nil)
			}
			if invalid == "release copies" {
				copies = testStagedCopies(func() bool { t.Error("direct start requested provider deletion"); return false })
			}
			pass := []byte("public fixture")
			start := StartPCV3WithSelection(wire, pass, copies, selection, 1)
			if start.Operation() != nil || start.Code() != pcv3BridgeInvalidRequest || !allZero(pass) {
				t.Fatalf("invalid direct start accepted or retained credential: %q", start.Code())
			}
			if selection.take(1) != nil {
				t.Fatal("invalid start left a reusable receipt")
			}
		})
	}
}
