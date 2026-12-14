//go:build pcv3_production_kdf

package pcv3operation

import (
	"Picocrypt-NG/internal/fileops"
	"Picocrypt-NG/internal/pcv3operation/internal/pcv3credential"
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"
)

func manifestFactors() *FactorRequest {
	return NewSelectedFactorRequest([]byte("public synthetic archive fixture"), false, false)
}

// Use the real outer writer even for intentionally inconsistent inner data.
// A correct outer MAC is necessary but cannot override a failed registry.
func writeManifestVector(t *testing.T, mode WriteMode, name string, kind PayloadKind) (string, []byte) {
	t.Helper()
	path := filepath.Join("..", "fileops", "testdata", "manifest", name+".bin")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "volume")
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	written := RunWriteWithOptions(t.Context(), &WriteRequest{
		Mode: mode, Suite: SuiteStandard, PayloadKind: kind, PlaintextLength: uint64(len(data)),
		Source: file, SourceFile: file, SourcePath: path, Target: target, Factors: manifestFactors(),
	}, ExecutionOptions{LinuxDesktopCleanup: true})
	if kind == 3 && written.SourceDeletionAllowed() {
		t.Fatal("unread archive granted source deletion")
	}
	if written.CompletionClass() != CompletionClean {
		t.Fatalf("manifest volume creation failed: %v", written)
	}
	return target, data
}

func openManifestVector(t *testing.T, volume, target string, mode Mode, opts ExecutionOptions) *Result {
	t.Helper()
	in, err := os.Open(volume)
	if err != nil {
		t.Fatal(err)
	}
	return RunWithOptions(t.Context(), &Request{Mode: mode, Source: in, Target: target, Factors: manifestFactors()}, opts)
}

type archiveReadbackAdmitter func() pcv3credential.KDFAdmission

func (admit archiveReadbackAdmitter) AdmitKDF(context.Context, pcv3credential.KDFProfile) (pcv3credential.KDFAdmission, error) {
	return admit(), nil
}

func TestProductionKDFArchiveSplitsWhenReadbackLacksKDFResources(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "fileops", "testdata", "manifest", "platform-store.bin"))
	if err != nil {
		t.Fatal(err)
	}
	summary := fileops.ArchiveSummary{
		ZIPSummary: fileops.ZIPSummary{Files: 2, Directories: 2, UnpackedBytes: 3}, EmptyDirectories: 1,
	}
	for _, test := range []struct {
		name              string
		write             WriteMode
		read              Mode
		verificationLimit int
		verificationCalls int
		wantSplit         bool
	}{
		{"Normal/resources unavailable", WriteModeNormal, ModeReadNormal, 0, 1, true},
		{"Normal/authentication failed", WriteModeNormal, ModeReadNormal, -1, 1, false},
		{"D1/resources unavailable", WriteModeD1, ModeReadD1, 0, 1, true},
		{"D1/authentication failed", WriteModeD1, ModeReadD1, -1, 2, false},
		{"D1/front authentication failed before resource refusal", WriteModeD1, ModeReadD1, 1, 2, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			sourcePath := filepath.Join(dir, "source")
			if err := os.WriteFile(sourcePath, data, 0o600); err != nil {
				t.Fatal(err)
			}
			source, err := os.Open(sourcePath)
			if err != nil {
				t.Fatal(err)
			}
			defer source.Close()
			removalFactors := manifestFactors
			if !test.wantSplit {
				removalFactors = func() *FactorRequest {
					return NewSelectedFactorRequest([]byte("different public test credential"), false, false)
				}
			}
			verifying := false
			verificationCalls := 0
			admit := archiveReadbackAdmitter(func() pcv3credential.KDFAdmission {
				if verifying {
					verificationCalls++
					if test.verificationLimit >= 0 && verificationCalls > test.verificationLimit {
						return pcv3credential.KDFAdmissionDeniedUnknown
					}
				}
				return pcv3credential.KDFAdmissionGranted
			})
			target := filepath.Join(dir, "volume.pcv")
			result := runWriteWithSeams(t.Context(), &WriteRequest{
				Mode: test.write, Suite: SuiteStandard, PayloadKind: PayloadKindManifest, ArchiveSummary: summary,
				Source: source, SourceFile: source, SourcePath: sourcePath, PlaintextLength: uint64(len(data)),
				Target: target, Factors: manifestFactors(), RemovalFactors: removalFactors(),
				Split: &WriteSplitOptions{ChunkSize: 1, Unit: fileops.SplitUnitKiB},
				Reporter: func(status Status) error {
					if status.Code() == StatusAuthenticating {
						verifying = true
					}
					return nil
				},
			}, ExecutionOptions{}, operationSeams{admitter: admit})
			if verificationCalls != test.verificationCalls || result.SourceDeletionAllowed() || !slices.Contains(result.Warnings(), WarningArchiveReadback) {
				t.Fatalf("readback did not settle with source deletion forbidden: admissions=%d result=%v", verificationCalls, result)
			}
			requireOperationFileBytes(t, sourcePath, data)
			if !test.wantSplit {
				if _, err := os.Stat(target); err != nil {
					t.Fatalf("authentication refusal lost the complete ciphertext: %v", err)
				}
				if _, err := os.Stat(target + ".0"); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("authentication refusal changed the split destination: %v", err)
				}
				return
			}
			parts, _, err := fileops.CountChunks(target)
			if err != nil || parts < 2 {
				t.Fatalf("unavailable readback suppressed the requested split: %d parts, %v", parts, err)
			}
			if _, err := os.Stat(target); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("durable split did not replace the complete ciphertext: %v", err)
			}
			recombined := filepath.Join(dir, "recombined.pcv")
			if err := fileops.Recombine(fileops.RecombineOptions{InputBase: target, OutputPath: recombined}); err != nil {
				t.Fatal(err)
			}
			zipPath := filepath.Join(dir, "archive.zip")
			options := ExecutionOptions{}
			if test.read == ModeReadNormal {
				options.ArchiveAction = ArchiveSave
			}
			if read := openManifestVector(t, recombined, zipPath, test.read, options); read.CompletionClass() != CompletionClean {
				t.Fatalf("recombined ciphertext did not authenticate: %v", read)
			}
			requireOperationFileBytes(t, zipPath, data[56:len(data)-309])
		})
	}
}

func TestProductionKDFSaveRecoveredManifestZIP(t *testing.T) {
	normal, data := writeManifestVector(t, WriteModeNormal, "platform-store", PayloadKindManifest)
	d1, _ := writeManifestVector(t, WriteModeD1, "platform-store", PayloadKindManifest)
	expectedZIP := data[56 : len(data)-309]
	damageTrailer := func(volume []byte) []byte {
		// Damage the redundant Normal trailer while leaving the exact volume size intact.
		clear(volume[len(volume)-48:])
		return volume
	}
	removeD1Tail := func(volume []byte) []byte { return volume[:len(volume)-320] }
	for _, test := range []struct {
		name, volume string
		read         Mode
		stage        Stage
		options      ExecutionOptions
		damage       func([]byte) []byte
	}{
		{"Normal trailer", normal, ModeReadNormal, StageTailGeometry, ExecutionOptions{ArchiveAction: ArchiveSave}, damageTrailer},
		{"Normal preamble recovery", normal, ModeRecoverNormal, StagePreamble, ExecutionOptions{}, func(volume []byte) []byte {
			volume[0] ^= 0xff
			return volume
		}},
		{"D1 tail", d1, ModeReadD1, StageD1Bootstrap, ExecutionOptions{}, removeD1Tail},
		{"D1 tail recovery", d1, ModeRecoverD1, StageD1Bootstrap, ExecutionOptions{}, removeD1Tail},
	} {
		t.Run(test.name, func(t *testing.T) {
			volume, err := os.ReadFile(test.volume)
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			source, target := filepath.Join(dir, "damaged.pcv"), filepath.Join(dir, "recovered.zip")
			damaged := test.damage(volume)
			if err := os.WriteFile(source, damaged, 0o600); err != nil {
				t.Fatal(err)
			}
			result := openManifestVector(t, source, target, test.read, test.options)
			if result.Outcome() != OutcomeAuthenticatedDegraded || result.Stage() != test.stage ||
				result.CompletionClass() != CompletionWarning || !slices.Contains(result.Warnings(), WarningAuthenticatedDegraded) ||
				result.ArchiveFollowUp() != nil || result.OutputFollowUp() != nil || result.SourceDeletionAllowed() ||
				result.ArchiveSummary().Files != 2 {
				t.Fatalf("complete recovery should save only a warning ZIP: %v", result)
			}
			requireOperationFileBytes(t, target, expectedZIP)
			requireOperationFileBytes(t, source, damaged)
			if test.read == ModeReadNormal || test.read == ModeReadD1 {
				t.Run("save does not grant another output path", func(t *testing.T) {
					out := t.TempDir()
					cases := []ExecutionOptions{
						{ArchiveAction: ArchivePrepare},
						{ArchiveAction: ArchiveExtract, VerifyRestored: true},
						{RetainDurableOutput: true, JournalPrivateStage: true},
						{EncryptedStream: true},
					}
					if test.read == ModeReadNormal {
						cases = append(cases, ExecutionOptions{})
					}
					for _, options := range cases {
						refused := openManifestVector(t, source, filepath.Join(out, "archive.zip"), test.read, options)
						if refused.ArchiveFollowUp() != nil || refused.StreamFollowUp() != nil || refused.OutputFollowUp() != nil ||
							refused.SourceDeletionAllowed() || refused.CompletionClass() == CompletionClean {
							t.Fatalf("degraded read granted another output path: %v", refused)
						}
						entries, err := os.ReadDir(out)
						if err != nil || len(entries) != 0 {
							t.Fatalf("refused operation left an output or stage: %v, %v", entries, err)
						}
					}
				})
			}
		})
	}
	for _, test := range []struct {
		name   string
		write  WriteMode
		read   Mode
		damage func([]byte) []byte
	}{{"Normal", WriteModeNormal, ModeReadNormal, damageTrailer}, {"D1", WriteModeD1, ModeReadD1, removeD1Tail}} {
		t.Run(test.name+"/bad registry", func(t *testing.T) {
			volume, _ := writeManifestVector(t, test.write, "different-body", PayloadKindManifest)
			data, err := os.ReadFile(volume)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(volume, test.damage(data), 0o600); err != nil {
				t.Fatal(err)
			}
			out := t.TempDir()
			refused := openManifestVector(t, volume, filepath.Join(out, "archive.zip"), test.read, ExecutionOptions{ArchiveAction: ArchiveSave})
			if refused.Outcome() != OutcomeOperationFailed || refused.ArchiveFollowUp() != nil || refused.SourceDeletionAllowed() {
				t.Fatalf("recovery overrode a mismatched registry: %v", refused)
			}
			entries, err := os.ReadDir(out)
			if err != nil || len(entries) != 0 {
				t.Fatalf("mismatched registry left an output or stage: %v, %v", entries, err)
			}
		})
	}
}

func TestProductionKDFExplicitRecoverySavesIntactManifestZIP(t *testing.T) {
	for _, test := range []struct {
		name  string
		write WriteMode
		read  Mode
	}{{"Normal", WriteModeNormal, ModeRecoverNormal}, {"D1", WriteModeD1, ModeRecoverD1}} {
		t.Run(test.name, func(t *testing.T) {
			volume, data := writeManifestVector(t, test.write, "platform-store", PayloadKindManifest)
			target := filepath.Join(t.TempDir(), "recovered.zip")
			result := openManifestVector(t, volume, target, test.read, ExecutionOptions{})
			if result.CompletionClass() != CompletionClean || result.ArchiveSummary().Files != 2 ||
				result.ArchiveFollowUp() != nil || result.OutputFollowUp() != nil || result.StreamFollowUp() != nil ||
				result.SourceDeletionAllowed() {
				t.Fatalf("authenticated recovery did not save only the verified ZIP: %v", result)
			}
			requireOperationFileBytes(t, target, data[56:len(data)-309])
		})
		t.Run(test.name+"/bad registry", func(t *testing.T) {
			volume, _ := writeManifestVector(t, test.write, "different-body", PayloadKindManifest)
			out := t.TempDir()
			result := openManifestVector(t, volume, filepath.Join(out, "recovered.zip"), test.read, ExecutionOptions{})
			if result.Outcome() != OutcomeOperationFailed || result.ArchiveFollowUp() != nil ||
				result.OutputFollowUp() != nil || result.StreamFollowUp() != nil || result.SourceDeletionAllowed() {
				t.Fatalf("authenticated recovery accepted a mismatched registry: %v", result)
			}
			entries, err := os.ReadDir(out)
			if err != nil || len(entries) != 0 {
				t.Fatalf("refusal left an output or stage: %v, %v", entries, err)
			}
		})
	}
}

func TestProductionKDFPreparedVerifyRestoredRequiresExtraction(t *testing.T) {
	for _, test := range []struct {
		name  string
		write WriteMode
		read  Mode
	}{{"Normal", WriteModeNormal, ModeReadNormal}, {"D1", WriteModeD1, ModeReadD1}} {
		t.Run(test.name, func(t *testing.T) {
			volume, _ := writeManifestVector(t, test.write, "platform-store", PayloadKindManifest)
			dir := t.TempDir()
			target := filepath.Join(dir, "archive.zip")
			result := openManifestVector(t, volume, target, test.read, ExecutionOptions{ArchiveAction: ArchivePrepare, VerifyRestored: true})
			followUp := result.ArchiveFollowUp()
			if followUp == nil {
				t.Fatalf("verified extraction was not prepared: %v", result)
			}
			refused := followUp.Publish(t.Context())
			if refused.PublicationAttempted() || refused.SourceDeletionAllowed() {
				t.Fatalf("ZIP save overrode required tree verification: %v", refused)
			}
			entries, err := os.ReadDir(dir)
			if err != nil || len(entries) != 0 {
				t.Fatalf("refused ZIP save left an output or stage: %v, %v", entries, err)
			}
		})
	}
}

func TestProductionKDFManifestMandatory(t *testing.T) {
	for _, v := range []struct {
		name  string
		write WriteMode
		read  Mode
	}{{"Normal", WriteModeNormal, ModeReadNormal}, {"D1", WriteModeD1, ModeReadD1}} {
		t.Run(v.name, func(t *testing.T) {
			volume, data := writeManifestVector(t, v.write, "platform-store", PayloadKind(3))
			// Exact exported bytes, including independent local/central headers.
			expected := data[56 : len(data)-309]
			for _, route := range []string{"save", "stream", "extract"} {
				t.Run(route, func(t *testing.T) {
					dir := t.TempDir()
					dest := filepath.Join(dir, "archive.zip")
					opts := ExecutionOptions{LinuxDesktopCleanup: true}
					if route == "stream" {
						opts.EncryptedStream = true
					}
					if route == "save" && v.write == WriteModeNormal {
						opts.ArchiveAction = ArchiveSave
					}
					if route == "extract" {
						opts.ArchiveAction = ArchiveExtract
						opts.VerifyRestored = true
					}
					result := openManifestVector(t, volume, dest, v.read, opts)
					if result.SourceDeletionAllowed() {
						t.Fatal("read granted deletion")
					}
					summary := result.ArchiveSummary()
					if summary.Files != 2 || summary.Directories != 2 || summary.UnpackedBytes != 3 || summary.EmptyDirectories != 1 {
						t.Fatal("missing verified archive summary", summary)
					}
					if route == "extract" && (!summary.Extracted || summary.PublishedFiles != 2 || summary.Readback != fileops.ReadbackMatch) {
						t.Fatal("tree readback report", summary)
					}
					if route == "stream" {
						if result.CompletionClass() != CompletionStreamPending {
							t.Fatalf("stream refused %v", result)
						}
						out, err := os.Create(dest)
						if err != nil {
							t.Fatal(err)
						}
						action := result.StreamFollowUp().StreamTo(t.Context(), out)
						if err = out.Close(); err != nil || action.Code() != OutputActionSaved {
							t.Fatal("stream failed", err, action.Code())
						}
					} else if result.CompletionClass() != CompletionClean {
						t.Fatalf("read failed %v", result)
					}
					if route == "extract" {
						root := filepath.Join(dir, "archive")
						restored, err := os.ReadFile(filepath.Join(root, "docs", "β.txt"))
						if err != nil || string(restored) != "abc" {
							t.Fatal("missing content", err)
						}
						empty, err := os.ReadDir(filepath.Join(root, "docs", "empty"))
						if err != nil || len(empty) != 0 {
							t.Fatal("missing empty directory", err)
						}
						info, e := os.Stat(filepath.Join(root, "docs", "β.txt"))
						if e != nil || runtime.GOOS == "linux" && !info.ModTime().Equal(time.Unix(981173107, 123456000)) {
							t.Fatal("manifest timestamp lost on real extraction", e)
						}
						return
					}
					saved, err := os.ReadFile(dest)
					if err != nil || !bytes.Equal(saved, expected) {
						t.Fatal("export included registry or changed ZIP bytes", err)
					}
				})
			}
			t.Run("wrong-body", func(t *testing.T) {
				malformed, _ := writeManifestVector(t, v.write, "different-body", PayloadKind(3))
				dir := t.TempDir()
				for _, opts := range []ExecutionOptions{{ArchiveAction: ArchiveExtract}, {EncryptedStream: true}, {}} {
					result := openManifestVector(t, malformed, filepath.Join(dir, "out.zip"), v.read, opts)
					if result.CompletionClass() == CompletionClean || result.Outcome() == OutcomeSuccess || result.ArchiveFollowUp() != nil || result.StreamFollowUp() != nil || result.SourceDeletionAllowed() {
						t.Fatal("bad registry authorized ordinary output", result)
					}
					entries, err := os.ReadDir(dir)
					if err != nil || len(entries) != 0 {
						t.Fatal("unexpected output before manifest validation", err, len(entries))
					}
				}
			})
		})
	}
}

func TestProductionKDFRawMagicNeverInfersArchive(t *testing.T) {
	volume, data := writeManifestVector(t, WriteModeNormal, "different-plan", PayloadKindRaw)
	dest := filepath.Join(t.TempDir(), "data")
	result := openManifestVector(t, volume, dest, ModeReadNormal, ExecutionOptions{})
	saved, err := os.ReadFile(dest)
	if result.CompletionClass() != CompletionClean || err != nil || !bytes.Equal(data, saved) {
		t.Fatal("magic changed raw data contract", err, result)
	}
}

func TestProductionKDFD1VerifyRejectsWrongManifestEvenAfterPayloadAuthentication(t *testing.T) {
	for _, name := range []string{"store", "different-body"} {
		t.Run(name, func(t *testing.T) {
			volume, _ := writeManifestVector(t, WriteModeD1, name, PayloadKind(3))
			f, err := os.Open(volume)
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			t.Setenv("TMPDIR", dir)
			report := VerifyD1(t.Context(), &D1VerifyRequest{Source: f, Factors: manifestFactors()})
			if report.Front() != D1CheckPassed || report.Tail() != D1CheckPassed || report.Pair() != D1CheckPassed || report.Payload() != D1CheckPassed {
				t.Fatal("valid outer report was lost", report.Outcome(), report.Stage())
			}
			if report.Verified() != (name == "store") {
				t.Fatalf("incorrect whole verification status: verified=%v", report.Verified())
			}
			if name == "store" && (report.Registry() != D1CheckPassed || report.ArchiveSummary().Files != 2) || name == "different-body" && report.Registry() != D1CheckFailed {
				t.Fatal("missing registry evidence")
			}
			files, err := os.ReadDir(dir)
			if err != nil || len(files) != 0 {
				t.Fatal("D1 verifier left a private stage", err)
			}
		})
	}
}

// A completed write on its own cannot justify deleting the only source.
// Even a valid external PCV3 can contain an inconsistent inner archive.
func TestArchiveWriteNeedsFullReadbackForRemoval(t *testing.T) {
	_, _ = writeManifestVector(t, WriteModeNormal, "store", PayloadKind(3))
}
