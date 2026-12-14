package volume

import (
	"Picocrypt-NG/internal/fileops"
	"archive/zip"
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestArchivePreparationRejectsDestinationInsideSelectedTree(t *testing.T) {
	dir := t.TempDir()
	tree := filepath.Join(dir, "tree")
	child := filepath.Join(tree, "child")
	if err := os.MkdirAll(child, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(child, "file.txt")
	if err := os.WriteFile(path, []byte("public fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []struct {
		name        string
		parent      string
		compress    bool
		deniability bool
	}{
		{name: "Normal Store", parent: tree},
		{name: "D1 Deflate inside child", parent: child, compress: true, deniability: true},
		{name: "aliased destination", parent: filepath.Join(dir, "alias")},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			if scenario.name == "aliased destination" {
				if err := os.Symlink(child, scenario.parent); err != nil {
					t.Skipf("host cannot create directory aliases: %v", err)
				}
			}
			budget := fileops.NewZIPResourceBudget()
			result, err := PrepareEncryptInput(t.Context(), EncryptInputRequest{
				PCV3: true, InputFile: path, InputFiles: []string{path}, OnlyFolders: []string{tree},
				OutputFile: filepath.Join(scenario.parent, "archive.pcv"), ZIPBudget: budget,
				Compress: scenario.compress, Deniability: scenario.deniability,
			})
			if result != nil {
				_ = result.Close()
			}
			if result != nil || !errors.Is(err, errArchiveOutputInsideSelection) || budget.CurrentBytes() != 0 {
				t.Fatalf("nested output was admitted or retained an archive workspace: %v", err)
			}
			files, err := os.ReadDir(scenario.parent)
			if err != nil || len(files) != 1 {
				t.Fatalf("nested destination changed before refusal: %v %v", files, err)
			}
			if got, err := os.ReadFile(path); err != nil || string(got) != "public fixture" {
				t.Fatalf("original file changed: %v", err)
			}
		})
	}
}

// A valid ZIP and its CRCs only cover the members supplied to the writer.
// The selected folder, including its empty leaves, is an independent obligation.
func TestArchivePlanRejectsMissingMemberBeforeZIP(t *testing.T) {
	for _, omit := range []string{"same-size.txt", "empty", "second empty root", "explicit"} {
		t.Run(omit, func(t *testing.T) {
			parent := t.TempDir()
			tree := filepath.Join(parent, "tree")
			extra := filepath.Join(parent, "extra")
			leaf := filepath.Join(tree, "empty")
			for _, dir := range []string{tree, extra, leaf} {
				if err := os.Mkdir(dir, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			first, second, explicit := filepath.Join(tree, "one.txt"), filepath.Join(tree, "same-size.txt"), filepath.Join(parent, "outside")
			for _, name := range []string{first, second, explicit} {
				if err := os.WriteFile(name, []byte("abc"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			budget := fileops.NewZIPResourceBudget()
			req := EncryptInputRequest{
				PCV3: true, OutputFile: filepath.Join(parent, "result.pcv"), ZIPBudget: budget,
				OnlyFolders: []string{tree, extra}, OnlyFiles: []string{explicit},
			}
			omitted := map[string]string{"same-size.txt": second, "empty": leaf, "second empty root": extra, "explicit": explicit}[omit]
			var original []fileops.ZIPInputCandidate
			for _, root := range []string{tree, extra, explicit} {
				if err := fileops.WalkZIPInputCandidates(t.Context(), root, budget, func(c fileops.ZIPInputCandidate, err error) error {
					if err != nil {
						return err
					}
					if c.IsEmptyDirectory() || c.Info.Mode().IsRegular() {
						original = append(original, c)
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
			}
			if len(original) != 5 {
				t.Fatal("incomplete test selection")
			}
			for _, c := range original {
				if c.Path == omitted {
					continue
				}
				id, err := c.Capture(false)
				if err != nil {
					t.Fatal(err)
				}
				req.InputFiles = append(req.InputFiles, c.Path)
				req.InputIdentities = append(req.InputIdentities, id)
			}
			prepared, err := PrepareEncryptInput(t.Context(), req)
			if prepared != nil {
				payload, e := io.ReadAll(prepared.Reader())
				if closeErr := prepared.Close(); e == nil {
					e = closeErr
				}
				if e == nil {
					if unchecked, ze := zip.NewReader(bytes.NewReader(payload), int64(len(payload))); ze == nil {
						for _, member := range unchecked.File {
							in, e := member.Open()
							if e != nil {
								t.Fatal(e)
							}
							_, e = io.Copy(io.Discard, in)
							if e = errors.Join(e, in.Close()); e != nil {
								t.Fatal(e)
							}
						}
						t.Log("ordinary ZIP CRCs passed for an incomplete selection")
					}
					t.Fatal("preparation accepted an incomplete selection")
				}
				err = e
			}
			if !errors.Is(err, fileops.ErrArchiveSelectionChanged) {
				t.Fatalf("expected selection reconciliation failure, got %v", err)
			}
			if budget.CurrentBytes() != 0 {
				t.Fatal("leaked archive budget")
			}
			if _, e := os.Stat(req.OutputFile); !errors.Is(e, os.ErrNotExist) {
				t.Fatal("published incomplete output")
			}
		})
	}
}

func TestArchivePreparationChoosesDirectStoreOnlyWithExactInput(t *testing.T) {
	for _, mode := range []string{"normal", "normal-split", "normal-deflate", "d1", "staged"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			names := []string{filepath.Join(dir, "one"), filepath.Join(dir, "two")}
			for _, name := range names {
				if err := os.WriteFile(name, []byte("body"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			budget := fileops.NewZIPResourceBudget()
			request := EncryptInputRequest{
				PCV3: true, InputFile: names[0], InputFiles: names, OnlyFiles: names, ZIPBudget: budget, OutputFile: filepath.Join(dir, "out.pcv"),
				Deniability: mode == "d1", Compress: mode == "normal-deflate", Split: mode == "normal-split",
			}
			releases := 0
			if mode == "staged" {
				request.ReleaseStagedCopies = func() bool { releases++; return true }
			}
			prepared, err := PrepareEncryptInput(t.Context(), request)
			if err != nil {
				t.Fatal(err)
			}
			defer prepared.Close()
			direct := mode == "normal" || mode == "normal-split"
			if prepared.PayloadKind() != 3 || (prepared.File() == nil) != direct {
				t.Fatalf("wrong archive route kind=%v direct=%v", prepared.PayloadKind(), prepared.File() == nil)
			}
			if (mode == "staged") != (releases == 1) {
				t.Fatal("wrong staging handoff")
			}
			list, err := os.ReadDir(dir)
			if err != nil || direct && len(list) != 2 {
				t.Fatalf("intermediate storage %v %v", len(list), err)
			}
			n := prepared.Length()
			data, err := io.ReadAll(prepared.Reader())
			if err != nil || uint64(len(data)) != n {
				t.Fatal("declared logical length disagrees", err)
			}
			m, err := fileops.VerifyArchive(t.Context(), bytes.NewReader(data), int64(n), budget)
			if err != nil {
				t.Fatal(err)
			}
			if m.Summary().Files != 2 || m.Summary().UnpackedBytes != 8 {
				t.Fatal("incomplete archive")
			}
			if err = errors.Join(m.Close(), prepared.Close()); err != nil || budget.CurrentBytes() != 0 {
				t.Fatal("unreleased archive storage", err)
			}
			list, err = os.ReadDir(dir)
			if err != nil || len(list) != 2 {
				t.Fatalf("preparation residue %v %v", len(list), err)
			}
		})
	}
}

func TestArchiveProducerFailureBeforeNormalPublication(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "selected")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(root, "file")
	if err := os.WriteFile(src, []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	budget := fileops.NewZIPResourceBudget()
	req := EncryptInputRequest{PCV3: true, InputFile: src, InputFiles: []string{src}, OnlyFolders: []string{root}, OutputFile: filepath.Join(parent, "out.pcv"), ZIPBudget: budget}
	prepared, err := PrepareEncryptInput(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	defer prepared.Close()
	if err = os.WriteFile(filepath.Join(root, "late"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err = io.Copy(io.Discard, prepared.Reader()); !errors.Is(err, fileops.ErrArchiveSelectionChanged) {
		t.Fatalf("producer reported clean EOF despite changed tree: %v", err)
	}
	if err = prepared.Close(); err != nil || budget.CurrentBytes() != 0 {
		t.Fatal("producer not settled", err)
	}
	if _, err = os.Stat(req.OutputFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unexpected output")
	}
}

func TestArchiveSelectionCannotShrinkToBareFile(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "one")
	if err := os.WriteFile(src, []byte("bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	prepared, err := PrepareEncryptInput(t.Context(), EncryptInputRequest{PCV3: true, InputFile: src, InputFiles: []string{src}, OnlyFiles: []string{src, filepath.Join(dir, "two")}, OutputFile: filepath.Join(dir, "out")})
	if prepared != nil {
		_ = prepared.Close()
		t.Fatal("partial selection became a single raw payload")
	}
	if !errors.Is(err, fileops.ErrArchiveSelectionChanged) {
		t.Fatal(err)
	}
}

func TestPreparedRawProviderChecksFirstReadBeforeEOF(t *testing.T) {
	for _, changed := range []bool{false, true} {
		dir := t.TempDir()
		src := filepath.Join(dir, "input")
		body := []byte("original")
		if err := os.WriteFile(src, body, 0o600); err != nil {
			t.Fatal(err)
		}
		h := fileops.NewArchiveFingerprintWriter(int64(len(body)))
		if !h.Append(body) {
			t.Fatal("input")
		}
		stamp, ok := h.Finish(int64(len(body)), time.Time{})
		if !ok {
			t.Fatal("fingerprint")
		}
		if changed {
			if err := os.WriteFile(src, []byte("modified"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		evidence := &fileops.ArchiveEvidence{Files: map[string]fileops.ArchiveFingerprint{src: stamp}}
		p, err := PrepareEncryptInput(t.Context(), EncryptInputRequest{PCV3: true, InputFile: src, OutputFile: filepath.Join(dir, "output"), ArchiveEvidence: evidence})
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(p.Reader())
		if changed != errors.Is(err, fileops.ErrArchiveSelectionChanged) || !changed && (err != nil || !bytes.Equal(got, body)) {
			t.Fatal("raw staging integrity", err)
		}
		if p.PayloadKind() != 1 || p.Length() != uint64(len(body)) {
			t.Fatal("raw content unexpectedly wrapped")
		}
		if e := p.Close(); e != nil {
			t.Fatal(e)
		}
	}
}
