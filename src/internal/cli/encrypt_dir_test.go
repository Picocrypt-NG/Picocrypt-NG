package cli

import (
	"os"
	"path/filepath"
	"testing"
)

// TestEncryptDirectoryProducesZip is the CLI-side regression for issue #130.
//
// The desktop UI labels a dropped folder "Zip and Encrypt" and names the output
// "<name>.zip.pcv"; the headless CLI takes the symmetric path (a directory input
// is recorded in OnlyFolders, see encrypt.go IsDir branch). A folder holding a
// single file used to skip zipping because the decision only looked at file
// count, so decryption produced a ".zip"-named file whose bytes were the raw
// inner file and which no unzip tool could extract.
//
// This exercises the real `encrypt`/`decrypt` commands end to end so the wiring
// (IsDir -> OnlyFolders -> volume zip decision) is covered on every CI platform,
// not just through the volume package directly. It must fail before the fix.
func TestEncryptDirectoryProducesZip(t *testing.T) {
	resetEncryptFlagsForDirTest()
	resetDecryptFlagsForDirTest()
	t.Cleanup(resetEncryptFlagsForDirTest)
	t.Cleanup(resetDecryptFlagsForDirTest)

	tmpDir := t.TempDir()

	// A folder ("test_dir") containing exactly one file, mirroring the issue.
	folder := filepath.Join(tmpDir, "test_dir")
	if err := os.MkdirAll(filepath.Join(folder, "empty", "nested"), 0o755); err != nil {
		t.Fatalf("create folder: %v", err)
	}
	innerContent := []byte("hello world\n")
	innerPath := filepath.Join(folder, "hello.txt")
	if err := os.WriteFile(innerPath, innerContent, 0o644); err != nil {
		t.Fatalf("write inner file: %v", err)
	}

	encryptedPath := filepath.Join(tmpDir, "encrypted.zip.pcv")
	decryptedPath := filepath.Join(tmpDir, "decrypted.zip")
	extracted := filepath.Join(tmpDir, "extracted")
	if err := os.Mkdir(extracted, 0o700); err != nil {
		t.Fatal(err)
	}

	// Encrypt the directory through the real CLI command.
	encOutput = encryptedPath
	encPassword = "pw"
	encQuiet = true
	encYes = true
	requireNativePCV3FileError(t, encryptCmd.RunE(encryptCmd, []string{folder}))

	// Authenticate and extract the PCV3 archive through the real CLI follow-up.
	decOutput = decryptedPath
	decPCV3Factors = "password"
	decPCV3Archive = "extract"
	decPCV3ExtractTo = extracted
	decPassword = "pw"
	decQuiet = true
	decYes = true
	requireNativePCV3FileError(t, decryptCmd.RunE(decryptCmd, []string{encryptedPath}))

	empty, err := os.Stat(filepath.Join(extracted, "test_dir", "empty", "nested"))
	if err != nil || !empty.IsDir() {
		t.Fatalf("restored empty directory = %v, %v", empty, err)
	}
	got, err := os.ReadFile(filepath.Join(extracted, "test_dir", "hello.txt"))
	if err != nil || string(got) != string(innerContent) {
		t.Fatalf("extracted directory payload = %q, %v", got, err)
	}
}

// resetEncryptFlagsForDirTest clears the package-level encrypt flags this test
// touches so leftover state from other tests (or this one) cannot bleed in.
func resetEncryptFlagsForDirTest() {
	encGlob = nil
	encLegacyInputs = nil
	encOutput = ""
	encPassword = ""
	encPasswordStdin = false
	encPasswordFD = -1
	encKeyfiles = nil
	encKeyfileOrder = false
	encPCV3 = true
	encComments = ""
	encCommentFile = ""
	encParanoid = false
	encReedSolomon = false
	encDeniability = false
	encCompress = false
	encSplit = false
	encSplitSize = 0
	encSplitUnit = "MiB"
	encQuiet = false
	encYes = false
	encFollowSymlinks = false
	for _, name := range []string{"password", "password-stdin", "password-fd", "pcv3", "comments", "comment-file", "split-size", "split-unit"} {
		if flag := encryptCmd.Flags().Lookup(name); flag != nil {
			flag.Changed = false
		}
	}
}

// resetDecryptFlagsForDirTest clears the package-level decrypt flags this test
// touches so leftover state cannot bleed in.
func resetDecryptFlagsForDirTest() {
	decPCV3Factors = ""
	decPCV3Format = ""
	decPCV3Action = ""
	decPCV3Order = ""
	decPCV3Role = ""
	decPCV3Archive = ""
	decPCV3ExtractTo = ""
	decVerifyRestored = false
	decLegacyInputs = nil
	decOutput = ""
	decPassword = ""
	decPasswordStdin = false
	decPasswordFD = -1
	decKeyfiles = nil
	decForce = false
	decVerifyFirst = false
	decNoComments = false
	decAutoUnzip = false
	decSameLevel = false
	decRecombine = false
	decDeniability = false
	decQuiet = false
	decYes = false
	for _, name := range []string{"password", "password-stdin", "password-fd"} {
		if flag := decryptCmd.Flags().Lookup(name); flag != nil {
			flag.Changed = false
		}
	}
}
