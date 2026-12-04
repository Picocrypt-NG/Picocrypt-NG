package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestSelectPackagesFollowsProductionAndTestImports(t *testing.T) {
	packages := []goPackage{
		{Dir: "src/leaf", ImportPath: "p/leaf"},
		{Dir: "src/middle", ImportPath: "p/middle", Imports: []string{"p/leaf"}},
		{Dir: "src/top", ImportPath: "p/top", Imports: []string{"p/middle"}},
		{Dir: "src/external", ImportPath: "p/external", XTestImports: []string{"p/middle"}},
		{Dir: "src/tester", ImportPath: "p/tester", TestImports: []string{"p/leaf"}},
		{Dir: "src/unrelated", ImportPath: "p/unrelated", Imports: []string{"p/tester"}},
	}
	for _, test := range []struct {
		path string
		want []string
	}{
		{"src/leaf/leaf.go", []string{"p/external", "p/leaf", "p/middle", "p/tester", "p/top"}},
		{"src/leaf/leaf_test.go", []string{"p/leaf"}},
		{"src/leaf/testdata/input", []string{"p/leaf"}},
		{"src/removed/only.go", []string{"p/external", "p/leaf", "p/middle", "p/tester", "p/top", "p/unrelated"}},
		{"src/testdata/golden/fixture", []string{"p/external", "p/leaf", "p/middle", "p/tester", "p/top", "p/unrelated"}},
	} {
		t.Run(test.path, func(t *testing.T) {
			plan := selectPackages(packages, []string{test.path})
			if got := plan.names(); !slices.Equal(got, test.want) {
				t.Fatalf("changed %q selected %v, want %v", test.path, got, test.want)
			}
			if test.path == "src/leaf/testdata/input" && !plan.packages["p/leaf"] {
				t.Fatal("package-local fixture must rerun tests that may read it in a subprocess")
			}
			if test.path == "src/testdata/golden/fixture" {
				for name, uncached := range plan.packages {
					if !uncached {
						t.Errorf("shared fixture reused cached test result for %s", name)
					}
				}
			}
		})
	}
}

func TestEmbeddedFileSelectsEveryOwnerAndProductionConsumers(t *testing.T) {
	packages := []goPackage{
		{Dir: "src/outer", ImportPath: "p/outer", EmbedPatterns: []string{"all:inner/assets"}},
		{Dir: "src/importer", ImportPath: "p/importer", Imports: []string{"p/outer"}},
		{Dir: "src/outer/inner", ImportPath: "p/inner", XTestEmbedPatterns: []string{"assets/*.txt"}},
		{Dir: "src/other", ImportPath: "p/other", Imports: []string{"p/inner"}},
	}
	plan := selectPackages(packages, []string{"src/outer/inner/assets/removed.txt"})
	if want := []string{"p/importer", "p/inner", "p/outer"}; !slices.Equal(plan.names(), want) {
		t.Fatalf("embedded fixture selected %v, want %v", plan.names(), want)
	}
}

func TestVersionAndSubprocessInputsBypassOnlyRelevantCaches(t *testing.T) {
	packages := []goPackage{
		{Dir: "src/cmd/picocrypt", ImportPath: "p/cmd"},
		{Dir: "src/internal/distmeta", ImportPath: "p/dist"},
		{Dir: "src/internal/workflowpolicy", ImportPath: "p/policy"},
		{Dir: "src/internal/cli", ImportPath: "p/cli"},
		{Dir: "src/other", ImportPath: "p/other"},
	}
	files := []string{"VERSION", "src/cmd/picocrypt/main_cli.go", "src/internal/workflowpolicy/policy_test.go", "src/other/demo_test.go"}
	plan := selectPackages(packages, files)
	for _, pkg := range packages {
		forced, selected := plan.packages[pkg.ImportPath]
		if !selected || forced != (pkg.ImportPath != "p/other") {
			t.Errorf("%s selected=%t uncached=%t", pkg.ImportPath, selected, forced)
		}
	}
}

func TestGitScopePrefersDirtyPathsAndPreservesRenames(t *testing.T) {
	dir := t.TempDir()
	// Git hooks can export an index or worktree that belongs to the caller.
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(key, "GIT_") {
			t.Setenv(key, "")
			if err := os.Unsetenv(key); err != nil {
				t.Fatal(err)
			}
		}
	}
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %s (%v)", args, out, err)
		}
	}
	write := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	check := func(ref string, want ...string) {
		t.Helper()
		got, _, err := changedPaths(dir, ref)
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("base %q: paths %q, error %v; want %q", ref, got, err, want)
		}
	}
	git("init", "--quiet", "-b", "main")
	git("config", "user.name", "Test")
	git("config", "user.email", "test@example.invalid")
	write("original", "base")
	write("tracked", "base")
	git("add", ".")
	git("commit", "-qm", "base")
	git("update-ref", "refs/remotes/origin/main", "HEAD")
	check("")
	write("branch", "committed")
	git("add", "branch")
	git("commit", "-qm", "branch change")
	check("", "branch")
	git("mv", "original", "renamed")
	write("tracked", "unstaged")
	write("-untracked space", "new")
	check("", "-untracked space", "original", "renamed", "tracked")
	check("HEAD^", "-untracked space", "branch", "original", "renamed", "tracked")
}
