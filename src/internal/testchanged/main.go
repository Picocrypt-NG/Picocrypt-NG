// Command testchanged runs affected packages from the default native Go test suite.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

const tags = "migrated_fynedo"

func main() {
	list := flag.Bool("list", false, "print selected import paths without running tests")
	base := flag.String("base", "", "include branch changes since the merge base with this ref")
	flag.Parse()
	if flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "unexpected arguments:", flag.Args())
		os.Exit(2)
	}
	if err := run(*base, *list); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func output(dir, name string, args ...string) ([]byte, error) {
	cmd := exec.Command(name, args...)
	cmd.Dir, cmd.Stderr = dir, os.Stderr
	return cmd.Output()
}

func changedPaths(root, base string) ([]string, string, error) {
	raw, err := output(root, "git", "status", "--porcelain=v1", "--no-renames", "-z", "--untracked-files=all")
	if err != nil {
		return nil, "", err
	}
	paths := map[string]bool{}
	for entry := range bytes.SplitSeq(raw, []byte{0}) {
		if len(entry) > 3 {
			paths[string(entry[3:])] = true // XY followed by a space and the raw path.
		}
	}
	if base == "" && len(paths) != 0 {
		return slices.Sorted(maps.Keys(paths)), "working tree", nil
	}
	if base == "" {
		base = "origin/main"
	}
	ref, err := output(root, "git", "rev-parse", "--verify", "--end-of-options", base+"^{commit}")
	if err != nil {
		return nil, "", fmt.Errorf("cannot resolve base %q; supply --base with a local commit or ref: %w", base, err)
	}
	common, err := output(root, "git", "merge-base", "HEAD", strings.TrimSpace(string(ref)))
	if err != nil {
		return nil, "", fmt.Errorf("find merge base with %q: %w", base, err)
	}
	diff, err := output(root, "git", "diff", "--name-only", "--no-renames", "-z", strings.TrimSpace(string(common)), "HEAD", "--")
	if err != nil {
		return nil, "", err
	}
	for entry := range bytes.SplitSeq(diff, []byte{0}) {
		if len(entry) != 0 {
			paths[string(entry)] = true
		}
	}
	return slices.Sorted(maps.Keys(paths)), fmt.Sprintf("merge base with %q and working tree", base), nil
}

type goPackage struct {
	Dir, ImportPath                                      string
	Imports, TestImports, XTestImports                   []string
	EmbedPatterns, TestEmbedPatterns, XTestEmbedPatterns []string
	IgnoredGoFiles, IgnoredOtherFiles                    []string
}

func listPackages(root string) ([]goPackage, error) {
	const fields = "Dir,ImportPath,Imports,TestImports,XTestImports,EmbedPatterns,TestEmbedPatterns,XTestEmbedPatterns,IgnoredGoFiles,IgnoredOtherFiles"
	raw, err := output(filepath.Join(root, "src"), "go", "list", "-mod=readonly", "-tags", tags, "-json="+fields, "./...")
	if err != nil {
		return nil, fmt.Errorf("load Go package graph: %w", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	var packages []goPackage
	for {
		var pkg goPackage
		if err := decoder.Decode(&pkg); err != nil {
			if err == io.EOF {
				return packages, nil
			}
			return nil, err
		}
		dir, err := filepath.Rel(root, pkg.Dir)
		if err != nil {
			return nil, err
		}
		pkg.Dir = filepath.ToSlash(dir)
		packages = append(packages, pkg)
	}
}

type selection struct {
	packages map[string]bool // true when external inputs require an uncached run
	notes    map[string]bool
}

func (s selection) names() []string { return slices.Sorted(maps.Keys(s.packages)) }

func (s selection) add(pkg string, uncached bool) {
	if pkg != "" {
		s.packages[pkg] = s.packages[pkg] || uncached
	}
}

func selectPackages(packages []goPackage, changed []string) selection {
	selected := selection{map[string]bool{}, map[string]bool{}}
	byDir := make(map[string]string)
	ignored := map[string]bool{}
	reverse := map[string][]string{}
	for _, pkg := range packages {
		byDir[pkg.Dir] = pkg.ImportPath
		for _, dep := range pkg.Imports {
			reverse[dep] = append(reverse[dep], pkg.ImportPath)
		}
		for _, file := range slices.Concat(pkg.IgnoredGoFiles, pkg.IgnoredOtherFiles) {
			ignored[path.Join(pkg.Dir, file)] = true
		}
	}
	code := map[string]bool{}
	full := func(reason string, uncached bool) {
		selected.notes[reason+"; selecting the full host suite"] = true
		for _, pkg := range packages {
			selected.add(pkg.ImportPath, uncached)
		}
	}
	for _, file := range changed {
		owner := byDir[path.Dir(file)]
		fixtureDir, _, fixture := strings.Cut(file, "/testdata/")
		embedded := false
		for _, pkg := range packages {
			rel, ok := strings.CutPrefix(file, pkg.Dir+"/")
			if !ok {
				continue
			}
			if matchesEmbed(pkg.EmbedPatterns, rel) {
				code[pkg.ImportPath], embedded = true, true
			}
			if matchesEmbed(pkg.TestEmbedPatterns, rel) || matchesEmbed(pkg.XTestEmbedPatterns, rel) {
				selected.add(pkg.ImportPath, false)
				embedded = true
			}
		}
		if ignored[file] {
			selected.notes["some changed sources are excluded by this host or its build tags"] = true
		}
		switch {
		case fixture && (fixtureDir == "src" || fixtureDir == "src/internal/fileops" || fixtureDir == "src/internal/pcv3operation/internal/pcv3"):
			full("shared fixtures can be read by subprocesses outside the test cache", true)
		case fixture && byDir[fixtureDir] != "":
			selected.add(byDir[fixtureDir], true)
			selected.notes["rerunning tests for changed package fixtures without the cache"] = true
		case owner != "" && strings.HasSuffix(file, "_test.go"):
			selected.add(owner, false)
		case owner != "" && isGoSource(file):
			code[owner] = true
			if path.Dir(file) == "src/internal/ui" {
				selected.add(byDir["src/internal/distmeta"], false) // Reads UI sources directly.
			}
			if path.Dir(file) == "src/cmd/picocrypt" {
				selected.add(byDir["src/internal/cli"], true) // Builds the CLI in a subprocess.
			}
		case file == "src/go.mod" || file == "src/go.sum" || file == "go.work" || file == "go.work.sum":
			full("module inputs", false)
			selected.add(byDir["src/internal/workflowpolicy"], true) // Also runs Go tools in child processes.
		case repositoryContract(file):
			selected.notes["checking repository inputs with uncached Go contract tests; native builds and external tooling run separately"] = true
			selected.add(byDir["src/internal/workflowpolicy"], true)
			selected.add(byDir["src/internal/distmeta"], true)
			if file == "VERSION" {
				selected.add(byDir["src/cmd/picocrypt"], true)
			}
		case !embedded:
			full("unclassified or removed input may have untracked consumers", true)
		}
	}
	// Production edges propagate changes into importers' binaries. Test-only
	// imports affect the importing test binary and do not propagate beyond it.
	queue := slices.Collect(maps.Keys(code))
	for len(queue) != 0 {
		pkg := queue[0]
		queue = queue[1:]
		for _, importer := range reverse[pkg] {
			if !code[importer] {
				code[importer] = true
				queue = append(queue, importer)
			}
		}
	}
	if code[byDir["src/internal/processsecurity"]] {
		selected.add(byDir["src/internal/cli"], true) // Linked by cmd/picocrypt but not by its CLI test driver.
	}
	for _, pkg := range packages {
		if code[pkg.ImportPath] || slices.ContainsFunc(slices.Concat(pkg.TestImports, pkg.XTestImports), func(dep string) bool { return code[dep] }) {
			selected.add(pkg.ImportPath, false)
		}
	}
	return selected
}

// Patterns still cover removed assets. A pattern matching a directory also
// embeds its subtree; including hidden entries conservatively is harmless.
func matchesEmbed(patterns []string, rel string) bool {
	for _, pattern := range patterns {
		pattern = strings.TrimPrefix(pattern, "all:")
		for name := rel; name != "."; name = path.Dir(name) {
			if ok, _ := path.Match(pattern, name); ok {
				return true
			}
		}
	}
	return false
}

func repositoryContract(file string) bool {
	switch file {
	case "VERSION", "mise.toml", "hk.pkl", "src/FyneApp.toml", "src/README.md", "src/internal/argon2/UPSTREAM.json":
		return true
	}
	dir, _, _ := strings.Cut(file, "/")
	switch dir {
	case ".github", "android", "dist", "docs", "fastlane", "verification":
		return true
	}
	return path.Dir(file) == "." && path.Ext(file) == ".md"
}

func isGoSource(file string) bool {
	switch strings.ToLower(path.Ext(file)) {
	case ".go", ".c", ".h", ".cc", ".cpp", ".cxx", ".m", ".mm", ".s", ".syso", ".f", ".for", ".f90", ".swig", ".swigcxx":
		return true
	}
	return false
}

func run(base string, list bool) error {
	raw, err := output("", "git", "rev-parse", "--show-toplevel")
	if err != nil {
		return err
	}
	root := strings.TrimSuffix(string(raw), "\n")
	changed, scope, err := changedPaths(root, base)
	if err != nil {
		return err
	}
	if len(changed) == 0 {
		fmt.Fprintf(os.Stderr, "No changes in %s.\n", scope)
		return nil
	}
	packages, err := listPackages(root)
	if err != nil {
		return err
	}
	selected := selectPackages(packages, changed)
	names := selected.names()
	fmt.Fprintf(os.Stderr, "%s: %d changed paths, %d/%d host Go packages (tags %s).\n", scope, len(changed), len(names), len(packages), tags)
	for _, note := range slices.Sorted(maps.Keys(selected.notes)) {
		fmt.Fprintln(os.Stderr, note)
	}
	if list {
		for _, name := range names {
			fmt.Println(name)
		}
		return nil
	}
	var result error
	for _, uncached := range []bool{false, true} {
		args := []string{"test", "-mod=readonly", "-p", "1", "-tags", tags}
		if uncached {
			args = append(args, "-count=1")
		}
		start := len(args)
		for _, name := range names {
			if selected.packages[name] == uncached {
				args = append(args, name)
			}
		}
		if len(args) > start {
			cmd := exec.Command("go", args...)
			cmd.Dir, cmd.Stdout, cmd.Stderr = filepath.Join(root, "src"), os.Stdout, os.Stderr
			result = errors.Join(result, cmd.Run())
		}
	}
	return result
}
