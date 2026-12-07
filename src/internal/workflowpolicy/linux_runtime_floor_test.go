package workflowpolicy

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestNativeLinuxToolchainsUseJammyLibc(t *testing.T) {
	const root = ".github/toolchains/linux-release/"
	var manifest struct {
		UbuntuVersion string `json:"ubuntu_version"`
		GLIBC         string `json:"glibc"`
	}
	if err := json.Unmarshal([]byte(mustReadRepoFile(t, root+"manifest.json")), &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.UbuntuVersion != "22.04" || manifest.GLIBC != "2.35" {
		t.Errorf("native artifact baseline is Ubuntu %q / glibc %q, want Ubuntu 22.04 / glibc 2.35", manifest.UbuntuVersion, manifest.GLIBC)
	}
	for _, arch := range []string{"amd64", "arm64"} {
		t.Run(arch, func(t *testing.T) {
			versions := make(map[string]string)
			for line := range strings.SplitSeq(mustReadRepoFile(t, root+"os-packages-"+arch+".lock"), "\n") {
				fields := strings.Split(line, "\t")
				if len(fields) >= 3 && fields[2] == arch {
					versions[fields[0]] = fields[1]
				}
			}
			for _, name := range []string{"libc6", "libc6-dev"} {
				if v := versions[name]; !strings.HasPrefix(v, "2.35-") {
					t.Errorf("locked %s %s version %q will not build the Jammy ABI", arch, name, v)
				}
			}
		})
	}
}

// PR packages should encounter ABI drift before merge. The release host can
// be newer: compilation and ABI checks there run in the locked build image.
func TestLinuxPackagesValidateOriginalELFsAndInstalledDeb(t *testing.T) {
	pr := mustJob(t, mustReadWorkflowDoc(t, ".github/workflows/pr-test-build-linux.yml"), "build")
	runners := map[string]string{}
	for _, lane := range pr.Strategy.Matrix.Include {
		runners[lane.Arch] = lane.Runner
	}
	if pr.RunsOn != "${{ matrix.runner }}" || !reflect.DeepEqual(runners, map[string]string{"amd64": "ubuntu-22.04", "arm64": "ubuntu-22.04-arm"}) {
		t.Errorf("PR artifact builds must exercise the native Jammy floor; got %s, %v", pr.RunsOn, runners)
	}
	const preflight = ".github/scripts/prepare-linux-binaries.sh"
	const smoke = ".github/scripts/check-ubuntu-deb.sh"
	release := mustReadCompositeActionDoc(t, ".github/actions/build-linux/action.yml")
	for _, tc := range []struct {
		source string
		steps  []workflowStep
	}{
		{"matrix", pr.Steps}, {"inputs", release.Runs.Steps},
	} {
		t.Run(tc.source, func(t *testing.T) {
			findRun := func(fragment string) int {
				t.Helper()
				i := slices.IndexFunc(tc.steps, func(step workflowStep) bool { return strings.Contains(step.Run, fragment) })
				if i < 0 {
					t.Fatalf("no build step runs %q", fragment)
				}
				return i
			}
			pre, pack, deb, smokeTest := findRun(preflight), findRun("--lzma "), findRun("dpkg-deb -Zxz --build"), findRun(smoke)
			if findRun("go build ") >= pre || pre >= pack || pack >= deb || deb >= smokeTest {
				t.Fatal("check both newly built ELF files before compression, then test the assembled Debian package")
			}
			step := tc.steps[pre]
			s := tc.steps[smokeTest]
			if step.If != "" || step.ContinueOnError == true || s.If != tc.steps[deb].If || s.ContinueOnError == true {
				t.Fatal("each native build must enforce its ABI check; the .deb producer must also enforce the installation test")
			}
		})
	}
}
