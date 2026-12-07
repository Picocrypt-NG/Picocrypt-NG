//go:build deb_package

package distmeta

import (
	"fmt"
	"image/png"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Inspect the shipped data archive after dpkg-deb has finished assembling it.
func TestBuiltDebDesktopAssets(t *testing.T) {
	deb := os.Getenv("PICOCRYPT_TEST_DEB")
	if !filepath.IsAbs(deb) {
		t.Fatal("PICOCRYPT_TEST_DEB must name the built package by absolute path")
	}
	t.Run("runtime dependencies", func(t *testing.T) {
		field, err := exec.Command("dpkg-deb", "--field", deb, "Depends").CombinedOutput()
		if err != nil {
			t.Fatalf("read built package dependencies: %v\n%s", err, field)
		}
		names := make(map[string]bool)
		versionedLibc := false
		for _, dep := range strings.FieldsFunc(string(field), func(r rune) bool { return r == ',' || r == '|' }) {
			if words := strings.Fields(dep); len(words) > 0 {
				name, _, _ := strings.Cut(words[0], ":")
				names[name] = true
				if name == "libc6" && len(words) == 3 && words[1] == "(>=" && strings.HasSuffix(words[2], ")") {
					versionedLibc = true
				}
			}
		}
		if !versionedLibc {
			t.Errorf("Depends needs the minimum libc6 version derived from the GUI's imported symbols: %s", field)
		}
		// The shipped ELF links libc, GL and Wayland. GTK and the desktop
		// integration packages are also part of the native package contract.
		for _, pkg := range []string{"libc6", "libgl1", "libwayland-client0", "libgtk-3-0", "shared-mime-info", "desktop-file-utils", "hicolor-icon-theme"} {
			if !names[pkg] {
				t.Errorf("built .deb omits %s from Depends: %s", pkg, strings.TrimSpace(string(field)))
			}
		}
	})
	root := t.TempDir()
	if output, err := exec.Command("dpkg-deb", "--extract", deb, root).CombinedOutput(); err != nil {
		t.Fatalf("extract %s: %v\n%s", deb, err, output)
	}
	share := filepath.Join(root, "usr", "share")
	theme := filepath.Join(share, "icons", "hicolor")
	for _, path := range []string{
		filepath.Join(share, "applications", linuxDesktopAppID+".desktop"),
		filepath.Join(share, "mime", "packages", "application-x-pcv.xml"),
		filepath.Join(theme, "scalable", "apps", linuxDesktopAppID+".svg"),
		filepath.Join(theme, "scalable", "mimetypes", "application-x-pcv.svg"),
	} {
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
			t.Errorf("missing or empty packaged file %s: %v", path, err)
		}
	}
	for _, size := range []int{16, 32, 48, 64, 128, 256} {
		for _, name := range []string{"apps/" + linuxDesktopAppID + ".png", "mimetypes/application-x-pcv.png"} {
			t.Run(fmt.Sprintf("%dx%d/%s", size, size, name), func(t *testing.T) {
				path := filepath.Join(theme, fmt.Sprintf("%dx%d", size, size), name)
				info, err := os.Lstat(path)
				if err != nil || !info.Mode().IsRegular() {
					t.Fatalf("expected regular PNG: %v", err)
				}
				file, err := os.Open(path)
				if err != nil {
					t.Fatal(err)
				}
				defer file.Close()
				config, err := png.DecodeConfig(file)
				if err != nil || config.Width != size || config.Height != size {
					t.Fatalf("expected %dx%d PNG, got %dx%d: %v", size, size, config.Width, config.Height, err)
				}
				if _, err := file.Seek(0, 0); err != nil {
					t.Fatal(err)
				}
				if _, err := png.Decode(file); err != nil {
					t.Fatalf("damaged PNG: %v", err)
				}
			})
		}
	}
}
