package ui

import (
	"Picocrypt-NG/internal/app"
	"Picocrypt-NG/internal/pcv3operation"
	"Picocrypt-NG/internal/pcv3publication"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	fynetest "fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/widget"

	ttwidget "github.com/dweymouth/fyne-tooltip/widget"
)

func TestPCV3ForceActionsExposeAuthenticatedAndExplicitUnverifiedChoices(t *testing.T) {
	resetLocalizationForTest(t)
	fyneApp := newTestFyneApp(t)
	a := createUIReadyDropTestApp(t, fyneApp)
	directory := t.TempDir()
	input := filepath.Join(directory, "input.pcv")
	if err := os.WriteFile(input, nil, 0o600); err != nil {
		t.Fatalf("write input: %v", err)
	}
	source, err := os.Open(input)
	if err != nil {
		t.Fatalf("open input: %v", err)
	}
	t.Cleanup(func() {
		fyne.DoAndWait(func() { a.State.Reset() })
	})

	fyne.DoAndWait(func() {
		if !a.State.SetPCV3Ready(
			source,
			app.PCV3FormatNormal,
			input,
			filepath.Join(directory, "output"),
			0,
		) {
			t.Fatal("set PCV3 selection")
		}
		a.passwordEntry.SetText("password-only")
		a.refreshAdvanced()
		a.updateUIState()

		want := []string{
			"Decrypt",
			"Recover",
			"Force recovery",
			"Unverified recovery",
		}
		if !slices.Equal(a.pcv3ActionSelect.Options, want) {
			t.Fatalf("PCV3 action choices = %v; want %v", a.pcv3ActionSelect.Options, want)
		}

		a.pcv3ActionSelect.SetSelected(want[2])
		if snap := a.State.UISnapshot(); snap.PCV3Action != app.PCV3ActionForce || !snap.CanStart() {
			got := snap.PCV3Action
			t.Fatalf("authenticated Force action = %v; want %v", got, app.PCV3ActionForce)
		}
		a.pcv3ActionSelect.SetSelected(want[3])
		if snap := a.State.UISnapshot(); snap.PCV3Action != app.PCV3ActionForceUnverified || !snap.CanStart() {
			got := snap.PCV3Action
			t.Fatalf("unverified Force action = %v; want %v", got, app.PCV3ActionForceUnverified)
		}
		// The selector maps visible labels back to actions. A translation collision
		// must never silently select a different recovery or verification policy.
		for _, option := range bundledLanguageOptions() {
			if err := a.SwitchLanguage(option.Code); err != nil {
				t.Fatal(err)
			}
			for i, action := range []app.PCV3Action{
				app.PCV3ActionDecrypt, app.PCV3ActionRecovery, app.PCV3ActionForce, app.PCV3ActionForceUnverified,
			} {
				a.pcv3ActionSelect.SetSelected(a.pcv3ActionSelect.Options[i])
				if got := a.State.UISnapshot().PCV3Action; got != action {
					t.Errorf("%s action %d selected %v, want %v", option.Code, i, got, action)
				}
			}
		}
	})
}

func TestNativeGUIEncryptsPCV3(t *testing.T) {
	newTestFyneApp(t)
	a := createTestApp(t)
	dir := t.TempDir()
	inputPath := filepath.Join(dir, "plain.bin")
	outputPath := filepath.Join(dir, "encrypted.pcv")
	if err := os.WriteFile(inputPath, []byte("PCV3 Linux GUI round-trip\n"), 0o600); err != nil {
		t.Fatalf("write input: %v", err)
	}
	a.State.Mode = "encrypt"
	a.State.InputFile = inputPath
	a.State.AllFiles = []string{inputPath}
	a.State.OnlyFiles = []string{inputPath}
	a.State.OutputFile = outputPath
	a.State.Password = "roundtrip-password"
	a.State.CPassword = "roundtrip-password"
	a.advancedContainer = container.NewVBox()
	a.updateAdvancedSection()

	input, err := a.captureOperationInput(a.State.Snapshot())
	if err != nil {
		t.Fatalf("capture GUI operation: %v", err)
	}
	result := executeVolumeOperation(context.Background(), input, nil)
	requireNativePCV3Operation(t, result)
	encoded, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("read GUI PCV3 output: %v", err)
	}
	if len(encoded) < 4 || string(encoded[:4]) != "PCV\x00" {
		t.Fatalf("GUI output does not have the PCV3 discriminator: %x", encoded)
	}

	splitOutput := filepath.Join(dir, "split.pcv")
	a.State.OutputFile = splitOutput
	a.State.Split = true
	a.State.SplitSize = "1"
	a.State.SplitSelected = 0
	splitInput, err := a.captureOperationInput(a.State.Snapshot())
	if err != nil {
		t.Fatalf("capture GUI split operation: %v", err)
	}
	result = executeVolumeOperation(context.Background(), splitInput, nil)
	if !nativeUIDirectorySyncSupported(t, t.TempDir()) {
		// The complete ciphertext and chunks exist, but retiring the retained
		// owner cannot prove its directory barrier. Keep both failure axes.
		if result.pcv3 == nil || result.completed || !errors.Is(result.err, result.pcv3) ||
			result.pcv3.Outcome() != pcv3operation.OutcomeOperationFailed ||
			result.pcv3.Stage() != pcv3operation.StageOutputPublication ||
			result.pcv3.Code() != pcv3operation.CodeOperationFailed ||
			result.pcv3.Diagnostic() != pcv3operation.DiagnosticCoreFailure ||
			result.pcv3.CompletionClass() != pcv3operation.CompletionDurabilityUncertain ||
			!result.pcv3.PublicationAttempted() ||
			result.pcv3.PublicationState() != pcv3publication.StatePublishedDurabilityUncertain ||
			result.pcv3.PublicationStage() != pcv3operation.StageDirectorySync ||
			result.pcv3.PublicationCode() != pcv3publication.CodeDurabilityUncertain ||
			!slices.Equal(result.pcv3.Warnings(), []pcv3operation.Warning{pcv3operation.WarningDurabilityUncertain, pcv3operation.WarningCleanupDurabilityUncertain}) ||
			result.pcv3.SourceDeletionAllowed() || result.pcv3.ArchiveFollowUp() != nil || result.pcv3.OutputFollowUp() != nil {
			t.Fatalf("uncertain GUI split lost its exact failure and cleanup tuple: %+v", result)
		}
		if !result.pcv3.SplitOutputUncertain() {
			t.Fatal("native split warning lost retained complete ciphertext")
		}
		if info, err := os.Stat(splitOutput); err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
			t.Fatalf("uncertain GUI split lost complete ciphertext: %v, %v", info, err)
		}
	} else {
		requireNativePCV3Operation(t, result)
		if _, err := os.Lstat(splitOutput); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("GUI PCV3 split retained the complete volume: %v", err)
		}
	}
	if _, err := os.Stat(splitOutput + ".0"); err != nil {
		t.Fatalf("GUI PCV3 split did not publish chunk zero: %v", err)
	}
	a.State.Split = false
	a.State.SplitSize = ""

	d1Output := filepath.Join(dir, "deniable.pcv")
	a.State.OutputFile = d1Output
	if a.deniabilityCheck == nil {
		t.Fatal("PCV3 GUI did not retain the deniability control")
	}
	a.deniabilityCheck.SetChecked(true)
	if !a.State.Deniability || a.State.Paranoid {
		t.Fatal("PCV3 D1 selection changed the captured paranoid choice")
	}
	d1Input, err := a.captureOperationInput(a.State.Snapshot())
	if err != nil {
		t.Fatalf("capture GUI D1 operation: %v", err)
	}
	result = executeVolumeOperation(context.Background(), d1Input, nil)
	requireNativePCV3Operation(t, result)
	encoded, err = os.ReadFile(d1Output)
	if err != nil {
		t.Fatalf("read GUI PCV3 D1 output: %v", err)
	}
	if len(encoded) < 4 || string(encoded[:4]) == "PCV\x00" {
		t.Fatalf("GUI D1 output is not random-looking: %x", encoded)
	}
}

func TestPCV3PasswordOnlyAfterRemovingKeyfilesClearsOrder(t *testing.T) {
	a := newPCV3ReadUI(t, app.PCV3FormatNormal)
	key := filepath.Join(t.TempDir(), "factor.key")
	if err := os.WriteFile(key, []byte("public factor"), 0o600); err != nil {
		t.Fatal(err)
	}
	fyne.DoAndWait(func() {
		a.passwordEntry.SetText("public password")
		a.keyfileEditBtn.OnTapped()
		a.onDrop([]string{key})
		a.keyfileOrderCheck.SetChecked(true)
		if snap := a.State.UISnapshot(); snap.PCV3Factor != app.PCV3FactorPolicyCombined || snap.PCV3Order != app.PCV3KeyfileOrderSelected {
			t.Fatal("combined credentials lost selected keyfile order")
		}
		for _, object := range fynetest.LaidOutObjects(a.Window.Canvas().Overlays().Top()) {
			if button, ok := object.(*widget.Button); ok && button.Text == tr("action.clear", "Clear") {
				fynetest.Tap(button)
				break
			}
		}
		snap := a.State.UISnapshot()
		if snap.PCV3Factor != app.PCV3FactorPolicyPassword || snap.PCV3Order != app.PCV3KeyfileOrderUnset || !snap.CanStart() {
			t.Fatal("clearing keyfiles did not restore password-only readiness")
		}
		a.passwordEntry.SetText("")
		if snap := a.State.UISnapshot(); snap.PCV3Factor != app.PCV3FactorPolicyUnset || snap.CanStart() || !a.startButton.Disabled() {
			t.Fatal("clearing every factor left Start enabled")
		}
	})
}

// assertCheckboxWiring verifies a build...Options checkbox is present, labeled
// (non-empty), and that its OnChanged closure drives the mapped State field in
// both directions. The bidirectional OnChanged(true/false)→State assertion is the
// load-bearing part: it catches a checkbox wired to the wrong State field or with
// an inverted bool. OnChanged is invoked directly (not SetChecked, which no-ops
// when the value is unchanged) so the production callback runs unconditionally.
// The label is only checked for non-emptiness (an unlabeled control is a bug);
// wantLabel is retained solely to identify the control in failure messages.
func assertCheckboxWiring(t *testing.T, c *ttwidget.Check, wantLabel string, getField func() bool) {
	t.Helper()
	if c == nil {
		t.Fatalf("checkbox %q is nil", wantLabel)
	}
	if c.Text == "" {
		t.Fatalf("checkbox %q has an empty label", wantLabel)
	}
	if c.OnChanged == nil {
		t.Fatalf("checkbox %q has nil OnChanged", wantLabel)
	}
	c.OnChanged(true)
	if !getField() {
		t.Fatalf("checkbox %q OnChanged(true) did not flip its State field to true", wantLabel)
	}
	c.OnChanged(false)
	if getField() {
		t.Fatalf("checkbox %q OnChanged(false) did not flip its State field to false", wantLabel)
	}
}

func TestBuildEncryptOptionsWireCheckboxesToState(t *testing.T) {
	newTestFyneApp(t)

	a := createTestApp(t)
	a.advancedContainer = container.NewVBox()

	fyne.DoAndWait(func() {
		a.buildEncryptOptionsInto(a.advancedContainer)

		assertCheckboxWiring(t, a.paranoidCheck, "Paranoid mode", func() bool { return a.State.Paranoid })
		assertCheckboxWiring(t, a.compressCheck, "Compress files", func() bool { return a.State.Compress })
		assertCheckboxWiring(t, a.reedSolomonCheck, "Reed-Solomon", func() bool { return a.State.ReedSolomon })
		assertCheckboxWiring(t, a.deleteCheck, "Delete files", func() bool { return a.State.Delete })
		assertCheckboxWiring(t, a.deniabilityCheck, "Deniability", func() bool { return a.State.Deniability })
		assertCheckboxWiring(t, a.recursivelyCheck, "Recursively", func() bool { return a.State.Recursively })
		assertCheckboxWiring(t, a.splitCheck, "Split:", func() bool { return a.State.Split })
	})
}

func TestBuildDecryptOptionsWireCheckboxesToState(t *testing.T) {
	resetLocalizationForTest(t)
	newTestFyneApp(t)

	a := createTestApp(t)
	a.advancedContainer = container.NewVBox()
	a.State.InputFile = "volume.zip.pcv"
	a.State.AutoUnzip = true

	fyne.DoAndWait(func() {
		a.buildDecryptOptionsInto(a.advancedContainer)

		assertCheckboxWiring(t, a.forceDecryptCheck, "Force decrypt", func() bool { return a.State.Keep })
		assertCheckboxWiring(t, a.verifyFirstCheck, "Verify first", func() bool { return a.State.VerifyFirst })
		assertNoLegacyDeleteOption(t, a.advancedContainer)
		assertCheckboxWiring(t, a.sameLevelCheck, "Same level", func() bool { return a.State.SameLevel })

		// autoUnzip's OnChanged(false) also clears SameLevel, so assert it directly.
		wantAutoUnzip := tr("advanced.auto_unzip.label", "Auto unzip")
		if a.autoUnzipCheck == nil || a.autoUnzipCheck.Text != wantAutoUnzip {
			t.Fatalf("autoUnzipCheck missing or mislabeled: %+v", a.autoUnzipCheck)
		}
		a.autoUnzipCheck.OnChanged(true)
		if !a.State.AutoUnzip {
			t.Fatal("Auto unzip OnChanged(true) did not set State.AutoUnzip")
		}
		a.autoUnzipCheck.OnChanged(false)
		if a.State.AutoUnzip {
			t.Fatal("Auto unzip OnChanged(false) did not clear State.AutoUnzip")
		}
	})
}

func TestBuildDecryptOptionsDisableGuards(t *testing.T) {
	newTestFyneApp(t)

	testCases := []struct {
		name             string
		inputFile        string
		autoUnzip        bool
		deniability      bool
		wantAutoUnzipOff bool
		wantSameLevelOff bool
		wantForceOff     bool
	}{
		{"ZipEnablesUnzip", "volume.zip.pcv", true, false, false, false, false},
		{"NonZipDisablesUnzip", "volume.pcv", true, false, true, true, false},
		{"ZipNoAutoUnzipDisablesSameLevel", "volume.zip.pcv", false, false, false, true, false},
		{"DeniabilityDisablesForceDecrypt", "volume.zip.pcv", true, true, false, false, true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			a := createTestApp(t)
			a.advancedContainer = container.NewVBox()
			a.State.InputFile = tc.inputFile
			a.State.AutoUnzip = tc.autoUnzip
			a.State.Deniability = tc.deniability

			fyne.DoAndWait(func() {
				a.buildDecryptOptionsInto(a.advancedContainer)
			})

			if got := a.autoUnzipCheck.Disabled(); got != tc.wantAutoUnzipOff {
				t.Errorf("autoUnzipCheck.Disabled() = %v, want %v", got, tc.wantAutoUnzipOff)
			}
			if got := a.sameLevelCheck.Disabled(); got != tc.wantSameLevelOff {
				t.Errorf("sameLevelCheck.Disabled() = %v, want %v", got, tc.wantSameLevelOff)
			}
			if got := a.forceDecryptCheck.Disabled(); got != tc.wantForceOff {
				t.Errorf("forceDecryptCheck.Disabled() = %v, want %v", got, tc.wantForceOff)
			}
		})
	}
}

func TestBuildMobileEncryptOptionsWireCheckboxesToState(t *testing.T) {
	newTestFyneApp(t)

	a := createTestApp(t)
	a.advancedContainer = container.NewVBox()

	fyne.DoAndWait(func() {
		a.buildMobileEncryptOptions()

		assertCheckboxWiring(t, a.paranoidCheck, "Paranoid mode", func() bool { return a.State.Paranoid })
		assertCheckboxWiring(t, a.compressCheck, "Compress files", func() bool { return a.State.Compress })
		assertCheckboxWiring(t, a.reedSolomonCheck, "Reed-Solomon", func() bool { return a.State.ReedSolomon })
		assertCheckboxWiring(t, a.deleteCheck, "Delete files", func() bool { return a.State.Delete })
		assertCheckboxWiring(t, a.deniabilityCheck, "Deniability", func() bool { return a.State.Deniability })
		assertCheckboxWiring(t, a.recursivelyCheck, "Recursively", func() bool { return a.State.Recursively })
		assertCheckboxWiring(t, a.splitCheck, "Split:", func() bool { return a.State.Split })
	})
}

func TestBuildMobileDecryptOptionsWireCheckboxesToState(t *testing.T) {
	resetLocalizationForTest(t)
	newTestFyneApp(t)

	a := createTestApp(t)
	a.advancedContainer = container.NewVBox()

	fyne.DoAndWait(func() {
		a.buildMobileDecryptOptions()

		assertCheckboxWiring(t, a.forceDecryptCheck, "Force decrypt", func() bool { return a.State.Keep })
		assertCheckboxWiring(t, a.verifyFirstCheck, "Verify first", func() bool { return a.State.VerifyFirst })
		assertNoLegacyDeleteOption(t, a.advancedContainer)
	})
}

func assertNoLegacyDeleteOption(t *testing.T, root fyne.CanvasObject) {
	t.Helper()
	walkCanvasTree(root, func(obj fyne.CanvasObject) {
		if check, ok := obj.(*ttwidget.Check); ok {
			switch check.Text {
			case "Delete volume", "Delete encrypted":
				t.Errorf("legacy decryption offers source deletion through %q", check.Text)
			}
		}
	})
}

func TestD1ParanoidChoiceRemainsIndependentInNativeControls(t *testing.T) {
	newTestFyneApp(t)
	for _, mobile := range []bool{false, true} {
		t.Run(map[bool]string{false: "desktop", true: "mobile-layout"}[mobile], func(t *testing.T) {
			a := createTestApp(t)
			a.State.Mode = "encrypt"
			a.State.Password = "password"
			a.State.CPassword = "password"
			a.State.AllFiles = []string{"source"}
			a.advancedContainer = container.NewVBox()
			fyne.DoAndWait(func() {
				if mobile {
					a.buildMobileEncryptOptions()
				} else {
					a.buildEncryptOptionsInto(a.advancedContainer)
				}
				a.deniabilityCheck.SetChecked(true)
				if !a.State.Deniability || a.State.Paranoid || a.paranoidCheck.Disabled() {
					t.Fatal("selecting D1 forced or disabled the separate paranoid choice")
				}
				a.paranoidCheck.SetChecked(true)
				a.paranoidCheck.SetChecked(false)
				if a.State.Paranoid || !a.State.Deniability {
					t.Fatal("changing the paranoid choice changed D1 intent")
				}
			})
		})
	}
}

// TestEncryptAdvancedOptionsNeverSoftLock guards against issue #56, where certain
// advanced-option combinations left the encrypt checkboxes permanently disabled,
// forcing the user to restart the app to recover. The fix makes every disabled
// state a pure function of the current UISnapshot (updateEncryptOptionsState) with
// no latched flags and no mutual exclusion, so any selection is always reversible.
// These cases assert that the two combinations reported in #56 keep every option
// interactive: the user can always toggle back out without restarting.
func TestEncryptAdvancedOptionsNeverSoftLock(t *testing.T) {
	newTestFyneApp(t)

	// newEncryptAppWithCredentials builds an encrypt-mode app whose credentials make
	// advancedDisabled==false (password set and matching) and whose >1 file count
	// keeps "Recursively" ungated, so any disabled checkbox can only come from
	// option interplay — which is exactly what #56 was about.
	newEncryptAppWithCredentials := func(t *testing.T) *App {
		t.Helper()
		a := createTestApp(t)
		a.advancedContainer = container.NewVBox()
		a.State.Mode = "encrypt"
		a.State.Password = "correct horse"
		a.State.CPassword = "correct horse"
		a.State.AllFiles = []string{"a.txt", "b.txt"}
		fyne.DoAndWait(func() { a.buildEncryptOptionsInto(a.advancedContainer) })
		return a
	}

	// recompute runs the production disable-state recomputation from the current
	// State snapshot, exactly as the app does after every UI change.
	recompute := func(a *App) {
		fyne.DoAndWait(func() { a.updateAdvancedDisableState() })
	}

	// Reported combo (b): Compress + Recursively. Enabling Recursively disables
	// Compress (intended), but disabling Recursively again must restore it.
	t.Run("CompressRecoversAfterUncheckingRecursively", func(t *testing.T) {
		a := newEncryptAppWithCredentials(t)

		recompute(a)
		if a.compressCheck.Disabled() {
			t.Fatal("precondition: Compress should be enabled before Recursively is checked")
		}

		// User checks Recursively (its OnChanged also clears Compress).
		a.State.Recursively = true
		a.State.Compress = false
		recompute(a)
		if !a.compressCheck.Disabled() {
			t.Fatal("Compress should be disabled while Recursively is checked")
		}
		if a.recursivelyCheck.Disabled() {
			t.Fatal("Recursively must stay enabled so the user can undo it")
		}

		// User unchecks Recursively: Compress MUST become usable again. A latched
		// disable (the #56 soft-lock) would leave it stuck disabled here.
		a.State.Recursively = false
		recompute(a)
		if a.compressCheck.Disabled() {
			t.Fatal("#56 regression: Compress stayed disabled after Recursively was unchecked (soft-lock)")
		}
	})

	// Reported combo (a): Paranoid + Reed-Solomon + Deniability. None of these
	// mutually exclude, so selecting all three must not disable any option.
	t.Run("ParanoidReedSolomonDeniabilityLockNothing", func(t *testing.T) {
		a := newEncryptAppWithCredentials(t)

		a.State.Paranoid = true
		a.State.ReedSolomon = true
		a.State.Deniability = true
		recompute(a)

		for _, c := range []struct {
			name string
			box  *ttwidget.Check
		}{
			{"Paranoid mode", a.paranoidCheck},
			{"Compress files", a.compressCheck},
			{"Reed-Solomon", a.reedSolomonCheck},
			{"Delete files", a.deleteCheck},
			{"Deniability", a.deniabilityCheck},
			{"Recursively", a.recursivelyCheck},
			{"Split:", a.splitCheck},
		} {
			if c.box.Disabled() {
				t.Errorf("#56 regression: %q is disabled under Paranoid+Reed-Solomon+Deniability; this combo must not lock any option", c.name)
			}
		}
	})

	t.Run("PCV3D1KeepsArchiveOptionsAvailable", func(t *testing.T) {
		a := newEncryptAppWithCredentials(t)
		a.State.Deniability = true
		a.State.Paranoid = true
		recompute(a)

		if a.compressCheck.Disabled() || a.recursivelyCheck.Disabled() ||
			a.deniabilityCheck.Disabled() || a.splitCheck.Disabled() {
			t.Fatal("PCV3 D1 disabled a valid archive or split option")
		}
	})
}

// assertTooltipsPresentAndDistinct asserts every control carries a non-empty
// tooltip (an empty tooltip is a missing-tooltip bug, issue #79) and that the
// tooltips are distinct across controls, since duplicate copy on two unrelated
// controls almost always means a copy/paste wiring mistake.
func assertTooltipsPresentAndDistinct(t *testing.T, controls []struct {
	name string
	tt   interface{ ToolTip() string }
},
) {
	t.Helper()
	seen := make(map[string]string)
	for _, c := range controls {
		got := c.tt.ToolTip()
		if got == "" {
			t.Errorf("%s has an empty tooltip", c.name)
			continue
		}
		if prev, dup := seen[got]; dup {
			t.Errorf("%s and %s share tooltip %q; tooltips must be distinct", prev, c.name, got)
		}
		seen[got] = c.name
	}
}

func TestAdvancedOptionsSetTooltips(t *testing.T) {
	newTestFyneApp(t)

	t.Run("encrypt", func(t *testing.T) {
		a := createTestApp(t)
		a.advancedContainer = container.NewVBox()
		a.buildEncryptOptionsInto(a.advancedContainer)

		assertTooltipsPresentAndDistinct(t, []struct {
			name string
			tt   interface{ ToolTip() string }
		}{
			{"Paranoid mode", a.paranoidCheck},
			{"Compress files", a.compressCheck},
			{"Reed-Solomon", a.reedSolomonCheck},
			{"Delete files", a.deleteCheck},
			{"Deniability", a.deniabilityCheck},
			{"Recursively", a.recursivelyCheck},
			{"Split:", a.splitCheck},
		})

		if got, want := a.deleteCheck.ToolTip(), tr("advanced.delete_files.tooltip", "Delete source files after encryption"); got != want {
			t.Errorf("Delete files tooltip = %q, want %q", got, want)
		}
		if got, want := a.deniabilityCheck.ToolTip(), tr("advanced.deniability.pcv3_tooltip", "Hides the format header. Container name and size remain visible."); got != want {
			t.Errorf("Deniability tooltip = %q, want %q", got, want)
		}
		if got, want := a.recursivelyCheck.ToolTip(), tr("advanced.recursively.tooltip", "Process each file separately"); got != want {
			t.Errorf("Recursively tooltip = %q, want %q", got, want)
		}
	})

	t.Run("decrypt", func(t *testing.T) {
		a := createTestApp(t)
		a.advancedContainer = container.NewVBox()
		a.buildDecryptOptionsInto(a.advancedContainer)

		assertTooltipsPresentAndDistinct(t, []struct {
			name string
			tt   interface{ ToolTip() string }
		}{
			{"Force decrypt", a.forceDecryptCheck},
			{"Verify first", a.verifyFirstCheck},
			{"Auto unzip", a.autoUnzipCheck},
			{"Same level", a.sameLevelCheck},
		})

		if got := a.autoUnzipCheck.ToolTip(); got != "Extract .zip archives; keep existing files" {
			t.Errorf("Auto unzip tooltip = %q; want rendered no-overwrite policy", got)
		}
		if got := a.sameLevelCheck.ToolTip(); got != "Extract .zip in the output directory, without a subfolder" {
			t.Errorf("Same level tooltip = %q; want rendered .zip extraction hint", got)
		}
	})
}

func TestAdvancedDisclosureCollapsedByDefault(t *testing.T) {
	fyneApp := newTestFyneApp(t)
	a := createUIReadyDropTestApp(t, fyneApp)

	fyne.DoAndWait(func() {
		a.State.Mode = "encrypt"
		a.State.AllFiles = []string{"input.txt"}
		a.State.OnlyFiles = []string{"input.txt"}
		a.State.SetInputSelection(1, 0, 0, false)
		a.State.Password = "secret"
		a.State.CPassword = "secret"
		a.State.OutputFile = "input.txt.pcv"
		a.refreshAdvanced()
	})

	if a.advancedLabel != nil && a.advancedLabel.Visible() {
		t.Fatal("desktop advanced label should be replaced by disclosure, not remain as a separate visible label")
	}
	if a.advancedToggleBtn == nil {
		t.Fatal("advanced disclosure button was not built")
	}
	if a.advancedDetail == nil {
		t.Fatal("advanced disclosure detail was not built")
	}
	if a.advancedOpen {
		t.Fatal("advanced disclosure should be collapsed when all advanced options are at defaults")
	}
	if a.advancedToggleBtn.Text != tr("advanced.title", "Advanced") {
		t.Fatalf("advanced disclosure title = %q; want localized advanced title", a.advancedToggleBtn.Text)
	}
	if !canvasTreeContainsObject(a.advancedDetail, a.paranoidCheck) {
		t.Fatal("advanced disclosure detail does not contain real advanced controls")
	}
	if canvasTreeContainsLabelWithText(a.advancedDetail, tr("advanced.summary.defaults", "Optional settings. Defaults are recommended for most files.")) {
		t.Fatal("advanced disclosure should not show generic defaults summary copy")
	}
}

func TestAdvancedDisclosureOpensWhenAdvancedOptionEnabled(t *testing.T) {
	fyneApp := newTestFyneApp(t)
	a := createUIReadyDropTestApp(t, fyneApp)

	fyne.DoAndWait(func() {
		a.State.Mode = "encrypt"
		a.State.AllFiles = []string{"input.txt"}
		a.State.OnlyFiles = []string{"input.txt"}
		a.State.SetInputSelection(1, 0, 0, false)
		a.State.Password = "secret"
		a.State.CPassword = "secret"
		a.State.OutputFile = "input.txt.pcv"
		a.State.Split = true
		a.refreshAdvanced()
	})

	if a.advancedDetail == nil {
		t.Fatal("advanced disclosure detail was not built")
	}
	if !a.advancedOpen {
		t.Fatal("advanced disclosure should open when a non-default advanced option is enabled")
	}
}

func TestAdvancedDisclosurePreservesSessionOpenStateOnRefresh(t *testing.T) {
	fyneApp := newTestFyneApp(t)
	a := createUIReadyDropTestApp(t, fyneApp)

	fyne.DoAndWait(func() {
		a.State.Mode = "encrypt"
		a.State.AllFiles = []string{"input.txt"}
		a.State.OnlyFiles = []string{"input.txt"}
		a.State.SetInputSelection(1, 0, 0, false)
		a.State.Password = "secret"
		a.State.CPassword = "secret"
		a.State.OutputFile = "input.txt.pcv"
		a.refreshAdvanced()
		a.advancedToggleBtn.OnTapped()
		a.refreshAdvanced()
	})

	if a.advancedDetail == nil {
		t.Fatal("advanced disclosure detail was not rebuilt")
	}
	if !a.advancedOpen {
		t.Fatal("advanced disclosure manual open state was not preserved across refresh")
	}
}

func TestAdvancedDisclosureKeepsOptionTooltipsLocalized(t *testing.T) {
	resetLocalizationForTest(t)

	fyneApp := newTestFyneApp(t)
	a := createUIReadyDropTestApp(t, fyneApp)

	fyne.DoAndWait(func() {
		a.State.Mode = "encrypt"
		a.State.AllFiles = []string{"input.txt"}
		a.State.OnlyFiles = []string{"input.txt"}
		a.State.SetInputSelection(1, 0, 0, false)
		a.State.Password = "secret"
		a.State.CPassword = "secret"
		a.State.OutputFile = "input.txt.pcv"
		a.refreshAdvanced()
	})

	if a.advancedToggleBtn == nil {
		t.Fatal("advanced disclosure button was not built")
	}
	fyne.DoAndWait(func() { fynetest.Tap(a.advancedToggleBtn) })

	assertD1Tooltip := func(t *testing.T, language LanguageCode, want string) {
		t.Helper()
		if a.advancedDetail == nil || !a.advancedDetail.Visible() || a.deniabilityCheck == nil ||
			!canvasTreeContainsObject(a.advancedDetail, a.deniabilityCheck) {
			t.Fatalf("D1 option is missing from the open advanced panel in %q", language)
		}
		if got := a.deniabilityCheck.ToolTip(); got != want {
			t.Errorf("D1 tooltip in %q = %q, want %q", language, got, want)
		}
	}
	assertD1Tooltip(t, "en", "Hides the format header. Container name and size remain visible.")

	switchLanguage := func(t *testing.T, language LanguageCode) {
		t.Helper()
		var err error
		fyne.DoAndWait(func() { err = a.SwitchLanguage(language) })
		if err != nil {
			t.Fatalf("SwitchLanguage(%q) returned error: %v", language, err)
		}
	}
	switchLanguage(t, "ko")
	assertD1Tooltip(t, "ko", "형식 헤더가 숨겨집니다. 컨테이너 이름과 크기는 계속 표시됩니다.")

	for _, option := range bundledLanguageOptions() {
		if option.Code == "ko" {
			continue
		}
		t.Run(string(option.Code), func(t *testing.T) {
			catalog := loadEmbeddedCatalog(t, "translation/"+string(option.Code)+".json")
			want := catalogString(t, catalog, "advanced.deniability.pcv3_tooltip")
			switchLanguage(t, option.Code)
			assertD1Tooltip(t, option.Code, want)
		})
	}

	switchLanguage(t, "ru")
	if a.advancedToggleBtn == nil {
		t.Fatal("advanced disclosure button was not built")
	}

	if a.advancedToggleBtn.Text != tr("advanced.title", "Advanced") {
		t.Fatalf("advanced disclosure title = %q; want localized title", a.advancedToggleBtn.Text)
	}
	if got := a.paranoidCheck.ToolTip(); got != tr("advanced.paranoid.tooltip", "Adds Serpent encryption; uses HMAC-SHA3.") {
		t.Fatalf("paranoid tooltip = %q; want localized tooltip", got)
	}
	if canvasTreeContainsLabelWithText(a.advancedDetail, tr("advanced.summary.defaults", "Optional settings. Defaults are recommended for most files.")) {
		t.Fatal("advanced disclosure should not show generic defaults summary copy")
	}
}

func TestSplitUnitSelectLocalizesTotalWithoutChangingIndex(t *testing.T) {
	resetLocalizationForTest(t)

	fyneApp := newTestFyneApp(t)
	a := createUIReadyDropTestApp(t, fyneApp)

	fyne.DoAndWait(func() {
		if err := a.SwitchLanguage("ru"); err != nil {
			t.Fatalf("SwitchLanguage(ru) returned error: %v", err)
		}
		a.State.Mode = "encrypt"
		a.State.AllFiles = []string{"input.txt"}
		a.State.OnlyFiles = []string{"input.txt"}
		a.State.SetInputSelection(1, 0, 0, false)
		a.State.Password = "secret"
		a.State.CPassword = "secret"
		a.State.OutputFile = "input.txt.pcv"
		a.refreshAdvanced()
	})

	if a.splitUnitSelect == nil {
		t.Fatal("split unit select was not built")
	}
	if got := a.splitUnitSelect.Options[4]; got != "Всего" {
		t.Fatalf("localized split unit option = %q; want Всего", got)
	}

	fyne.DoAndWait(func() {
		a.splitUnitSelect.OnChanged("Всего")
	})
	if a.State.SplitSelected != 4 {
		t.Fatalf("SplitSelected = %d; want Total index 4", a.State.SplitSelected)
	}
}

func canvasTreeContainsLabelWithText(root fyne.CanvasObject, want string) bool {
	if root == nil {
		return false
	}
	if label, ok := root.(*widget.Label); ok && label.Text == want {
		return true
	}
	if container, ok := root.(*fyne.Container); ok {
		for _, child := range container.Objects {
			if canvasTreeContainsLabelWithText(child, want) {
				return true
			}
		}
	}
	return false
}

func TestArchiveReadbackNeedsExplicitExtraction(t *testing.T) {
	resetLocalizationForTest(t)
	a := newPCV3ReadUI(t, app.PCV3FormatNormal)
	fyne.DoAndWait(func() {
		a.refreshAdvanced()
		a.updateUIState()
		if a.verifyRestoredCheck == nil || a.verifyRestoredCheck.Checked || !a.verifyRestoredCheck.Disabled() {
			t.Fatal("readback must start off and disabled")
		}
		fynetest.Tap(a.autoUnzipCheck)
		if a.verifyRestoredCheck.Disabled() {
			t.Fatal("readback must be available only after choosing extraction")
		}
		fynetest.Tap(a.verifyRestoredCheck)
		if !a.verifyRestoredCheck.Checked {
			t.Fatal("readback selection lost")
		}
		fynetest.Tap(a.autoUnzipCheck)
		if !a.verifyRestoredCheck.Disabled() || a.verifyRestoredCheck.Checked {
			t.Fatal("readback survived disabling extraction")
		}
	})
}
