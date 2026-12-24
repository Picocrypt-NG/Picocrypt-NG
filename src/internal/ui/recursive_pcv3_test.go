package ui

import (
	"Picocrypt-NG/internal/app"
	"Picocrypt-NG/internal/fileops"
	"Picocrypt-NG/internal/pcv3operation"
	"Picocrypt-NG/internal/volume"
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"fyne.io/fyne/v2"
)

func TestShellEncryptRecursivelyEncryptsExistingVolumeAndSplitPart(t *testing.T) {
	a := createUIReadyDropTestApp(t, newTestFyneApp(t))
	dir := t.TempDir()
	volumeBytes := loadPCV3DropFixture(t)
	partBytes := []byte("a selected file with a split-volume suffix")
	sources := []struct {
		path string
		body []byte
	}{
		{filepath.Join(dir, "report.pcv"), volumeBytes},
		{filepath.Join(dir, "archive.pcv.2"), partBytes},
	}
	for _, source := range sources {
		if err := os.WriteFile(source.path, source.body, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	fake := newLifecycleCaptureApp(fyne.CurrentApp())
	a.fyneApp = fake
	a.scheduleStartupPaths([]string{dir}, StartupEncrypt)
	fyne.DoAndWait(fake.started)
	waitForDropProcessing(t, a)
	fyne.DoAndWait(func() {
		a.recursivelyCheck.SetChecked(true)
		if a.recursiveD1Check == nil || !a.recursiveD1Check.Disabled() || a.State.SetRecursiveD1(true) {
			t.Error("Explorer Encrypt accepted an explicit recursive decrypt override")
		}
		a.State.Password = "explorer batch password"
		a.State.CPassword = a.State.Password
		a.startWork()
	})
	drainOperationFinalizer(t, a)

	for _, source := range sources {
		ciphertext, err := os.ReadFile(source.path + ".pcv")
		if err != nil {
			t.Errorf("Explorer Encrypt did not publish ciphertext for %s: %v", filepath.Base(source.path), err)
		} else if pcv3operation.DetectPrefix(ciphertext) != pcv3operation.RouteNormalPCV || bytes.Equal(ciphertext, source.body) {
			t.Errorf("Explorer Encrypt published unexpected bytes for %s", filepath.Base(source.path))
		}
		if original, err := os.ReadFile(source.path); err != nil || !bytes.Equal(original, source.body) {
			t.Errorf("Explorer Encrypt changed the source %s: %v", filepath.Base(source.path), err)
		}
	}
	if _, err := os.Lstat(filepath.Join(dir, "report")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Explorer Encrypt published a plaintext output: %v", err)
	}

	fyne.DoAndWait(func() { a.onDrop([]string{dir}) })
	waitForDropProcessing(t, a)
	fyne.DoAndWait(func() {
		a.recursivelyCheck.SetChecked(true)
		if a.recursiveD1Check == nil || a.recursiveD1Check.Disabled() || !a.State.SetRecursiveD1(true) {
			t.Fatal("ordinary selection retained the Explorer Encrypt restriction")
		}
	})
}

func TestRecursivePCV3DecryptsNestedMixedFolderAndRetainsDamagedInput(t *testing.T) {
	resetLocalizationForTest(t)
	fyneApp := newTestFyneApp(t)
	a := createUIReadyDropTestApp(t, fyneApp)
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "nested"), 0o700); err != nil {
		t.Fatal(err)
	}
	first := filepath.Join(dir, "a-first.pcv")
	second := filepath.Join(dir, "nested", "z-second.pcv")
	damaged := filepath.Join(dir, "b-damaged.pcv")
	plain := []byte("exact Normal PCV3 recursive plaintext")
	plainPath := filepath.Join(t.TempDir(), "normal.txt")
	if err := os.WriteFile(plainPath, plain, 0o600); err != nil {
		t.Fatal(err)
	}
	requireNativePCV3EncryptionError(t, volume.Encrypt(context.Background(), &volume.EncryptRequest{InputFile: plainPath, OutputFile: first, Password: []byte("mix"), PCV3: true}))
	encoded, err := os.ReadFile(first)
	if err != nil {
		t.Fatal(err)
	}
	broken := bytes.Clone(encoded)
	broken[4] = 0xff // unknown claimed major is terminal, never a legacy input.
	for path, body := range map[string][]byte{first: encoded, second: encoded, damaged: broken} {
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	legacyPlain := filepath.Join(t.TempDir(), "legacy.txt")
	legacy := filepath.Join(dir, "c-legacy.pcv")
	legacyBody := []byte("legacy member of the same recursive folder")
	if err := os.WriteFile(legacyPlain, legacyBody, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := volume.Encrypt(context.Background(), &volume.EncryptRequest{InputFile: legacyPlain, OutputFile: legacy, Password: []byte("mix"), RSCodecs: a.rsCodecs}); err != nil {
		t.Fatal(err)
	}

	fyne.DoAndWait(func() { a.onDrop([]string{dir}) })
	waitForDropProcessing(t, a)
	fyne.DoAndWait(func() {
		a.State.Password = "mix"
		a.State.CPassword = "mix"
		a.State.Recursively = true
		a.State.Delete = true
		a.startWork()
	})
	drainOperationFinalizer(t, a)
	for path, want := range map[string][]byte{first[:len(first)-4]: plain, second[:len(second)-4]: plain, legacy[:len(legacy)-4]: legacyBody} {
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("recursive plaintext %s = %q err=%v", path, got, err)
		}
	}
	for path, want := range map[string][]byte{first: encoded, second: encoded, damaged: broken} {
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("PCV3 read without source-deletion authority changed original %s: %v", path, err)
		}
	}
	if _, err := os.Stat(damaged[:len(damaged)-4]); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("damaged input produced output: %v", err)
	}
	snap := a.State.UISnapshot()
	if !nativeUIDirectorySyncSupported(t, t.TempDir()) {
		requireNativePCV3Publication(t, a.pcv3Result)
		if snap.Working || snap.Status.Kind != app.StatusCustom || snap.Status.Text != "Output durability not confirmed\nCompleted (1 ok, 3 failed)" {
			t.Fatalf("uncertain native batch summary = %+v working=%v", snap.Status, snap.Working)
		}
	} else if snap.Working || snap.Status.Kind != app.StatusRecursiveCompletedFailed || snap.Status.Args.OK != 3 || snap.Status.Args.Failed != 1 {
		t.Fatalf("batch terminal summary = %+v working=%v", snap.Status, snap.Working)
	}
}

func TestRecursivePCV3CancellationConsumesCurrentSourceAndDoesNotOpenNext(t *testing.T) {
	resetLocalizationForTest(t)
	fyneApp := newTestFyneApp(t)
	a := createUIReadyDropTestApp(t, fyneApp)
	fixture := filepath.Join("..", "pcv3operation", "internal", "pcv3", "testdata", "schema1-minimal.pcv")
	body, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	first, second := filepath.Join(dir, "first.pcv"), filepath.Join(dir, "second.pcv")
	for _, path := range []string{first, second} {
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	oldOpen := openDroppedPCVInput
	defer func() { openDroppedPCVInput = oldOpen }()
	var opened []*os.File
	openDroppedPCVInput = func(ctx context.Context, path string, split bool) (*os.File, error) {
		source, err := oldOpen(ctx, path, split)
		if source != nil {
			opened = append(opened, source)
		}
		return source, err
	}
	calls := 0
	var password []byte
	a.pcv3OperationExecutor = func(ctx context.Context, request *pcv3operation.Request) *pcv3operation.Result {
		calls++
		if request.Mode != pcv3operation.ModeReadNormal || request.Consent != nil {
			t.Error("recursive route inferred recovery authority")
		}
		if string(request.Factors.Password) != "cancelled batch secret" {
			t.Error("recursive route did not transfer the selected worker password")
		}
		password = request.Factors.Password
		a.stopCurrentOperation()
		return pcv3operation.Run(ctx, request)
	}
	a.operationExecutor = func(context.Context, operationInput, volume.ProgressReporter) operationResult {
		t.Error("Normal batch fell through to legacy")
		return operationResult{}
	}
	fyne.DoAndWait(func() {
		a.onDrop([]string{first, second})
		a.State.Password = "cancelled batch secret"
		a.State.CPassword = a.State.Password
		a.State.Recursively = true
		a.startWork()
	})
	drainOperationFinalizer(t, a)
	if calls != 1 || len(opened) != 1 {
		t.Fatalf("cancelled batch facade calls=%d opened=%d", calls, len(opened))
	}
	if _, err := opened[0].ReadAt(make([]byte, 1), 0); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("cancelled batch retained source: %v", err)
	}
	requireZeroedPassword(t, password)
	for _, path := range []string{first, second} {
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(got, body) {
			t.Fatalf("cancelled original changed: %v", err)
		}
		if _, err := os.Stat(defaultPCV3Output(path)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("cancelled batch produced output: %v", err)
		}
	}
	if snap := a.State.UISnapshot(); snap.Working || snap.Status.Kind != app.StatusCancelledByUser {
		t.Fatalf("cancelled batch terminal=%+v", snap.Status)
	}
	fyne.DoAndWait(func() {
		text := pcv3RenderedText(a.pcv3Container)
		if !strings.Contains(text, "Operation cancelled by user") || !strings.Contains(text, "first.pcv") ||
			!strings.Contains(text, "second.pcv") || strings.Count(text, "Not processed") != 1 ||
			findPCV3Button(a.pcv3Container, "Retry failed files") != nil {
			t.Errorf("cancelled item and untouched next file must stay distinct: %q", text)
		}
	})
}

func TestRecursivePCV3RestartSurvivesRetainedPublication(t *testing.T) {
	resetLocalizationForTest(t)
	a := createUIReadyDropTestApp(t, newTestFyneApp(t))
	dir := t.TempDir()
	files := []string{filepath.Join(dir, "published.txt"), filepath.Join(dir, "refused.txt")}
	for _, path := range files {
		if err := os.WriteFile(path, []byte("batch input"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	identities, err := fileops.CaptureZIPInputs(files, nil)
	if err != nil {
		t.Fatal(err)
	}
	var session *operationSession
	fyne.DoAndWait(func() {
		a.State.Recursively = true
		a.State.SetWorking(true)
		session = a.newOperationSession()
		a.setOperationSession(session)
	})
	defer session.cancel()
	var published *pcv3operation.Result
	executor := func(ctx context.Context, input operationInput, reporter volume.ProgressReporter) operationResult {
		if input.inputFile == files[0] {
			saved := executePublicationTestEncryption(t, ctx, input, reporter)
			published = saved.pcv3
			return saved
		}
		// Supply the Windows-only cause at the executor boundary. The loop must
		// retain it even when it discards this plain refusal.
		refused := pcv3operation.Run(ctx, &pcv3operation.Request{})
		if refused.PublicationAttempted() || len(refused.Warnings()) != 0 ||
			(refused.CompletionClass() != pcv3operation.CompletionRefused && refused.CompletionClass() != pcv3operation.CompletionNoOutput) {
			t.Fatal("expected a refusal without publication or cleanup warnings")
		}
		return operationResult{pcv3: refused, err: refused, resourceCause: pcv3operation.WorkspaceRestartRequired}
	}
	selection := app.Snapshot{InputFiles: files, InputIdentities: identities}
	last, result := a.runRecursiveOperation(session, executor, nil, selection, app.RecursiveSnapshot{EncryptOnly: true})
	if published == nil || result.pcv3 != published {
		t.Fatal("batch lost the saved file after a subsequent refusal")
	}
	fyne.DoAndWait(func() {
		a.finalizeOperation(session, last, result, true)
		text := pcv3RenderedText(a.pcv3Container)
		if a.pcv3Result != published || !strings.Contains(text, "published.txt") || !strings.Contains(text, "refused.txt") ||
			strings.Count(text, "Restart Picocrypt NG") != 1 || findPCV3Button(a.pcv3Container, "Retry failed files") != nil {
			t.Errorf("batch lost the publication or restart requirement: %q", text)
		}
	})
}

func TestRecursivePCV3EarlyRefusalCannotHideLaterPublishedCleanupWarning(t *testing.T) {
	resetLocalizationForTest(t)
	fyneApp := newTestFyneApp(t)
	a := createUIReadyDropTestApp(t, fyneApp)
	fixtureRoot := filepath.Join("..", "pcv3operation", "internal", "pcv3", "testdata", "normal")
	body, err := os.ReadFile(filepath.Join(fixtureRoot, "volumes", "normal-standard-combined-ordered-one.pcv"))
	if err != nil {
		t.Fatal(err)
	}
	plain, err := os.ReadFile(filepath.Join(fixtureRoot, "plaintext", "normal-standard-combined-ordered-one.bin"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	first, second := filepath.Join(dir, "refused.pcv"), filepath.Join(dir, "published.pcv")
	for _, path := range []string{first, second} {
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	keyDir := t.TempDir()
	keys := []string{filepath.Join(keyDir, "red.key"), filepath.Join(keyDir, "blue.key")}
	for index, value := range []string{"red", "blue"} {
		if err := os.WriteFile(keys[index], []byte(value), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	calls := 0
	var published *pcv3operation.Result
	a.pcv3OperationExecutor = func(ctx context.Context, request *pcv3operation.Request) *pcv3operation.Result {
		calls++
		if calls == 1 {
			request.Factors.ExpectedPolicy = pcv3operation.FactorPolicyPasswordOnly
			refused := pcv3operation.Run(ctx, request)
			refused.WithCleanupWarning()
			return refused
		}
		published = pcv3operation.Run(ctx, request)
		requireNativePCV3Publication(t, published)
		// Model a caller-owned cleanup failure after a real publication.
		// This public operation can only revoke success/deletion authority.
		published.WithCleanupWarning()
		return published
	}
	fyne.DoAndWait(func() {
		a.onDrop([]string{first, second})
		a.State.Password = "mix"
		a.State.CPassword = "mix"
		a.State.Keyfiles = keys
		a.State.KeyfileOrdered = true
		a.State.Recursively = true
		a.State.Delete = true
		a.startWork()
	})
	drainOperationFinalizer(t, a)
	wantClass := pcv3operation.CompletionWarning
	if !nativeUIDirectorySyncSupported(t, t.TempDir()) {
		wantClass = pcv3operation.CompletionDurabilityUncertain
	}
	if calls != 2 || published == nil || a.pcv3Result != published || !published.PublicationAttempted() || published.CompletionClass() != wantClass {
		t.Fatalf("published warning lost to earlier refusal: calls=%d retained=%v published=%v", calls, a.pcv3Result, published)
	}
	if !a.State.UISnapshot().PCV3CleanupIncomplete {
		t.Fatal("batch lost cleanup uncertainty")
	}
	fyne.DoAndWait(func() {
		text := pcv3RenderedText(a.pcv3Container)
		if !strings.Contains(text, nativePCV3CleanupWarningTitle) || !strings.Contains(text, "refused.pcv") ||
			!strings.Contains(text, "published.pcv") || !strings.Contains(text, "Retry unavailable") ||
			findPCV3Button(a.pcv3Container, "Retry failed files") != nil {
			t.Errorf("unsafe cleanup must remain visible and block retry: %q", text)
		}
	})
	got, err := os.ReadFile(defaultPCV3Output(second))
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("published exact plaintext missing: %x %v", got, err)
	}
	if _, err := os.Stat(defaultPCV3Output(first)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("refused item produced output: %v", err)
	}
	for _, path := range []string{first, second} {
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(got, body) {
			t.Fatalf("batch removed original without authority: %v", err)
		}
	}
}
