package pcv3operation

import (
	"Picocrypt-NG/internal/fileops"
	"Picocrypt-NG/internal/pcv3operation/internal/pcv3credential"
	"Picocrypt-NG/internal/pcv3publication"
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func groupWriteRequest(t *testing.T, dir string, suite Suite, names ...string) *NormalGroupRequest {
	t.Helper()
	request := &NormalGroupRequest{
		Suite: suite, Factors: NewSelectedFactorRequest([]byte("Café"), false, false),
		Comment: []byte("public group comment"),
	}
	for _, name := range names {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte("test input "+name), 0o600); err != nil {
			t.Fatal(err)
		}
		input, err := fileops.CaptureZIPInput(path, false)
		if err != nil {
			t.Fatal(err)
		}
		request.Files = append(request.Files, path)
		request.Identities = append(request.Identities, input)
	}
	return request
}

func TestNormalGroupRefusesBeforeKDFOrOutput(t *testing.T) {
	for _, test := range []struct {
		name       string
		wantIndex  int
		diagnostic Diagnostic
	}{
		{"missing snapshot", -1, DiagnosticInvalidRequest},
		{"wrong identity", -1, DiagnosticInvalidRequest},
		{"changed source", 1, DiagnosticInvalidRequest},
		{"duplicate target", 1, DiagnosticInvalidRequest},
		{"PCV input", 1, DiagnosticInvalidRequest},
		{"legacy volume name", 1, DiagnosticInvalidRequest},
		{"invalid suite", -1, DiagnosticInvalidRequest},
		{"oversize comment", -1, DiagnosticInvalidRequest},
		{"invalid comment", -1, DiagnosticInvalidRequest},
		{"cancelled", -1, DiagnosticCancellation},
		{"reporter panic", -1, DiagnosticCallbackPanic},
		{"unknown headroom", -1, DiagnosticResourceUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			second := "second"
			if test.name == "legacy volume name" {
				second = "second.PCV"
			}
			request := groupWriteRequest(t, dir, SuiteStandard, "first", second)
			if strings.Contains(fmt.Sprintf("%+v %#v", *request, *request), "first") {
				t.Fatal("request formatting disclosed a source")
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch test.name {
			case "missing snapshot":
				request.Identities = nil
			case "wrong identity":
				request.Identities[0], request.Identities[1] = request.Identities[1], request.Identities[0]
			case "duplicate target":
				request.Files = append(request.Files[:1], request.Files...)
				request.Identities = append(request.Identities[:1], request.Identities...)
			case "changed source":
				if err := os.Rename(request.Files[1], request.Files[1]+".old"); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(request.Files[1], []byte("replacement"), 0o600); err != nil {
					t.Fatal(err)
				}
			case "PCV input":
				if err := os.WriteFile(request.Files[1], []byte("PCV\x00"), 0o600); err != nil {
					t.Fatal(err)
				}
			case "invalid suite":
				request.Suite = 9
			case "oversize comment":
				request.Comment = bytes.Repeat([]byte{'a'}, 100000)
			case "invalid comment":
				request.Comment = []byte{0xff}
			case "cancelled":
				cancel()
			case "reporter panic":
				request.Reporter = func(Status) error { panic("test-only failure") }
			}
			password, comment := request.Factors.Password, request.Comment
			admit := &operationTestAdmitter{admission: pcv3credential.KDFAdmissionDeniedUnknown}
			result := runNormalGroupWithSeams(ctx, request, operationSeams{admitter: admit})
			if result.Saved != 0 || result.LastPublication != nil || result.FailedAt != test.wantIndex || result.Result.Diagnostic() != test.diagnostic ||
				result.Result.SourceDeletionAllowed() || result.Result.PublicationAttempted() {
				t.Fatalf("unexpected result %+v, diagnostic %v", result, result.Result.Diagnostic())
			}
			if (test.name == "unknown headroom" && admit.calls != 1) || (test.name != "unknown headroom" && admit.calls != 0) {
				t.Fatalf("unexpected admission count %d", admit.calls)
			}
			if request.Factors != nil || request.Files != nil || request.Reporter != nil {
				t.Fatal("group request retained caller state")
			}
			assertOperationPasswordZero(t, password)
			assertOperationPasswordZero(t, comment)
			wantNames := []string{"first", second}
			if test.name == "changed source" {
				wantNames = append(wantNames, second+".old")
			}
			assertGroupDirectory(t, dir, wantNames...)
		})
	}
}

func TestNormalGroupChecksOccupiedTargetBeforeAdmission(t *testing.T) {
	dir := t.TempDir()
	request := groupWriteRequest(t, dir, SuiteStandard, "first", "second", "third")
	target := filepath.Join(dir, "second.pcv")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	admit := &operationTestAdmitter{grant: true}
	out := runNormalGroupWithSeams(t.Context(), request, operationSeams{admitter: admit})
	if admit.calls != 0 || out.Saved != 0 || out.FailedAt != 1 || out.Result.PublicationAttempted() ||
		out.Result.PublicationCode() != pcv3publication.CodeDestinationExists || out.Result.SourceDeletionAllowed() {
		t.Fatalf("occupied group target: %+v, admission calls=%d", out, admit.calls)
	}
	assertGroupDirectory(t, dir, "first", "second", "third", "second.pcv")
	if info, err := os.Stat(target); err != nil || !info.IsDir() {
		t.Fatalf("occupied directory was changed: %v", err)
	}
}

func assertGroupDirectory(t *testing.T, dir string, names ...string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		found := false
		for _, name := range names {
			if entry.Name() == name {
				found = true
			}
		}
		if !found {
			t.Fatalf("group left unexpected file %q", entry.Name())
		}
	}
	for _, name := range names {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
}
