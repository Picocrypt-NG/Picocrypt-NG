package pcv3credential

import (
	pcsecret "Picocrypt-NG/internal/secret"
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
)

func TestGroupWriteOncePerFactorSetAndCloseEveryMember(t *testing.T) {
	for _, factors := range ownerMetadataFactorCases() {
		t.Run(factors.name, func(t *testing.T) {
			probe := newPipelineProbe()
			request := factorRequestForOwnerMetadata(factors)
			password := request.Password
			var previous *Owner
			var first OwnerMetadata
			err := withNormalGroup(t.Context(), SuiteStandard1, request, 2, probe.admit, func(index int, owner *Owner) bool {
				if !allZero(password) || request.Password != nil || request.Keyfiles != nil {
					t.Fatal("factors still live when member was issued")
				}
				metadata := owner.Metadata()
				if !metadata.Grouped || metadata.CredentialMode != factors.mode || metadata.KeyfileMode != factors.keyfileMode ||
					metadata.ExpectedPolicy != factors.policy || int(metadata.KeyfileCount) != len(factors.keyfiles) {
					t.Fatal("group factor context changed")
				}
				if index == 0 {
					first = metadata
				} else {
					requireGroupOwnerClosed(t, previous)
					if first.ArgonSalt != metadata.ArgonSalt || first.VolumeID == metadata.VolumeID {
						t.Fatal("group salt or member ID violated")
					}
				}
				previous = owner
				return true
			}, probe.seams())
			if err != nil || probe.admit.calls != 1 || probe.kdfCalls != 1 || probe.materialCalls != 2 {
				t.Fatalf("group write err %v, admissions %d, KDF %d, members %d", err, probe.admit.calls, probe.kdfCalls, probe.materialCalls)
			}
			if bytes.Equal(probe.extractRoots[0], probe.extractRoots[2]) || bytes.Equal(probe.extractRoots[1], probe.extractRoots[3]) {
				t.Fatal("members shared a wrapping root or VolumeKey")
			}
			requireGroupOwnerClosed(t, previous)
			requirePipelineBuffersZero(t, probe.kdfInputs)
			requirePipelineBuffersZero(t, probe.kdfReturns)
			requirePipelineBuffersZero(t, probe.rootAliases)
			requirePipelineBuffersZero(t, probe.volumeKeyAliases)
		})
	}
}

func requireGroupOwnerClosed(t *testing.T, owner *Owner) {
	t.Helper()
	if owner == nil {
		t.Fatal("missing member")
	}
	err := owner.WithKeys(t.Context(), func(*BorrowedKeys) error {
		t.Fatal("retained member lent keys after callback")
		return nil
	})
	requireOwnerCode(t, err, OwnerErrorClosed)
}

func TestGroupWriteStopsOnFailureOrCancellation(t *testing.T) {
	for _, test := range []struct {
		name                 string
		wantMembers, wantKDF int
		wantCode             PipelineErrorCode
	}{
		{"salt entropy", 0, 0, PipelineErrorEntropy},
		{"duplicate ID", 1, 1, PipelineErrorEntropy},
		{"second key entropy", 1, 1, PipelineErrorEntropy},
		{"invalid policy", 0, 0, PipelineErrorFactors},
		{"empty keyfile", 0, 0, PipelineErrorFactors},
		{"denied", 0, 0, PipelineErrorAdmission},
		{"cancelled in KDF", 0, 1, PipelineErrorCancelled},
		{"cancelled between members", 1, 1, PipelineErrorCancelled},
		{"failed member", 1, 1, PipelineErrorCallback},
		{"derivation", 0, 1, PipelineErrorKeyDerivation},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			probe := newPipelineProbe()
			seams := probe.seams()
			factors := pipelineRequest(t, SuiteParanoid1).Factors
			switch test.name {
			case "salt entropy":
				probe.entropy.failAt = 1
			case "duplicate ID":
				seams.entropy = bytes.NewReader(make([]byte, 16+3*64))
			case "second key entropy":
				probe.entropy.failAt = 5
			case "invalid policy":
				factors.ExpectedPolicy = FactorPolicyKeyfilesOnly
			case "empty keyfile":
				factors = NewSelectedFactorRequest(factors.Password, true, true)
				factors.Keyfiles = []*KeyfileReader{OwnKeyfileReader(io.NopCloser(bytes.NewReader(nil)))}
			case "denied":
				probe.admit.result = KDFAdmissionDenied
			case "cancelled in KDF":
				probe.cancelDuringKDF = cancel
			case "derivation":
				probe.materialError = errors.New("simulated failure")
			}
			password := factors.Password
			var members []*Owner
			err := withNormalGroup(ctx, SuiteParanoid1, factors, 3, probe.admit, func(_ int, owner *Owner) bool {
				members = append(members, owner)
				if test.name == "cancelled between members" {
					cancel()
				}
				return test.name != "failed member"
			}, seams)
			var failure *PipelineError
			if !errors.As(err, &failure) || failure.Code != test.wantCode || probe.kdfCalls != test.wantKDF || len(members) != test.wantMembers {
				t.Fatalf("err %v, KDF %d, members %d", err, probe.kdfCalls, len(members))
			}
			for _, owner := range members {
				requireGroupOwnerClosed(t, owner)
			}
			requirePipelineBuffersZero(t, [][]byte{password})
			requirePipelineBuffersZero(t, probe.kdfInputs)
			requirePipelineBuffersZero(t, probe.kdfReturns)
			requirePipelineBuffersZero(t, probe.rootAliases)
			requirePipelineBuffersZero(t, probe.volumeKeyAliases)
		})
	}
}

func TestGroupMemberBindsValidatedFactorContext(t *testing.T) {
	// Hold group root, ID and salt fixed so separation cannot come from the
	// password transcript, randomness or a different Argon2id result.
	root := pcsecret.SecretFrom(bytes.Repeat([]byte{0x41}, 32))
	defer root.Close()
	base := OwnerMetadata{
		Suite: SuiteStandard1, Grouped: true, ExpectedPolicy: FactorPolicyPasswordAndKeyfiles,
		CredentialMode: CredentialModePasswordAndKeyfiles, KeyfileMode: KeyfileModeOrdered, KeyfileCount: 2,
	}
	first, err := groupMemberRoot(root, base)
	if err != nil {
		t.Fatal(err)
	}
	defer first.close()
	for name, change := range map[string]func(*OwnerMetadata){
		"suite": func(m *OwnerMetadata) { m.Suite = SuiteParanoid1 },
		"order": func(m *OwnerMetadata) { m.KeyfileMode = KeyfileModeUnordered },
		"count": func(m *OwnerMetadata) { m.KeyfileCount = 1 },
		"policy": func(m *OwnerMetadata) {
			m.ExpectedPolicy, m.CredentialMode = FactorPolicyKeyfilesOnly, CredentialModeKeyfilesOnly
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed := base
			change(&changed)
			member, err := groupMemberRoot(root, changed)
			if err != nil {
				t.Fatal(err)
			}
			defer member.close()
			if bytes.Equal(member.secret.Bytes(), first.secret.Bytes()) {
				t.Fatal("changed public context repeated a member wrapping root")
			}
		})
	}
	base.ExpectedPolicy = FactorPolicyPasswordOnly
	if member, err := groupMemberRoot(root, base); err == nil || member != nil {
		t.Fatal("mismatched policy accepted")
	}
}

func TestGroupPanicClosesMemberAndStopsIssuance(t *testing.T) {
	probe := newPipelineProbe()
	request := pipelineRequest(t, SuiteStandard1)
	var retained *Owner
	defer func() {
		if recover() == nil || probe.materialCalls != 1 {
			t.Fatal("member failure did not interrupt the group")
		}
		requireGroupOwnerClosed(t, retained)
		requirePipelineBuffersZero(t, probe.rootAliases)
		requirePipelineBuffersZero(t, probe.volumeKeyAliases)
	}()
	_ = withNormalGroup(t.Context(), request.Suite, request.Factors, 2, probe.admit, func(_ int, owner *Owner) bool {
		retained = owner
		panic("test callback")
	}, probe.seams())
}
