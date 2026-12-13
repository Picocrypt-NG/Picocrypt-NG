package pcv3credential

import (
	pcsecret "Picocrypt-NG/internal/secret"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
)

// These are capsule construction identifiers, not new Argon2 cost profiles.
const (
	GroupStandardProfileID = 0x04
	GroupParanoidProfileID = 0x05
	groupInputDomain       = "Picocrypt-NG/PCV3/group/credential/v1\x00"
	groupMemberDomain      = "Picocrypt-NG/PCV3/group/member/v1\x00"
)

func groupProfileID(suite Suite) uint8 {
	switch suite {
	case SuiteStandard1:
		return GroupStandardProfileID
	case SuiteParanoid1:
		return GroupParanoidProfileID
	default:
		return 0
	}
}

// The ordinary complete factor transcript is domain-separated before Argon2id.
// The resulting group root never enters the per-volume key schedule.
func groupRoot(ctx context.Context, normalInput []byte, metadata OwnerMetadata, admitter Admitter, derive kdfDeriver) (*pcsecret.Secret, error) {
	if !metadata.Grouped || !validOwnerMetadata(metadata) || len(normalInput) != credentialInputBytes {
		return nil, newKDFError(KDFErrorInvalidInput, metadata.Suite)
	}
	input := credentialInputDigest(groupInputDomain, normalInput)
	defer input.Close()
	return runFixedProfileKDFBorrowed(ctx, input.Bytes(), metadata.ArgonSalt[:], metadata.Suite, admitter, derive)
}

func groupMemberInfo(metadata OwnerMetadata) string {
	info := []byte(groupMemberDomain)
	info = binary.BigEndian.AppendUint16(info, 3)
	info = binary.BigEndian.AppendUint16(info, 1)
	info = binary.BigEndian.AppendUint16(info, uint16(metadata.Suite))
	info = append(info, groupProfileID(metadata.Suite), byte(metadata.CredentialMode), byte(metadata.KeyfileMode))
	info = binary.BigEndian.AppendUint16(info, metadata.KeyfileCount)
	info = append(info, metadata.ArgonSalt[:]...)
	return string(append(info, metadata.VolumeID[:]...))
}

// Only the returned member root is consumed by the ordinary wrap-key schedule.
// The caller owns the group root for the duration of a synchronous group write
// or one standalone read.
func groupMemberRoot(group *pcsecret.Secret, metadata OwnerMetadata) (*credentialRoot, error) {
	if group.Len() != credentialRootBytes || !metadata.Grouped || !validOwnerMetadata(metadata) {
		return nil, newKDFError(KDFErrorInvalidInput, metadata.Suite)
	}
	prk, err := defaultHKDFExtract(group.Bytes(), metadata.ArgonSalt[:])
	defer pcsecret.SecureZero(prk)
	if err != nil {
		return nil, newKDFError(KDFErrorDerivation, metadata.Suite)
	}
	member, err := defaultHKDFExpand(prk, groupMemberInfo(metadata), credentialRootBytes)
	if err != nil || len(member) != credentialRootBytes {
		pcsecret.SecureZero(member)
		return nil, newKDFError(KDFErrorDerivation, metadata.Suite)
	}
	return &credentialRoot{secret: pcsecret.SecretFrom(member)}, nil
}

func readCredentialRoot(ctx context.Context, input []byte, metadata OwnerMetadata, admitter Admitter, derive kdfDeriver) (*credentialRoot, error) {
	if !metadata.Grouped {
		return runCredentialKDFBorrowed(ctx, input, metadata.ArgonSalt[:], metadata.Suite, admitter, derive)
	}
	group, err := groupRoot(ctx, input, metadata, admitter, derive)
	if err != nil {
		return nil, err
	}
	defer group.Close()
	return groupMemberRoot(group, metadata)
}

// WithNormalGroup consumes a single fixed factor selection and lends one
// independent writer owner at a time. Returning false aborts the group. No
// group state or resumable handle crosses the callback boundary.
func WithNormalGroup(ctx context.Context, suite Suite, factors *FactorRequest, count int, admitter Admitter, write func(int, *Owner) bool) error {
	return withNormalGroup(ctx, suite, factors, count, admitter, write, pipelineSeams{
		entropy: rand.Reader, derive: deriveArgon2ID, deriveMaterial: deriveKeyMaterial,
	})
}

func withNormalGroup(ctx context.Context, suite Suite, factors *FactorRequest, count int, admitter Admitter, write func(int, *Owner) bool, seams pipelineSeams) error {
	schedule, err := fullReaderSchedule(suite)
	if err != nil || ctx == nil || factors == nil || count < 1 || admitter == nil || write == nil ||
		seams.entropy == nil || seams.derive == nil || seams.deriveMaterial == nil {
		releaseFactorRequest(factors)
		return newPipelineError(PipelineErrorInvalidRequest, PipelineStageRequest, suite)
	}
	var group *pcsecret.Secret
	defer func() { group.Close() }()
	var metadata OwnerMetadata
	factors.RequireNonemptyKeyfiles()
	err = WithValidatedFactors(ctx, factors, func(validated *ValidatedFactors) error {
		metadata = OwnerMetadata{
			Suite: suite, Grouped: true, ExpectedPolicy: validated.expectedPolicy,
			CredentialMode: validated.mode, KeyfileMode: validated.keyfileMode,
			KeyfileCount: uint16(len(validated.descriptors)), //nolint:gosec // Validated to at most maxKeyfiles.
		}
		transcript, err := NewCanonicalTranscript(validated)
		if err != nil {
			return newPipelineError(PipelineErrorTranscript, PipelineStageTranscript, suite)
		}
		defer transcript.Close()
		if err := readPipelineEntropy(ctx, seams.entropy, metadata.ArgonSalt[:], suite, PipelineStageArgonSalt); err != nil {
			return err
		}
		input, err := NewCredentialInputNormal(transcript)
		if err != nil {
			return newPipelineError(PipelineErrorTranscript, PipelineStageTranscript, suite)
		}
		return input.consume(func(normalInput []byte) error {
			group, err = groupRoot(ctx, normalInput, metadata, admitter, seams.derive)
			if err != nil {
				return pipelineErrorFromKDF(err, suite)
			}
			return nil
		})
	})
	if err != nil {
		var pipeline *PipelineError
		if errors.As(err, &pipeline) {
			return pipeline
		}
		if ctx.Err() != nil {
			return newPipelineError(PipelineErrorCancelled, PipelineStageFactors, suite)
		}
		return newPipelineError(PipelineErrorFactors, PipelineStageFactors, suite)
	}

	// All selected factors, the canonical transcript and both input digests
	// have been released before the first source is opened for writing.
	seen := make(map[[scheduleVolumeIDBytes]byte]struct{})
	for index := range count {
		if err := readPipelineEntropy(ctx, seams.entropy, metadata.VolumeID[:], suite, PipelineStageVolumeID); err != nil {
			return err
		}
		if _, duplicate := seen[metadata.VolumeID]; duplicate {
			return newPipelineError(PipelineErrorEntropy, PipelineStageVolumeID, suite)
		}
		seen[metadata.VolumeID] = struct{}{}
		if err := writeGroupMember(ctx, group, metadata, schedule, index, write, seams); err != nil {
			return err
		}
	}
	return nil
}

func writeGroupMember(ctx context.Context, group *pcsecret.Secret, metadata OwnerMetadata, schedule *validatedSchedule, index int, write func(int, *Owner) bool, seams pipelineSeams) error {
	suite := metadata.Suite
	key := &volumeKey{secret: pcsecret.SecretFrom(make([]byte, derivedKeyBytes))}
	defer key.close()
	if err := readPipelineEntropy(ctx, seams.entropy, key.secret.Bytes(), suite, PipelineStageVolumeKey); err != nil {
		return err
	}
	member, err := groupMemberRoot(group, metadata)
	if err != nil {
		return newPipelineError(PipelineErrorKeyDerivation, PipelineStageKeyDerivation, suite)
	}
	defer member.close()
	material, err := seams.deriveMaterial(schedule, member, key, metadata.VolumeID[:])
	if err != nil {
		return newPipelineError(PipelineErrorKeyDerivation, PipelineStageKeyDerivation, suite)
	}
	owner, err := newOwner(metadata, material)
	if err != nil {
		return newPipelineError(PipelineErrorOwner, PipelineStageOwner, suite)
	}
	defer owner.Close()
	if ctx.Err() != nil {
		return newPipelineError(PipelineErrorCancelled, PipelineStageOwner, suite)
	}
	if !write(index, owner) {
		return newPipelineError(PipelineErrorCallback, PipelineStageCallback, suite)
	}
	if ctx.Err() != nil {
		return newPipelineError(PipelineErrorCancelled, PipelineStageCallback, suite)
	}
	return nil
}
