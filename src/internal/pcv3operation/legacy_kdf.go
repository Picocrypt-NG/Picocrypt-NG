package pcv3operation

import (
	"Picocrypt-NG/internal/argon2"
	"Picocrypt-NG/internal/crypto"
	"Picocrypt-NG/internal/pcv3operation/internal/pcv3credential"
	"Picocrypt-NG/internal/pcv3operation/internal/pcv3resource"
	"context"
	"errors"
	"fmt"
)

var ErrLegacyKDFResource = errors.New("available memory could not be confirmed for legacy Argon2id")

// ErrLegacyKDFRestart preserves both the resource classification and the
// process-wide restart requirement of an unconfirmed workspace release.
var ErrLegacyKDFRestart = fmt.Errorf("%w: %w", ErrLegacyKDFResource, argon2.ErrWorkspaceRelease)

// LegacyKDFRequiresRestart also recognizes release failures joined with cancellation.
func LegacyKDFRequiresRestart(err error) bool {
	return errors.Is(err, argon2.ErrWorkspaceRelease)
}

// AdmitLegacyKDF checks the native resource envelope for the fixed legacy
// allocation. The caller holds the shared KDF lease during this check and
// derivation.
func AdmitLegacyKDF(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	admitter := pcv3resource.NewPlatformAdmitter()
	decision, cause, err := pcv3resource.AdmitKDFWithCause(ctx, admitter, pcv3credential.KDFProfile{MemoryKiB: crypto.Argon2NormalMemory})
	return legacyAdmissionResult(ctx.Err(), decision, cause, err)
}

func legacyAdmissionResult(cancelled error, decision pcv3credential.KDFAdmission, cause pcv3resource.Cause, err error) error {
	if cancelled != nil {
		if cause == pcv3resource.CauseWorkspaceRelease {
			return errors.Join(cancelled, argon2.ErrWorkspaceRelease)
		}
		return cancelled
	}
	if cause == pcv3resource.CauseWorkspaceRelease {
		return ErrLegacyKDFRestart
	}
	if err != nil || decision != pcv3credential.KDFAdmissionGranted {
		return ErrLegacyKDFResource
	}
	return nil
}
