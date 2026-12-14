package pcv3credential

import (
	"bytes"
	"testing"

	pcsecret "Picocrypt-NG/internal/secret"
)

// Both readers must derive a member-specific credential root. A fixed synthetic
// KDF result makes any missing HKDF binding visible independently of Argon2id.
func TestGroupReadersDeriveTheSameIsolatedMember(t *testing.T) {
	for _, suite := range []Suite{SuiteStandard1, SuiteParanoid1} {
		profile := map[Suite]uint8{SuiteStandard1: 4, SuiteParanoid1: 5}[suite]
		derive := func(recovery bool, saltByte, idByte byte, profileID uint8) []byte {
			t.Helper()
			probe := newReaderCredentialProbe()
			seams := probe.seams()
			var member []byte
			seams.observeCredentialMaterial = func(material *keyMaterial) {
				copyOfRoot := bytes.Clone(material.credentialRoot.secret.Bytes())
				t.Cleanup(func() { pcsecret.SecureZero(copyOfRoot) })
				member = copyOfRoot
			}
			request := readerCredentialRequest(t, suite)
			request.ArgonSalt[0], request.VolumeID[0], request.ProfileID = saltByte, idByte, profileID
			var err error
			if recovery {
				tuple := RecoveryCredentialTuple{
					Suite: suite, ProfileID: profileID, CredentialMode: request.Factors.Mode,
					ArgonSalt: request.ArgonSalt, VolumeID: request.VolumeID,
				}
				_, err = newRecoveryCredentialSession(t.Context(), &RecoveryCredentialRequest{
					Factors: request.Factors, Tuples: []RecoveryCredentialTuple{tuple},
				}, probe.admit, func(*RecoverySession) error { return nil }, seams)
			} else {
				var owner *Owner
				owner, err = newReaderCredential(t.Context(), request, probe.admit, func(reader *ReaderCredential) error {
					return reader.AdoptVolumeKey(make([]byte, 32))
				}, seams)
				if owner != nil {
					owner.Close()
				}
			}
			if err != nil || len(member) != 32 || probe.kdfCalls != 1 {
				t.Fatalf("suite %d recovery %t: err %v, member length %d, KDF calls %d", suite, recovery, err, len(member), probe.kdfCalls)
			}
			return member
		}
		first := derive(false, 1, 2, profile)
		if !bytes.Equal(first, derive(true, 1, 2, profile)) ||
			bytes.Equal(first, derive(false, 2, 2, profile)) ||
			bytes.Equal(first, derive(true, 1, 3, profile)) ||
			bytes.Equal(first, derive(false, 1, 2, uint8(suite))) {
			t.Fatalf("suite %d lost profile, group or volume separation", suite)
		}
	}
}
