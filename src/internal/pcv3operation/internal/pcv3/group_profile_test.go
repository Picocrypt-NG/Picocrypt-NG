package pcv3_test

import (
	"Picocrypt-NG/internal/pcv3operation/internal/pcv3"
	"encoding/binary"
	"testing"
)

func TestGroupProfileRequiresRawNormalAndMatchingSuite(t *testing.T) {
	for _, test := range []struct {
		name            string
		suite, features uint16
		kind, profile   byte
		want            bool
	}{
		{"Standard", 1, 0, 1, 4, true},
		{"Paranoid RS", 2, 1, 1, 5, true},
		{"Paranoid marker on Standard", 1, 0, 1, 5, false},
		{"Standard marker on Paranoid", 2, 0, 1, 4, false},
		{"D1", 1, 2, 1, 4, false},
		{"archive", 1, 0, 2, 4, false},
		{"manifest archive", 2, 0, 3, 5, false},
		{"unknown profile", 1, 0, 1, 6, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			decoded := validDecodedCapsule()
			binary.BigEndian.PutUint16(decoded[8:10], test.suite)
			binary.BigEndian.PutUint16(decoded[10:12], test.features)
			decoded[48], decoded[99] = test.kind, test.profile
			// A structurally admitted manifest length isolates the profile guard.
			binary.BigEndian.PutUint64(decoded[52:60], 828)
			binary.BigEndian.PutUint64(decoded[60:68], 1)
			candidate, err := pcv3.ValidateDecodedCapsule(decoded, pcv3.CapsuleRolePrimary)
			if !test.want {
				assertStructureFailure(t, err, pcv3.OutcomeInvalidStructurePreKDF, pcv3.StageCapsuleStructure)
			} else if err != nil || byte(candidate.KDFProfile()) != test.profile {
				t.Fatalf("profile = %d, err = %v", candidate.KDFProfile(), err)
			}
		})
	}
}
