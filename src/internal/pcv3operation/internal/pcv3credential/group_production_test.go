//go:build pcv3_production_kdf

package pcv3credential

import (
	pcsecret "Picocrypt-NG/internal/secret"
	"bytes"
	"crypto/sha256"
	"fmt"
	"testing"
)

// Independent known answers from Python hashlib/HMAC and libargon2, using the
// password-only-nfc case and both public salt/ID/key tuples from
// testdata/vector_fixture_input.json. Only digests of test material are stored.
func TestGroupProductionIndependentVectors(t *testing.T) {
	check := func(stage string, data []byte, want string) {
		t.Helper()
		if fmt.Sprintf("%x", sha256.Sum256(data)) != want {
			t.Fatalf("%s differs from the independent vector", stage)
		}
	}
	for _, test := range []struct {
		suite                        Suite
		salt, id                     byte
		info, root, member, schedule string
	}{
		{
			SuiteStandard1, 0x00, 0x10,
			"5d18722761cbebac28adae3d4e1922f04d04c93ffd33c3e690001ae9f9bd2011",
			"b6adc775f10920f4c9fc751dfb44f95a0f1bd370143dee3db318e1543fb39eaf",
			"0bbfac80bfc3d7ef3e192c3fd2cc1d22896afbcd54f4b329638b5ea463f7601b",
			"abdcd555be59ab774b6b730fb720d13a176d77d1e453daee247c5b12d7f64a9c",
		},
		{
			SuiteParanoid1, 0xf0, 0x80,
			"f08cce8932705753b520b7444774d609f07ed196a4a354128729de65676b4bea",
			"8e1fd36acf5008dc26ce85e13d4b2e7731655b0046a98926969cc275afdac22b",
			"2ff391c5dd2356618e276203e928a7759ab1c1967e845585721d8c7c961574da",
			"9a557fde2b2caee05ebe12191446fcb04cc233075d2c8d4ea55a3bdf11bec47e",
		},
	} {
		var entropy [80]byte
		for i := range 16 {
			entropy[i] = test.salt + byte(i)
		}
		for i := range 64 {
			entropy[16+i] = test.id + byte(i)
		}
		seams := pipelineSeams{entropy: bytes.NewReader(entropy[:]), deriveMaterial: deriveKeyMaterial}
		seams.derive = func(input, salt []byte, profile KDFProfile) ([]byte, error) {
			check("group input", input, "f34c9ca9a04f60d6fb081b9d2ab346ad7a81f8eeeda1b950f932d957e0543061")
			root, err := deriveArgon2ID(input, salt, profile)
			if fmt.Sprintf("%x", sha256.Sum256(root)) != test.root {
				t.Error("Argon2id differs from the independent vector")
			}
			return root, err
		}
		admit := &pipelineAdmission{result: KDFAdmissionGranted}
		factors := NewSelectedFactorRequest([]byte("Cafe\u0301"), false, false)
		issued := false
		err := withNormalGroup(t.Context(), test.suite, factors, 1, admit, func(_ int, owner *Owner) bool {
			issued = true
			check("member info", []byte(groupMemberInfo(owner.Metadata())), test.info)
			check("member root", owner.state.material.credentialRoot.secret.Bytes(), test.member)
			schedule := make([]byte, 0, 32*12)
			defer pcsecret.SecureZero(schedule[:cap(schedule)])
			err := owner.WithKeys(t.Context(), func(keys *BorrowedKeys) error {
				for _, request := range literalRequestsForSuite(t, test.suite) {
					next := len(schedule)
					schedule = schedule[:next+32]
					if err := keys.CopyKey(request, schedule[next:]); err != nil {
						return err
					}
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			check("complete key schedule", schedule, test.schedule)
			return true
		}, seams)
		if err != nil || !issued || admit.calls != 1 {
			t.Fatalf("suite %d: issued %t, admissions %d, err %v", test.suite, issued, admit.calls, err)
		}
	}
}
