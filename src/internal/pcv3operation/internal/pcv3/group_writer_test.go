package pcv3

import (
	pcencoding "Picocrypt-NG/internal/encoding"
	"bytes"
	"encoding/binary"
	"testing"
)

func TestGroupSerializerCannotChangeOperationOrPayload(t *testing.T) {
	fixture := requireNormalFixture(t, loadNormalFixtureManifest(t).FixturesByID(), "normal-standard-combined-ordered-one")
	volume := readNormalFixtureArtifact(t, fixture.Volume)
	codecs, err := pcencoding.NewRSCodecs()
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name        string
		grouped, d1 bool
		kind        PayloadKind
		marker      KDFProfile
	}{
		{"missing group intent", false, false, PayloadKindRaw, KDFProfileGroupStandard},
		{"independent owner", true, false, PayloadKindRaw, KDFProfileNormal},
		{"group with archive", true, false, PayloadKindArchive, KDFProfileGroupStandard},
		{"group with manifest", true, false, PayloadKindManifest, KDFProfileGroupStandard},
		{"group with D1", true, true, PayloadKindRaw, KDFProfileD1DerivedRoot},
		{"wrong group suite", true, false, PayloadKindRaw, KDFProfileGroupParanoid},
	} {
		t.Run(test.name, func(t *testing.T) {
			request, material, entropy := decodeNormalWriterFixtureInputs(t, fixture, volume)
			defer material.keys.close()
			request.grouped, request.derivedRoot, request.payloadKind = test.grouped, test.d1, test.kind
			request.plaintextLength = 828
			material.metadata.kdfProfile = test.marker
			ioProbe := &normalIOProbe{reader: bytes.NewReader(make([]byte, 828))}
			random := bytes.NewReader(entropy)
			completion, err := serializeNormalVolume(t.Context(), request, ioProbe, ioProbe, material, normalWriteSeams{entropy: random, codecs: codecs})
			assertNormalWriteFailure(t, completion, err, StageCredentialPolicy)
			if random.Len() != len(entropy) || material.keyCalls != 0 || ioProbe.readCalls != 0 || ioProbe.writeCalls != 0 {
				t.Fatal("invalid group combination reached keys, entropy or I/O")
			}
		})
	}
}

func TestD1CapsuleValidatorRejectsGroupedKDFProfile(t *testing.T) {
	fixture := requireNormalFixture(t, loadNormalFixtureManifest(t).FixturesByID(), "normal-standard-combined-ordered-one")
	volume := readNormalFixtureArtifact(t, fixture.Volume)
	decoded := decodeWriterFixtureCapsule(t, volume, writerFixturePrimaryOffset)
	features := binary.BigEndian.Uint16(decoded[10:12]) | d1DerivedRootFeatureMask
	binary.BigEndian.PutUint16(decoded[10:12], features)
	decoded[99] = byte(KDFProfileD1DerivedRoot)
	if _, err := validateDecodedCapsule(decoded[:], CapsuleRolePrimary, true); err != nil {
		t.Fatalf("refused the D1 control capsule: %v", err)
	}
	decoded[99] = byte(KDFProfileGroupStandard)
	if _, err := validateDecodedCapsule(decoded[:], CapsuleRolePrimary, true); err == nil {
		t.Fatal("D1 capsule validator accepted a grouped credential root")
	}
}
