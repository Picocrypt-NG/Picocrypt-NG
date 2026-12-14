// Package mobile is the gomobile bridge between the Go crypto core and the
// Android (Kotlin/Compose) host application.
package mobile

import (
	"Picocrypt-NG/internal/encoding"
	"Picocrypt-NG/internal/fileops"
	"Picocrypt-NG/internal/header"
	"Picocrypt-NG/internal/legacyprogress"
	"Picocrypt-NG/internal/pcv3operation"
	"Picocrypt-NG/internal/secret"
	"Picocrypt-NG/internal/volume"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"
)

var (
	runDecrypt                  = volume.Decrypt
	openDecryptionInfoPCVInput  = volume.OpenLegacyPCVInput
	runPCV3OperationWithOptions = pcv3operation.RunWithOptions
	runPCV3Operation            = runAndroidPCV3Operation
	openPCV3Existing            = fileops.OpenRegularReadNoSymlink
)

func runAndroidPCV3Operation(
	ctx context.Context,
	request *pcv3operation.Request,
) *pcv3operation.Result {
	return runPCV3OperationWithOptions(ctx, request, pcv3operation.ExecutionOptions{
		RetainDurableOutput: true,
		JournalPrivateStage: true,
	})
}

const (
	// Aggregate UTF-8 JSON transport bound, separate from per-path/count limits.
	// Kotlin preflights this same bound before transferring form ownership.
	maxPCV3EnvelopeBytes           = 4 << 20
	maxPCV3PathBytes               = 4096
	maxPCV3Keyfiles                = pcv3operation.MaxKeyfiles
	maxPCV3PasswordBytes           = 1 << 20
	pcv3BridgeInvalidRequest       = "PCV3_BRIDGE_INVALID_REQUEST"
	pcv3BridgeInputUnavailable     = "PCV3_BRIDGE_INPUT_UNAVAILABLE"
	pcv3BridgeKeyfileUnavailable   = "PCV3_BRIDGE_KEYFILE_UNAVAILABLE"
	pcv3BridgeOperationUnavailable = "PCV3_BRIDGE_OPERATION_UNAVAILABLE"
)

type pcv3Envelope struct {
	providerPaths                      bool
	mode                               pcv3operation.Mode
	d1SuiteHint                        pcv3operation.Suite
	create                             bool
	d1                                 bool
	suite                              pcv3operation.Suite
	payloadRS                          bool
	compress                           bool
	inputFiles, onlyFiles, onlyFolders []string
	comment                            string
	keyfileMode                        pcv3operation.KeyfileMode
	factorPolicy                       pcv3operation.FactorPolicy
	source                             string
	target                             string
	keyfiles                           []string
}

// StartPCV3 starts one explicit PCV3 read/recovery or creation operation. The
// JSON envelope is a strict, versioned, authority-free value; password remains
// a separate mutable byte buffer and is zeroed before this function returns.
// Creation modes ("write-normal", "write-d1") require the exact write field
// set; both write modes preserve the selected payload suite.
func StartPCV3(requestJSON string, password []byte) *PCV3StartResult {
	return startPCV3(requestJSON, password, nil, nil)
}

// PCV3StagedCopies belongs to the Android owner of temporary input copies.
// The native worker can signal readiness, never specify a path to remove.
type PCV3StagedCopies interface {
	ReleaseCopies() bool
}

// StartPCV3Staged accepts the same creation envelope and a one-shot handoff
// for app-private ZIP inputs. No authority is encoded in the JSON.
func StartPCV3Staged(requestJSON string, password []byte, copies PCV3StagedCopies) *PCV3StartResult {
	return startPCV3(requestJSON, password, copies, nil)
}

// StartPCV3WithSelection consumes one sealed provider revision even on refusal.
// The path-free acknowledgement is optional and cannot supply any input path.
func StartPCV3WithSelection(requestJSON string, password []byte, copies PCV3StagedCopies, selection *PCV3Selection, revision int64) *PCV3StartResult {
	data := selection.take(revision)
	if data == nil {
		secret.SecureZero(password)
		return newPCV3StartResult(pcv3BridgeInputUnavailable, nil)
	}
	return startPCV3(requestJSON, password, copies, data)
}

func startPCV3(requestJSON string, password []byte, copies PCV3StagedCopies, selection *providerSelection) *PCV3StartResult {
	defer secret.SecureZero(password)
	inputTransferred := false
	defer func() {
		if !inputTransferred {
			selection.close()
		}
	}()

	envelope, err := decodePCV3Envelope(requestJSON)
	if err != nil || !envelope.acceptsPassword(password) {
		return newPCV3StartResult(pcv3BridgeInvalidRequest, nil)
	}
	direct := selection != nil && selection.direct != nil
	if direct {
		if !envelope.providerPaths || !envelope.create || envelope.d1 || envelope.compress || copies != nil {
			return newPCV3StartResult(pcv3BridgeInvalidRequest, nil)
		}
		entry := selection.paths[envelope.source]
		if entry == nil || entry.parent {
			return newPCV3StartResult(pcv3BridgeInputUnavailable, nil)
		}
	} else {
		if envelope.providerPaths && (selection == nil || !selection.populateInputPaths(&envelope)) {
			return newPCV3StartResult(pcv3BridgeInputUnavailable, nil)
		}
		if selection != nil && !selection.matches(envelope) {
			return newPCV3StartResult(pcv3BridgeInputUnavailable, nil)
		}
	}
	if copies != nil && (!envelope.create || len(envelope.inputFiles) == 0 ||
		(len(envelope.inputFiles) == 1 && len(envelope.onlyFolders) == 0 && !envelope.compress &&
			(selection == nil || !selection.evidence.Subset))) {
		return newPCV3StartResult(pcv3BridgeInvalidRequest, nil)
	}

	passwordCopy := append([]byte(nil), password...)
	ownedPassword := true
	defer func() {
		if ownedPassword {
			secret.SecureZero(passwordCopy)
		}
	}()

	// A folder selection can start with an empty directory. Capture its
	// identity below before opening it, just as for subsequent ZIP entries.
	var source *os.File
	folder := envelope.create && len(envelope.onlyFolders) == 1 && len(envelope.onlyFiles) == 0
	if !folder && !direct {
		source, err = openPCV3Regular(envelope.source)
		if err != nil {
			return newPCV3StartResult(pcv3BridgeInputUnavailable, nil)
		}
	}
	ownedSource := true
	defer func() {
		if ownedSource && source != nil {
			_ = source.Close()
		}
	}()
	var inputIdentities []fileops.ZIPInputIdentity
	var inputBudget *fileops.ZIPResourceBudget
	var inputMetadata fileops.ZIPInputMetadataReservation
	var inputCharge uint64
	defer func() {
		if !inputTransferred {
			inputMetadata.Release()
			if inputBudget != nil {
				inputBudget.Release(inputCharge)
			}
		}
	}()
	if direct {
		inputBudget = selection.budget
	} else if envelope.create {
		if selection != nil {
			inputBudget = selection.budget
		} else {
			inputBudget = fileops.NewZIPResourceBudget()
		}
		paths := envelope.inputFiles
		if len(paths) == 0 {
			paths = []string{envelope.source}
		}
		for index, path := range paths {
			charge, err := fileops.ReserveZIPInputPath(inputBudget, len(path))
			if err != nil {
				return newPCV3StartResult(pcv3BridgeInputUnavailable, nil)
			}
			inputCharge += charge
			var identity fileops.ZIPInputIdentity
			if index == 0 && source != nil {
				info, statErr := source.Stat()
				if statErr != nil {
					return newPCV3StartResult(pcv3BridgeInputUnavailable, nil)
				}
				identity, err = inputMetadata.FromFileInfo(inputBudget, path, info)
			} else {
				var candidate fileops.ZIPInputCandidate
				candidate, err = inputMetadata.Inspect(inputBudget, path)
				if err == nil && folder && candidate.Info.IsDir() {
					candidate, err = mobileEmptyDirectory(candidate, envelope.onlyFolders[0], inputBudget)
				}
				if err == nil {
					identity, err = inputMetadata.Capture(inputBudget, candidate, false)
				}
				if err == nil && index == 0 {
					source, err = identity.Open()
				}
			}
			if err != nil {
				return newPCV3StartResult(pcv3BridgeInputUnavailable, nil)
			}
			if selection != nil && identity.CheckInfo(selection.paths[path].info) != nil {
				return newPCV3StartResult(pcv3BridgeInputUnavailable, nil)
			}
			inputIdentities = append(inputIdentities, identity)
		}
	}

	keyfiles := make([]*os.File, 0, len(envelope.keyfiles))
	for _, path := range envelope.keyfiles {
		keyfile, openErr := openPCV3Regular(path)
		if openErr != nil {
			closePCV3Files(keyfiles)
			return newPCV3StartResult(pcv3BridgeKeyfileUnavailable, nil)
		}
		keyfiles = append(keyfiles, keyfile)
	}
	ownedKeyfiles := true
	defer func() {
		if ownedKeyfiles {
			closePCV3Files(keyfiles)
		}
	}()

	readers := make([]*pcv3operation.KeyfileReader, len(keyfiles))
	for index, keyfile := range keyfiles {
		readers[index] = pcv3operation.OwnKeyfileReader(keyfile)
		keyfiles[index] = nil
	}
	ownedKeyfiles = false

	factors := pcv3operation.NewPinnedFactorRequest(envelope.factorPolicy, envelope.keyfileMode, passwordCopy)
	factors.Keyfiles = readers
	passwordCopy = nil
	ownedPassword = false

	operation := startPCV3Operation()
	if operation == nil {
		_ = factors.Close()
		return newPCV3StartResult(pcv3BridgeOperationUnavailable, nil)
	}
	ownedSource = false

	if envelope.create {
		request := &pcv3WriteRequest{
			input: volume.EncryptInputRequest{
				InputFile: envelope.source, InputFiles: envelope.inputFiles,
				InputIdentities: inputIdentities, ZIPBudget: inputBudget,
				OnlyFiles: envelope.onlyFiles, OnlyFolders: envelope.onlyFolders,
				OutputFile: envelope.target, Compress: envelope.compress, BorrowedSource: source,
				PCV3: true, Paranoid: envelope.suite == pcv3operation.SuiteParanoid,
				Deniability: envelope.d1, ReedSolomon: envelope.payloadRS, Comments: envelope.comment,
			},
			d1:            envelope.d1,
			suite:         envelope.suite,
			payloadRS:     envelope.payloadRS,
			comment:       []byte(envelope.comment),
			sourcePath:    envelope.source,
			source:        source,
			factors:       factors,
			target:        envelope.target,
			protected:     append(append(append(append([]string{envelope.source}, envelope.keyfiles...), envelope.inputFiles...), envelope.onlyFiles...), envelope.onlyFolders...),
			inputMetadata: &inputMetadata,
			inputCharge:   inputCharge,
		}
		if selection != nil {
			request.selection = selection
			if direct {
				request.input.InputFile = "" // The approved source is a catalog key, not a local path.
				request.input.ProviderArchive = selection.directArchiveSource()
				request.protected = envelope.keyfiles
			} else {
				request.input.ArchiveEvidence = &selection.evidence
			}
		}
		if copies != nil {
			request.input.ReleaseStagedCopies = func() bool {
				// An unlinked first input would still occupy space while pinned.
				first := request.source
				request.source = nil
				return first.Close() == nil && copies.ReleaseCopies()
			}
		}
		inputTransferred = true
		go executePCV3WriteOperation(operation, request)
		return newPCV3StartResult("", operation)
	}

	request := &pcv3operation.Request{
		Mode:        envelope.mode,
		D1SuiteHint: envelope.d1SuiteHint,
		Source:      source,
		Factors:     factors,
		Target:      envelope.target,
		Protected:   append(append([]string(nil), envelope.keyfiles...), envelope.source),
		Reporter:    pcv3Reporter(operation),
	}
	if envelope.mode == pcv3operation.ModeForceUnverifiedNormal ||
		envelope.mode == pcv3operation.ModeForceUnverifiedD1 {
		request.Consent = pcv3ConsentCallback(operation)
	}

	go executePCV3Operation(operation, request)
	return newPCV3StartResult("", operation)
}

// Only an explicitly listed empty leaf may become a directory entry. Walk
// checks the captured identity; a nonempty directory stops at the root and
// never implicitly selects any children.
func mobileEmptyDirectory(candidate fileops.ZIPInputCandidate, root string, budget *fileops.ZIPResourceBudget) (fileops.ZIPInputCandidate, error) {
	rel, err := filepath.Rel(root, candidate.Path)
	if err != nil || !filepath.IsLocal(rel) {
		return fileops.ZIPInputCandidate{}, errors.New("directory outside selected folder")
	}
	err = candidate.Walk(context.Background(), budget, func(entry fileops.ZIPInputCandidate, err error) error {
		if err != nil {
			return err
		}
		if !entry.IsEmptyDirectory() {
			return errors.New("selected directory is not empty")
		}
		candidate = entry
		return nil
	})
	return candidate, err
}

func executePCV3Operation(operation *PCV3Operation, request *pcv3operation.Request) {
	var result *pcv3operation.Result
	defer func() {
		recovered := recover()
		releasePCV3Request(request)
		finishPCV3Worker(operation, result, recovered, false)
	}()
	ctx, ok := getContext(operation.id)
	if !ok {
		return
	}
	result = runPCV3Operation(ctx, request)
}

func releasePCV3Request(request *pcv3operation.Request) {
	if request == nil {
		return
	}
	if request.Factors != nil {
		_ = request.Factors.Close()
		request.Factors = nil
	}
	if request.Source != nil {
		_ = request.Source.Close()
		request.Source = nil
	}
	request.Mode = 0
	request.D1SuiteHint = 0
	request.Target = ""
	for index := range request.Protected {
		request.Protected[index] = ""
	}
	request.Protected = nil
	request.Reporter = nil
	request.Consent = nil
}

func closePCV3Files(files []*os.File) {
	for index, file := range files {
		if file != nil {
			_ = file.Close()
			files[index] = nil
		}
	}
}

var (
	// pcv3ReadEnvelopeFields is the exact field set of a read/recovery/force
	// envelope. pcv3WriteEnvelopeFields is the exact field set of a creation
	// envelope; every other combination is refused deterministically.
	pcv3ReadEnvelopeFields = map[string]struct{}{
		"version": {}, "mode": {}, "factorPolicy": {}, "keyfileOrder": {},
		"source": {}, "target": {}, "keyfiles": {},
	}
	pcv3WriteEnvelopeFields = map[string]struct{}{
		"version": {}, "mode": {}, "factorPolicy": {}, "keyfileOrder": {},
		"source": {}, "target": {}, "keyfiles": {},
		"comment": {}, "suite": {}, "payloadRS": {},
	}
)

func decodePCV3Envelope(input string) (pcv3Envelope, error) {
	allowed := make(map[string]struct{}, len(pcv3WriteEnvelopeFields)+4)
	for key := range pcv3WriteEnvelopeFields {
		allowed[key] = struct{}{}
	}
	for _, key := range []string{"inputFiles", "onlyFiles", "onlyFolders", "compress"} {
		allowed[key] = struct{}{}
	}
	allowed["d1SuiteHint"] = struct{}{}
	values, err := decodePCV3ObjectFields(input, maxPCV3EnvelopeBytes, allowed)
	if err != nil {
		return pcv3Envelope{}, errors.New("invalid PCV3 envelope")
	}
	version := string(bytes.TrimSpace(values["version"]))
	if version != "1" && version != "2" {
		return pcv3Envelope{}, errors.New("invalid PCV3 envelope")
	}

	modeText, err := decodePCV3String(values["mode"], 64)
	if err != nil {
		return pcv3Envelope{}, err
	}

	envelope := pcv3Envelope{providerPaths: version == "2"}
	required := pcv3ReadEnvelopeFields
	switch modeText {
	case "read-normal":
		envelope.mode = pcv3operation.ModeReadNormal
	case "read-d1":
		envelope.mode = pcv3operation.ModeReadD1
	case "recover-normal":
		envelope.mode = pcv3operation.ModeRecoverNormal
	case "recover-d1":
		envelope.mode = pcv3operation.ModeRecoverD1
	case "force-normal":
		envelope.mode = pcv3operation.ModeForceNormal
	case "force-d1":
		envelope.mode = pcv3operation.ModeForceD1
	case "force-unverified-normal":
		envelope.mode = pcv3operation.ModeForceUnverifiedNormal
	case "force-unverified-d1":
		envelope.mode = pcv3operation.ModeForceUnverifiedD1
	case "write-normal":
		envelope.create = true
		required = pcv3WriteEnvelopeFields
	case "write-d1":
		envelope.create = true
		envelope.d1 = true
		required = pcv3WriteEnvelopeFields
	default:
		return pcv3Envelope{}, errors.New("invalid PCV3 envelope")
	}
	requiredCount := len(required)
	if raw, present := values["d1SuiteHint"]; present {
		if envelope.mode != pcv3operation.ModeForceUnverifiedD1 {
			return pcv3Envelope{}, errors.New("invalid PCV3 envelope")
		}
		hint, err := decodePCV3String(raw, 64)
		if err != nil {
			return pcv3Envelope{}, err
		}
		switch hint {
		case "standard":
			envelope.d1SuiteHint = pcv3operation.SuiteStandard
		case "paranoid":
			envelope.d1SuiteHint = pcv3operation.SuiteParanoid
		default:
			return pcv3Envelope{}, errors.New("invalid PCV3 envelope")
		}
		requiredCount++
	}
	extended := !envelope.providerPaths && envelope.create && len(values) == requiredCount+4
	if envelope.providerPaths {
		if !envelope.create || len(values) != requiredCount+1 {
			return pcv3Envelope{}, errors.New("invalid PCV3 envelope")
		}
	} else if !extended && len(values) != requiredCount {
		return pcv3Envelope{}, errors.New("invalid PCV3 envelope")
	}
	for name := range required {
		if _, ok := values[name]; !ok {
			return pcv3Envelope{}, errors.New("invalid PCV3 envelope")
		}
	}

	policyText, err := decodePCV3String(values["factorPolicy"], 64)
	if err != nil {
		return pcv3Envelope{}, err
	}
	orderText, err := decodePCV3String(values["keyfileOrder"], 64)
	if err != nil {
		return pcv3Envelope{}, err
	}
	source, err := decodePCV3String(values["source"], maxPCV3PathBytes)
	if err != nil {
		return pcv3Envelope{}, err
	}
	target, err := decodePCV3String(values["target"], maxPCV3PathBytes)
	if err != nil {
		return pcv3Envelope{}, err
	}
	keyfiles, err := decodePCV3StringArray(values["keyfiles"], maxPCV3Keyfiles)
	if err != nil {
		return pcv3Envelope{}, err
	}

	envelope.source = source
	envelope.target = target
	envelope.keyfiles = keyfiles
	switch policyText {
	case "password":
		envelope.factorPolicy = pcv3operation.FactorPolicyPasswordOnly
	case "keyfiles":
		envelope.factorPolicy = pcv3operation.FactorPolicyKeyfilesOnly
	case "password-and-keyfiles":
		envelope.factorPolicy = pcv3operation.FactorPolicyPasswordAndKeyfiles
	default:
		return pcv3Envelope{}, errors.New("invalid PCV3 envelope")
	}
	switch orderText {
	case "none":
		envelope.keyfileMode = pcv3operation.KeyfileModeNone
	case "ordered":
		envelope.keyfileMode = pcv3operation.KeyfileModeOrdered
	case "unordered":
		envelope.keyfileMode = pcv3operation.KeyfileModeUnordered
	default:
		return pcv3Envelope{}, errors.New("invalid PCV3 envelope")
	}
	if envelope.create {
		comment, err := decodePCV3WriteComment(values["comment"])
		if err != nil {
			return pcv3Envelope{}, err
		}
		suiteText, err := decodePCV3String(values["suite"], 64)
		if err != nil {
			return pcv3Envelope{}, err
		}
		payloadRS, err := decodePCV3Boolean(values["payloadRS"])
		if err != nil {
			return pcv3Envelope{}, err
		}
		switch suiteText {
		case "standard":
			envelope.suite = pcv3operation.SuiteStandard
		case "paranoid":
			envelope.suite = pcv3operation.SuiteParanoid
		default:
			return pcv3Envelope{}, errors.New("invalid PCV3 envelope")
		}
		envelope.comment = comment
		envelope.payloadRS = payloadRS
	}
	if extended {
		var err error
		envelope.inputFiles, err = decodePCV3StringArray(values["inputFiles"], 4096)
		if err != nil {
			return pcv3Envelope{}, err
		}
		envelope.onlyFiles, err = decodePCV3StringArray(values["onlyFiles"], 4096)
		if err != nil {
			return pcv3Envelope{}, err
		}
		envelope.onlyFolders, err = decodePCV3StringArray(values["onlyFolders"], 4096)
		if err != nil {
			return pcv3Envelope{}, err
		}
		if len(envelope.inputFiles) > 0 && envelope.source != envelope.inputFiles[0] {
			return pcv3Envelope{}, errors.New("invalid PCV3 envelope")
		}
		if len(envelope.inputFiles) == 0 && (len(envelope.onlyFiles) > 0 || len(envelope.onlyFolders) > 0) {
			return pcv3Envelope{}, errors.New("invalid PCV3 envelope")
		}
	}
	if extended || envelope.providerPaths {
		envelope.compress, err = decodePCV3Boolean(values["compress"])
		if err != nil {
			return pcv3Envelope{}, err
		}
	}
	if !envelope.validFactorShape() {
		return pcv3Envelope{}, errors.New("invalid PCV3 envelope")
	}
	return envelope, nil
}

// decodePCV3WriteComment decodes the public, plaintext creation comment. It
// may be empty but stays within the shared header bound and valid UTF-8.
func decodePCV3WriteComment(raw json.RawMessage) (string, error) {
	if len(raw) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return "", errors.New("invalid PCV3 envelope")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	var value string
	if err := decoder.Decode(&value); err != nil || !jsonDecoderAtEOF(decoder) ||
		len(value) > header.MaxCommentLen || !utf8.ValidString(value) {
		return "", errors.New("invalid PCV3 envelope")
	}
	return value, nil
}

func decodePCV3Boolean(raw json.RawMessage) (bool, error) {
	switch trimmed := bytes.TrimSpace(raw); {
	case bytes.Equal(trimmed, []byte("true")):
		return true, nil
	case bytes.Equal(trimmed, []byte("false")):
		return false, nil
	default:
		return false, errors.New("invalid PCV3 envelope")
	}
}

func decodePCV3String(raw json.RawMessage, maximum int) (string, error) {
	if len(raw) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return "", errors.New("invalid PCV3 envelope")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	var value string
	if err := decoder.Decode(&value); err != nil || !jsonDecoderAtEOF(decoder) ||
		value == "" || len(value) > maximum || strings.IndexByte(value, 0) >= 0 {
		return "", errors.New("invalid PCV3 envelope")
	}
	return value, nil
}

func decodePCV3StringArray(raw json.RawMessage, maximumItems int) ([]string, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('[') {
		return nil, errors.New("invalid PCV3 envelope")
	}
	values := make([]string, 0)
	for decoder.More() {
		if len(values) == maximumItems {
			return nil, errors.New("invalid PCV3 envelope")
		}
		var rawValue json.RawMessage
		if err := decoder.Decode(&rawValue); err != nil {
			return nil, errors.New("invalid PCV3 envelope")
		}
		value, err := decodePCV3String(rawValue, maxPCV3PathBytes)
		if err != nil {
			return nil, err
		}
		values = append(values, value)
	}
	if token, err = decoder.Token(); err != nil || token != json.Delim(']') || !jsonDecoderAtEOF(decoder) {
		return nil, errors.New("invalid PCV3 envelope")
	}
	return values, nil
}

func jsonDecoderAtEOF(decoder *json.Decoder) bool {
	var trailing any
	err := decoder.Decode(&trailing)
	return errors.Is(err, io.EOF)
}

func (envelope pcv3Envelope) validFactorShape() bool {
	switch envelope.factorPolicy {
	case pcv3operation.FactorPolicyPasswordOnly:
		return envelope.keyfileMode == pcv3operation.KeyfileModeNone && len(envelope.keyfiles) == 0
	case pcv3operation.FactorPolicyKeyfilesOnly,
		pcv3operation.FactorPolicyPasswordAndKeyfiles:
		return envelope.keyfileMode != pcv3operation.KeyfileModeNone && len(envelope.keyfiles) > 0
	default:
		return false
	}
}

func (envelope pcv3Envelope) acceptsPassword(password []byte) bool {
	if len(password) > maxPCV3PasswordBytes {
		return false
	}
	switch envelope.factorPolicy {
	case pcv3operation.FactorPolicyPasswordOnly, pcv3operation.FactorPolicyPasswordAndKeyfiles:
		return len(password) > 0
	case pcv3operation.FactorPolicyKeyfilesOnly:
		return len(password) == 0
	default:
		return false
	}
}

// StartOperation creates a new operation and returns its ID.
// This should be called before StartEncrypt or StartDecrypt.
func StartOperation() string {
	id := startOperation()
	return id
}

// DetectOperation determines if a file should be encrypted or decrypted.
// Returns true for encrypt (non-.pcv files), false for decrypt (.pcv files).
func DetectOperation(filePath string) (isEncrypt bool, err error) {
	// Check if file exists
	if _, err := os.Stat(filePath); err != nil {
		return false, fmt.Errorf("file not found: %w", err)
	}
	if err := volume.PreflightPCV3(filePath, false); err != nil {
		if code, ok := pcv3ErrorCode(err); ok {
			return false, errors.New(code)
		}
		return false, err
	}

	// Check if it's a .pcv file (decrypt) or split volume chunk
	if fileops.IsSplitChunkPath(filePath) {
		return false, nil // Decrypt
	}

	// Check for .pcv extension
	baseName := filepath.Base(filePath)
	if strings.HasSuffix(strings.ToLower(baseName), ".pcv") {
		return false, nil // Decrypt
	}

	return true, nil // Encrypt
}

// PCV3AndroidPolicyState exposes the closed presentation state used by the
// Android host. This is not a resource or operation admission decision.
func PCV3AndroidPolicyState() string {
	if pcv3operation.AndroidReadPolicyConfigured() {
		return "configured"
	}
	return "unconfigured"
}

// DetectPCV3Route classifies one regular input with the Go-owned PCV3
// discriminator. It does not collect credentials, run a KDF, or authorize an
// operation. D1 intentionally remains legacy-eligible here because selecting
// D1 is an explicit user intent rather than an auto-detected format.
func DetectPCV3Route(filePath string) (route string, retErr error) {
	source, err := openPCV3Regular(filePath)
	if err != nil {
		return "", errors.New(pcv3BridgeInputUnavailable)
	}
	defer func() {
		if closeErr := source.Close(); closeErr != nil && retErr == nil {
			route = ""
			retErr = errors.New(pcv3BridgeInputUnavailable)
		}
	}()

	info, err := source.Stat()
	if err != nil {
		return "", errors.New(pcv3BridgeInputUnavailable)
	}
	detected, err := pcv3operation.Probe(source, info.Size())
	if err != nil {
		var failure pcv3operation.Failure
		if !errors.As(err, &failure) {
			return "", errors.New(pcv3BridgeInputUnavailable)
		}
		switch failure.Code() {
		case pcv3operation.CodeUnsupported:
			return "unsupported", nil
		case pcv3operation.CodeInvalidStructure:
			return "invalid", nil
		default:
			return "", errors.New(pcv3BridgeInputUnavailable)
		}
	}
	if detected == pcv3operation.RouteNormalPCV {
		return "normal", nil
	}
	return "legacy", nil
}

// PCV3NormalFactorHint describes unverified credential requirements for the Android form.
type PCV3NormalFactorHint struct {
	factors pcv3operation.FactorRequirements
}

func (hint *PCV3NormalFactorHint) RequiresPassword() bool {
	return hint.factors.Policy() != pcv3operation.FactorPolicyKeyfilesOnly
}

func (hint *PCV3NormalFactorHint) KeyfileCount() int {
	return int(hint.factors.KeyfileCount())
}

func (hint *PCV3NormalFactorHint) KeyfilesOrdered() bool {
	return hint.factors.KeyfileMode() == pcv3operation.KeyfileModeOrdered
}

// ReadPCV3NormalFactorHint returns nil when the Normal header is unavailable.
func ReadPCV3NormalFactorHint(filePath string) (hint *PCV3NormalFactorHint) {
	source, err := openPCV3Regular(filePath)
	if err != nil {
		return nil
	}
	defer func() {
		if source.Close() != nil {
			hint = nil
		}
	}()

	info, err := source.Stat()
	if err != nil {
		return nil
	}
	preview, err := pcv3operation.PreviewNormal(context.Background(), source, info.Size())
	if err != nil {
		return nil
	}
	factors, ok := preview.Factors()
	if !ok {
		return nil
	}
	return &PCV3NormalFactorHint{factors: factors}
}

// EncryptRequestJSON represents the JSON structure for encryption requests
type EncryptRequestJSON struct {
	OperationID    string   `json:"operationID"`
	InputFile      string   `json:"inputFile"`
	InputFiles     []string `json:"inputFiles"`
	OnlyFolders    []string `json:"onlyFolders"`
	OnlyFiles      []string `json:"onlyFiles"`
	OutputFile     string   `json:"outputFile"`
	Comments       string   `json:"comments"`
	Keyfiles       []string `json:"keyfiles"`
	Paranoid       bool     `json:"paranoid"`
	ReedSolomon    bool     `json:"reedSolomon"`
	Deniability    bool     `json:"deniability"`
	Compress       bool     `json:"compress"`
	KeyfileOrdered bool     `json:"keyfileOrdered"`
}

// DecryptRequestJSON represents the JSON structure for decryption requests
type DecryptRequestJSON struct {
	OperationID  string   `json:"operationID"`
	InputFile    string   `json:"inputFile"`
	OutputFile   string   `json:"outputFile"`
	Keyfiles     []string `json:"keyfiles"`
	ForceDecrypt bool     `json:"forceDecrypt"`
	VerifyFirst  bool     `json:"verifyFirst"`
	AutoUnzip    bool     `json:"autoUnzip"`
	SameLevel    bool     `json:"sameLevel"`
	Recombine    bool     `json:"recombine"`
	Deniability  bool     `json:"deniability"`
}

// StartEncrypt preserves the old gomobile ABI but no longer creates volumes.
// Native callers must use StartPCV3 for typed results and retained output custody.
// Credentials are cleared even when an older caller invokes this retired entry.
func StartEncrypt(_ string, password []byte) string {
	defer secret.SecureZero(password)
	return pcv3operation.CodeUnsupported.String()
}

// StartDecrypt starts a decryption operation in the background.
// The operationID should be obtained by calling StartOperation() first.
// Returns an error message (empty string on success).
// Errors during execution are also reported through the progress system (GetProgress).
// requestJSON is a JSON string containing all decryption parameters.
// password carries the plaintext password as raw bytes (kept out of the JSON so
// it never becomes an un-zeroable JVM String); it is zeroed before this returns.
func StartDecrypt(requestJSON string, password []byte) string {
	defer secret.SecureZero(password)

	var req DecryptRequestJSON
	if err := json.Unmarshal([]byte(requestJSON), &req); err != nil {
		return fmt.Sprintf("failed to parse request JSON: %v", err)
	}

	// Verify the operation exists (should have been created by StartOperation)
	globalProgressMap.mu.RLock()
	_, exists := globalProgressMap.ops[req.OperationID]
	globalProgressMap.mu.RUnlock()

	if !exists {
		return fmt.Sprintf("operation %s not found - call StartOperation() first", req.OperationID)
	}

	// Validate inputs
	if req.InputFile == "" {
		return failOperation(req.OperationID, errors.New("input file is required"))
	}
	if err := volume.PreflightPCV3(req.InputFile, req.Recombine); err != nil {
		if code, ok := pcv3ErrorCode(err); ok {
			cleanupOperation(req.OperationID)
			return code
		}
		return failOperation(req.OperationID, err)
	}
	if req.OutputFile == "" {
		return failOperation(req.OperationID, errors.New("output file is required"))
	}
	if len(password) == 0 && len(req.Keyfiles) == 0 {
		return failOperation(req.OperationID, errors.New("password or keyfiles required"))
	}

	// Own a goroutine-private []byte copy of the password BEFORE launching the
	// worker. The worker runs async and the outer `defer secret.SecureZero(password)`
	// above fires on this function's return — the goroutine must NOT read `password`
	// itself or it races that zeroing. pwCopy is captured by the goroutine and zeroed
	// when the worker returns. No intermediate immutable string is created.
	pwCopy := append([]byte(nil), password...)

	// Capture only the operation ID for the delayed cleanup so the
	// credential-bearing worker goroutine below can drop pwCopy/req the instant it
	// returns, instead of holding them alive across the 60s poll window.
	opID := req.OperationID

	// Start the operation in a goroutine
	go func() {
		defer secret.SecureZero(pwCopy)

		defer func() {
			// Delay cleanup to allow UI to poll for final status (60s handles the
			// app being backgrounded). Run it in its OWN goroutine capturing only
			// opID, so this worker goroutine returns immediately after
			// completeOperation, releasing pwCopy/req/decryptReq before the sleep.
			go func() {
				time.Sleep(60 * time.Second)
				cleanupOperation(opID)
			}()
		}()

		defer func() {
			if r := recover(); r != nil {
				completeOperation(req.OperationID, fmt.Errorf("panic: %v", r))
			}
		}()

		// Initialize Reed-Solomon codecs (needed for header reading)
		rsCodecs, err := encoding.NewRSCodecs()
		if err != nil {
			completeOperation(req.OperationID, fmt.Errorf("failed to initialize Reed-Solomon: %w", err))
			return
		}

		// Create progress reporter
		reporter := &androidProgressReporter{opID: req.OperationID}

		// Build decrypt request
		var kept bool
		var legacyMetadata header.LegacyMetadata
		decryptReq := &volume.DecryptRequest{
			InputFile:      req.InputFile,
			OutputFile:     req.OutputFile,
			Password:       pwCopy,
			Keyfiles:       req.Keyfiles,
			ForceDecrypt:   req.ForceDecrypt,
			VerifyFirst:    req.VerifyFirst,
			AutoUnzip:      req.AutoUnzip,
			SameLevel:      req.SameLevel,
			Recombine:      req.Recombine,
			Deniability:    req.Deniability,
			Reporter:       reporter,
			RSCodecs:       rsCodecs,
			Kept:           &kept,
			LegacyMetadata: &legacyMetadata,
		}

		// Get cancellation context
		opCtx, exists := getContext(req.OperationID)
		if !exists {
			completeOperation(req.OperationID, fmt.Errorf("operation context %s not found", req.OperationID))
			return
		}

		// Perform decryption
		err = runDecrypt(opCtx, decryptReq)
		completeLegacyOperation(req.OperationID, err, kept, legacyMetadata)
	}()

	return "" // Success - operation started
}

func failOperation(id string, err error) string {
	completeOperation(id, err)
	cleanupOperation(id)
	return err.Error()
}

// ProgressResult contains the progress information for an operation.
// Go mobile bindings require struct returns instead of multiple values.
type ProgressResult struct {
	Status                  string
	StatusCode              string
	StatusSpeedMiBPerSecond float64
	StatusETA               string
	Progress                float32
	Info                    string
	InfoCode                string
	InfoCurrent             int64
	InfoTotal               int64
	Done                    bool
	Error                   string
	// Code is the stable, locale-independent error classification (see
	// errorCode); empty unless the operation failed. The Kotlin layer switches
	// on it instead of substring-matching Error.
	Code                  string
	LegacyVersion         string
	CommentAuthenticity   string
	LegacySecurityWarning string
}

// GetProgress retrieves the current progress state for an operation.
func GetProgress(operationID string) (*ProgressResult, error) {
	state, err := getProgress(operationID)
	if err != nil {
		return nil, err
	}
	return progressResultFromState(state), nil
}

func progressResultFromState(state *ProgressState) *ProgressResult {
	return &ProgressResult{
		Status:                  state.Status,
		StatusCode:              state.StatusCode,
		StatusSpeedMiBPerSecond: state.StatusSpeedMiBPerSecond,
		StatusETA:               state.StatusETA,
		Progress:                state.Progress,
		Info:                    state.Info,
		InfoCode:                state.InfoCode,
		InfoCurrent:             state.InfoCurrent,
		InfoTotal:               state.InfoTotal,
		Done:                    state.Done,
		Error:                   state.Error,
		Code:                    state.Code,
		LegacyVersion:           state.LegacyVersion,
		CommentAuthenticity:     state.CommentAuthenticity,
		LegacySecurityWarning:   state.LegacySecurityWarning,
	}
}

// CancelOperation cancels a running operation and returns the canonical
// terminal snapshot. If the operation completed first, that result wins.
func CancelOperation(operationID string) (*ProgressResult, error) {
	state, err := cancelOperationAndGetProgress(operationID)
	if err != nil {
		return nil, err
	}
	return progressResultFromState(state), nil
}

// DecryptionInfoJSON represents the JSON structure for decryption metadata
type DecryptionInfoJSON struct {
	KeyfilesRequired    bool   `json:"keyfilesRequired"`
	KeyfileOrdered      bool   `json:"keyfileOrdered"`
	ReedSolomon         bool   `json:"reedSolomon"`
	Deniability         bool   `json:"deniability"`
	Paranoid            bool   `json:"paranoid"`
	Comments            string `json:"comments"`
	Readable            bool   `json:"readable"` // false if deniable (can't read other fields without password)
	Version             string `json:"version"`
	CommentAuthenticity string `json:"commentAuthenticity"`
	SecurityWarning     string `json:"securityWarning"`
}

type decryptionInfoErrorJSON struct {
	ErrorCode string `json:"errorCode"`
}

// GetDecryptionInfo reads metadata from an encrypted file without decrypting it.
// Returns a JSON string containing encryption settings and requirements.
// For deniable files, only the deniability flag will be set (readable=false).
func GetDecryptionInfo(filePath string) (string, error) {
	// Check if file exists
	if _, err := os.Stat(filePath); err != nil {
		return "", fmt.Errorf("file not found: %w", err)
	}
	fin, err := openDecryptionInfoPCVInput(filePath, false)
	if err != nil {
		if code, ok := pcv3ErrorCode(err); ok {
			jsonData, marshalErr := json.Marshal(decryptionInfoErrorJSON{ErrorCode: code})
			if marshalErr != nil {
				return "", fmt.Errorf("failed to marshal JSON: %w", marshalErr)
			}
			return string(jsonData), nil
		}
		return "", err
	}
	defer func() { _ = fin.Close() }()

	// Initialize Reed-Solomon codecs (needed for header reading)
	rsCodecs, err := encoding.NewRSCodecs()
	if err != nil {
		return "", fmt.Errorf("failed to initialize Reed-Solomon: %w", err)
	}

	// Check if file is deniable
	isDeniable := volume.IsDeniableFile(fin, rsCodecs)

	info := DecryptionInfoJSON{
		Deniability:         isDeniable,
		Readable:            !isDeniable,
		CommentAuthenticity: string(header.CommentUnavailable),
	}

	// If deniable, we can't read the header without the password
	if isDeniable {
		// Return minimal info - deniability is true, but other fields can't be read
		jsonData, err := json.Marshal(info)
		if err != nil {
			return "", fmt.Errorf("failed to marshal JSON: %w", err)
		}
		return string(jsonData), nil
	}

	// Read header
	reader := header.NewReader(fin, rsCodecs)
	result, err := reader.ReadHeader()
	if err != nil {
		return "", fmt.Errorf("failed to read header: %w", err)
	}

	// Extract metadata from header
	h := result.Header
	info.KeyfilesRequired = h.Flags.UseKeyfiles
	info.KeyfileOrdered = h.Flags.KeyfileOrdered
	info.ReedSolomon = h.Flags.ReedSolomon
	info.Paranoid = h.Flags.Paranoid
	info.Comments = h.Comments
	info.Readable = true
	metadata := h.LegacyMetadata(false)
	info.Version = metadata.Version
	info.CommentAuthenticity = string(metadata.CommentAuthenticity)
	info.SecurityWarning = string(metadata.SecurityWarning)

	// Marshal to JSON
	jsonData, err := json.Marshal(info)
	if err != nil {
		return "", fmt.Errorf("failed to marshal JSON: %w", err)
	}

	return string(jsonData), nil
}

// androidProgressReporter implements volume.ProgressReporter for Android
type androidProgressReporter struct {
	opID string
}

func (r *androidProgressReporter) SetStatus(text string) {
	code := "UNKNOWN"
	if text == "" {
		code = "NONE"
	}
	r.ReportStatus(legacyprogress.Status{Code: code, Text: text})
}

func (r *androidProgressReporter) ReportStatus(status legacyprogress.Status) {
	globalProgressMap.mu.Lock()
	op, exists := globalProgressMap.ops[r.opID]
	if exists && !op.Done {
		op.Status = status.Text
		op.StatusCode = status.Code
		op.StatusSpeedMiBPerSecond = status.SpeedMiBPerSecond
		op.StatusETA = status.ETA
	}
	globalProgressMap.mu.Unlock()

	if !exists {
		log.Printf("mobile progress status dropped for unknown operation %s", r.opID)
	}
}

func (r *androidProgressReporter) SetProgress(fraction float32, info string) {
	code := "UNKNOWN"
	if info == "" {
		code = "NONE"
	}
	r.ReportProgress(fraction, legacyprogress.Detail{Code: code, Text: info})
}

func (r *androidProgressReporter) ReportProgress(fraction float32, detail legacyprogress.Detail) {
	globalProgressMap.mu.Lock()
	op, exists := globalProgressMap.ops[r.opID]
	if exists && !op.Done {
		op.Progress = fraction
		op.Info = detail.Text
		op.InfoCode = detail.Code
		op.InfoCurrent = detail.Current
		op.InfoTotal = detail.Total
	}
	globalProgressMap.mu.Unlock()

	if !exists {
		log.Printf("mobile progress update dropped for unknown operation %s", r.opID)
	}
}

func (r *androidProgressReporter) SetCanCancel(can bool) {
	// Not needed for Android implementation
}

func (r *androidProgressReporter) Update() {
	// Not needed for Android implementation (polling-based)
}

func (r *androidProgressReporter) IsCancelled() bool {
	ctx, exists := getContext(r.opID)
	if !exists {
		return false
	}

	// Check if context is cancelled
	select {
	case <-ctx.Done():
		return true
	default:
		return false
	}
}
