package receipt

import (
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/bonjoski/tinmind/pkg/trace"
	"github.com/bonjoski/tinmind/pkg/version"
)

const (
	StatementTypeV1       = "https://in-toto.io/Statement/v1"
	PredicateTypeV1       = "https://bonjoski.dev/attestation/paved-road/v1"
	DSSEPayloadType       = "application/vnd.in-toto+json"
	SchemaVersionV1       = "1.0.0"
	SPIFFESessionPrefix   = "spiffe://bonjoski.local/session/"
	StageTesting          = "testing_validation"
	mldsa87SigSize        = 4627
	maxEnvelopeSignatures = 8
	maxEnvelopePayloadB64 = 1 << 20 // 1 MiB base64 payload ceiling
	maxSignatureB64       = 8192    // ~6172 chars for 4627-byte ML-DSA-87 sig
)

var (
	sessionIDRe = regexp.MustCompile(`^sess_[0-9A-Za-z]+$`)
	headSHARe   = regexp.MustCompile(`^[a-f0-9]{7,64}$`)
	sha512HexRe = regexp.MustCompile(`^[a-f0-9]{128}$`)

	ErrInvalidSessionID = errors.New("invalid BLPR-v1 session ID")
	ErrSymlinkDetected  = errors.New("symlink detected in receipt storage path (fail-closed)")
)

// Subject is an in-toto Statement v1 subject entry.
type Subject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

// SessionLineage captures ambient session & worktree metadata.
type SessionLineage struct {
	SessionID       string `json:"session_id"`
	ParentSessionID string `json:"parent_session_id,omitempty"`
	ActorMode       string `json:"actor_mode"`
	WorktreeHeadSHA string `json:"worktree_head_sha"`
}

// Producer identifies the tool emitting the BLPR-v1 receipt.
type Producer struct {
	Tool    string `json:"tool"`
	Version string `json:"version"`
	Stage   string `json:"stage"`
}

// Predicate is the BLPR-v1 predicate body inside an in-toto Statement v1.
type Predicate struct {
	SchemaVersion string          `json:"schema_version"`
	ReceiptID     string          `json:"receipt_id"`
	Timestamp     time.Time       `json:"timestamp"`
	Session       SessionLineage  `json:"session"`
	Producer      Producer        `json:"producer"`
	Verdict       string          `json:"verdict"`
	Proven        bool            `json:"proven"`
	Claims        json.RawMessage `json:"claims"`
}

// Statement is a standards-compliant in-toto Statement v1.
type Statement struct {
	Type          string    `json:"_type"`
	Subject       []Subject `json:"subject"`
	PredicateType string    `json:"predicateType"`
	Predicate     Predicate `json:"predicate"`
}

// DSSESignature is a single DSSE signature entry bound to a SPIFFE session keyID.
type DSSESignature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

// DSSEEnvelope wraps a base64-encoded in-toto Statement v1.
type DSSEEnvelope struct {
	PayloadType string          `json:"payloadType"`
	Payload     string          `json:"payload"`
	Signatures  []DSSESignature `json:"signatures"`
}

// EmitOptions configures local BLPR-v1 receipt creation.
type EmitOptions struct {
	WorktreeRoot    string
	SessionID       string
	WorktreeHeadSHA string
	ActorMode       string            // "sdlc" or "aidlc"
	SigningKey      *mldsa.PrivateKey // Ephemeral ML-DSA-87 key generated if nil
}

// Emit writes a signed BLPR-v1 DSSE receipt attesting a recorded Tinmind trace into
// <WorktreeRoot>/.fabrial/receipts/<session_id>/<unix_ms>-tinmind-<rcpt_id>.dsse.json (0600)
// via os.OpenRoot, refusing any symlink along the path.
func Emit(summary trace.Summary, opts EmitOptions) (string, *DSSEEnvelope, error) {
	absRoot, sessionID, headSHA, actorMode, err := resolveEmitContext(opts)
	if err != nil {
		return "", nil, err
	}

	digest := strings.ToLower(strings.TrimSpace(summary.SHA512))
	if !sha512HexRe.MatchString(digest) {
		return "", nil, fmt.Errorf("invalid trace sha512 digest %q", digest)
	}

	var rcptBytes [12]byte
	if _, rErr := rand.Read(rcptBytes[:]); rErr != nil {
		return "", nil, rErr
	}
	rcptID := "rcpt_" + hex.EncodeToString(rcptBytes[:])

	payload, err := buildReceiptPayload(summary, sessionID, actorMode, headSHA, rcptID, digest)
	if err != nil {
		return "", nil, err
	}

	env, err := signReceiptPayload(payload, sessionID, opts.SigningKey)
	if err != nil {
		return "", nil, err
	}

	outPath, err := writeAtomic(absRoot, sessionID, rcptID, env)
	if err != nil {
		return "", nil, err
	}
	return outPath, env, nil
}

func resolveEmitContext(opts EmitOptions) (absRoot, sessionID, headSHA, actorMode string, err error) {
	worktree := strings.TrimSpace(opts.WorktreeRoot)
	if worktree == "" {
		worktree, err = os.Getwd()
		if err != nil {
			return "", "", "", "", err
		}
	}
	absRoot, err = filepath.Abs(worktree)
	if err != nil {
		return "", "", "", "", err
	}

	sessionID = strings.TrimSpace(opts.SessionID)
	if sessionID == "" {
		sessionID = strings.TrimSpace(os.Getenv("FABRIAL_SESSION_ID"))
	}
	if sessionID == "" {
		var b [12]byte
		if _, err = rand.Read(b[:]); err != nil {
			return "", "", "", "", err
		}
		sessionID = "sess_" + hex.EncodeToString(b[:])
	}
	if !sessionIDRe.MatchString(sessionID) {
		return "", "", "", "", fmt.Errorf("%w: %q", ErrInvalidSessionID, sessionID)
	}

	headSHA = strings.TrimSpace(opts.WorktreeHeadSHA)
	if !headSHARe.MatchString(headSHA) {
		headSHA = "0000000"
	}

	actorMode = strings.TrimSpace(opts.ActorMode)
	if actorMode != "sdlc" && actorMode != "aidlc" {
		actorMode = "aidlc"
	}
	return absRoot, sessionID, headSHA, actorMode, nil
}

func buildReceiptPayload(summary trace.Summary, sessionID, actorMode, headSHA, rcptID, digest string) ([]byte, error) {
	verdict := "allow"
	if summary.FailureCount > 0 || (summary.ExitCode != nil && *summary.ExitCode != 0) {
		verdict = "warn"
	}

	claimsObj := map[string]any{
		"trace_id":       summary.TraceID,
		"event_count":    summary.EventCount,
		"failure_count":  summary.FailureCount,
		"dropped_chunks": summary.DroppedChunks,
		"size_bytes":     summary.SizeBytes,
	}
	if summary.ExitCode != nil {
		claimsObj["exit_code"] = *summary.ExitCode
	}
	claimsRaw, err := json.Marshal(claimsObj)
	if err != nil {
		return nil, err
	}

	stmt := Statement{
		Type: StatementTypeV1,
		Subject: []Subject{{
			Name:   filepath.Base(summary.Path),
			Digest: map[string]string{"sha512": digest},
		}},
		PredicateType: PredicateTypeV1,
		Predicate: Predicate{
			SchemaVersion: SchemaVersionV1,
			ReceiptID:     rcptID,
			Timestamp:     time.Now().UTC(),
			Session: SessionLineage{
				SessionID:       sessionID,
				ActorMode:       actorMode,
				WorktreeHeadSHA: headSHA,
			},
			Producer: Producer{
				Tool:    "tinmind",
				Version: version.Version,
				Stage:   StageTesting,
			},
			Verdict: verdict,
			Proven:  true,
			Claims:  claimsRaw,
		},
	}
	return json.Marshal(&stmt)
}

func signReceiptPayload(payload []byte, sessionID string, priv *mldsa.PrivateKey) (*DSSEEnvelope, error) {
	var err error
	if priv == nil {
		priv, err = mldsa.GenerateKey(mldsa.MLDSA87())
		if err != nil {
			return nil, err
		}
	} else if priv.PublicKey().Parameters() != mldsa.MLDSA87() {
		return nil, fmt.Errorf("unsupported ML-DSA parameter set %v (CNSA 2.0 requires ML-DSA-87)", priv.PublicKey().Parameters())
	}

	pae := dssePAE(DSSEPayloadType, payload)
	sig, err := priv.Sign(nil, pae, nil)
	if err != nil {
		return nil, fmt.Errorf("sign DSSE receipt: %w", err)
	}

	return &DSSEEnvelope{
		PayloadType: DSSEPayloadType,
		Payload:     base64.StdEncoding.EncodeToString(payload),
		Signatures: []DSSESignature{{
			KeyID: SPIFFESessionPrefix + sessionID,
			Sig:   base64.StdEncoding.EncodeToString(sig),
		}},
	}, nil
}

// Verify checks the ML-DSA-87 DSSE signature on env against pub (CNSA 2.0 fail-closed).
func Verify(env *DSSEEnvelope, pub *mldsa.PublicKey) (*Statement, error) {
	stmt, _, err := VerifyWithKeyID(env, pub)
	return stmt, err
}

// VerifyWithKeyID checks the ML-DSA-87 DSSE signature on env against pub and returns the verified KeyID.
func VerifyWithKeyID(env *DSSEEnvelope, pub *mldsa.PublicKey) (*Statement, string, error) {
	if env == nil || len(env.Signatures) == 0 {
		return nil, "", errors.New("empty DSSE envelope")
	}
	if len(env.Signatures) > maxEnvelopeSignatures {
		return nil, "", fmt.Errorf("too many DSSE signatures: %d (max %d)", len(env.Signatures), maxEnvelopeSignatures)
	}
	if env.PayloadType != DSSEPayloadType {
		return nil, "", fmt.Errorf("unexpected DSSE payloadType %q (want %q)", env.PayloadType, DSSEPayloadType)
	}
	if len(env.Payload) == 0 || len(env.Payload) > maxEnvelopePayloadB64 {
		return nil, "", fmt.Errorf("invalid DSSE payload size (%d bytes)", len(env.Payload))
	}
	if pub == nil {
		return nil, "", errors.New("nil ML-DSA-87 public key")
	}
	if pub.Parameters() != mldsa.MLDSA87() {
		return nil, "", fmt.Errorf("unsupported ML-DSA parameter set %v (CNSA 2.0 requires ML-DSA-87)", pub.Parameters())
	}
	payload, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return nil, "", fmt.Errorf("decode payload: %w", err)
	}
	pae := dssePAE(env.PayloadType, payload)

	var verifiedKeyID string
	verified := false
	for _, entry := range env.Signatures {
		if len(entry.Sig) == 0 || len(entry.Sig) > maxSignatureB64 {
			continue
		}
		sig, derr := base64.StdEncoding.DecodeString(entry.Sig)
		if derr != nil || len(sig) != mldsa87SigSize {
			continue
		}
		if verr := mldsa.Verify(pub, pae, sig, nil); verr == nil {
			verified = true
			verifiedKeyID = entry.KeyID
			break
		}
	}
	if !verified {
		return nil, "", errors.New("DSSE signature verification failed")
	}

	var stmt Statement
	if err := json.Unmarshal(payload, &stmt); err != nil {
		return nil, "", fmt.Errorf("unmarshal statement: %w", err)
	}
	if stmt.Type != StatementTypeV1 || stmt.PredicateType != PredicateTypeV1 {
		return nil, "", fmt.Errorf("unexpected statement type/predicateType (%q / %q)", stmt.Type, stmt.PredicateType)
	}
	expectedKeyID := SPIFFESessionPrefix + stmt.Predicate.Session.SessionID
	if !sessionIDRe.MatchString(stmt.Predicate.Session.SessionID) || verifiedKeyID != expectedKeyID {
		return nil, "", fmt.Errorf("DSSE keyid %q does not match statement session %q", verifiedKeyID, expectedKeyID)
	}
	return &stmt, verifiedKeyID, nil
}

// dssePAE implements the standard DSSE Pre-Authentication Encoding.
func dssePAE(payloadType string, payload []byte) []byte {
	header := fmt.Sprintf("DSSEv1 %d %s %d ", len(payloadType), payloadType, len(payload))
	out := make([]byte, 0, len(header)+len(payload))
	out = append(out, header...)
	out = append(out, payload...)
	return out
}

func writeAtomic(absRoot, sessionID, rcptID string, env *DSSEEnvelope) (string, error) {
	root, err := os.OpenRoot(absRoot)
	if err != nil {
		return "", fmt.Errorf("open worktree root: %w", err)
	}
	defer func() { _ = root.Close() }()

	parts := []string{".fabrial", "receipts", sessionID}
	cur := ""
	for _, p := range parts {
		if cur == "" {
			cur = p
		} else {
			cur = filepath.Join(cur, p)
		}
		fi, err := root.Lstat(cur)
		if err != nil {
			if os.IsNotExist(err) {
				if mkErr := root.Mkdir(cur, 0o700); mkErr != nil && !os.IsExist(mkErr) {
					return "", fmt.Errorf("mkdir %s: %w", cur, mkErr)
				}
				continue
			}
			return "", err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("%w: %s", ErrSymlinkDetected, cur)
		}
		if !fi.IsDir() {
			return "", fmt.Errorf("%s is not a directory", cur)
		}
	}

	data, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return "", err
	}
	data = append(data, '\n')

	finalName := fmt.Sprintf("%d-tinmind-%s.dsse.json", time.Now().UTC().UnixMilli(), rcptID)
	finalRel := filepath.Join(cur, finalName)

	var nonce [8]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	tmpRel := filepath.Join(cur, fmt.Sprintf(".%s.%s.tmp", finalName, hex.EncodeToString(nonce[:])))

	f, err := root.OpenFile(tmpRel, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = root.Remove(tmpRel)
		return "", err
	}
	if err := f.Close(); err != nil {
		_ = root.Remove(tmpRel)
		return "", err
	}
	if err := root.Rename(tmpRel, finalRel); err != nil {
		_ = root.Remove(tmpRel)
		return "", err
	}
	return filepath.Join(absRoot, finalRel), nil
}
