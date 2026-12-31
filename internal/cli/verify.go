package cli

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/bonjoski/tinmind/internal/receipt"
	"github.com/bonjoski/tinmind/internal/ux"
	"github.com/bonjoski/tinmind/pkg/trace"
	"golang.org/x/term"
)

const exitVerifyTamper = 3

var atomicTmpSeq atomic.Uint64

func cmdVerify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	receiptFlag := fs.String("receipt", "", "path to BLPR-v1 DSSE receipt (.dsse.json)")
	pubKeyFlag := fs.String("pubkey", "", "path to raw/hex/base64 ML-DSA-87 public key")
	traceDir := fs.String("trace-dir", "", "override trace directory")
	includeLegacy := fs.Bool("include-legacy", false, "include legacy ~/.flightdeck/traces when resolving 'latest'")
	asJSON := fs.Bool("json", defaultJSONOutput(), "output JSON")
	showWhy := fs.Bool("why", false, "show deep explanation on error")

	traceArg, flagArgs := extractFirstPositional(args)
	if code, ok := parseTinmindFlags(fs, flagArgs, stdout, stderr, "Usage: tinmind verify <trace-id|latest> [--receipt <dsse.json>] [--pubkey <mldsa87.pub>] [--trace-dir <dir>] [--include-legacy] [--json]", "TINMIND_VERIFY_FLAGS", "tinmind verify latest --json"); !ok {
		return code
	}
	traceArg, errCode, ok := resolveSingleTraceArg(fs, traceArg, stderr, "TINMIND_VERIFY_ARGS", "tinmind verify <trace-id|latest> [--json]", *asJSON, *showWhy)
	if !ok {
		return errCode
	}

	dir, err := resolvePrimaryDir(*traceDir)
	if err != nil {
		return renderTraceErr(stderr, err, *asJSON, *showWhy)
	}
	info, err := resolveTraceOrLatest(dir, traceArg, *includeLegacy, fallbackDirs(*traceDir)...)
	if err != nil {
		return renderTraceErr(stderr, err, *asJSON, *showWhy)
	}

	rcptPath, env, code := loadVerifiedReceiptEnvelope(dir, info, *receiptFlag, stderr, *asJSON, *showWhy)
	if code != ux.ExitOK {
		return code
	}
	pub, code := loadVerifyPubKey(dir, info.ID, rcptPath, *pubKeyFlag, stderr, *asJSON, *showWhy)
	if code != ux.ExitOK {
		return code
	}

	stmt, verifiedKeyID, actualSHA, code := verifyReceiptClaims(info, env, pub, stderr, *asJSON, *showWhy)
	if code != ux.ExitOK {
		return code
	}

	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(map[string]any{
			"verified":     true,
			"trace_id":     info.ID,
			"sha512":       actualSHA,
			"receipt_id":   stmt.Predicate.ReceiptID,
			"receipt_path": rcptPath,
			"predicate":    stmt.PredicateType,
			"signer_keyid": verifiedKeyID,
		})
		return ux.ExitOK
	}
	_, _ = fmt.Fprintf(stdout, "✓ Verified trace %s (ML-DSA-87 DSSE + SHA-512=%s...%s, receipt=%s)\n",
		info.ID, actualSHA[:12], actualSHA[len(actualSHA)-12:], stmt.Predicate.ReceiptID)
	return ux.ExitOK
}

func loadVerifiedReceiptEnvelope(dir string, info *trace.TraceInfo, receiptFlag string, stderr io.Writer, asJSON, showWhy bool) (string, *receipt.DSSEEnvelope, int) {
	rcptPath := strings.TrimSpace(receiptFlag)
	if rcptPath == "" {
		candidate := filepath.Join(dir, info.ID+".receipt.dsse.json")
		if _, sErr := os.Lstat(candidate); sErr == nil {
			rcptPath = candidate
		}
	}
	if rcptPath == "" {
		return "", nil, renderFixForward(stderr, &ux.FixForwardError{
			Tool:           "tinmind",
			Code:           "TINMIND_RECEIPT_NOT_FOUND",
			Summary:        fmt.Sprintf("no BLPR-v1 DSSE receipt found for trace %s", info.ID),
			RemediationCmd: fmt.Sprintf("tinmind verify %s --receipt <file.dsse.json> --pubkey <mldsa87.pub>", info.ID),
			WhyOneLiner:    "Verify validates ML-DSA-87 DSSE signatures and SHA-512 trace digests against an emitted BLPR-v1 receipt.",
			ExitCode:       ux.ExitGeneralErr,
		}, asJSON, showWhy)
	}

	rcptFI, lErr := os.Lstat(rcptPath)
	if lErr != nil {
		return "", nil, renderTraceErr(stderr, lErr, asJSON, showWhy)
	}
	if rcptFI.Mode()&os.ModeSymlink != 0 {
		return "", nil, renderTraceErr(stderr, fmt.Errorf("%w: %s", trace.ErrSymlinkRefused, rcptPath), asJSON, showWhy)
	}
	rcptBytes, err := readRegularLimited(rcptPath, 2*1024*1024)
	if err != nil {
		return "", nil, renderTraceErr(stderr, err, asJSON, showWhy)
	}
	var env receipt.DSSEEnvelope
	if err := json.Unmarshal(rcptBytes, &env); err != nil {
		return "", nil, renderFixForward(stderr, &ux.FixForwardError{
			Tool:           "tinmind",
			Code:           "TINMIND_TAMPER_DETECTED",
			Summary:        fmt.Sprintf("corrupt DSSE receipt %s: %v", rcptPath, err),
			RemediationCmd: "tinmind record --receipt -- <command>",
			WhyOneLiner:    "Tampered or malformed DSSE receipts are rejected fail-closed with exit 3.",
			ExitCode:       exitVerifyTamper,
		}, asJSON, showWhy)
	}
	return rcptPath, &env, ux.ExitOK
}

func loadVerifyPubKey(dir, traceID, rcptPath, pubKeyFlag string, stderr io.Writer, asJSON, showWhy bool) (*mldsa.PublicKey, int) {
	pubPath := strings.TrimSpace(pubKeyFlag)
	if pubPath == "" {
		cand := filepath.Join(filepath.Dir(dir), "mldsa87.pub")
		if _, sErr := os.Lstat(cand); sErr == nil {
			pubPath = cand
		}
	}
	if pubPath == "" {
		return nil, renderFixForward(stderr, &ux.FixForwardError{
			Tool:           "tinmind",
			Code:           "TINMIND_PUBKEY_NOT_FOUND",
			Summary:        "ML-DSA-87 verification public key not found",
			RemediationCmd: fmt.Sprintf("tinmind verify %s --receipt %q --pubkey <mldsa87.pub>", traceID, rcptPath),
			WhyOneLiner:    "Pass --pubkey <file> or record with --receipt to populate ~/.tinmind/mldsa87.pub.",
			ExitCode:       ux.ExitGeneralErr,
		}, asJSON, showWhy)
	}
	pub, pErr := loadMLDSA87PublicKey(pubPath)
	if pErr != nil {
		if errors.Is(pErr, trace.ErrSymlinkRefused) {
			return nil, renderTraceErr(stderr, pErr, asJSON, showWhy)
		}
		return nil, renderFixForward(stderr, &ux.FixForwardError{
			Tool:           "tinmind",
			Code:           "TINMIND_INVALID_PUBKEY",
			Summary:        fmt.Sprintf("invalid ML-DSA-87 public key %s: %v", pubPath, pErr),
			RemediationCmd: "tinmind verify --pubkey <mldsa87.pub> <trace-id>",
			WhyOneLiner:    "Verify requires a valid FIPS 204 ML-DSA-87 public key (raw, hex, or base64).",
			ExitCode:       exitVerifyTamper,
		}, asJSON, showWhy)
	}
	return pub, ux.ExitOK
}

func verifyReceiptClaims(info *trace.TraceInfo, env *receipt.DSSEEnvelope, pub *mldsa.PublicKey, stderr io.Writer, asJSON, showWhy bool) (*receipt.Statement, string, string, int) {
	stmt, verifiedKeyID, vErr := receipt.VerifyWithKeyID(env, pub)
	if vErr != nil {
		return nil, "", "", renderFixForward(stderr, &ux.FixForwardError{
			Tool:           "tinmind",
			Code:           "TINMIND_TAMPER_DETECTED",
			Summary:        fmt.Sprintf("BLPR-v1 DSSE ML-DSA-87 signature verification failed: %v", vErr),
			RemediationCmd: "tinmind inspect " + info.ID,
			WhyOneLiner:    "The DSSE receipt signature did not verify under the pinned ML-DSA-87 public key.",
			ExitCode:       exitVerifyTamper,
		}, asJSON, showWhy)
	}
	if len(stmt.Subject) == 0 {
		return nil, "", "", renderFixForward(stderr, &ux.FixForwardError{
			Tool:           "tinmind",
			Code:           "TINMIND_TAMPER_DETECTED",
			Summary:        "BLPR-v1 statement contains zero subjects",
			RemediationCmd: "tinmind inspect " + info.ID,
			WhyOneLiner:    "Verified receipts must bind a SHA-512 trace file digest subject.",
			ExitCode:       exitVerifyTamper,
		}, asJSON, showWhy)
	}

	expectedSHA := strings.ToLower(strings.TrimSpace(stmt.Subject[0].Digest["sha512"]))
	actualSHA, sErr := hashTraceSHA512(info)
	if sErr != nil {
		return nil, "", "", renderTraceErr(stderr, sErr, asJSON, showWhy)
	}
	if len(expectedSHA) != 128 || subtle.ConstantTimeCompare([]byte(actualSHA), []byte(expectedSHA)) != 1 {
		return nil, "", "", renderFixForward(stderr, &ux.FixForwardError{
			Tool:           "tinmind",
			Code:           "TINMIND_TAMPER_DETECTED",
			Summary:        fmt.Sprintf("SHA-512 trace digest mismatch for %s (trace altered after receipt signing)", info.ID),
			RemediationCmd: "tinmind inspect " + info.ID,
			WhyOneLiner:    "Trace file contents no longer match the SHA-512 digest sealed in the BLPR-v1 receipt.",
			ExitCode:       exitVerifyTamper,
		}, asJSON, showWhy)
	}

	var claimsMap map[string]any
	if err := json.Unmarshal(stmt.Predicate.Claims, &claimsMap); err != nil {
		return nil, "", "", renderFixForward(stderr, &ux.FixForwardError{
			Tool:           "tinmind",
			Code:           "TINMIND_TAMPER_DETECTED",
			Summary:        fmt.Sprintf("receipt claims missing or malformed: %v", err),
			RemediationCmd: "tinmind inspect " + info.ID,
			WhyOneLiner:    "BLPR-v1 receipts must carry valid JSON claims binding trace_id.",
			ExitCode:       exitVerifyTamper,
		}, asJSON, showWhy)
	}
	cid, _ := claimsMap["trace_id"].(string)
	if strings.TrimSpace(cid) == "" || cid != info.ID {
		return nil, "", "", renderFixForward(stderr, &ux.FixForwardError{
			Tool:           "tinmind",
			Code:           "TINMIND_TAMPER_DETECTED",
			Summary:        fmt.Sprintf("receipt bound to trace %q, expected %q", cid, info.ID),
			RemediationCmd: "tinmind list",
			WhyOneLiner:    "Receipt claim trace_id must match the target trace.",
			ExitCode:       exitVerifyTamper,
		}, asJSON, showWhy)
	}
	return stmt, verifiedKeyID, actualSHA, ux.ExitOK
}

func resolveTraceOrLatest(primaryDir, traceArg string, includeLegacy bool, fallback ...string) (*trace.TraceInfo, error) {
	if strings.EqualFold(strings.TrimSpace(traceArg), "latest") {
		var extras []string
		if includeLegacy {
			extras = fallback
		}
		traces, err := trace.ListTraces(primaryDir, extras...)
		if err != nil {
			return nil, err
		}
		if len(traces) == 0 {
			return nil, fmt.Errorf("%w: latest", trace.ErrTraceNotFound)
		}
		copyInfo := traces[0]
		return &copyInfo, nil
	}
	return trace.ResolveTrace(primaryDir, traceArg, fallback...)
}

func isInteractiveTTY(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok || f == nil {
		return false
	}
	return term.IsTerminal(int(f.Fd()))
}

func writeAtomicRootFile(root *os.Root, targetName string, data []byte) error {
	tmpName := fmt.Sprintf("%s.tmp.%d.%d.%d", targetName, os.Getpid(), time.Now().UnixNano(), atomicTmpSeq.Add(1))
	f, err := root.OpenFile(tmpName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, wErr := f.Write(data)
	chErr := f.Chmod(0o600)
	cErr := f.Close()
	if wErr != nil {
		_ = root.Remove(tmpName)
		return wErr
	}
	if chErr != nil {
		_ = root.Remove(tmpName)
		return chErr
	}
	if cErr != nil {
		_ = root.Remove(tmpName)
		return cErr
	}
	if err := root.Rename(tmpName, targetName); err != nil {
		_ = root.Remove(tmpName)
		return err
	}
	return nil
}

func loadOrCreateWorkstationMLDSA87Key(baseDir string) (*mldsa.PrivateKey, error) {
	if fi, lErr := os.Lstat(baseDir); lErr == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%w: %s", trace.ErrSymlinkRefused, baseDir)
		}
		if !fi.IsDir() {
			return nil, fmt.Errorf("%w: %s is not a directory", trace.ErrUnsafeTraceDir, baseDir)
		}
	} else if !os.IsNotExist(lErr) {
		return nil, lErr
	}
	if err := os.MkdirAll(baseDir, 0o700); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(baseDir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()

	var priv *mldsa.PrivateKey
	lockErr := withExclusiveLock(root, "mldsa87.key.lock", func() error {
		fi, lErr := root.Lstat("mldsa87.key")
		if lErr == nil {
			if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
				return fmt.Errorf("%w: %s", trace.ErrSymlinkRefused, filepath.Join(baseDir, "mldsa87.key"))
			}
			f, oErr := root.Open("mldsa87.key")
			if oErr != nil {
				return oErr
			}
			seed, rErr := io.ReadAll(io.LimitReader(f, mldsa.PrivateKeySize+1))
			_ = f.Close()
			if rErr != nil {
				return fmt.Errorf("read workstation ML-DSA-87 key: %w", rErr)
			}
			if len(seed) != mldsa.PrivateKeySize {
				return fmt.Errorf("corrupt workstation ML-DSA-87 key %s: invalid length %d (want %d)", filepath.Join(baseDir, "mldsa87.key"), len(seed), mldsa.PrivateKeySize)
			}
			k, kErr := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
			if kErr != nil {
				return fmt.Errorf("invalid workstation ML-DSA-87 key %s: %w", filepath.Join(baseDir, "mldsa87.key"), kErr)
			}
			priv = k
			return nil
		}
		if !os.IsNotExist(lErr) {
			return lErr
		}

		var seed [mldsa.PrivateKeySize]byte
		if _, err := rand.Read(seed[:]); err != nil {
			return err
		}
		k, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed[:])
		if err != nil {
			return err
		}
		if err := writeAtomicRootFile(root, "mldsa87.key", k.Bytes()); err != nil {
			return err
		}
		if err := writeAtomicRootFile(root, "mldsa87.pub", k.PublicKey().Bytes()); err != nil {
			return err
		}
		priv = k
		return nil
	})
	if lockErr != nil {
		return nil, lockErr
	}
	return priv, nil
}

func saveTraceReceiptSidecar(traceDir, traceID string, env *receipt.DSSEEnvelope) error {
	if env == nil || strings.TrimSpace(traceID) == "" {
		return nil
	}
	if err := trace.EnsureSafeTraceDir(traceDir); err != nil {
		return err
	}
	root, err := os.OpenRoot(traceDir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	fname := traceID + ".receipt.dsse.json"
	if fi, lErr := root.Lstat(fname); lErr == nil && fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: %s", trace.ErrSymlinkRefused, filepath.Join(traceDir, fname))
	}
	data, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomicRootFile(root, fname, append(data, '\n'))
}

func readRegularLimited(path string, maxBytes int64) ([]byte, error) {
	parent := filepath.Dir(path)
	pfi, err := os.Lstat(parent)
	if err != nil {
		return nil, err
	}
	if pfi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: %s", trace.ErrSymlinkRefused, parent)
	}
	if !pfi.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", parent)
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: %s", trace.ErrSymlinkRefused, path)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	root, err := os.OpenRoot(parent)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	f, err := root.Open(filepath.Base(path))
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	sfi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !sfi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file %s exceeds %d byte cap", path, maxBytes)
	}
	return data, nil
}

func loadMLDSA87PublicKey(path string) (*mldsa.PublicKey, error) {
	raw, err := readRegularLimited(path, 32*1024)
	if err != nil {
		return nil, err
	}
	trimmed := strings.TrimSpace(string(raw))
	if pub, err := mldsa.NewPublicKey(mldsa.MLDSA87(), raw); err == nil {
		return pub, nil
	}
	if dec, hErr := hex.DecodeString(trimmed); hErr == nil {
		if pub, err := mldsa.NewPublicKey(mldsa.MLDSA87(), dec); err == nil {
			return pub, nil
		}
	}
	if dec, bErr := base64.StdEncoding.DecodeString(trimmed); bErr == nil {
		if pub, err := mldsa.NewPublicKey(mldsa.MLDSA87(), dec); err == nil {
			return pub, nil
		}
	}
	return nil, errors.New("unsupported or corrupt ML-DSA-87 public key encoding")
}

func hashTraceSHA512(info *trace.TraceInfo) (string, error) {
	fiDir, err := os.Lstat(info.Dir)
	if err != nil {
		return "", err
	}
	if fiDir.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%w: %s", trace.ErrSymlinkRefused, info.Dir)
	}
	root, err := os.OpenRoot(info.Dir)
	if err != nil {
		return "", err
	}
	defer func() { _ = root.Close() }()
	fi, err := root.Lstat(info.Filename)
	if err != nil {
		return "", err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%w: %s", trace.ErrSymlinkRefused, info.Path)
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("trace %q is not a regular file", info.Path)
	}
	f, err := root.Open(info.Filename)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha512.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
