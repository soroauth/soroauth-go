package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"reflect"

	"github.com/stellar/go-stellar-sdk/xdr"

	"github.com/soroauth/soroauth-go"
)

const bundleUsage = `soroauth bundle — make and check an offline review bundle.

usage:
  soroauth bundle create --entry <base64|-> --network <name|passphrase> \
                         --valid-until <ledger> [--out <file>] [--json]
  soroauth bundle verify --bundle <file|-> [--expect-digest <hex>] [--json]

A bundle is one JSON file holding the entry (or every entry of a transaction
envelope), each entry's decoded summary, preimage, expected payload and
signature verdicts, and the steps to check them. Neither subcommand uses the
network. The format is documented in docs/air-gapped-signing.md.

create computes the payloads for the given --valid-until. An entry that already
carries signatures must carry that same expiration.

verify recomputes everything from the entry and fails, naming the part, when the
bundle disagrees with itself, carries an invalid signature, or has a signature
that cannot be checked offline. An unsigned entry passes if the bundle records
it as unsigned. A bundle rewritten consistently by someone else still agrees
with itself: compare the digest create printed, over a separate channel, using
--expect-digest.

The exit code is 4 when verification fails.
`

const (
	bundleFormat  = "soroauth-offline-bundle"
	bundleVersion = 1
)

// bundleSteps is the procedure carried inside the bundle, so a reviewer who
// only has the file knows what to do with it.
var bundleSteps = []string{
	"Run: soroauth bundle verify --bundle <this file> --expect-digest <digest received separately>",
	"Without soroauth: base64-decode each preimage and take its SHA-256; it must equal that entry's payload.",
	"Read each entry's summary and confirm it is the contract, function, signer and expiration you intend to authorize.",
	"Sign only after every check passes.",
}

type offlineBundle struct {
	Format            string        `json:"format"`
	Version           int           `json:"version"`
	NetworkPassphrase string        `json:"network_passphrase"`
	ValidUntilLedger  uint32        `json:"valid_until_ledger"`
	Steps             []string      `json:"steps"`
	Entries           []bundleEntry `json:"entries"`
}

type bundleEntry struct {
	OperationIndex int    `json:"operation_index"`
	EntryIndex     int    `json:"entry_index"`
	Entry          string `json:"entry"`
	// SourceAccount entries have no payload of their own: the envelope's
	// signature covers them.
	SourceAccount bool               `json:"source_account,omitempty"`
	Summary       soroauth.EntryInfo `json:"summary"`
	Preimage      string             `json:"preimage,omitempty"`
	Payload       string             `json:"payload,omitempty"`
	Signatures    []verifyNodeOutput `json:"signatures"`
}

// buildBundleEntry derives every recorded field from the entry, the network and
// the expiration. create writes the result and verify recomputes it.
func buildBundleEntry(entry xdr.SorobanAuthorizationEntry, validUntil uint32, passphrase string) (bundleEntry, error) {
	var out bundleEntry
	encoded, err := xdr.MarshalBase64(entry)
	if err != nil {
		return out, fmt.Errorf("encoding the entry: %w", err)
	}
	out.Entry = encoded
	if out.Summary, err = soroauth.Inspect(entry); err != nil {
		return out, err
	}
	report, err := soroauth.VerifyEntry(entry, passphrase)
	if err != nil {
		return out, err
	}
	out.Signatures = newVerifyEntryOutput(report).Nodes
	if entry.Credentials.Type == xdr.SorobanCredentialsTypeSorobanCredentialsSourceAccount {
		out.SourceAccount = true
		return out, nil
	}
	preimage, err := soroauth.Preimage(entry, validUntil, passphrase)
	if err != nil {
		return out, err
	}
	payload, err := soroauth.Payload(preimage)
	if err != nil {
		return out, err
	}
	if out.Preimage, err = xdr.MarshalBase64(preimage); err != nil {
		return out, fmt.Errorf("encoding the preimage: %w", err)
	}
	out.Payload = hex.EncodeToString(payload[:])
	return out, nil
}

// signedAt reports whether any node carries a signature, which binds the entry
// to the expiration stored on it.
func signedAt(entry bundleEntry) bool {
	for _, node := range entry.Signatures {
		if node.Verdict != string(soroauth.VerdictUnsigned) {
			return !entry.SourceAccount
		}
	}
	return false
}

func createBundle(input decodedInput, validUntil uint32, passphrase string) (offlineBundle, error) {
	bundle := offlineBundle{
		Format:            bundleFormat,
		Version:           bundleVersion,
		NetworkPassphrase: passphrase,
		ValidUntilLedger:  validUntil,
		Steps:             bundleSteps,
	}
	add := func(entry xdr.SorobanAuthorizationEntry, operation, index int) error {
		built, err := buildBundleEntry(entry, validUntil, passphrase)
		if err != nil {
			return err
		}
		if signedAt(built) && built.Summary.ValidUntilLedger != validUntil {
			return fmt.Errorf("the entry is signed for expiration %d, not --valid-until %d",
				built.Summary.ValidUntilLedger, validUntil)
		}
		built.OperationIndex, built.EntryIndex = operation, index
		bundle.Entries = append(bundle.Entries, built)
		return nil
	}
	if !input.IsEnvelope {
		return bundle, add(input.Entry, 0, 0)
	}
	entries, err := soroauth.EnvelopeEntries(input.Envelope)
	if err != nil {
		return bundle, err
	}
	for _, e := range entries {
		if err := add(e.Entry, e.OperationIndex, e.EntryIndex); err != nil {
			return bundle, err
		}
	}
	if len(bundle.Entries) == 0 {
		return bundle, errors.New("the envelope has no authorization entries")
	}
	return bundle, nil
}

// checkBundle returns one line per part that fails, each starting with the
// part's name. An empty result means the bundle verified.
func checkBundle(data []byte) (offlineBundle, []string) {
	var bundle offlineBundle
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&bundle); err != nil {
		return bundle, []string{"file: not a bundle: " + err.Error()}
	}
	if _, err := decoder.Token(); err != io.EOF {
		return bundle, []string{"file: data follows the bundle"}
	}
	if bundle.Format != bundleFormat {
		return bundle, []string{fmt.Sprintf("format: %q is not %q", bundle.Format, bundleFormat)}
	}
	if bundle.Version != bundleVersion {
		return bundle, []string{fmt.Sprintf("version: %d is not supported; this build reads version %d", bundle.Version, bundleVersion)}
	}

	var failures []string
	fail := func(part, format string, args ...any) {
		failures = append(failures, part+": "+fmt.Sprintf(format, args...))
	}
	if !reflect.DeepEqual(bundle.Steps, bundleSteps) {
		fail("steps", "the procedure text was changed")
	}
	if bundle.NetworkPassphrase == "" {
		fail("network_passphrase", "is empty")
	}
	if len(bundle.Entries) == 0 {
		fail("entries", "the bundle holds none")
	}
	for i, recorded := range bundle.Entries {
		part := fmt.Sprintf("entries[%d]", i)
		entry, err := soroauth.DecodeAuthorizationEntry(recorded.Entry)
		if err != nil {
			fail(part+".entry", "does not decode: %v", err)
			continue
		}
		want, err := buildBundleEntry(entry, bundle.ValidUntilLedger, bundle.NetworkPassphrase)
		if err != nil {
			fail(part+".entry", "cannot be checked: %v", err)
			continue
		}
		if recorded.SourceAccount != want.SourceAccount {
			fail(part+".source_account", "does not match the entry")
		}
		if !reflect.DeepEqual(recorded.Summary, want.Summary) {
			fail(part+".summary", "does not describe the entry")
		}
		if recorded.Preimage != want.Preimage {
			fail(part+".preimage", "does not match the entry, network_passphrase and valid_until_ledger")
		}
		if recorded.Payload != want.Payload {
			fail(part+".payload", "is not the payload of the entry")
		}
		if !reflect.DeepEqual(recorded.Signatures, want.Signatures) {
			fail(part+".signatures", "do not match the verdicts for the entry")
		}
		if signedAt(want) && want.Summary.ValidUntilLedger != bundle.ValidUntilLedger {
			fail(part+".signatures", "were made for expiration %d, not %d", want.Summary.ValidUntilLedger, bundle.ValidUntilLedger)
		}
		if want.SourceAccount {
			continue
		}
		for _, node := range want.Signatures {
			switch soroauth.VerifyVerdict(node.Verdict) {
			case soroauth.VerdictVerified, soroauth.VerdictUnsigned:
			default:
				fail(part+".signatures", "%s is %s: %s", node.Address, node.Verdict, node.Reason)
			}
		}
	}
	return bundle, failures
}

func bundleDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

type bundleReport struct {
	Verified bool     `json:"verified"`
	Digest   string   `json:"digest"`
	Entries  int      `json:"entries"`
	Failures []string `json:"failures,omitempty"`
}

func runBundle(args []string, stdout, stderr io.Writer, getenv func(string) string, stdin io.Reader) error {
	action := ""
	if len(args) > 0 && (args[0] == "create" || args[0] == "verify") {
		action, args = args[0], args[1:]
	}

	flags := flag.NewFlagSet("bundle", flag.ContinueOnError)
	registerVerbosityFlags(flags)
	flags.SetOutput(stderr)
	flags.Usage = func() {
		fmt.Fprint(stderr, bundleUsage)
		fmt.Fprintln(stderr, "\nflags:")
		flags.PrintDefaults()
	}
	entryFlag := flags.String("entry", "", "create: the authorization entry or transaction envelope, as base64 XDR or -")
	networkFlag := flags.String("network", "", "create: testnet, futurenet, public, or a literal network passphrase")
	validUntil := flags.Uint("valid-until", 0, "create: the last ledger at which the signature is valid")
	outFlag := flags.String("out", "", "create: write the bundle to this file instead of stdout")
	bundleFlag := flags.String("bundle", "", "verify: the bundle file, or - for stdin")
	expectDigest := flags.String("expect-digest", "", "verify: the SHA-256 of the bundle file, received separately")
	jsonFlag := flags.Bool("json", false, "output as JSON")

	if err := flags.Parse(args); err != nil {
		return writeJSONError(stdout, *jsonFlag, newErrorf(ExitUsageError, "%w", err))
	}
	usageError := func(format string, a ...any) error {
		return writeJSONError(stdout, *jsonFlag, newErrorf(ExitUsageError, format, a...))
	}
	if flags.NArg() > 0 {
		return usageError("unexpected argument %q", flags.Arg(0))
	}

	switch action {
	case "create":
		if *entryFlag == "" || *networkFlag == "" || *validUntil == 0 {
			return usageError("--entry, --network and --valid-until are required")
		}
		if uint64(*validUntil) > uint64(^uint32(0)) {
			return usageError("--valid-until %d is not a ledger number", *validUntil)
		}
		// "rpc" would need the network, which a bundle is made to avoid.
		if *networkFlag == "rpc" {
			return usageError("--network rpc is not available offline: name the network or give its passphrase")
		}
		input, err := decodeEntryOrEnvelopeFrom(*entryFlag, stdin)
		if err != nil {
			return writeJSONError(stdout, *jsonFlag, err)
		}
		passphrase, err := resolveNetwork(context.Background(), *networkFlag, "", stderr, getenv, fetchNetworkPassphrase)
		if err != nil {
			return writeJSONError(stdout, *jsonFlag, err)
		}
		bundle, err := createBundle(input, uint32(*validUntil), passphrase)
		if err != nil {
			return writeJSONError(stdout, *jsonFlag, newErrorf(ExitVerificationFailed, "%w", err))
		}
		var buffer bytes.Buffer
		encoder := json.NewEncoder(&buffer)
		encoder.SetEscapeHTML(false)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(bundle); err != nil {
			return writeJSONError(stdout, *jsonFlag, err)
		}
		if *outFlag == "" {
			if _, err := stdout.Write(buffer.Bytes()); err != nil {
				return err
			}
		} else if err := os.WriteFile(*outFlag, buffer.Bytes(), 0o600); err != nil {
			return writeJSONError(stdout, *jsonFlag, err)
		}
		fmt.Fprintf(stderr, "bundle sha256: %s\n", bundleDigest(buffer.Bytes()))
		return nil

	case "verify":
		if *bundleFlag == "" {
			return usageError("--bundle is required")
		}
		var data []byte
		var err error
		if *bundleFlag == "-" {
			data, err = io.ReadAll(stdin)
		} else {
			data, err = os.ReadFile(*bundleFlag)
		}
		if err != nil {
			return writeJSONError(stdout, *jsonFlag, newErrorf(ExitUsageError, "reading the bundle: %w", err))
		}
		bundle, failures := checkBundle(data)
		digest := bundleDigest(data)
		if *expectDigest != "" && *expectDigest != digest {
			failures = append(failures, "digest: the file is "+digest+", not the expected one")
		}
		if *jsonFlag {
			encoder := json.NewEncoder(stdout)
			encoder.SetEscapeHTML(false)
			if err := encoder.Encode(bundleReport{Verified: len(failures) == 0, Digest: digest, Entries: len(bundle.Entries), Failures: failures}); err != nil {
				return err
			}
		} else {
			fmt.Fprintf(stdout, "digest: %s\n", digest)
			for _, entry := range bundle.Entries {
				fmt.Fprintf(stdout, "entry %d/%d: %s %s %s.%s payload %s\n", entry.OperationIndex, entry.EntryIndex,
					entry.Summary.CredentialType, entry.Summary.Address, entry.Summary.RootContract, entry.Summary.RootFunction, entry.Payload)
				for _, node := range entry.Signatures {
					fmt.Fprintf(stdout, "  %s %s\n", node.Address, node.Verdict)
				}
			}
			for _, failure := range failures {
				fmt.Fprintf(stdout, "FAIL %s\n", failure)
			}
			if len(failures) == 0 {
				fmt.Fprintln(stdout, "verified")
			}
		}
		if len(failures) > 0 {
			err := newErrorf(ExitVerificationFailed, "bundle verification failed: %s", failures[0])
			if *jsonFlag {
				return &jsonErrorHandled{err}
			}
			return err
		}
		return nil
	}
	return usageError("bundle needs a subcommand: create or verify")
}
