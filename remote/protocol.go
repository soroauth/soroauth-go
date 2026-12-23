package remote

import (
	"bytes"
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/stellar/go-stellar-sdk/xdr"
)

// errTrailingData is returned for a body holding anything but whitespace after
// its JSON object.
var errTrailingData = errors.New("trailing data after the JSON object")

// errBodyTooLarge is returned, wrapped with the limit, for a body over it.
var errBodyTooLarge = errors.New("body exceeds the limit")

// readBody reads r through a limit and fails, rather than truncating, when r
// holds more than limit bytes. A truncated read would hand the decoder a
// prefix of the message, and a prefix that happens to parse is not the
// message the other side sent.
func readBody(r io.Reader, limit int) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > limit {
		return nil, fmt.Errorf("%w of %d bytes", errBodyTooLarge, limit)
	}
	return data, nil
}

// decodeOne decodes data as exactly one JSON object into v: unknown fields are
// refused, and so is anything but whitespace after the object. A decoder that
// stops at the first object reads a signature followed by an error, or one
// request followed by a second, as whichever came first, so two readers of
// the same bytes could disagree about what was said.
func decodeOne(data []byte, v any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(v); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errTrailingData
	}
	return nil
}

// canonicalXDR reports whether raw is exactly the XDR encoding of v, the value
// just decoded from it. The go-stellar-sdk decoders stop at the end of the
// value and ignore what follows, so bytes after it would otherwise travel
// unread: past the signer's inspection in a request, and into the caller's
// hands in a response.
func canonicalXDR(v encoding.BinaryMarshaler, raw []byte) bool {
	encoded, err := v.MarshalBinary()
	return err == nil && bytes.Equal(encoded, raw)
}

// Version is the protocol version this package speaks.
//
// It is sent in every request and echoed in every response, so a client and a
// server that disagree about the schema fail with a named version mismatch
// rather than by misreading each other's fields. It is bumped whenever the
// request or response shape changes; there is no negotiation.
const Version = 1

// Path is the HTTP path the reference server serves.
const Path = "/sign"

// Request is the JSON body a client sends to ask a remote signer to sign.
//
// Address names the credential node the signature belongs to, so a server
// holding several keys can refuse a request addressed elsewhere. Preimage is
// the base64 XDR HashIdPreimage — sent whole, so the signer can inspect what it
// is approving — and Payload is the lowercase hex SHA-256 of that preimage's
// XDR encoding.
type Request struct {
	Version  int    `json:"version"`
	Address  string `json:"address"`
	Preimage string `json:"preimage"`
	Payload  string `json:"payload"`
}

// Response is the JSON body a server returns.
//
// Exactly one of Signature and Error is set. Signature is the base64 XDR ScVal
// to write verbatim into the credential node, the same value a local Signer
// would have returned.
type Response struct {
	Version   int    `json:"version"`
	Signature string `json:"signature,omitempty"`
	Error     string `json:"error,omitempty"`
}

// Approval is what a server hands to its Approver callback before it signs.
//
// It carries the decoded preimage and payload so the callback can log, audit
// or veto what is about to be approved. It contains no secret: the preimage and
// payload are public structures, and the key never leaves the server's Signer.
type Approval struct {
	// Address is the address the request was addressed to.
	Address string

	// Preimage is the decoded preimage. Its variant and fields say which arm
	// is being signed, for which address, and against which expiration.
	Preimage xdr.HashIdPreimage

	// Payload is the 32-byte digest that will be signed.
	Payload [32]byte
}
