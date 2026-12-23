package wasmcore

// RawEnvelope is the shared success/error envelope returned by both WASM
// targets. JSON tags on these response types are the source for TypeScript's
// raw binding result interfaces.
type RawEnvelope struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

// RawPreimageResult is the raw response from the preimage binding.
type RawPreimageResult struct {
	RawEnvelope
	PreimageXDR string `json:"preimageXdr,omitempty"`
	PayloadHex  string `json:"payloadHex,omitempty"`
}

// RawPayloadResult is the raw response from the payload binding.
type RawPayloadResult struct {
	RawEnvelope
	PayloadHex string `json:"payloadHex,omitempty"`
}

// RawPasskeySignatureResult is the raw response from either passkey-signature
// binding.
type RawPasskeySignatureResult struct {
	RawEnvelope
	SignatureScvalB64 string `json:"signatureScvalB64,omitempty"`
}

// RawEntryResult is the raw response from entry-writing bindings.
type RawEntryResult struct {
	RawEnvelope
	EntryB64 string `json:"entryB64,omitempty"`
}

// RawJSONResult is the raw response from inspect and analyze.
type RawJSONResult struct {
	RawEnvelope
	JSON string `json:"json,omitempty"`
}

// RawTreeResult is the raw response from tree-rendering bindings.
type RawTreeResult struct {
	RawEnvelope
	Tree string `json:"tree,omitempty"`
}
