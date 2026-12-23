package remote

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stellar/go-stellar-sdk/network"
	"github.com/stellar/go-stellar-sdk/xdr"

	"github.com/soroauth/soroauth-go"
)

// mismatchRefusal is the exact refusal for a digest that is not SHA-256 of the
// transmitted preimage. Pinned whole, so a change that started echoing the
// recomputed digest back would fail here rather than in a review.
const mismatchRefusal = "payload does not match SHA-256 of the preimage"

// countingSigner wraps the reference Ed25519 signer and counts Sign calls, so
// a test can prove a refused request never reached the key.
type countingSigner struct {
	soroauth.Signer
	calls atomic.Int32
}

func (c *countingSigner) Sign(ctx context.Context, preimage xdr.HashIdPreimage, payload [32]byte) (xdr.ScVal, error) {
	c.calls.Add(1)
	return c.Signer.Sign(ctx, preimage, payload)
}

// reference is the other side of the protocol, wired the way
// examples/remote-signer wires it: remote.NewServer around an in-memory
// Ed25519 signer, an Approver, and an http.Server on a loopback listener.
type reference struct {
	url       string
	address   string
	signs     *atomic.Int32
	approvals *atomic.Int32
}

func referenceServer(t *testing.T, label string) reference {
	t.Helper()
	kp := testKeypair(t, label)
	signer := &countingSigner{Signer: soroauth.NewEd25519Signer(kp)}
	server := NewServer(signer)
	var approvals atomic.Int32
	server.Approver = func(Approval) { approvals.Add(1) }

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listening on loopback: %v", err)
	}
	httpServer := &http.Server{Handler: server, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = httpServer.Serve(listener) }()
	t.Cleanup(func() { _ = httpServer.Close() })
	return reference{url: "http://" + listener.Addr().String(), address: kp.Address(), signs: &signer.calls, approvals: &approvals}
}

// shape is one request shape the server accepts: a preimage of one
// HashIdPreimage arm together with its true digest.
type shape struct {
	name     string
	preimage xdr.HashIdPreimage
	payload  [32]byte
}

// everyShape returns a genuine preimage for each HashIdPreimage arm. The
// reference server decodes any of them, and its Ed25519 signer signs whatever
// digest it is handed, so the digest check is the only thing standing between
// any of these shapes and a signature over the wrong bytes.
func everyShape(t *testing.T) []shape {
	t.Helper()
	signerAddress, err := soroauth.ParseAddress(testKeypair(t, "remote-refusal-shape").Address())
	if err != nil {
		t.Fatal(err)
	}
	delegate, err := soroauth.ParseAddress(testKeypair(t, "remote-refusal-delegate").Address())
	if err != nil {
		t.Fatal(err)
	}
	creds := xdr.SorobanAddressCredentials{
		Address:                   signerAddress,
		Nonce:                     xdr.Int64(11),
		SignatureExpirationLedger: xdr.Uint32(testValidUntilLedger),
	}
	fromEntry := func(c xdr.SorobanCredentials) xdr.HashIdPreimage {
		t.Helper()
		p, err := soroauth.Preimage(xdr.SorobanAuthorizationEntry{Credentials: c, RootInvocation: testInvocation(t)}, testValidUntilLedger, network.TestNetworkPassphrase)
		if err != nil {
			t.Fatalf("building the %v preimage: %v", c.Type, err)
		}
		return p
	}
	account := xdr.MustAddress(testKeypair(t, "remote-refusal-shape").Address())
	native := xdr.MustNewNativeAsset()

	preimages := []struct {
		name string
		p    xdr.HashIdPreimage
	}{
		{"legacy address credentials", fromEntry(xdr.SorobanCredentials{Type: xdr.SorobanCredentialsTypeSorobanCredentialsAddress, Address: &creds})},
		{"address v2 credentials", fromEntry(xdr.SorobanCredentials{Type: xdr.SorobanCredentialsTypeSorobanCredentialsAddressV2, AddressV2: &creds})},
		{"address with delegates credentials", fromEntry(xdr.SorobanCredentials{
			Type: xdr.SorobanCredentialsTypeSorobanCredentialsAddressWithDelegates,
			AddressWithDelegates: &xdr.SorobanAddressCredentialsWithDelegates{
				AddressCredentials: creds,
				Delegates:          []xdr.SorobanDelegateSignature{{Address: delegate, Signature: xdr.ScVal{Type: xdr.ScValTypeScvVoid}}},
			},
		})},
		{"operation id", xdr.HashIdPreimage{
			Type:        xdr.EnvelopeTypeEnvelopeTypeOpId,
			OperationId: &xdr.HashIdPreimageOperationId{SourceAccount: account, SeqNum: 1, OpNum: 0},
		}},
		{"pool revoke operation id", xdr.HashIdPreimage{
			Type: xdr.EnvelopeTypeEnvelopeTypePoolRevokeOpId,
			RevokeId: &xdr.HashIdPreimageRevokeId{
				SourceAccount: account, SeqNum: 1, OpNum: 0,
				LiquidityPoolId: xdr.PoolId(sha256.Sum256([]byte("remote-refusal-pool"))),
				Asset:           native,
			},
		}},
		{"contract id", xdr.HashIdPreimage{
			Type: xdr.EnvelopeTypeEnvelopeTypeContractId,
			ContractId: &xdr.HashIdPreimageContractId{
				NetworkId:          xdr.Hash(network.ID(network.TestNetworkPassphrase)),
				ContractIdPreimage: xdr.ContractIdPreimage{Type: xdr.ContractIdPreimageTypeContractIdPreimageFromAsset, FromAsset: &native},
			},
		}},
	}
	out := make([]shape, 0, len(preimages))
	seen := map[xdr.EnvelopeType]bool{}
	for _, p := range preimages {
		digest, err := soroauth.Payload(p.p)
		if err != nil {
			t.Fatalf("hashing the %s preimage: %v", p.name, err)
		}
		seen[p.p.Type] = true
		out = append(out, shape{name: p.name, preimage: p.p, payload: digest})
	}
	// Every arm the union defines is represented, so a new arm the server
	// would accept cannot be left out of the mismatch test silently.
	for _, arm := range []xdr.EnvelopeType{
		xdr.EnvelopeTypeEnvelopeTypeOpId,
		xdr.EnvelopeTypeEnvelopeTypePoolRevokeOpId,
		xdr.EnvelopeTypeEnvelopeTypeContractId,
		xdr.EnvelopeTypeEnvelopeTypeSorobanAuthorization,
		xdr.EnvelopeTypeEnvelopeTypeSorobanAuthorizationWithAddress,
	} {
		if !seen[arm] {
			t.Fatalf("no request shape for HashIdPreimage arm %v", arm)
		}
	}
	return out
}

// appendTo returns a new slice holding a then b. It never writes into a's
// backing array, which a plain append onto a sub-slice of a shared fixture
// would, silently rewriting every case built from that fixture.
func appendTo(a, b []byte) []byte {
	out := make([]byte, 0, len(a)+len(b))
	return append(append(out, a...), b...)
}

func requestBody(t *testing.T, address string, preimage xdr.HashIdPreimage, payload [32]byte) []byte {
	t.Helper()
	encoded, err := xdr.MarshalBase64(preimage)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(Request{Version: Version, Address: address, Preimage: encoded, Payload: hex.EncodeToString(payload[:])})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// post sends body to the server and returns the status and the decoded
// response, along with the raw bytes so a test can search them.
func post(t *testing.T, url string, body []byte) (int, Response, []byte) {
	t.Helper()
	response, err := http.Post(url+Path, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("posting: %v", err)
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("reading the response: %v", err)
	}
	var decoded Response
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("response is not the protocol's JSON (%v): %s", err, raw)
	}
	return response.StatusCode, decoded, raw
}

// leaks reports the encodings of digest that appear in text. A refusal that
// carried the digest the server expected would let a caller learn it and
// iterate; this checks every encoding a careless message might use.
func leaks(text string, digest [32]byte) []string {
	var found []string
	for name, enc := range map[string]string{
		"lowercase hex":     hex.EncodeToString(digest[:]),
		"uppercase hex":     strings.ToUpper(hex.EncodeToString(digest[:])),
		"standard base64":   base64.StdEncoding.EncodeToString(digest[:]),
		"unpadded base64":   base64.RawStdEncoding.EncodeToString(digest[:]),
		"url-safe base64":   base64.RawURLEncoding.EncodeToString(digest[:]),
		"go byte-array fmt": fmt.Sprint(digest),
	} {
		if strings.Contains(text, enc) {
			found = append(found, name)
		}
	}
	return found
}

// TestServerRefusesADigestMismatchForEveryRequestShape is the safety property
// the floors file names for this package: for every preimage arm the server
// accepts, a digest that is not SHA-256 of that preimage is refused before the
// approver or the key sees it, and the refusal does not tell the caller what
// the right digest would have been. The positive control signs each shape with
// its true digest first, so each refusal is of a shape the server accepts,
// not a decode failure in disguise.
func TestServerRefusesADigestMismatchForEveryRequestShape(t *testing.T) {
	ref := referenceServer(t, "remote-refusal-mismatch")
	shapes := everyShape(t)

	for _, s := range shapes {
		if status, decoded, _ := post(t, ref.url, requestBody(t, ref.address, s.preimage, s.payload)); status != http.StatusOK || decoded.Signature == "" {
			t.Fatalf("%s: the true digest was not signed (status %d, error %q), so the mismatch cases below would prove nothing", s.name, status, decoded.Error)
		}
	}
	signedControls := ref.signs.Load()
	if int(signedControls) != len(shapes) || int(ref.approvals.Load()) != len(shapes) {
		t.Fatalf("controls: %d signs and %d approvals for %d shapes", signedControls, ref.approvals.Load(), len(shapes))
	}

	for i, s := range shapes {
		flipped := s.payload
		flipped[31] ^= 0x01
		// The v2 and delegates arms produce byte-identical preimages (the
		// delegates arm signs the payload bound to the top-level address),
		// so the swap takes the next shape whose digest actually differs.
		var other [32]byte
		for j := 1; j < len(shapes); j++ {
			if candidate := shapes[(i+j)%len(shapes)].payload; candidate != s.payload {
				other = candidate
				break
			}
		}
		if other == ([32]byte{}) {
			t.Fatalf("%s: no other shape has a different digest", s.name)
		}
		for _, m := range []struct {
			name   string
			digest [32]byte
		}{
			{"all zero", [32]byte{}},
			{"one bit flipped", flipped},
			// The attack itself: approve one structure while presenting the
			// digest of another the same server would also sign.
			{"digest of another accepted shape", other},
		} {
			t.Run(s.name+"/"+m.name, func(t *testing.T) {
				status, decoded, raw := post(t, ref.url, requestBody(t, ref.address, s.preimage, m.digest))
				if status != http.StatusBadRequest {
					t.Errorf("status = %d, want %d", status, http.StatusBadRequest)
				}
				if decoded.Error != mismatchRefusal {
					t.Errorf("error = %q, want %q", decoded.Error, mismatchRefusal)
				}
				if decoded.Signature != "" {
					t.Errorf("a refused request carried a signature: %q", decoded.Signature)
				}
				if found := leaks(string(raw), s.payload); len(found) > 0 {
					t.Errorf("the refusal leaks the expected digest as %v: %s", found, raw)
				}

				// The same refusal through the Signer a caller actually uses.
				sig, err := NewSigner(ref.url, ref.address).Sign(context.Background(), s.preimage, m.digest)
				if err == nil || !strings.Contains(err.Error(), "server refused: "+mismatchRefusal) {
					t.Errorf("Signer.Sign err = %v, want the mismatch refusal", err)
				}
				if !isZero(sig) {
					t.Errorf("Signer.Sign returned a signature alongside its error: %+v", sig)
				}
			})
		}
	}
	if got := ref.signs.Load(); got != signedControls {
		t.Errorf("the key signed %d times for mismatched digests", got-signedControls)
	}
	if got := ref.approvals.Load(); int(got) != len(shapes) {
		t.Errorf("the approver saw %d mismatched requests", int(got)-len(shapes))
	}
}

// TestServerRefusesMalformedRequests covers every refusal the server makes
// before it would sign: each is a 400 naming its reason, and none reaches the
// approver or the key.
func TestServerRefusesMalformedRequests(t *testing.T) {
	ref := referenceServer(t, "remote-refusal-malformed")
	preimage, payload := testPreimagePayload(t)
	canonical, err := preimage.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	valid := requestBody(t, ref.address, preimage, payload)
	with := func(edit func(*Request)) []byte {
		var r Request
		if err := json.Unmarshal(valid, &r); err != nil {
			t.Fatal(err)
		}
		edit(&r)
		body, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
	oversized := []byte(`{"version":1,"address":"` + ref.address + `","preimage":"` + strings.Repeat("A", MaxRequestBytes) + `","payload":"` + hex.EncodeToString(payload[:]) + `"}`)

	tests := []struct {
		name string
		body []byte
		want string
	}{
		{"empty body", nil, "malformed request: "},
		{"not JSON", []byte("not json"), "malformed request: "},
		{"unknown field", appendTo(bytes.TrimSuffix(valid, []byte("}")), []byte(`,"extra":1}`)), "malformed request: json: unknown field"},
		{"a second request after the first", appendTo(valid, valid), "malformed request: trailing data after the JSON object"},
		{"garbage after the request", appendTo(valid, []byte("garbage")), "malformed request: trailing data after the JSON object"},
		{"body over MaxRequestBytes", oversized, fmt.Sprintf("malformed request: body exceeds the limit of %d bytes", MaxRequestBytes)},
		{"version 0", with(func(r *Request) { r.Version = 0 }), "unsupported protocol version 0, want 1"},
		{"version 2", with(func(r *Request) { r.Version = 2 }), "unsupported protocol version 2, want 1"},
		{"another address", with(func(r *Request) { r.Address = testKeypair(t, "remote-refusal-other").Address() }), "this server signs for " + ref.address},
		{"preimage not base64", with(func(r *Request) { r.Preimage = "!!!" }), "preimage is not valid base64"},
		{"preimage not XDR", with(func(r *Request) { r.Preimage = base64.StdEncoding.EncodeToString([]byte{0xff, 0xff, 0xff, 0xff}) }), "preimage is not valid XDR"},
		// The decoder stops at the end of the preimage and ignores what
		// follows, so without a canonical check these bytes would be signed
		// over without anyone having inspected them.
		{"preimage with trailing bytes", with(func(r *Request) {
			r.Preimage = base64.StdEncoding.EncodeToString(appendTo(canonical, []byte{0, 0, 0, 0}))
		}), "preimage is not canonical XDR"},
		{"payload not hex", with(func(r *Request) { r.Payload = "zz" }), "payload is not valid hex"},
		{"payload empty", with(func(r *Request) { r.Payload = "" }), "payload is 0 bytes, want 32"},
		{"payload 31 bytes", with(func(r *Request) { r.Payload = r.Payload[:62] }), "payload is 31 bytes, want 32"},
		{"payload 33 bytes", with(func(r *Request) { r.Payload += "00" }), "payload is 33 bytes, want 32"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			status, decoded, _ := post(t, ref.url, tt.body)
			if status != http.StatusBadRequest {
				t.Errorf("status = %d, want %d", status, http.StatusBadRequest)
			}
			if !strings.Contains(decoded.Error, tt.want) {
				t.Errorf("error = %q, want it to contain %q", decoded.Error, tt.want)
			}
			if decoded.Signature != "" || decoded.Version != Version {
				t.Errorf("refusal = %+v, want version %d and no signature", decoded, Version)
			}
		})
	}
	if n := ref.signs.Load(); n != 0 {
		t.Errorf("the key signed %d malformed requests", n)
	}
	if n := ref.approvals.Load(); n != 0 {
		t.Errorf("the approver saw %d malformed requests", n)
	}

	// The control: the unmodified request still signs.
	if status, decoded, _ := post(t, ref.url, valid); status != http.StatusOK || decoded.Signature == "" {
		t.Fatalf("the valid request was refused (status %d, error %q), so the cases above prove nothing", status, decoded.Error)
	}
}

// TestServerRefusesAPartialRequest proves a request whose body is cut off in
// transit is refused rather than signed: the client announces more bytes than
// it sends and closes its side.
func TestServerRefusesAPartialRequest(t *testing.T) {
	ref := referenceServer(t, "remote-refusal-partial")
	preimage, payload := testPreimagePayload(t)
	body := requestBody(t, ref.address, preimage, payload)

	conn, err := net.Dial("tcp", strings.TrimPrefix(ref.url, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: test\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n", Path, len(body))
	if _, err := conn.Write(body[:len(body)/2]); err != nil {
		t.Fatal(err)
	}
	if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}

	response, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("reading the server's answer to a partial request: %v", err)
	}
	defer response.Body.Close()
	var decoded Response
	if err := json.NewDecoder(response.Body).Decode(&decoded); err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusBadRequest || !strings.Contains(decoded.Error, "malformed request: ") {
		t.Errorf("status %d, error %q; want a 400 malformed-request refusal", response.StatusCode, decoded.Error)
	}
	if n := ref.signs.Load(); n != 0 {
		t.Errorf("the key signed a partial request")
	}
}

type refusingSigner struct{ address string }

func (r refusingSigner) Address() string { return r.address }
func (refusingSigner) Sign(context.Context, xdr.HashIdPreimage, [32]byte) (xdr.ScVal, error) {
	return xdr.ScVal{}, errors.New("hardware key unplugged")
}

// TestServerReportsAServerSideFailure covers the two 500s: a server built
// without a signer, and a signer that refuses. Neither returns a signature.
func TestServerReportsAServerSideFailure(t *testing.T) {
	preimage, payload := testPreimagePayload(t)
	address := testKeypair(t, "remote-refusal-500").Address()
	for _, tt := range []struct {
		name   string
		server *Server
		want   string
	}{
		{"no signer", NewServer(nil), "server has no signer"},
		{"signer refuses", NewServer(refusingSigner{address: address}), "signer refused: hardware key unplugged"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(tt.server)
			defer srv.Close()
			status, decoded, _ := post(t, srv.URL, requestBody(t, address, preimage, payload))
			if status != http.StatusInternalServerError {
				t.Errorf("status = %d, want %d", status, http.StatusInternalServerError)
			}
			if decoded.Error != tt.want || decoded.Signature != "" {
				t.Errorf("response = %+v, want error %q and no signature", decoded, tt.want)
			}
		})
	}
}

// genuineResponse returns a real signature for the test preimage, as the
// reference server encodes it, with the trailing newline its JSON encoder
// writes.
func genuineResponse(t *testing.T) (preimage xdr.HashIdPreimage, payload [32]byte, address string, sig xdr.ScVal, body []byte) {
	t.Helper()
	preimage, payload = testPreimagePayload(t)
	kp := testKeypair(t, "remote-preimage")
	sig, err := soroauth.NewEd25519Signer(kp).Sign(context.Background(), preimage, payload)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := xdr.MarshalBase64(sig)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(Response{Version: Version, Signature: encoded}); err != nil {
		t.Fatal(err)
	}
	return preimage, payload, kp.Address(), sig, buf.Bytes()
}

// isZero reports whether v is the zero ScVal, the only value Sign may return
// alongside an error. It compares the struct rather than its encoding: the zero
// value's bool arm has a nil pointer and does not marshal.
func isZero(v xdr.ScVal) bool {
	return reflect.DeepEqual(v, xdr.ScVal{})
}

// replying returns a server that answers every request with status and body.
func replying(t *testing.T, status int, body []byte) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// hijacking returns a server that takes over the connection and writes raw
// bytes, or nothing, before closing it, so a test can produce the transport
// failures a well-behaved http.Handler cannot.
func hijacking(t *testing.T, raw []byte) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Errorf("hijack: %v", err)
			return
		}
		_, _ = conn.Write(raw)
		_ = conn.Close()
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// TestClientRefusesMalformedResponses proves no malformed response can be read
// as a successful signature: for each one Sign returns an error, the error
// names what was wrong, and the returned value is the zero ScVal. The control
// case gets the genuine signature back through the same harness, so the
// refusals are not an artefact of the fake servers.
func TestClientRefusesMalformedResponses(t *testing.T) {
	preimage, payload, address, genuine, good := genuineResponse(t)
	goodJSON := bytes.TrimSuffix(good, []byte("\n"))
	var goodResponse Response
	if err := json.Unmarshal(good, &goodResponse); err != nil {
		t.Fatal(err)
	}
	sigBytes, err := genuine.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	respond := func(r Response) []byte {
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	t.Run("control: a well-formed response is the genuine signature", func(t *testing.T) {
		sig, err := NewSigner(replying(t, http.StatusOK, good), address).Sign(context.Background(), preimage, payload)
		if err != nil {
			t.Fatalf("Sign: %v", err)
		}
		got, err := sig.MarshalBinary()
		if err != nil || !bytes.Equal(got, sigBytes) {
			t.Fatalf("Sign returned %x, want the genuine %x", got, sigBytes)
		}
	})

	closed := httptest.NewServer(http.NotFoundHandler())
	closedURL := closed.URL
	closed.Close()

	tests := []struct {
		name string
		url  string
		want string
	}{
		// Transport failures.
		{"connection refused", closedURL, "remote: sign: "},
		{"connection closed before any response", hijacking(t, nil), "remote: sign: "},
		{"body cut short of its Content-Length", hijacking(t, []byte(fmt.Sprintf(
			"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(good), good[:len(good)/2]))),
			"remote: sign: "},
		{"body over MaxRequestBytes", replying(t, http.StatusOK, appendTo(goodJSON, bytes.Repeat([]byte(" "), MaxRequestBytes))),
			fmt.Sprintf("with a body over %d bytes", MaxRequestBytes)},

		// Bodies that are not one protocol response.
		{"empty body", replying(t, http.StatusOK, nil), "unreadable body"},
		{"not JSON", replying(t, http.StatusOK, []byte("<html>ok</html>")), "unreadable body"},
		{"unknown field", replying(t, http.StatusOK, appendTo(bytes.TrimSuffix(goodJSON, []byte("}")), []byte(`,"extra":true}`))), "unreadable body: json: unknown field"},
		{"an error after the signature", replying(t, http.StatusOK, appendTo(goodJSON, respond(Response{Version: Version, Error: "refused"}))), "unreadable body: trailing data after the JSON object"},
		{"garbage after the signature", replying(t, http.StatusOK, appendTo(goodJSON, []byte("garbage"))), "unreadable body: trailing data after the JSON object"},

		// Well-formed JSON that is not a signature.
		{"no signature", replying(t, http.StatusOK, respond(Response{Version: Version})), "signature is not valid XDR"},
		{"an error with status 200", replying(t, http.StatusOK, respond(Response{Version: Version, Error: "no"})), "server refused: no"},
		{"both a signature and an error", replying(t, http.StatusOK, respond(Response{Version: Version, Signature: goodResponse.Signature, Error: "no"})), "server refused: no"},
		{"no version", replying(t, http.StatusOK, respond(Response{Signature: goodResponse.Signature})), "server answered protocol version 0, want 1"},
		{"version 2", replying(t, http.StatusOK, respond(Response{Version: 2, Signature: goodResponse.Signature})), "server answered protocol version 2, want 1"},
		{"signature not base64", replying(t, http.StatusOK, respond(Response{Version: Version, Signature: "!!!"})), "signature is not valid base64"},
		{"signature not XDR", replying(t, http.StatusOK, respond(Response{Version: Version, Signature: base64.StdEncoding.EncodeToString([]byte{0xff, 0xff, 0xff, 0xff})})), "signature is not valid XDR"},
		// The XDR decoder stops at the end of the ScVal, so without a
		// canonical check these bytes ride along unread.
		{"signature with trailing bytes", replying(t, http.StatusOK, respond(Response{Version: Version, Signature: base64.StdEncoding.EncodeToString(appendTo(sigBytes, []byte{0, 0, 0, 0}))})), "signature is not canonical XDR"},

		// Refusals.
		{"500 with an error", replying(t, http.StatusInternalServerError, respond(Response{Version: Version, Error: "signer refused: unplugged"})), "server refused: signer refused: unplugged"},
		{"500 without an error", replying(t, http.StatusInternalServerError, respond(Response{Version: Version})), "server refused: 500 Internal Server Error"},
		{"500 that is not JSON", replying(t, http.StatusInternalServerError, []byte("Internal Server Error")), "server returned status 500 with an unreadable body"},
		{"400 carrying a signature", replying(t, http.StatusBadRequest, good), "server refused: 400 Bad Request"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sig, err := NewSigner(tt.url, address).Sign(context.Background(), preimage, payload)
			if err == nil {
				t.Fatalf("Sign accepted a malformed response as signature %+v", sig)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %q, want it to contain %q", err, tt.want)
			}
			if !isZero(sig) {
				t.Errorf("Sign returned a signature alongside its error: %+v", sig)
			}
		})
	}
}

// TestNoTruncatedResponseReadsAsASignature cuts the genuine response at every
// byte. Any prefix that stops short of the closing brace must be refused; only
// the complete object, with or without the encoder's trailing newline, is the
// signature. This is the partial-read case at every possible point, not just
// the ones a hand-written table happens to name.
func TestNoTruncatedResponseReadsAsASignature(t *testing.T) {
	preimage, payload, address, genuine, good := genuineResponse(t)
	want, err := genuine.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	complete := len(bytes.TrimSuffix(good, []byte("\n")))

	var cut atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(good[:cut.Load()])
	}))
	defer srv.Close()
	client := NewSigner(srv.URL, address)

	for n := 0; n <= len(good); n++ {
		cut.Store(int64(n))
		sig, err := client.Sign(context.Background(), preimage, payload)
		if n < complete {
			if err == nil {
				t.Errorf("a response cut to %d of %d bytes was read as a signature", n, len(good))
			}
			if !isZero(sig) {
				t.Errorf("cut to %d bytes: a signature came back alongside the error", n)
			}
			continue
		}
		if err != nil {
			t.Fatalf("the complete response (%d bytes) was refused: %v", n, err)
		}
		got, err := sig.MarshalBinary()
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("the complete response decoded to %x, want %x", got, want)
		}
	}
}

// TestClientSendsWhatTheServerChecks proves the client's half of the digest
// property: the request it sends carries the preimage it was given and the
// digest it was given, unchanged, so the server's recomputation checks the
// caller's own pairing rather than one the client repaired.
func TestClientSendsWhatTheServerChecks(t *testing.T) {
	preimage, payload := testPreimagePayload(t)
	address := testKeypair(t, "remote-preimage").Address()
	var seen Request
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&seen); err != nil {
			t.Errorf("decoding the client's request: %v", err)
		}
		writeError(w, http.StatusBadRequest, mismatchRefusal)
	}))
	defer srv.Close()

	wrong := payload
	wrong[0] ^= 0xff
	if _, err := NewSigner(srv.URL, address).Sign(context.Background(), preimage, wrong); err == nil {
		t.Fatal("Sign succeeded against a refusing server")
	}
	encoded, err := xdr.MarshalBase64(preimage)
	if err != nil {
		t.Fatal(err)
	}
	if seen.Version != Version || seen.Address != address || seen.Preimage != encoded || seen.Payload != hex.EncodeToString(wrong[:]) {
		t.Errorf("the client sent %+v; want the caller's preimage and digest unchanged", seen)
	}
}

// TestClientRefusesWithoutAnAddress proves a Signer with no address refuses
// before it builds a request, with the library's sentinel, so a misconfigured
// signer never asks a server to sign for nobody.
func TestClientRefusesWithoutAnAddress(t *testing.T) {
	var hit atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit.Store(true) }))
	defer srv.Close()
	preimage, payload := testPreimagePayload(t)

	for _, tt := range []struct {
		name   string
		signer *Signer
	}{
		{"nil signer", nil},
		{"empty address", NewSigner(srv.URL, "")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.signer.Address(); got != "" {
				t.Errorf("Address() = %q, want empty", got)
			}
			sig, err := tt.signer.Sign(context.Background(), preimage, payload)
			if !errors.Is(err, soroauth.ErrMissingSigner) {
				t.Errorf("err = %v, want soroauth.ErrMissingSigner", err)
			}
			if !isZero(sig) {
				t.Errorf("a signature came back alongside the error: %+v", sig)
			}
		})
	}
	if hit.Load() {
		t.Error("a signer with no address reached the server")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestClientUsesTheSuppliedHTTPClient proves WithHTTPClient's client carries
// the request, so the transport settings and timeout a deployment supplies
// apply: a server that never answers fails the call at that timeout, as a
// transport error with no signature. A nil client keeps the bounded default
// rather than removing the timeout.
func TestClientUsesTheSuppliedHTTPClient(t *testing.T) {
	ref := referenceServer(t, "remote-refusal-http-client")
	preimage, payload := testPreimagePayload(t)

	var trips atomic.Int32
	counting := &http.Client{Timeout: 10 * time.Second, Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		trips.Add(1)
		return http.DefaultTransport.RoundTrip(r)
	})}
	if _, err := NewSigner(ref.url, ref.address, WithHTTPClient(counting)).Sign(context.Background(), preimage, payload); err != nil {
		t.Fatalf("Sign through the supplied client: %v", err)
	}
	if n := trips.Load(); n != 1 {
		t.Errorf("the supplied client carried %d requests, want 1", n)
	}

	if got := NewSigner(ref.url, ref.address, WithHTTPClient(nil)).client.Timeout; got != defaultTimeout {
		t.Errorf("WithHTTPClient(nil) left a timeout of %v, want the default %v", got, defaultTimeout)
	}

	released := make(chan struct{})
	hanging := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-released:
		}
	}))
	defer hanging.Close()
	defer close(released)
	sig, err := NewSigner(hanging.URL, ref.address, WithHTTPClient(&http.Client{Timeout: 50 * time.Millisecond})).Sign(context.Background(), preimage, payload)
	var netErr net.Error
	if !errors.As(err, &netErr) || !netErr.Timeout() {
		t.Errorf("err = %v, want a transport timeout from the supplied client", err)
	}
	if !isZero(sig) {
		t.Errorf("a signature came back alongside the timeout: %+v", sig)
	}
}
