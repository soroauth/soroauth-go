package soroauth

import (
	"encoding/binary"
	"strconv"
	"strings"

	"github.com/stellar/go-stellar-sdk/xdr"
)

// rulePath is where in an entry a host rule is being checked, kept as a stack
// of segments that is rendered into the HostRuleError.Path string only when a
// rule fails.
//
// ValidateEntry runs twice on every AuthorizeEntry call, and on a valid entry
// it never reports a path. Building each node's path string eagerly — a strkey
// for every delegate address, one concatenation per delegate level, one
// fmt.Sprintf per vector element, map entry and argument — made the check the
// dominant cost of signing, and quadratic in a delegate chain's depth, because
// every nested path copied its parent's. The walk now pushes a segment on the
// way down and pops it on the way back, into an array held inside the
// rulePath itself, which lives on the caller's stack. Walking a valid entry
// allocates nothing for paths unless it nests deeper than that array; the
// array is inline rather than a slice so that pushing never stores a pointer
// to it anywhere the compiler must assume escapes.
//
// The rendered string is exactly what the eager construction produced; see
// TestRulePathRendersTheEagerPath.
type rulePath struct {
	n        int
	inline   [rulePathInline]pathSeg
	overflow []pathSeg
}

// pathSeg is one step of a rulePath.
type pathSeg struct {
	kind rulePathKind
	// nested selects ".nested[" over ".delegates[" for a delegate segment.
	nested bool
	index  int
	text   string
	addr   *xdr.ScAddress
}

type rulePathKind uint8

const (
	// pathText appends text verbatim.
	pathText rulePathKind = iota
	// pathIndex appends "[index]".
	pathIndex
	// pathMapKey appends "{index}.key".
	pathMapKey
	// pathMapVal appends "{index}.val".
	pathMapVal
	// pathSubInvocation appends ".sub_invocations[index]".
	pathSubInvocation
	// pathDelegate appends ".delegates[G…]" or ".nested[G…]", labelling an
	// address that cannot be formatted "#index".
	pathDelegate
	// pathDelegateNamed is pathDelegate with the label ValidateDelegateOrder
	// has always used for an address that cannot be formatted.
	pathDelegateNamed
)

// rulePathInline is how many segments a rulePath holds before it spills to
// the heap: enough for a delegate tree MaxDelegateDepth deep with a classic
// account signature at its leaf.
const rulePathInline = 64

// unformattableAddress is the label ValidateDelegateOrder gives an address
// FormatAddress refuses.
const unformattableAddress = "<unformattable address>"

func (p *rulePath) push(seg pathSeg) {
	if p.n < rulePathInline {
		p.inline[p.n] = seg
	} else {
		p.overflow = append(p.overflow[:p.n-rulePathInline], seg)
	}
	p.n++
}

func (p *rulePath) pop() { p.n-- }

func (p *rulePath) seg(i int) *pathSeg {
	if i < rulePathInline {
		return &p.inline[i]
	}
	return &p.overflow[i-rulePathInline]
}

func textSeg(text string) pathSeg { return pathSeg{kind: pathText, text: text} }

func indexSeg(kind rulePathKind, index int) pathSeg { return pathSeg{kind: kind, index: index} }

// delegateSeg is the segment for the delegate at index of a delegates array at
// depth (the top-level array is depth 1).
func delegateSeg(kind rulePathKind, address *xdr.ScAddress, index, depth int) pathSeg {
	return pathSeg{kind: kind, nested: depth > 1, index: index, addr: address}
}

// delegateLabel is how a delegate's address appears in a path or message.
func delegateLabel(address xdr.ScAddress, fallback string) string {
	label, err := FormatAddress(address)
	if err != nil {
		return fallback
	}
	return label
}

// String renders the path. It is called only to report a violation.
func (p *rulePath) String() string {
	var b strings.Builder
	for i := 0; i < p.n; i++ {
		seg := p.seg(i)
		switch seg.kind {
		case pathText:
			b.WriteString(seg.text)
		case pathIndex:
			b.WriteByte('[')
			b.WriteString(strconv.Itoa(seg.index))
			b.WriteByte(']')
		case pathMapKey:
			b.WriteByte('{')
			b.WriteString(strconv.Itoa(seg.index))
			b.WriteString("}.key")
		case pathMapVal:
			b.WriteByte('{')
			b.WriteString(strconv.Itoa(seg.index))
			b.WriteString("}.val")
		case pathSubInvocation:
			b.WriteString(".sub_invocations[")
			b.WriteString(strconv.Itoa(seg.index))
			b.WriteByte(']')
		case pathDelegate, pathDelegateNamed:
			if seg.nested {
				b.WriteString(".nested[")
			} else {
				b.WriteString(".delegates[")
			}
			if seg.kind == pathDelegateNamed {
				b.WriteString(delegateLabel(*seg.addr, unformattableAddress))
			} else {
				b.WriteString(delegateLabel(*seg.addr, "#"+strconv.Itoa(seg.index)))
			}
			b.WriteByte(']')
		}
	}
	return b.String()
}

// addressKey holds an address's XDR encoding — the bytes delegate order is
// defined over (see addressBytes) — in a fixed buffer, so that ordering a
// delegates array allocates nothing for the account and contract addresses
// every real tree is made of. Any other address type, and any malformed one,
// goes through addressBytes, so its bytes and its error are exactly that
// function's.
type addressKey struct {
	n    int
	buf  [40]byte
	long []byte
}

// set encodes a into k.
func (k *addressKey) set(a xdr.ScAddress) error {
	k.long = nil
	switch {
	case a.Type == xdr.ScAddressTypeScAddressTypeAccount && a.AccountId != nil &&
		a.AccountId.Type == xdr.PublicKeyTypePublicKeyTypeEd25519 && a.AccountId.Ed25519 != nil:
		// ScAddress discriminant, PublicKey discriminant, then the key.
		binary.BigEndian.PutUint32(k.buf[0:4], uint32(a.Type))
		binary.BigEndian.PutUint32(k.buf[4:8], uint32(a.AccountId.Type))
		copy(k.buf[8:40], a.AccountId.Ed25519[:])
		k.n = 40
	case a.Type == xdr.ScAddressTypeScAddressTypeContract && a.ContractId != nil:
		// ScAddress discriminant, then the 32-byte contract ID.
		binary.BigEndian.PutUint32(k.buf[0:4], uint32(a.Type))
		copy(k.buf[4:36], a.ContractId[:])
		k.n = 36
	default:
		encoded, err := addressBytes(a)
		if err != nil {
			return err
		}
		k.long = encoded
	}
	return nil
}

// bytes returns the encoding set last.
func (k *addressKey) bytes() []byte {
	if k.long != nil {
		return k.long
	}
	return k.buf[:k.n]
}
