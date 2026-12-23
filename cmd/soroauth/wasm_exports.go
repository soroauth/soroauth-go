package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// A wasm core is one file, so an "export" (an operation the core offers its
// host) has no size of its own. What can be measured exactly is the code each
// one pulls in: the function bodies reachable from its handler through direct
// calls, read from the module's code and name sections. Bytes reached by one
// export only are its exclusive size, and are what that export alone costs.
// Indirect calls (interfaces, function values) are not followed, so the
// figures are a diagnostic for attributing growth, never the gate.

// wasmExportRoot is one export and the name-section symbol of its handler. The
// symbol is matched as a suffix, since the linker spells import paths into it.
type wasmExportRoot struct{ name, symbol string }

// wasmExportRoots lists the exports of each target, mirroring
// cmd/soroauthwasm and cmd/soroauthwasi.
var wasmExportRoots = map[string][]wasmExportRoot{
	"browser": {
		{"preimage", "main.preimage"},
		{"payload", "main.payload"},
		{"writeSignature", "main.writeSignature"},
		{"authorizeWithSeed", "main.authorizeWithSeed"},
		{"passkeySignature", "main.passkeySignature"},
		{"passkeySignatureFromDER", "main.passkeySignatureFromDER"},
		{"inspect", "main.inspectEntry"},
		{"analyze", "main.analyzeEntry"},
		{"renderTree", "main.renderTree"},
		{"renderInvocations", "main.renderInvocations"},
	},
	"wasi": {
		{"preimage", "internal_wasmcore.Preimage"},
		{"payload", "internal_wasmcore.Payload"},
		{"writeSignature", "internal_wasmcore.WriteSignature"},
		{"authorizeWithSeed", "internal_wasmcore.AuthorizeWithSeed"},
	},
}

// WASMExportSize is one export's share of the code section.
type WASMExportSize struct {
	Name string `json:"name"`
	// ReachableBytes is every function body the export reaches.
	ReachableBytes int64 `json:"reachable_bytes"`
	// ExclusiveBytes is the part of that no other export reaches.
	ExclusiveBytes int64 `json:"exclusive_bytes"`
	// The deltas are against --baseline, omitted when there is none.
	ReachableDelta int64 `json:"reachable_delta,omitempty"`
	ExclusiveDelta int64 `json:"exclusive_delta,omitempty"`
}

var errNotWASM = errors.New("not a wasm module")

// wasmReader reads the wasm binary format; the first short read sticks.
type wasmReader struct {
	b   []byte
	err error
}

func (r *wasmReader) take(n uint64) []byte {
	if r.err != nil || n > uint64(len(r.b)) {
		r.err = errors.New("truncated wasm module")
		r.b = nil
		return nil
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}

func (r *wasmReader) byte() byte {
	b := r.take(1)
	if b == nil {
		return 0
	}
	return b[0]
}

// skipLEB passes over a signed immediate, whose value this file never needs. A
// negative 64-bit constant does not fit the unsigned reading below.
func (r *wasmReader) skipLEB() {
	for r.err == nil && r.byte()&0x80 != 0 {
	}
}

// uint reads an unsigned LEB128.
func (r *wasmReader) uint() uint64 {
	v, n := binary.Uvarint(r.b)
	if n <= 0 {
		r.err = errors.New("bad LEB128 in wasm module")
		r.b = nil
		return 0
	}
	r.b = r.b[n:]
	return v
}

func (r *wasmReader) uints(n int) {
	for ; n > 0; n-- {
		r.uint()
	}
}

type wasmModule struct {
	imported uint64   // imported functions, which precede the bodies in the index space
	bodies   [][]byte // function bodies, in index order
	names    map[uint64]string
}

func parseWASM(data []byte) (wasmModule, error) {
	m := wasmModule{names: map[uint64]string{}}
	if len(data) < 8 || string(data[:4]) != "\x00asm" {
		return m, errNotWASM
	}
	r := &wasmReader{b: data[8:]}
	for r.err == nil && len(r.b) > 0 {
		id := r.byte()
		s := &wasmReader{b: r.take(r.uint())}
		switch id {
		case 0: // custom
			if string(s.take(s.uint())) != "name" {
				continue
			}
			for s.err == nil && len(s.b) > 0 {
				kind := s.byte()
				sub := &wasmReader{b: s.take(s.uint())}
				if kind != 1 { // function names
					continue
				}
				for n := sub.uint(); n > 0 && sub.err == nil; n-- {
					index := sub.uint()
					m.names[index] = string(sub.take(sub.uint()))
				}
				if sub.err != nil {
					return m, sub.err
				}
			}
		case 2: // imports
			for n := s.uint(); n > 0 && s.err == nil; n-- {
				s.take(s.uint())
				s.take(s.uint())
				switch kind := s.byte(); kind {
				case 0: // function
					s.uint()
					m.imported++
				case 1: // table
					s.byte()
					if s.byte()&1 != 0 {
						s.uint()
					}
					s.uint()
				case 2: // memory
					if s.byte()&1 != 0 {
						s.uint()
					}
					s.uint()
				case 3: // global
					s.take(2)
				default:
					return m, fmt.Errorf("unknown wasm import kind %d", kind)
				}
			}
		case 10: // code
			for n := s.uint(); n > 0 && s.err == nil; n-- {
				m.bodies = append(m.bodies, s.take(s.uint()))
			}
		}
		if s.err != nil {
			return m, s.err
		}
	}
	return m, r.err
}

// wasmCallees returns the targets of the direct calls in one function body. An
// opcode it does not know is an error, because guessing its length would make
// every figure after it wrong.
func wasmCallees(body []byte) ([]uint64, error) {
	r := &wasmReader{b: body}
	for n := r.uint(); n > 0 && r.err == nil; n-- {
		r.uint()
		r.byte()
	}
	var out []uint64
	for r.err == nil && len(r.b) > 0 {
		op := r.byte()
		switch {
		case op == 0x10 || op == 0x12: // call, return_call
			out = append(out, r.uint())
		case op == 0x0e: // br_table
			for n := r.uint(); n > 0 && r.err == nil; n-- {
				r.uint()
			}
			r.uint()
		case op == 0x11 || (op >= 0x28 && op <= 0x3e): // call_indirect, loads and stores
			r.uints(2)
		case (op >= 0x02 && op <= 0x04) || op == 0x0c || op == 0x0d || (op >= 0x20 && op <= 0x26) ||
			op == 0x3f || op == 0x40 || op == 0xd2:
			r.uint()
		case op == 0x41 || op == 0x42: // i32.const, i64.const
			r.skipLEB()
		case op == 0x43:
			r.take(4)
		case op == 0x44:
			r.take(8)
		case op == 0x1c: // typed select
			r.take(r.uint())
		case op == 0xd0:
			r.byte()
		case op == 0xfc:
			switch sub := r.uint(); {
			case sub <= 7: // saturating truncations
			case sub == 8 || sub == 10 || sub == 12 || sub == 14:
				r.uints(2)
			case sub <= 17:
				r.uint()
			default:
				return nil, fmt.Errorf("unknown wasm opcode 0xfc %d", sub)
			}
		case op == 0x00 || op == 0x01 || op == 0x05 || op == 0x0b || op == 0x0f ||
			op == 0x1a || op == 0x1b || (op >= 0x45 && op <= 0xc4) || op == 0xd1:
		default:
			return nil, fmt.Errorf("unknown wasm opcode %#x", op)
		}
	}
	return out, r.err
}

// wasmExportSizes measures each of target's exports in a wasm module. It
// returns errNotWASM for a file that is something else, and an error naming
// any export whose handler is not in the name section.
func wasmExportSizes(data []byte, target string) ([]WASMExportSize, error) {
	m, err := parseWASM(data)
	if err != nil {
		return nil, err
	}
	callees := make([][]uint64, len(m.bodies))
	for i, body := range m.bodies {
		if callees[i], err = wasmCallees(body); err != nil {
			return nil, err
		}
	}

	roots := wasmExportRoots[target]
	reached := make([]map[uint64]bool, len(roots))
	users := map[uint64]int{}
	var missing []string
	for i, root := range roots {
		var queue []uint64
		found := false
		for index, name := range m.names {
			// A handler's closures are called indirectly, so seed them too.
			if strings.HasSuffix(name, root.symbol) {
				found = true
				queue = append(queue, index)
			} else if strings.Contains(name, root.symbol+".func") {
				queue = append(queue, index)
			}
		}
		if !found {
			missing = append(missing, root.name)
		}
		seen := map[uint64]bool{}
		for len(queue) > 0 {
			index := queue[len(queue)-1]
			queue = queue[:len(queue)-1]
			if index < m.imported || index-m.imported >= uint64(len(m.bodies)) || seen[index] {
				continue
			}
			seen[index] = true
			users[index]++
			queue = append(queue, callees[index-m.imported]...)
		}
		reached[i] = seen
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("no handler symbol for export(s) %s", strings.Join(missing, ", "))
	}

	out := make([]WASMExportSize, len(roots))
	for i, root := range roots {
		out[i].Name = root.name
		for index := range reached[i] {
			size := int64(len(m.bodies[index-m.imported]))
			out[i].ReachableBytes += size
			if users[index] == 1 {
				out[i].ExclusiveBytes += size
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// diffWASMExports fills the deltas of current against baseline and says which
// export the growth belongs to.
func diffWASMExports(current, baseline []WASMExportSize) string {
	before := map[string]WASMExportSize{}
	for _, e := range baseline {
		before[e.Name] = e
	}
	var exclusive, reachable *WASMExportSize
	for i := range current {
		e := &current[i]
		old := before[e.Name] // a new export grew from nothing
		e.ExclusiveDelta = e.ExclusiveBytes - old.ExclusiveBytes
		e.ReachableDelta = e.ReachableBytes - old.ReachableBytes
		if e.ExclusiveDelta > 0 && (exclusive == nil || e.ExclusiveDelta > exclusive.ExclusiveDelta) {
			exclusive = e
		}
		if e.ReachableDelta > 0 && (reachable == nil || e.ReachableDelta > reachable.ReachableDelta) {
			reachable = e
		}
	}
	switch {
	case exclusive != nil:
		return fmt.Sprintf("largest growth is export %s: %+d bytes only it reaches", exclusive.Name, exclusive.ExclusiveDelta)
	case reachable != nil:
		return fmt.Sprintf("largest growth is in code export %s shares: %+d bytes reachable", reachable.Name, reachable.ReachableDelta)
	default:
		return "no export grew; the growth is in the runtime, initialisers or data"
	}
}
