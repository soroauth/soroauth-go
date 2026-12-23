package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeWASM builds a minimal module with one function per wasi export plus a
// shared helper, padding the named export's body by extra bytes.
func fakeWASM(padded string, extra int) []byte {
	uv := func(n int) []byte { return binary.AppendUvarint(nil, uint64(n)) }
	cat := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	str := func(s string) []byte { return cat(uv(len(s)), []byte(s)) }
	section := func(id byte, body []byte) []byte { return cat([]byte{id}, uv(len(body)), body) }

	roots := wasmExportRoots["wasi"]
	// One imported function takes index 0; the helper is index 1.
	code := uv(len(roots) + 1)
	names := uv(len(roots) + 1)
	helper := []byte{0, 0x01, 0x0b} // no locals, nop, end
	code = cat(code, uv(len(helper)), helper)
	names = cat(names, uv(1), str("main.helper"))
	for i, root := range roots {
		body := []byte{0, 0x10, 1} // call helper
		if root.name == padded {
			body = append(body, bytes.Repeat([]byte{0x01}, extra)...)
		}
		body = append(body, 0x0b)
		code = cat(code, uv(len(body)), body)
		names = cat(names, uv(i+2), str("example_"+root.symbol))
	}
	imports := cat(uv(1), str("env"), str("f"), []byte{0, 0})
	return cat([]byte("\x00asm\x01\x00\x00\x00"),
		section(2, imports),
		section(10, code),
		section(0, cat(str("name"), section(1, names))))
}

func TestWASMExportSizes(t *testing.T) {
	sizes, err := wasmExportSizes(fakeWASM("payload", 10), "wasi")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range sizes {
		exclusive := int64(4) // locals, call, index, end
		if e.Name == "payload" {
			exclusive += 10
		}
		if e.ExclusiveBytes != exclusive || e.ReachableBytes != exclusive+3 {
			t.Errorf("%+v, want exclusive %d and the 3-byte helper on top", e, exclusive)
		}
	}
}

func TestWASMCalleesSkipsNegativeConstants(t *testing.T) {
	// i64.const -1 encoded in ten bytes, then call 7.
	body := append([]byte{0, 0x42}, bytes.Repeat([]byte{0xff}, 9)...)
	got, err := wasmCallees(append(body, 0x7f, 0x10, 7, 0x0b))
	if err != nil || len(got) != 1 || got[0] != 7 {
		t.Fatalf("callees = %v, %v", got, err)
	}
}

func TestWASMExportSizesErrors(t *testing.T) {
	if _, err := wasmExportSizes([]byte("plain bytes"), "wasi"); !errors.Is(err, errNotWASM) {
		t.Errorf("err = %v", err)
	}
	module := fakeWASM("", 0)
	if _, err := wasmExportSizes(module, "browser"); err == nil || !strings.Contains(err.Error(), "analyze") {
		t.Errorf("missing handlers: err = %v", err)
	}
	if _, err := wasmExportSizes(module[:len(module)-3], "wasi"); err == nil {
		t.Error("a truncated module was accepted")
	}
	if _, err := wasmCallees([]byte{0, 0xfe}); err == nil {
		t.Error("an unknown opcode was accepted")
	}
}

func TestWASMBudgetNamesTheExportThatGrew(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	old := write("old.wasm", fakeWASM("", 0))
	grown := write("new.wasm", fakeWASM("writeSignature", 500))

	var report bytes.Buffer
	if err := runWASMBudget([]string{"--target", "wasi", "--out", old, "--json"}, &report, io.Discard); err != nil {
		t.Fatal(err)
	}
	var result WASMBudgetResult
	if err := json.Unmarshal(report.Bytes(), &result); err != nil || len(result.Exports) != 4 {
		t.Fatalf("exports = %+v, %v", result.Exports, err)
	}
	baseline := write("baseline.json", report.Bytes())

	err := runWASMBudget([]string{"--target", "wasi", "--out", grown, "--baseline", baseline, "--budget", "100"}, io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "export writeSignature: +500 bytes") {
		t.Fatalf("err = %v", err)
	}

	var text bytes.Buffer
	if err := runWASMBudget([]string{"--target", "wasi", "--out", grown, "--baseline", baseline}, &text, io.Discard); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text.String(), "export writeSignature") {
		t.Errorf("text output: %s", text.String())
	}

	bad := write("bad.json", []byte("nope"))
	if err := runWASMBudget([]string{"--target", "wasi", "--out", grown, "--baseline", bad}, io.Discard, io.Discard); err == nil {
		t.Error("a malformed baseline was accepted")
	}
}

func TestDiffWASMExportsSharedAndOutside(t *testing.T) {
	base := []WASMExportSize{{Name: "a", ReachableBytes: 10, ExclusiveBytes: 5}}
	if got := diffWASMExports([]WASMExportSize{{Name: "a", ReachableBytes: 20, ExclusiveBytes: 5}}, base); !strings.Contains(got, "shares") {
		t.Error(got)
	}
	if got := diffWASMExports([]WASMExportSize{{Name: "a", ReachableBytes: 10, ExclusiveBytes: 5}}, base); !strings.Contains(got, "no export grew") {
		t.Error(got)
	}
}
