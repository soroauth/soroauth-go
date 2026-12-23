package soroauth

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/stellar/go-stellar-sdk/xdr"
)

// nestedPathCases adds violations whose path crosses every kind of segment a
// rulePath renders — nested delegates, a signature, vector elements, map keys
// and values, arguments, constructor arguments and sub-invocations — to the
// per-rule cases, so a renderer that drops or reorders a segment is caught.
func nestedPathCases() []ruleViolationCase {
	badSymbol := func() xdr.ScVal { return scSymbol("no-dash") }
	unsortedMap := func() xdr.ScVal {
		return scMapOf(xdr.ScMapEntry{Key: scSymbol("b"), Val: voidVal()}, xdr.ScMapEntry{Key: scSymbol("a"), Val: voidVal()})
	}
	return []ruleViolationCase{
		{
			name: "nested delegate signature with unsorted map keys",
			rule: RuleMapKeyOrder,
			entry: func(t *testing.T) xdr.SorobanAuthorizationEntry {
				return delegatesEntryWith(t, delegateChain(t, 3, func(level int) xdr.ScVal {
					if level == 3 {
						return scVec(voidVal(), unsortedMap())
					}
					return voidVal()
				}))
			},
		},
		{
			name: "nested delegate out of order",
			rule: RuleDelegateOrder,
			entry: func(t *testing.T) xdr.SorobanAuthorizationEntry {
				chain := delegateChain(t, 2, voidSignature)
				siblings := delegateChain(t, 1, voidSignature)
				other := testKeypair(t, "soroauth-rule-path-sibling").Address()
				siblings = append(siblings, xdr.SorobanDelegateSignature{Address: mustParse(t, other), Signature: voidVal()})
				if addressLess(t, siblings[0].Address, siblings[1].Address) {
					siblings[0], siblings[1] = siblings[1], siblings[0]
				}
				chain[0].NestedDelegates[0].NestedDelegates = siblings
				return delegatesEntryWith(t, chain)
			},
		},
		{
			name: "nested duplicate delegate",
			rule: RuleDelegateUnique,
			entry: func(t *testing.T) xdr.SorobanAuthorizationEntry {
				chain := delegateChain(t, 2, voidSignature)
				leaf := chain[0].NestedDelegates[0]
				chain[0].NestedDelegates = append(chain[0].NestedDelegates, leaf)
				return delegatesEntryWith(t, chain)
			},
		},
		{
			name: "bad symbol inside a map value inside a vector argument",
			rule: RuleSymbolForm,
			entry: func(t *testing.T) xdr.SorobanAuthorizationEntry {
				return withArgs(t, voidVal(), scVec(voidVal(), voidVal(),
					scMapOf(xdr.ScMapEntry{Key: scSymbol("a"), Val: badSymbol()})))
			},
		},
		{
			name: "bad symbol as a map key",
			rule: RuleSymbolForm,
			entry: func(t *testing.T) xdr.SorobanAuthorizationEntry {
				return withArgs(t, scMapOf(xdr.ScMapEntry{Key: scSymbol("a"), Val: voidVal()},
					xdr.ScMapEntry{Key: badSymbol(), Val: voidVal()}))
			},
		},
		{
			name: "bad symbol in a sub-invocation's argument",
			rule: RuleSymbolForm,
			entry: func(t *testing.T) xdr.SorobanAuthorizationEntry {
				entry := entryForArm(t, xdr.SorobanCredentialsTypeSorobanCredentialsAddressV2, 42)
				sub := deepSubInvocation(3)
				sub.SubInvocations[0].SubInvocations[0].Function.ContractFn.Args = []xdr.ScVal{voidVal(), badSymbol()}
				entry.RootInvocation.SubInvocations = []xdr.SorobanAuthorizedInvocation{deepSubInvocation(1), sub}
				return entry
			},
		},
		{
			name: "bad symbol in a constructor argument",
			rule: RuleSymbolForm,
			entry: func(t *testing.T) xdr.SorobanAuthorizationEntry {
				entry := entryForArm(t, xdr.SorobanCredentialsTypeSorobanCredentialsAddressV2, 42)
				contractID := xdr.ContractId(xdr.Hash{9})
				entry.RootInvocation.Function = xdr.SorobanAuthorizedFunction{
					Type: xdr.SorobanAuthorizedFunctionTypeSorobanAuthorizedFunctionTypeCreateContractV2HostFn,
					CreateContractV2HostFn: &xdr.CreateContractArgsV2{
						ContractIdPreimage: xdr.ContractIdPreimage{
							Type: xdr.ContractIdPreimageTypeContractIdPreimageFromAddress,
							FromAddress: &xdr.ContractIdPreimageFromAddress{
								Address: xdr.ScAddress{Type: xdr.ScAddressTypeScAddressTypeContract, ContractId: &contractID},
							},
						},
						Executable: xdr.ContractExecutable{
							Type:     xdr.ContractExecutableTypeContractExecutableWasm,
							WasmHash: &xdr.Hash{1},
						},
						ConstructorArgs: []xdr.ScVal{voidVal(), voidVal(), badSymbol()},
					},
				}
				return entry
			},
		},
	}
}

func scMapOf(entries ...xdr.ScMapEntry) xdr.ScVal {
	m := xdr.ScMap(entries)
	pm := &m
	return xdr.ScVal{Type: xdr.ScValTypeScvMap, Map: &pm}
}

func addressLess(t *testing.T, a, b xdr.ScAddress) bool {
	t.Helper()
	left, err := addressBytes(a)
	if err != nil {
		t.Fatal(err)
	}
	right, err := addressBytes(b)
	if err != nil {
		t.Fatal(err)
	}
	return string(left) < string(right)
}

// eagerPaths is what ValidateEntry reported for each case when every path was
// built as a string on the way down (main at cde1e9a, before rulePath): the
// violation's Path and the error's full message, or their SHA-256 where they
// run to kilobytes. Paths are now rendered only on failure, and must render
// to exactly these bytes.
var eagerPaths = map[string]struct{ path, message string }{
	"sub-invocation tree deeper than the host's budget": {
		path:    "sha256:2bcc33a9c1479dfc3a923b4f239f019e760bd55dba07e8f3e0215c782d1f5f15",
		message: "soroauth: validate entry: …vocations[0].sub_invocations[0].sub_invocations[0].sub_invocations[0].sub_invocations[0].sub_invocations[0].sub_invocations[0].sub_invocations[0].sub_invocations[0].sub_invocations[0].sub_invocations[0].sub_invocations[0].sub_invocations[0]: sub-invocation depth 65 exceeds the 64-level limit (MaxDecodeDepth): untrusted input exceeds a decode limit",
	},
	"delegates out of order": {
		path:    "credentials.delegates[GBWYZI23R7YSGK373P4ZS4RL6LTRJPKO4ZCR25Q7LFTDSAZTWR6KFZPP]",
		message: "soroauth: validate entry: soroauth: validate delegate order: delegates are not in ascending address order at index 1 (GBWYZI23R7YSGK373P4ZS4RL6LTRJPKO4ZCR25Q7LFTDSAZTWR6KFZPP)",
	},
	"duplicate delegate in one array": {
		path:    "credentials.delegates[GBWYZI23R7YSGK373P4ZS4RL6LTRJPKO4ZCR25Q7LFTDSAZTWR6KFZPP]",
		message: "soroauth: validate entry: soroauth: validate delegate order: GBWYZI23R7YSGK373P4ZS4RL6LTRJPKO4ZCR25Q7LFTDSAZTWR6KFZPP: duplicate delegate address at the same level",
	},
	"delegate tree deeper than MaxDelegateDepth": {
		path:    "sha256:65997142527470075a60a94ee0e8a67b48b9fbfa9960938edf1f938c2fd369a1",
		message: "soroauth: validate entry: …5UVCN36USSQNOLYD5H4IEZDV3SLIIZUYAO4AN7PEH4IO].nested[GDTFDOBRJHXOKXAGK4EXYQT3OFSAHMBOUI3CYH2YOJXVQ5JABNG5ACM7].nested[GCNFDVX5GHUYEVEEPO5XLYBRZLINB4NP25LNOJSKAKQDDCA2WI3F454L].nested[GATBMO7KFERQVCOTATKNDPBKUWK5ZNGYKXHLUOKBGYJCPTFOX6JIFRRR]: delegate at depth 55 exceeds soroauth's MaxDelegateDepth of 54: delegate tree exceeds the depth limit",
	},
	"delegate signature that overruns the host depth budget": {
		path:    "credentials.delegates[GCLYJZJ7OL6B7OVGUCGJSPG4BBL7O35K637AR7MZLPUWLC7XOK4M2OBP]",
		message: "soroauth: validate entry: credentials.delegates[GCLYJZJ7OL6B7OVGUCGJSPG4BBL7O35K637AR7MZLPUWLC7XOK4M2OBP]: delegate at depth 1 with a signature 99 levels deep needs 101 levels of the host's depth budget of 100: delegate tree exceeds the depth limit",
	},
	"argument nested past the host depth budget": {
		path:    "root_invocation.args[0]",
		message: "soroauth: validate entry: root_invocation.args[0]: value nesting of at least 101 levels, with 0 already spent, exceeds the host's depth budget of 100",
	},
	"top-level signature nested past the host depth budget": {
		path:    "credentials.signature",
		message: "soroauth: validate entry: credentials.signature: value nesting of at least 101 levels, with 0 already spent, exceeds the host's depth budget of 100",
	},
	"map keys out of order": {
		path:    "root_invocation.args[0]",
		message: "soroauth: validate entry: root_invocation.args[0]{1}: map keys are not in ascending host order",
	},
	"map key repeated": {
		path:    "root_invocation.args[0]",
		message: "soroauth: validate entry: root_invocation.args[0]{1}: map key repeats the previous key",
	},
	"map keys in XDR byte order but not host order": {
		path:    "root_invocation.args[0]",
		message: "soroauth: validate entry: root_invocation.args[0]{1}: map keys are not in ascending host order",
	},
	"vec with no body": {
		path:    "root_invocation.args[0]",
		message: "soroauth: validate entry: root_invocation.args[0]: vec has no body",
	},
	"ledger key nonce as an argument": {
		path:    "root_invocation.args[0]",
		message: "soroauth: validate entry: root_invocation.args[0]: ScValTypeScvLedgerKeyNonce values cannot be represented as host values",
	},
	"symbol with a byte outside the host alphabet": {
		path:    "root_invocation.args[0]",
		message: "soroauth: validate entry: root_invocation.args[0]: symbol byte 0x2d at offset 3 is not in [A-Za-z0-9_]",
	},
	"function name with a byte outside the host alphabet": {
		path:    "root_invocation.function_name",
		message: "soroauth: validate entry: root_invocation.function_name: symbol byte 0x2e at offset 5 is not in [A-Za-z0-9_]",
	},
	"muxed account as the credential address": {
		path:    "credentials",
		message: "soroauth: validate entry: credentials: credential address type ScAddressTypeScAddressTypeMuxedAccount is not an account or contract",
	},
	"liquidity pool address as an argument": {
		path:    "root_invocation.args[0]",
		message: "soroauth: validate entry: root_invocation.args[0]: address type ScAddressTypeScAddressTypeLiquidityPool is not accepted in a host value",
	},
	"classic account signature with unsorted keys": {
		path:    "credentials.signature",
		message: "soroauth: validate entry: credentials.signature[1]: public keys are not in strictly ascending order",
	},
	"classic account signature with a repeated key": {
		path:    "credentials.signature",
		message: "soroauth: validate entry: credentials.signature[1]: public key repeats the previous key; the host requires strictly ascending keys",
	},
	"classic account signature with 21 entries": {
		path:    "credentials.signature",
		message: "soroauth: validate entry: credentials.signature: 21 account signatures, the host accepts at most 20: too many signatures for a classic account",
	},
	"classic account signature that is not the account vector": {
		path:    "credentials.signature",
		message: "soroauth: validate entry: credentials.signature: a classic account's signature is ScValTypeScvBytes, not the account signature vector",
	},
	"classic account signature map with an extra field": {
		path:    "credentials.signature",
		message: "soroauth: validate entry: credentials.signature[0]: an account signature map has 3 entries, want exactly public_key and signature",
	},
	"delegate account signature with unsorted keys": {
		path:    "credentials.delegates[GCLYJZJ7OL6B7OVGUCGJSPG4BBL7O35K637AR7MZLPUWLC7XOK4M2OBP].signature",
		message: "soroauth: validate entry: credentials.delegates[GCLYJZJ7OL6B7OVGUCGJSPG4BBL7O35K637AR7MZLPUWLC7XOK4M2OBP].signature[1]: public keys are not in strictly ascending order",
	},
	"sub-invocation tree deeper than MaxDecodeDepth": {
		path:    "sha256:2bcc33a9c1479dfc3a923b4f239f019e760bd55dba07e8f3e0215c782d1f5f15",
		message: "soroauth: validate entry: …vocations[0].sub_invocations[0].sub_invocations[0].sub_invocations[0].sub_invocations[0].sub_invocations[0].sub_invocations[0].sub_invocations[0].sub_invocations[0].sub_invocations[0].sub_invocations[0].sub_invocations[0].sub_invocations[0]: sub-invocation depth 65 exceeds the 64-level limit (MaxDecodeDepth): untrusted input exceeds a decode limit",
	},
	"create-contract with the Stellar Asset executable": {
		path:    "root_invocation",
		message: "soroauth: validate entry: root_invocation: a Stellar Asset executable is not allowed in an authorized create-contract call",
	},
	"create-contract with an asset contract ID": {
		path:    "root_invocation",
		message: "soroauth: validate entry: root_invocation: an asset contract ID preimage is not allowed in an authorized create-contract call",
	},
	"nested delegate signature with unsorted map keys": {
		path:    "credentials.delegates[GCLYJZJ7OL6B7OVGUCGJSPG4BBL7O35K637AR7MZLPUWLC7XOK4M2OBP].nested[GAX6M5QYXVNN464F3C2LLPMSMWNZVFN3RJSIUCOB6IDTILMDTJKQPRUL].nested[GBWC4RBKWZDD66LM7WRX2LTS6DN7DABJ3ODRG2GLNI7CJZE7D3GMK6TO].signature[1]",
		message: "soroauth: validate entry: credentials.delegates[GCLYJZJ7OL6B7OVGUCGJSPG4BBL7O35K637AR7MZLPUWLC7XOK4M2OBP].nested[GAX6M5QYXVNN464F3C2LLPMSMWNZVFN3RJSIUCOB6IDTILMDTJKQPRUL].nested[GBWC4RBKWZDD66LM7WRX2LTS6DN7DABJ3ODRG2GLNI7CJZE7D3GMK6TO].signature[1]{1}: map keys are not in ascending host order",
	},
	"nested delegate out of order": {
		path:    "credentials.delegates[GCLYJZJ7OL6B7OVGUCGJSPG4BBL7O35K637AR7MZLPUWLC7XOK4M2OBP].nested[GAX6M5QYXVNN464F3C2LLPMSMWNZVFN3RJSIUCOB6IDTILMDTJKQPRUL].nested[GCLYJZJ7OL6B7OVGUCGJSPG4BBL7O35K637AR7MZLPUWLC7XOK4M2OBP]",
		message: "soroauth: validate entry: soroauth: validate delegate order: delegates are not in ascending address order at index 1 (GCLYJZJ7OL6B7OVGUCGJSPG4BBL7O35K637AR7MZLPUWLC7XOK4M2OBP)",
	},
	"nested duplicate delegate": {
		path:    "credentials.delegates[GCLYJZJ7OL6B7OVGUCGJSPG4BBL7O35K637AR7MZLPUWLC7XOK4M2OBP].nested[GAX6M5QYXVNN464F3C2LLPMSMWNZVFN3RJSIUCOB6IDTILMDTJKQPRUL]",
		message: "soroauth: validate entry: soroauth: validate delegate order: GAX6M5QYXVNN464F3C2LLPMSMWNZVFN3RJSIUCOB6IDTILMDTJKQPRUL: duplicate delegate address at the same level",
	},
	"bad symbol inside a map value inside a vector argument": {
		path:    "root_invocation.args[1][2]{0}.val",
		message: "soroauth: validate entry: root_invocation.args[1][2]{0}.val: symbol byte 0x2d at offset 2 is not in [A-Za-z0-9_]",
	},
	"bad symbol as a map key": {
		path:    "root_invocation.args[0]{1}.key",
		message: "soroauth: validate entry: root_invocation.args[0]{1}.key: symbol byte 0x2d at offset 2 is not in [A-Za-z0-9_]",
	},
	"bad symbol in a sub-invocation's argument": {
		path:    "root_invocation.sub_invocations[1].sub_invocations[0].sub_invocations[0].args[1]",
		message: "soroauth: validate entry: root_invocation.sub_invocations[1].sub_invocations[0].sub_invocations[0].args[1]: symbol byte 0x2d at offset 2 is not in [A-Za-z0-9_]",
	},
	"bad symbol in a constructor argument": {
		path:    "root_invocation.constructor_args[2]",
		message: "soroauth: validate entry: root_invocation.constructor_args[2]: symbol byte 0x2d at offset 2 is not in [A-Za-z0-9_]",
	},
}

func digestIfLong(s string) string {
	if len(s) <= 400 {
		return s
	}
	sum := sha256.Sum256([]byte(s))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func TestRulePathRendersTheEagerPath(t *testing.T) {
	cases := append(ruleViolationCases(), nestedPathCases()...)
	seen := 0
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			want, ok := eagerPaths[tc.name]
			if !ok {
				t.Fatalf("no recorded eager path for %q", tc.name)
			}
			seen++
			err := ValidateEntry(tc.entry(t))
			var ruleErr *HostRuleError
			if !errors.As(err, &ruleErr) {
				t.Fatalf("ValidateEntry error %v is not a *HostRuleError", err)
			}
			if ruleErr.Rule != tc.rule {
				t.Errorf("rule = %q, want %q", ruleErr.Rule, tc.rule)
			}
			if got := digestIfLong(ruleErr.Path); got != want.path {
				t.Errorf("path = %q, want %q", got, want.path)
			}
			if got := digestIfLong(err.Error()); got != want.message {
				t.Errorf("message = %q, want %q", got, want.message)
			}
		})
	}
	if seen != len(eagerPaths) {
		t.Errorf("%d cases ran, %d eager paths are recorded; a case was renamed or dropped", seen, len(eagerPaths))
	}
}

// TestValidateEntryAllocatesNothingForPaths: on a valid entry no path is ever
// reported, so none may be built. A delegate chain is the case that used to
// cost most — every nested path copied its parent's — and the bound is the
// handful of allocations the walk itself needs, independent of depth.
func TestValidateEntryAllocatesNothingForPaths(t *testing.T) {
	for _, depth := range []int{1, 16, MaxDelegateDepth} {
		entry := delegatesEntryWith(t, delegateChain(t, depth, func(level int) xdr.ScVal {
			return accountSigWithKeys(keyOf(byte(level)))
		}))
		if err := ValidateEntry(entry); err != nil {
			t.Fatalf("depth %d: fixture is not valid: %v", depth, err)
		}
		allocs := testing.AllocsPerRun(20, func() {
			if err := ValidateEntry(entry); err != nil {
				t.Fatal(err)
			}
		})
		if allocs != 0 {
			t.Errorf("depth %d: ValidateEntry made %.0f allocations on a valid entry, want 0", depth, allocs)
		}
	}
}

func TestAddressKeyIsTheXDREncoding(t *testing.T) {
	account := mustParse(t, testKeypair(t, "soroauth-address-key").Address())
	contractID := xdr.ContractId(xdr.Hash{1, 2, 3})
	contract := xdr.ScAddress{Type: xdr.ScAddressTypeScAddressTypeContract, ContractId: &contractID}
	key := xdr.Uint256{4, 5, 6}
	muxed := xdr.ScAddress{Type: xdr.ScAddressTypeScAddressTypeMuxedAccount,
		MuxedAccount: &xdr.MuxedEd25519Account{Id: 77, Ed25519: key}}
	poolID := xdr.PoolId(xdr.Hash{8})
	pool := xdr.ScAddress{Type: xdr.ScAddressTypeScAddressTypeLiquidityPool, LiquidityPoolId: &poolID}

	var k addressKey
	for _, a := range []xdr.ScAddress{account, contract, muxed, pool} {
		want, err := addressBytes(a)
		if err != nil {
			t.Fatal(err)
		}
		if err := k.set(a); err != nil {
			t.Fatalf("%s: %v", a.Type, err)
		}
		if string(k.bytes()) != string(want) {
			t.Errorf("%s: key %x, want the XDR encoding %x", a.Type, k.bytes(), want)
		}
	}

	malformed := xdr.ScAddress{Type: xdr.ScAddressType(99)}
	_, wantErr := addressBytes(malformed)
	if wantErr == nil {
		t.Fatal("the malformed fixture encodes")
	}
	if err := k.set(malformed); err == nil || err.Error() != wantErr.Error() {
		t.Errorf("malformed address: error %v, want addressBytes's %v", err, wantErr)
	}
}
