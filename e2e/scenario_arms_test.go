//go:build e2e

package e2e

import (
	"testing"

	rpc "github.com/stellar/go-stellar-sdk/protocols/rpc"
	"github.com/stellar/go-stellar-sdk/xdr"

	"github.com/soroauth/soroauth-go"
)

// Scenarios A, B and D cover the legacy, V2 and delegates arms. The scenarios
// here cover what they leave out: the source-account arm, and a contract
// delegate nested under an account contract, where the host calls __check_auth
// on a node this library cannot sign for.

const (
	armSourceAccount = "SorobanCredentialsTypeSorobanCredentialsSourceAccount"
	armDelegates     = "SorobanCredentialsTypeSorobanCredentialsAddressWithDelegates"
)

// TestScenarioSourceAccountArm transfers from the transaction source itself, so
// the host records a source-account credential. There is nothing for soroauth to
// sign; the point is that AuthorizeAll passes the entry through and the envelope
// signature alone is accepted.
func TestScenarioSourceAccountArm(t *testing.T) {
	h := newHarness(t)

	payer := h.newAccount(t, "payer P")
	to := h.newAccount(t, "recipient B")

	op := h.transferOp(t, scAddressOf(t, payer.Address()), scAddressOf(t, to.Address()),
		transferAmount, payer.Address())
	result := runScenario(t, h, scenarioSpec{payer: payer, op: op, upgradedAuth: true})

	t.Logf("tx hash: %s", result.Hash)
	t.Logf("arm:     %s", result.Arm)

	record(scenarioResult{
		ID:        "T",
		Name:      "source-account credential passed through and accepted",
		Proves:    "A SOROBAN_CREDENTIALS_SOURCE_ACCOUNT entry goes through AuthorizeAll unsigned and the host accepts it on the envelope signature.",
		TxHash:    result.Hash,
		Ledger:    result.Ledger,
		Arm:       result.Arm,
		Succeeded: result.Status == rpc.TransactionStatusSuccess,
		RawError:  result.RawError,
	})

	if result.Status != rpc.TransactionStatusSuccess {
		t.Fatalf("source-account scenario failed (status %s):\n%s", result.Status, result.RawError)
	}
	if result.Arm != armSourceAccount {
		t.Errorf("submitted envelope carried arm %q, want %q", result.Arm, armSourceAccount)
	}
}

// prepareNestedContract wraps the outer account's entry with one contract
// delegate, inner, which carries the G-account leaf as its nested delegate.
func prepareNestedContract(outer, inner, leaf string) prepareFunc {
	return func(t *testing.T, entries []xdr.SorobanAuthorizationEntry, validUntil uint32) []xdr.SorobanAuthorizationEntry {
		t.Helper()

		tree := []soroauth.Delegate{{Address: inner, Nested: []soroauth.Delegate{{Address: leaf}}}}
		prepared := make([]xdr.SorobanAuthorizationEntry, 0, len(entries))
		for i, entry := range entries {
			info, err := soroauth.Inspect(entry)
			if err != nil {
				t.Fatalf("inspecting recorded entry %d: %v", i, err)
			}
			if info.CredentialType == soroauth.CredentialTypeSourceAccount || info.Address != outer {
				prepared = append(prepared, entry)
				continue
			}
			wrapped, err := soroauth.WithDelegates(entry, validUntil, tree, nil)
			if err != nil {
				t.Fatalf("WithDelegates on entry %d: %v", i, err)
			}
			prepared = append(prepared, wrapped)
		}
		return prepared
	}
}

// TestScenarioNestedContractDelegate authorizes a transfer from an outer modular
// account whose only delegate is another modular account, whose only delegate is
// a G account. Both contracts have a Void signature; the one signature is the
// leaf's, over the payload bound to the outer account.
func TestScenarioNestedContractDelegate(t *testing.T) {
	h := newHarness(t)

	payer := h.newAccount(t, "payer P")
	leaf := h.newAccount(t, "leaf delegate D")
	to := h.newAccount(t, "recipient B")

	inner := h.deployModularAccount(t, payer, []string{leaf.Address()})
	outer := h.deployModularAccount(t, payer, []string{inner.ContractAddress})
	h.fundContract(t, payer, outer.ContractAddress, transferAmount*5)

	op := h.transferOp(t, scAddressOf(t, outer.ContractAddress), scAddressOf(t, to.Address()),
		transferAmount, payer.Address())
	result := runScenario(t, h, scenarioSpec{
		payer:        payer,
		op:           op,
		upgradedAuth: true,
		signers:      []soroauth.Signer{soroauth.NewEd25519Signer(leaf)},
		prepare:      prepareNestedContract(outer.ContractAddress, inner.ContractAddress, leaf.Address()),
	})

	t.Logf("outer:   %s", outer.ContractAddress)
	t.Logf("inner:   %s", inner.ContractAddress)
	t.Logf("tx hash: %s", result.Hash)
	t.Logf("arm:     %s", result.Arm)

	record(scenarioResult{
		ID:        "U",
		Name:      "contract delegate nested under an account accepted live",
		Proves:    "An account contract delegating to a second contract, which delegates to a G account, is accepted with both contract nodes Void and only the leaf signed.",
		TxHash:    result.Hash,
		Ledger:    result.Ledger,
		Arm:       result.Arm,
		Succeeded: result.Status == rpc.TransactionStatusSuccess,
		RawError:  result.RawError,
		Notes: []string{
			"outer modular-account contract: " + outer.ContractAddress,
			"inner modular-account contract: " + inner.ContractAddress,
			"leaf delegate: " + leaf.Address(),
		},
	})

	if result.Status != rpc.TransactionStatusSuccess {
		t.Fatalf("nested contract delegate failed (status %s):\n%s", result.Status, result.RawError)
	}
	if result.Arm != armDelegates {
		t.Errorf("submitted envelope carried arm %q, want %q", result.Arm, armDelegates)
	}
}

// TestScenarioNestedContractDelegateRejected is the same tree with a leaf the
// inner contract never registered. The refusal must come from the inner
// contract's __check_auth.
func TestScenarioNestedContractDelegateRejected(t *testing.T) {
	h := newHarness(t)

	payer := h.newAccount(t, "payer P")
	leaf := h.newAccount(t, "leaf delegate D")
	stranger := h.newAccount(t, "stranger S")
	to := h.newAccount(t, "recipient B")

	inner := h.deployModularAccount(t, payer, []string{leaf.Address()})
	outer := h.deployModularAccount(t, payer, []string{inner.ContractAddress})
	h.fundContract(t, payer, outer.ContractAddress, transferAmount*5)

	op := h.transferOp(t, scAddressOf(t, outer.ContractAddress), scAddressOf(t, to.Address()),
		transferAmount, payer.Address())
	result := runScenario(t, h, scenarioSpec{
		payer:         payer,
		op:            op,
		upgradedAuth:  true,
		expectFailure: true,
		headroom:      10,
		signers:       []soroauth.Signer{soroauth.NewEd25519Signer(stranger)},
		prepare:       prepareNestedContract(outer.ContractAddress, inner.ContractAddress, stranger.Address()),
		extraReadOnly: []xdr.LedgerKey{{
			Type: xdr.LedgerEntryTypeContractData,
			ContractData: &xdr.LedgerKeyContractData{
				Contract:   scAddressOf(t, inner.ContractAddress),
				Key:        xdr.ScVal{Type: xdr.ScValTypeScvLedgerKeyContractInstance},
				Durability: xdr.ContractDataDurabilityPersistent,
			},
		}},
	})

	t.Logf("tx hash: %s", result.Hash)
	t.Logf("status:  %s", result.Status)
	t.Logf("arm:     %s", result.Arm)
	t.Logf("RAW ERROR:\n%s", result.RawError)

	record(scenarioResult{
		ID:              "V",
		Name:            "the host rejects an unregistered delegate below a contract delegate",
		Proves:          "The inner contract's __check_auth refuses a nested delegate it has not registered with UnknownDelegate, and the whole authorization fails.",
		TxHash:          result.Hash,
		Ledger:          result.Ledger,
		Arm:             result.Arm,
		Succeeded:       result.Status != rpc.TransactionStatusSuccess,
		ExpectRejection: true,
		RawError:        result.RawError,
		Notes: []string{
			"outer modular-account contract: " + outer.ContractAddress,
			"inner modular-account contract: " + inner.ContractAddress,
			"registered leaf: " + leaf.Address() + ", attached leaf: " + stranger.Address(),
		},
	})

	if result.Status == rpc.TransactionStatusSuccess {
		t.Fatal("the host accepted an unregistered nested delegate")
	}
	// AccountError::UnknownDelegate is #1 in the modular-account fixture.
	const unknownDelegate = 1
	codes := contractErrorCodes(t, result.Diagnostics)
	for _, code := range codes {
		if code == unknownDelegate {
			return
		}
	}
	t.Errorf("host reported contract error codes %v, want %d (UnknownDelegate)", codes, unknownDelegate)
}
