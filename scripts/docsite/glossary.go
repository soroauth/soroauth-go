package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// glossaryPath is the glossary, relative to the repository root.
const glossaryPath = "docs/glossary.md"

// maxEntrySentences is the longest a glossary entry may be.
const maxEntrySentences = 2

// glossaryTerm is a protocol term the glossary must define once any other
// document uses it.
type glossaryTerm struct {
	// entry is the bold name the glossary entry starts with.
	entry string
	// pattern matches a use of the term in prose.
	pattern *regexp.Regexp
	// cap is the CAP that defines the term, which the entry must cite. It is
	// empty when no CAP does.
	cap string
}

func term(entry, pattern, definingCAP string) glossaryTerm {
	return glossaryTerm{entry: entry, pattern: regexp.MustCompile(`(?i)\b(?:` + pattern + `)\b`), cap: definingCAP}
}

// glossaryTerms starts from the terms the documentation's headings use. It is a
// list rather than a prose scan, which would drown in false positives.
var glossaryTerms = []glossaryTerm{
	term("Authorization entry", `authorization entr(?:y|ies)`, "CAP-46-11"),
	term("Invocation tree", `invocation trees?`, "CAP-46-11"),
	term("Credentials", `credentials`, "CAP-46-11"),
	term("Credential arm", `(?:credential )?arms?`, "CAP-46-11"),
	term("Nonce", `nonces?`, "CAP-46-11"),
	term("Signature expiration ledger", `expiration ledger`, "CAP-46-11"),
	term("Preimage", `preimages?`, "CAP-46-11"),
	term("Payload", `payloads?`, "CAP-46-11"),
	term("Signature", `signatures?`, "CAP-46-11"),
	term("Signer", `signers?`, ""),
	term("Host", `host rules?`, ""),
	term("Envelope", `envelopes?`, ""),
	term("Delegate", `delegates?`, "CAP-71-01"),
	term("Strkey", `strkeys?`, ""),
	term("Muxed account", `muxed`, "CAP-27"),
	term("Cannot-check", `cannot[-_]check`, ""),
	term("Multisig", `multisig`, ""),
	term("Passkey", `passkeys?|webauthn`, ""),
	term("Attestation", `attestations?`, ""),
	term("Threshold signature", `threshold sign(?:ature|ing)s?`, ""),
	term("FROST", `FROST`, ""),
	term("DKG", `DKG|distributed key generation`, ""),
	term("Quorum", `quorum`, ""),
	term("Coordinator", `coordinators?`, ""),
	term("Session transcript", `session transcripts?`, ""),
	term("Golden vector", `golden vectors?`, ""),
}

var (
	glossaryEntryPattern = regexp.MustCompile(`^\*\*([^*]+)\*\*`)
	codeSpanPattern      = regexp.MustCompile("`[^`]*`")
	linkTargetPattern    = regexp.MustCompile(`\]\([^)]*\)`)
	sentenceEndPattern   = regexp.MustCompile(`[.!?][*_)"]*(?:\s|$)`)
)

// parseGlossary returns each entry's text keyed by its bold name. Within a
// section, everything after the first entry has to be an entry, so a
// definition cannot grow a second paragraph that escapes the length limit.
func parseGlossary(markdown string) (map[string]string, error) {
	entries := map[string]string{}
	inSection := false
	for _, block := range strings.Split(strings.ReplaceAll(markdown, "\r\n", "\n"), "\n\n") {
		block = strings.TrimSpace(block)
		if strings.HasPrefix(block, "#") {
			inSection = false
			continue
		}
		m := glossaryEntryPattern.FindStringSubmatch(block)
		if m == nil {
			if inSection && block != "" {
				first, _, _ := strings.Cut(block, "\n")
				return nil, fmt.Errorf("%s: %q follows an entry but is not one", glossaryPath, first)
			}
			continue
		}
		inSection = true
		name := strings.Join(strings.Fields(m[1]), " ")
		if _, dup := entries[name]; dup {
			return nil, fmt.Errorf("%s: %q is defined twice", glossaryPath, name)
		}
		entries[name] = block
	}
	return entries, nil
}

// countSentences counts the sentences in an entry, ignoring the full stops
// inside code spans, link targets and the usual abbreviations.
func countSentences(entry string) int {
	text := codeSpanPattern.ReplaceAllString(entry, "x")
	text = linkTargetPattern.ReplaceAllString(text, "]")
	text = strings.NewReplacer("e.g.", "eg", "i.e.", "ie").Replace(text)
	return len(sentenceEndPattern.FindAllString(text, -1))
}

// checkGlossary fails when a listed term is used in the documentation but has
// no glossary entry, when an entry is longer than two sentences, or when the
// entry for a CAP-defined term does not cite that CAP. A tree with no glossary
// has nothing to check.
func checkGlossary(root string, mdFiles []string) error {
	raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(glossaryPath)))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("reading %s: %w", glossaryPath, err)
	}
	entries, err := parseGlossary(string(raw))
	if err != nil {
		return err
	}

	var problems []string
	for name, entry := range entries {
		if n := countSentences(entry); n > maxEntrySentences {
			problems = append(problems, fmt.Sprintf("entry %q is %d sentences, the limit is %d", name, n, maxEntrySentences))
		}
	}

	pending := map[string]glossaryTerm{}
	for _, t := range glossaryTerms {
		entry, ok := entries[t.entry]
		if !ok {
			pending[t.entry] = t
			continue
		}
		if t.cap != "" && !strings.Contains(entry, t.cap) {
			problems = append(problems, fmt.Sprintf("entry %q does not cite %s", t.entry, t.cap))
		}
	}

	for _, rel := range mdFiles {
		if rel == glossaryPath || len(pending) == 0 {
			continue
		}
		doc, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			return fmt.Errorf("reading %s: %w", rel, err)
		}
		for name, t := range pending {
			if t.pattern.Match(doc) {
				problems = append(problems, fmt.Sprintf("%s uses %q, which has no entry", rel, name))
				delete(pending, name)
			}
		}
	}

	if len(problems) > 0 {
		sort.Strings(problems)
		return fmt.Errorf("%s: %s", glossaryPath, strings.Join(problems, "; "))
	}
	return nil
}
