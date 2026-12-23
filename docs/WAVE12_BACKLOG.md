# Wave 12 issue backlog

<!-- Generated from docs/WAVE12_BACKLOG.json by scripts/wave_issues.py --markdown. Do not edit by hand. -->

140 issues, 25000 points. `docs/WAVE12_BACKLOG.json` is the source of truth;
this document exists so the backlog can be read and reviewed before any issue is
created.

| Complexity |  Issues | Points each |    Points |
| ---------- | ------: | ----------: | --------: |
| High       |     110 |         200 |     22000 |
| Trivial    |      30 |         100 |      3000 |
| **Total**  | **140** |             | **25000** |

| Area                | Issues |
| ------------------- | -----: |
| `area:api`          |     18 |
| `area:docs`         |     20 |
| `area:integrations` |     30 |
| `area:protocol`     |     12 |
| `area:signers`      |     16 |
| `area:testing`      |     22 |
| `area:tooling`      |     22 |

## High — 200 points each (110 issues)

### `area:api`

#### feat(api): a single Options struct for AuthorizeEntry's growing option set

Introduce an exported options struct that carries everything the variadic
`AuthorizeOption` set carries today, and keep the variadic form as a thin
adapter over it.

**Why this matters:** Options are discoverable only by reading the package: a
caller cannot see the full set in one place, cannot build one from
configuration, and cannot log what was asked for. A struct makes the request a
value the caller can construct, compare, serialize and assert on, which is what
a backend integrating this library needs.

_Acceptance criteria_

- Every existing option has a field, and the variadic form is implemented in
  terms of the struct.
- No current caller has to change: the existing signature keeps working.
- The struct round-trips through JSON so a service can accept it from
  configuration.
- A test asserts the two paths produce byte-identical entries for the same
  request.

_Implementation guidance_

- Read authorize.go for the current `authorizeConfig`; this is largely about
  exporting what is already internal, carefully.
- Do not change any default. A changed default is a behaviour change dressed as
  a refactor.
- Keep the option functions as the documented path in the README; the struct is
  for programmatic callers.

#### feat(api): explicit context deadline accounting across a delegate tree

Report how a caller's context deadline was spent across a delegate tree's
signers, so a timeout names the signer that consumed the budget.

**Why this matters:** A delegate tree calls several signers in sequence; when
the context expires the caller learns only that it expired. With remote signers
behind the tree, that is the difference between a five-minute diagnosis and an
afternoon of guessing which backend is slow.

_Acceptance criteria_

- A timeout error names the signer that was running and how long each prior
  signer took.
- No signer receives a context already past its deadline without that being
  reported.
- The accounting adds no allocation to the success path, proven by a benchmark.
- A test with a deliberately slow signer asserts the attribution is correct.

_Implementation guidance_

- The hooks interface in hooks.go may already be the right place to emit this
  rather than a new return value.
- Wall-clock measurement belongs behind the injectable clock, so the test does
  not sleep.
- Keep the error message free of anything a signer returned, which may carry key
  material.

#### feat(api): a typed result for AuthorizeAll instead of a bare slice

Return a result type from `AuthorizeAll` that reports, per entry, which signer
signed it, which were skipped as source-account, and what the resulting arm is.

**Why this matters:** `AuthorizeAll` is all-or-nothing by design, so on success
a caller gets a slice with no record of what happened. A backend submitting
these entries has no way to log or assert which address signed which entry, and
that is exactly what a post-mortem needs after a transaction fails on-chain.

_Acceptance criteria_

- The result reports per-entry signer address, credential arm and whether it
  passed through unchanged.
- The existing slice remains available so current callers are unaffected.
- All-or-nothing behaviour is unchanged: any error still returns no partial
  result.
- A test covers a mixed batch of source-account and address entries.

_Implementation guidance_

- Read batch.go for the current contract before changing any signature; the
  all-or-nothing rule is load-bearing.
- Prefer adding a sibling function to changing the existing one if the signature
  cannot stay compatible.
- The report must not contain signatures or preimages, only addresses and arms.

#### feat(api): bound the depth and breadth of a delegate tree at construction

Refuse to build a delegate tree that exceeds the host's limits at
`WithDelegates` time, rather than only at validation time.

**Why this matters:** `hostrules.go` knows `MaxDelegateDepth`; a caller can
still build a tree past it and only learn at validation, after the tree has been
assembled and possibly signed. Failing at construction is the fail-closed order
and saves a signing round against a tree the host will reject.

_Acceptance criteria_

- `WithDelegates` refuses a tree deeper or wider than the host rules allow, with
  a sentinel error.
- The limit comes from the host rules rather than a second hard-coded constant.
- `ValidateDelegateOrder` keeps working unchanged for trees built elsewhere.
- A test builds a tree exactly at the limit and one past it.

_Implementation guidance_

- Read hostrules.go for the existing constants; do not introduce a second source
  of truth.
- Breadth has no documented host limit: if you add one, say where the number
  comes from or make it caller-supplied.
- Cite CAP-71-01 for the ordering and nesting rules the tree must satisfy.

#### feat(api): diff two entries at the semantic level, not the byte level

Extend the diff so it reports semantic changes — a delegate added, an expiration
moved, an argument changed — rather than only that two encodings differ.

**Why this matters:** `diff.go` answers whether two entries differ. The question
a reviewer actually has is what changed, and a byte diff of XDR does not answer
it. Anyone comparing a simulated entry with the one they are about to submit
needs the semantic answer.

_Acceptance criteria_

- The diff names added, removed and changed delegates, by address and nesting
  path.
- An expiration or nonce change is reported as such rather than as opaque bytes.
- An argument change reports the path to the argument that changed.
- A test covers each category of change independently.

_Implementation guidance_

- correspond.go already relates an entry to its simulation; reuse rather than
  duplicate that traversal.
- Keep the existing byte-level answer: it is the cheap check and callers rely on
  it.
- Output should be data, not a formatted string, so the CLI and the service can
  both render it.

#### feat(api): make every exported error carry the address it concerns

Attach the subject address to the errors that concern one —
`ErrNoMatchingCredentialNode`, `ErrDuplicateDelegate`, `ErrMissingSigner`,
`ErrAlreadySigned` — behind an accessor, not only in the message text.

**Why this matters:** Today the address is in the message string, so a caller
that wants to act on it has to parse prose. A service deciding which signer to
fetch next needs the address as data, and string parsing of error text breaks
the first time the wording improves.

_Acceptance criteria_

- Each relevant error exposes the address through a typed accessor.
- `errors.Is` against the existing sentinels keeps working unchanged.
- Message text is unchanged, or changed deliberately with the reason in the
  commit body.
- A test asserts the address can be recovered for every error that carries one.

_Implementation guidance_

- Read errors.go and keep the sentinels as sentinels; wrap rather than replace.
- `ErrSignatureMismatch` must not grow an address field that could carry
  key-adjacent data.
- Check errors_meta_test.go, which already asserts properties of this package's
  errors.

#### feat(api): a read-only view of an entry that cannot be mutated

Offer an immutable view type over an authorization entry, so a caller can read
structure without a deep copy and without being able to mutate the original.

**Why this matters:** Every entry-returning function deep-copies, which is
correct and also the library's main allocation cost. A caller that only wants to
read — an inspector, a policy evaluator, a logger — pays for a copy it does not
need, and the alternative today is handing out a mutable struct.

_Acceptance criteria_

- The view exposes the fields `Inspect` reports without copying the entry.
- The view cannot be used to mutate the entry it was taken from, enforced by the
  type.
- A benchmark shows the view path allocates less than the copy path.
- The deep copy remains the default for anything that returns a modified entry.

_Implementation guidance_

- Read internal/xdrcopy for why the copy exists; this issue must not weaken that
  guarantee for mutating paths.
- Go has no immutability: the type must make mutation impossible by
  construction, not by convention.
- Measure before and after with the existing benchmarks in bench_test.go.

#### feat(api): stable iteration order for every map the API exposes

Guarantee and test a deterministic order for every map or set this library
reports to a caller.

**Why this matters:** Go randomises map iteration. Anything that renders a
report, writes a fixture, or compares two runs will be intermittently wrong
wherever a map is iterated directly, and that class of bug shows up as a flaky
test long before anyone traces it to ordering.

_Acceptance criteria_

- Every exported function that reports a collection returns it in a documented
  order.
- A test runs each such function repeatedly and asserts the order does not vary.
- The documented order is stated in each function's doc comment.
- No ordering is left to map iteration anywhere in the reported output.

_Implementation guidance_

- Grep for `range` over maps in the paths that produce caller-visible output;
  that is the candidate list.
- Sorting by XDR bytes is already the repository's convention for addresses;
  reuse it rather than sorting by string.
- A single run cannot prove determinism: repeat in-process, since Go randomises
  per map, not per process.

#### feat(api): report the exact bytes a signer will be asked to sign, before signing

A function that returns, for a whole delegate tree, every payload that will be
requested and which address will be asked for each, without calling any signer.

**Why this matters:** An operator approving a delegated signing run has no way
to see the full set of payloads in advance. For an air-gapped or hardware-backed
flow, knowing exactly what will be asked — and being able to diff it against
what was asked — is the control that makes the flow reviewable.

_Acceptance criteria_

- The function returns one entry per node that will be signed, with address and
  payload hash.
- It calls no signer and performs no I/O.
- The payloads it reports are byte-identical to what `AuthorizeEntry` then
  requests, asserted by a test.
- The delegates arm's shared-payload rule is reflected: nodes that share a
  payload are reported as sharing it.

_Implementation guidance_

- CAP-71-01 has the rule that the top-level account and every delegate sign the
  same payload; the output must not imply otherwise.
- docs/air-gapped-signing.md describes the flow this serves; keep the two
  consistent.
- This is a pure function over the entry: resist adding options that make it do
  work.

#### feat(api): a builder that refuses to produce an invalid entry

A builder API for authorization entries whose terminal method cannot return a
structurally invalid entry, with validation applied as each piece is added.

**Why this matters:** Building an entry from scratch today means assembling XDR
structs by hand and hoping validation catches the result. Every error caught at
the point the caller made the mistake is an error that does not reach a signer
or a simulation.

_Acceptance criteria_

- The builder refuses an unsorted or duplicated delegate at the point it is
  added.
- The terminal method returns an entry that `ValidateEntry` accepts, or an
  error.
- Everything the builder can produce is reachable through the existing API too,
  so it adds no new wire shapes.
- A test asserts that no sequence of builder calls can yield an entry validation
  rejects.

_Implementation guidance_

- Read invocation.go for the existing from-scratch path; the builder should
  delegate to it, not re-implement it.
- Property testing fits this well: generate call sequences and assert the
  invariant.
- Do not let the builder invent a nonce silently; nonce provenance must stay
  explicit.

#### feat(api): expose the verification verdict as structured data everywhere it is produced

Unify the verdict types that `verify.go`, `verify_tree.go` and the HTTP service
produce, so one shape describes a verification result across the library, the
CLI and the service.

**Why this matters:** Three places answer the same question and each shapes its
answer differently. A caller moving from the library to the service has to
re-learn the vocabulary, and the `cannot_check` case — the one that must never
be read as verified — is the one most at risk from a translation layer.

_Acceptance criteria_

- One exported verdict type is used by the library, the CLI and the service.
- `cannot_check` remains distinct from both verified and invalid in every path.
- The JSON encoding is unchanged for existing service consumers, or the change
  is documented as breaking.
- A test asserts the three producers agree on the same entry.

_Implementation guidance_

- server/ has the HTTP shape and docs/verification-service.md documents it; both
  constrain this.
- The host treats a contract signature as undecidable offline; the type must
  keep that honest.
- Prefer widening the library type to narrowing the service type.

#### feat(api): a deterministic size estimate for a fully signed entry

Extend the signature-size estimate so it covers a whole delegate tree and
reports the total transaction-size delta, not just one signature's.

**Why this matters:** `EstimateEntrySignatureDelta` answers for one signature. A
delegated entry gains one signature per node, and resource fees are charged on
the assembled transaction, so the number a caller needs is the tree's total.
Getting it wrong means a transaction that fails for an under-provisioned
resource fee after simulation said it would pass.

_Acceptance criteria_

- The estimate covers every node in a delegate tree, at every nesting depth.
- It is exact for ed25519 signatures and documented as an upper bound for custom
  accounts.
- A test compares the estimate against the measured size of the signed entry for
  every golden vector.
- The existing single-signature function keeps its current meaning.

_Implementation guidance_

- Read resourcefee.go first; this builds on it rather than replacing it.
- A custom account's signature size is whatever its `__check_auth` accepts, so
  the bound must be stated, not guessed.
- The golden vectors give a free oracle: the signed entry's real length is
  already committed.

#### feat(api): make the risk analyzer's rule set introspectable

Expose the analyzer's rules as data — id, description, severity, and what
triggers each — so a caller can enumerate them and explain a verdict.

**Why this matters:** The analyzer returns findings without a way to ask what it
checks. A team adopting it cannot document their own gate, cannot tell whether a
clean result means nothing was wrong or nothing was checked, and cannot pin a
rule set across versions.

_Acceptance criteria_

- Every rule is enumerable with a stable id and a description.
- A finding references the id of the rule that produced it.
- A test asserts every implemented rule appears in the enumeration, so a new
  rule cannot be invisible.
- docs/analyzer-heuristics.md is generated from, or checked against, the
  enumeration.

_Implementation guidance_

- risk_rules.go is the natural home for the registry; registry.go shows the
  pattern this repository uses elsewhere.
- The enforced-registry pattern matters: the test must fail when a rule is added
  without registering it.
- Stable ids are an API promise. Say so in the doc comment.

#### feat(api): separate the parse step from the validate step on every decode path

Let a caller decode an entry and inspect it without validation, then validate
explicitly, so an invalid entry can be examined rather than only rejected.

**Why this matters:** An entry that fails validation is exactly the one someone
needs to look at. Today the decode path refuses it, so debugging a rejected
entry from the field means reaching for raw XDR tooling instead of this library.

_Acceptance criteria_

- A documented path decodes without validating and is clearly marked as
  unchecked.
- The default path still validates, so no existing caller silently loses the
  check.
- The unchecked type cannot be passed to anything that signs, enforced by the
  type system.
- A test decodes each invalid fixture and asserts it can be inspected.

_Implementation guidance_

- internal/decodepolicy enforces the input bound; that bound must still apply to
  the path that skips validation.
- The danger is an entry that has not been validated reaching a signer; make
  that unrepresentable rather than documented.
- adversarial_test.go has invalid fixtures already; reuse them.

#### feat(api): a stable, documented JSON encoding for every exported report type

Pin the JSON encoding of `EntryInfo`, the risk report and the verification
verdict with a schema and a round-trip test, and document each as stable.

**Why this matters:** These types are what the CLI prints and what other tools
consume. Their field names are an interface today by accident rather than by
promise, so a rename that looks internal breaks every script parsing
`soroauth inspect`.

_Acceptance criteria_

- Each type has a committed schema, and a test fails when the encoding drifts
  from it.
- Every field is documented, including which are optional and what omission
  means.
- A round-trip test proves decode(encode(x)) == x for each type.
- The stability promise is stated in the doc comments and the README.

_Implementation guidance_

- canonical.go already defines canonical JSON for this repository; reuse its
  rules rather than inventing a second encoding.
- testdata/frozen is the existing pattern for pinning something against drift.
- A schema nobody checks is a comment: the test is the deliverable, not the
  schema file.

#### feat(api): expose the host rule set as a versioned, selectable value

Let a caller select the host rule set for a specific protocol version, rather
than always validating against the one compiled in.

**Why this matters:** The rules the host enforces change between protocol
versions, and this library has to serve callers on more than one network at a
time. Validating a Protocol 27 entry against Protocol 28's rules — or the
reverse — gives a confident answer to the wrong question.

_Acceptance criteria_

- Rule sets are selectable by protocol version, with the current one as the
  default.
- `ValidateEntry` accepts a rule set so a caller can validate against a named
  version.
- Each rule records the protocol version that introduced it, and the CAP that
  defines it.
- A test validates one entry against two rule sets and asserts the verdicts
  differ where expected.

_Implementation guidance_

- protocolmatrix.go already relates arms to protocol versions; this is the rules
  counterpart.
- Do not guess a rule's introducing version: read the CAP and cite it.
- Keep the default behaviour identical, so existing callers see no change.

#### feat(api): a cancellation-safe signing path that leaves no partial entry

Guarantee and test that cancelling the context mid-signing leaves the caller's
entry untouched and returns no partially signed value.

**Why this matters:** The repository's rule is that no function returns a
partially modified entry with a non-nil error. Cancellation is the path most
likely to violate it, because it interrupts between signer calls in a delegate
tree, and a half-signed entry that reaches submission costs fees for nothing.

_Acceptance criteria_

- Cancelling between any two signer calls returns an error and no entry.
- The caller's input entry is byte-identical afterwards, asserted for every arm.
- A test cancels at each node of a multi-delegate tree in turn.
- The guarantee is stated in the doc comments of the functions that take a
  context.

_Implementation guidance_

- A signer that ignores cancellation must not be able to defeat the guarantee;
  test with one that does.
- The input-not-mutated test pattern already exists in authorize_test.go; extend
  it rather than starting over.
- Deterministic cancellation needs an injectable clock or a signer that blocks
  on a channel, not a sleep.

### `area:docs`

#### docs: a single architecture overview that the package map is generated from

Generate the package map in ARCHITECTURE.md from the repository's actual package
list, so a new package cannot be missing from it.

**Why this matters:** ARCHITECTURE.md is the document CONTRIBUTING tells every
contributor to skim. The repository has grown to 111,000 lines of Go across
eleven modules, and a hand-maintained map of that is stale the week after it is
written.

_Acceptance criteria_

- The package map is generated and a drift check fails when it is out of date.
- Every package has a one-line purpose, and a package without one fails the
  check.
- The eleven modules and their relationships are shown.
- The generated section is clearly marked as generated.

_Implementation guidance_

- scripts/docsite already walks the documentation; the generator belongs beside
  it.
- `go list ./...` is the source, once the node_modules package is out of the
  graph.
- Keep the hand-written narrative: only the map is generated.

#### docs: write down what this library does not protect against

Extend the threat model with an explicit non-goals section: the attacks this
library cannot prevent, and what the caller must do instead.

**Why this matters:** A threat model that lists only what is covered reads as a
guarantee. A caller needs to know that this library cannot stop a compromised
signer, cannot verify a contract signature offline, and cannot know a network's
`max_live_until_ledger` — and what each of those means for their design.

_Acceptance criteria_

- Each non-goal is stated with the reason it is out of scope and what mitigates
  it instead.
- The offline-verification limit for contract addresses is covered.
- The expiration-cap limit is covered, with the host rule that creates it.
- No claim is made that the library is audited or production-proven.

_Implementation guidance_

- docs/verification-limits.md covers part of this; link rather than duplicate.
- The host rejects an expiration above `max_live_until_ledger`, a network
  setting this library cannot know offline: that is the canonical example.
- Be specific. A vague non-goal is worse than none.

#### docs: a decision guide for choosing a credential arm

A guide that takes a caller from their situation to the right credential arm,
with the trade-off of each stated plainly.

**Why this matters:** There are four arms and the choice is not obvious. The
library's own documentation explains what each is; it does not answer the
question a caller actually has, which is which one they should use and what they
give up by choosing it.

_Acceptance criteria_

- Each arm has a stated use case, trade-off and protocol-version requirement.
- The guide covers when the delegates arm is worth its complexity and when it is
  not.
- The V2 address-binding benefit is described accurately as closing a narrow
  replay case.
- No claim is made that the legacy address arm is deprecated, removed or unsafe.

_Implementation guidance_

- CAP-71-02 has a section titled "No deprecation of
  SOROBAN_CREDENTIALS_ADDRESS"; the wording in this repository must stay
  consistent with it.
- The correct framing for V2 is that it binds the signer address into the
  payload and closes a replay case involving shared keys across accounts.
- docs/glossary.md should carry any term this guide introduces.

#### docs: a runbook for a wrong-signature incident

Add the procedure for the case where this library is suspected of having
produced a wrong signature: what to capture, how to reproduce, and how to
establish whether the bytes were wrong.

**Why this matters:** docs/incident_runbook.md and docs/key_compromise.md cover
operational incidents. The incident specific to this library — a signature the
host rejected, or worse accepted for the wrong thing — has no procedure, and it
is the one where evidence is lost fastest.

_Acceptance criteria_

- The procedure states exactly what to capture before anything is retried.
- It gives the commands to reproduce a payload from a submitted envelope.
- It distinguishes a library fault from a caller fault from a host change.
- It says who to contact and what not to put in a public issue.

_Implementation guidance_

- The CLI already has `payload`, `inspect`, `verify` and `explain-error`; the
  procedure should use them rather than describe manual XDR work.
- SECURITY.md defines the private reporting path; link it rather than restating
  it.
- A nonce and a payload are not secrets; a seed is. Be explicit about which is
  safe to share.

#### docs: document the performance characteristics callers actually plan against

Give measured numbers for signing cost by arm and delegate-tree size, with the
method and the hardware stated, and keep them generated from the benchmarks.

**Why this matters:** A backend sizing a signing service needs to know what a
delegate tree costs. The document exists; numbers that are hand-written go
stale, and the repository has already seen a real allocation regression in the
delegate-tree path that a published series would have made obvious.

_Acceptance criteria_

- Numbers are generated from the committed benchmarks, not typed in.
- The method, toolchain and hardware are stated, as the coverage floors file
  does.
- Cost by delegate-tree size is covered, not just a single-signature case.
- A drift check fails when the document disagrees with a fresh run.

_Implementation guidance_

- bench_test.go, bench_arms_test.go and bench_signing_test.go already exist;
  this is about publishing them honestly.
- scripts/checkbench is the existing budget gate; the document is the
  human-readable half.
- Say plainly that these are measurements on one machine, not guarantees.

#### docs: explain the delegate model with a worked example end to end

Walk one delegated signing scenario from unsigned entry to accepted transaction,
showing the real bytes at each step.

**Why this matters:** The delegates arm is the hardest part of this library to
hold in your head: every node signs the same payload, order is by XDR bytes, and
the top-level signature may be Void. Prose explains each rule; a worked example
with real values is what makes them click.

_Acceptance criteria_

- The example shows the entry, the preimage, the payload and the signed result
  at each step.
- The shared-payload rule and the ordering rule are both visible in the values.
- The example is generated from a committed golden vector so it cannot drift.
- CAP-71-01 is cited for each rule the example demonstrates.

_Implementation guidance_

- A delegates golden vector already exists; build the document from it rather
  than inventing values.
- internal/readmesnippets is how documented code is kept honest here; use the
  same idea for values.
- Keep it one scenario. A document with three examples teaches less than one
  with a complete example.

#### docs: a migration guide from the JS SDK's authorizeEntry

A side-by-side guide for a team moving a signing flow from the JS SDK to this
library, naming every behavioural difference.

**Why this matters:** The JS SDK is where most teams start, and this library
deliberately differs from it — most importantly, it refuses to write a signature
onto a node whose address does not match the target, where the JS reference
writes to the top-level node regardless. A team porting a flow needs that
difference up front, not after a signature goes to the wrong node.

_Acceptance criteria_

- Every deliberate difference from the JS SDK is listed with the reason.
- The target-address rule is covered first, since it changes behaviour silently.
- The multisig signer's absence from the JS reference is stated.
- Each difference names the function a reader would have used in JS.

_Implementation guidance_

- The README already has a differences section; this expands it into a guide
  rather than replacing it.
- The fail-closed reasoning is the point: say why the difference exists, not
  just that it does.
- `authorizeInvocation` defaults to V2 in @stellar/stellar-sdk 17.1.0; check the
  current pinned version before stating a default.

#### docs: state the library's support and versioning policy

Document which versions are supported, what the semver promise covers, which
protocol versions each release targets, and how long a release is maintained.

**Why this matters:** The library produces signatures that move money, and it is
at v0.x with an unaudited status. A consumer deciding whether to depend on it
needs to know what a minor version can change, which protocol versions a release
supports, and whether a security fix will be backported.

_Acceptance criteria_

- The semver promise states exactly what may change in a minor and a patch
  release.
- Supported protocol versions are stated per release.
- The maintenance window for a release is stated.
- The unaudited status remains stated and no claim of production-proven is made.

_Implementation guidance_

- protocolmatrix.go and docs/compatibility.md already hold version
  relationships; derive from them rather than restating.
- A promise you cannot keep is worse than none: keep the commitment modest and
  accurate.
- Do not say any other project uses this library unless that project has a
  commit doing so.

### `area:integrations`

#### test(bindings): give the Rust binding a test suite

Add tests to the Rust binding, which ships thirteen files and no test file at
all, and run them in CI.

**Why this matters:** Every other binding has at least one test; the Rust
binding has none. It sits on the same C ABI as the others and is published as a
crate, so a signature it mis-marshals produces a wrong entry with nothing to
catch it.

_Acceptance criteria_

- The binding has tests covering signing, inspection and error propagation
  across the FFI boundary.
- The tests run in CI on every pull request that touches the binding.
- At least one test asserts a golden vector round-trips identically through the
  binding.
- A panic across the FFI boundary is asserted not to unwind into Rust.

_Implementation guidance_

- bindings/c/panicguard exists for exactly the unwinding problem; the Rust side
  must cooperate with it.
- The golden vectors are the oracle every binding should be measured against.
- Check whether the crate is actually published before deciding how much of the
  surface needs covering.

#### test(bindings): one shared conformance corpus every binding must reproduce

Drive all five bindings — C, JVM, Node, Python and Rust — from the same
committed corpus and assert byte-identical output from each.

**Why this matters:** Each binding is tested against its own expectations, so a
binding can be internally consistent and still disagree with the others. The
library's value is that every language emits the same bytes, and nothing
currently asserts that across the set.

_Acceptance criteria_

- One corpus drives all five bindings.
- Any disagreement fails and names the binding and the case.
- The corpus is derived from the committed golden vectors.
- A deliberately broken binding is shown to fail.

_Implementation guidance_

- The `conformance` package already exists and has no coverage floor; this is a
  natural home and a reason to give it one.
- Language runtimes differ in CI cost: consider one job per binding fed from a
  shared corpus artefact.
- docs/sdk-support.md should state what this proves once it exists.

#### feat(bindings): a documented error-code contract across the C ABI

Map the library's sentinel errors to stable numeric codes across the C ABI, and
expose a function that turns a code into a message.

**Why this matters:** Every binding sits on this ABI, and an error today crosses
it as a string or a generic failure. A caller in Python or the JVM cannot branch
on which error occurred, which means they cannot distinguish an already-signed
entry from a missing signer — a distinction that changes what the caller should
do next.

_Acceptance criteria_

- Each exported sentinel has a stable numeric code, documented in the committed
  header.
- A code-to-message function is exported and covered by a test.
- A test fails when a new sentinel is added without a code.
- The codes are asserted stable across versions.

_Implementation guidance_

- This depends on the machine-readable error code work already filed for the Go
  API; coordinate rather than inventing a second numbering.
- The header is the published interface; a generated header nobody reviews is a
  separate Wave 11 issue.
- Codes are an ABI promise: changing one later is a breaking change.

#### feat(integrations): make the browser extension's signing path reuse wasmcore directly

Have the extension sign through the same wasm core the published package uses,
rather than its own path, and test it against the golden vectors.

**Why this matters:** The extension holds keys and signs in a browser. Any
divergence between its signing path and the library's is a correctness risk in
the component with the least observability, and the browser offline example has
already shipped once signing a classic `G…` vector with a passkey — an entry the
host would have rejected.

_Acceptance criteria_

- The extension signs through `internal/wasmcore` via the published wasm build.
- Golden vectors are replayed through the extension's path in CI.
- A passkey signature is only produced for a contract address, asserted by a
  test.
- No signing logic is duplicated between the extension and the core.

_Implementation guidance_

- The `no request after load` check covers the offline page; this is the signing
  counterpart.
- The host requires the ed25519 signature vector for a classic account and
  whatever `__check_auth` accepts for a contract: the extension must not blur
  that.
- docs/browser.md documents the browser story and should describe the
  arrangement.

#### feat(integrations): a conformance test for the Freighter wallet adapter

Drive the Freighter integration against a scripted wallet and assert the entries
it produces match the library's own output.

**Why this matters:** `make freighter-check` exists and the wallet adapter has
eight files, making it the largest adapter. Wallet integrations are where a
user's real keys meet this library, and a scripted wallet is the only way to
assert the handshake without a browser and a human.

_Acceptance criteria_

- A scripted wallet exercises the full request and response cycle.
- The resulting entry is compared byte for byte against the library's own.
- A wallet that returns a wrong-shaped signature is refused.
- The check runs without a browser or a human.

_Implementation guidance_

- The wallet-conformance workflow already exists; this should extend it rather
  than add another.
- Freighter's API surface changes: pin what the test assumes and say where it
  came from.
- The refusal case matters more than the success case here.

#### feat(integrations): stream large batches through the gRPC service without buffering them

Make the gRPC signing service stream entries rather than accumulate a whole
batch in memory, with backpressure.

**Why this matters:** The service accepts batches and the library has a
streaming path. A caller signing thousands of entries currently pays memory
proportional to the batch, which is the shape that falls over in production
rather than in a test.

_Acceptance criteria_

- A batch larger than memory can be signed, proven by a test with a bounded
  heap.
- Backpressure is applied rather than the server accumulating unboundedly.
- All-or-nothing semantics are preserved or the change in semantics is
  documented.
- A cancelled stream leaves no partially signed result.

_Implementation guidance_

- streaming.go already exists in the root package; the service should use it
  rather than re-implement.
- All-or-nothing and streaming are in tension: say explicitly which wins and
  why.
- integrations/grpc is a separate module; check the dependency cost before
  adding anything.

#### feat(integrations): make the GitHub Action fail closed on an unparseable entry

Ensure every input the action cannot parse or decide produces a failure rather
than a pass, and cover each case.

**Why this matters:** The action is a gate other repositories put in front of
their own merges. Its value is entirely in refusing: an input it silently
accepts is worse than no action at all, because the badge says the entry was
checked. Its `fail_on` handling already has a history of shell-portability bugs,
which is where this kind of defect hides.

_Acceptance criteria_

- Every unparseable or undecidable input fails the action.
- `cannot_check` is never reported as a pass unless explicitly allowed by input.
- Each `fail_on` value is covered by a test.
- The action's own integration workflow runs on pull requests, not only on push
  to main.

_Implementation guidance_

- `integrations/action` has no coverage floor today; add one with this work.
- The workflow that tests the action is `push`-only behind a `paths:` filter, so
  its failures do not show on pull requests — that is part of the problem.
- Keep the shell portable: the `${var,,}` bug cost a release's worth of local
  test failures.

#### feat(integrations): publish the TypeScript types from the Go source of truth

Generate the TypeScript types from the Go types they mirror, so the two cannot
drift.

**Why this matters:** `wasm/ts/src/types.ts` is hand-written and describes the
same shapes the Go API exposes. A field renamed on the Go side leaves TypeScript
consumers with a type that compiles and lies, which is the worst failure mode a
type definition has.

_Acceptance criteria_

- The types are generated from the Go source.
- A drift check fails when the generated output differs from the committed file.
- The generated types cover every shape the wasm surface returns.
- Existing consumers see no change to the published type names.

_Implementation guidance_

- The stable JSON encoding work in this wave is the right foundation; coordinate
  with it.
- Generated TypeScript must still be readable: consumers will read it as
  documentation.
- wasm/ts has its own package.json and CI job; keep the check inside it.

#### feat(integrations): a worked React example that signs with a passkey end to end

Extend the browser example into a complete flow: create a passkey, derive a
smart-account address, sign an entry and verify it offline.

**Why this matters:** The current example proves the offline page can sign a
contract-credential vector. A developer adopting passkeys needs the step before
that — how a credential becomes an address — and that gap is where the mistake
of signing a classic `G…` entry with a passkey comes from.

_Acceptance criteria_

- The example covers credential creation through to a verified signature.
- It runs in CI without network access, as the current offline check does.
- The signature it produces is asserted against a committed vector.
- docs/passkeys.md references it rather than describing the flow twice.

_Implementation guidance_

- smart-account-kit is already a pinned dependency of the vector generator;
  reuse rather than add.
- WebAuthn in CI needs a virtual authenticator: say which, and pin it.
- Keep the example's dependencies minimal; it is documentation first.

#### feat(integrations): record and replay a full RPC session for the e2e scenarios

Capture the RPC traffic of each e2e scenario as a fixture and let the scenarios
run offline against the recording.

**Why this matters:** The e2e scenarios need testnet, so they cannot gate a pull
request. A recorded session turns each into an offline regression test that
catches a changed request shape without a network, while the live run keeps
proving the network still accepts it.

_Acceptance criteria_

- Each scenario has a committed recording and can run offline against it.
- The strict replayer refuses a request that differs from the recording.
- A changed request shape fails the offline run.
- The live run remains the authority for what testnet accepts.

_Implementation guidance_

- rpcflow/rpcfixture already implements record and strict replay; this is about
  covering the e2e flows with it.
- docs/rpc-fixtures.md documents the format; keep it accurate.
- A recording is not proof the network still behaves that way: say so where it
  is used.

#### feat(integrations): expose the verification service's decisions as metrics

Emit counters for each verdict the service returns, including `cannot_check`,
with labels an operator can alert on.

**Why this matters:** docs/verification-service-capacity.md and the runbook
describe operating this service, but an operator cannot currently see the one
number that matters: how many requests the service could not decide. A rising
`cannot_check` rate means callers are sending contract-credential entries it
cannot verify offline, which is an integration problem, not a service fault.

_Acceptance criteria_

- Each verdict is counted and exposed in a standard format.
- `cannot_check` is a first-class metric, not folded into failures.
- The metrics endpoint is documented in the runbook.
- No metric label carries an address or any entry content.

_Implementation guidance_

- hooks.go is the library's observability seam; prefer it to a second mechanism.
- examples/opentelemetry shows the tracing story; stay consistent with it.
- High-cardinality labels are an outage: addresses must not become label values.

#### feat(integrations): make the Node binding's prebuilds verifiable

Publish checksums for the platform prebuilds and verify them at install time,
falling back to a source build on mismatch.

**Why this matters:** The Node binding ships prebuilt binaries and falls back to
building from source. A consumer currently cannot tell whether the prebuild they
received is the one CI produced, and the prebuild is native code that runs on
their machine.

_Acceptance criteria_

- Each prebuild has a published checksum.
- Install verifies the checksum and falls back to a source build on mismatch.
- A corrupted prebuild is shown to trigger the fallback.
- The release workflow publishes the checksums alongside the artefacts.

_Implementation guidance_

- The release pipeline already publishes checksums for other artefacts; reuse
  that path.
- A silent fallback hides the problem: log the mismatch clearly.
- `bindings/node/prebuilds/` is gitignored, so the check belongs in the
  published package, not the repository.

#### feat(integrations): a Python binding test against the real wheel

Build the wheel in CI, install it into a clean environment and run the binding's
tests against the installed package rather than the source tree.

**Why this matters:** Tests that import from the source tree do not exercise
packaging. The failure a user meets — a missing data file, a wrong package name,
a shared library that is not found — only appears when the wheel is installed
somewhere else.

_Acceptance criteria_

- CI builds the wheel and installs it into a clean virtual environment.
- The binding's tests run against the installed package.
- A deliberately broken package manifest fails the job.
- The tested wheel is the artefact the release publishes.

_Implementation guidance_

- The release-python workflow already builds wheels; depend on it rather than
  building twice.
- Test the lowest supported Python as well as the newest, and say which those
  are.
- testdata/parity-python has its own requirements; do not conflate the two.

#### feat(integrations): make the JVM binding's native loading diagnosable

Report a clear, actionable error when the JVM binding cannot find or load its
native library, naming the platform and the paths it searched.

**Why this matters:** A native-load failure in the JVM surfaces as
`UnsatisfiedLinkError` with no indication of what was expected. For a binding
distributed across several platforms, that message is the entire support
experience for the most common installation problem.

_Acceptance criteria_

- The failure names the platform, the expected library name and every path
  searched.
- A test asserts the message on a deliberately absent library.
- The message says what the user should do next.
- The consumer smoke test covers the failure path as well as the success path.

_Implementation guidance_

- `.github/scripts/jvm-consumer-smoke.sh` already exists for the success path.
- Do not print anything about the host beyond the search paths.
- Four test files exist in this binding; this is about the loading boundary, not
  the API.

#### feat(integrations): a documented upgrade path for the wasm package's breaking changes

State the wasm package's versioning policy and give the TypeScript surface a
deprecation path rather than removing exports outright.

**Why this matters:** The wasm package is consumed by browser applications that
cannot be rebuilt in step with the library. Without a stated policy and a
deprecation window, every change is potentially breaking from a consumer's point
of view, which makes upgrading risky enough to avoid.

_Acceptance criteria_

- The versioning policy is documented and matches what the release workflow
  does.
- Removing an export requires a prior deprecation release, enforced by a check.
- docs/migrating.md covers the wasm package specifically.
- A test asserts every deprecated export still works.

_Implementation guidance_

- The ABI version symbol work for the C header is the analogous problem; stay
  consistent.
- The wasm budget check already gates size; deprecated exports cost bytes, so
  the two interact.
- Do not promise semver and then break it: say what is actually guaranteed.

#### feat(integrations): run the verification service against a hostile client

Test the service against slow-loris connections, oversized bodies, pipelined
requests and malformed framing, asserting it stays available.

**Why this matters:** The service is deployed with the Helm chart and documented
with a capacity note, so it is meant to run as infrastructure. Availability
under hostile input is a property of infrastructure, and the capacity document
reasons about load rather than abuse.

_Acceptance criteria_

- A slow client cannot hold a connection indefinitely.
- An oversized body is refused before it is buffered.
- The service remains responsive to healthy requests throughout.
- Each limit is configurable and documented with its default.

_Implementation guidance_

- internal/decodepolicy sets the decode bound; the HTTP layer needs its own,
  earlier bound.
- docs/verification-service-capacity.md should gain whatever numbers this
  establishes.
- Read timeouts and header limits are the usual gaps in a Go HTTP server; start
  there.

#### feat(integrations): make the browser extension's permissions minimal and reviewed

Audit the extension's manifest permissions, reduce them to the minimum the
signing flow needs, and justify each remaining one.

**Why this matters:** The extension can sign with a user's keys. Its permission
set is the blast radius if the extension is ever compromised, and an unjustified
host permission is the difference between an extension that can read one page
and one that can read every page.

_Acceptance criteria_

- Every requested permission has a stated reason in the repository.
- No permission is requested that the current code does not use.
- A check fails when a permission is added without a reason.
- docs/threat-model.md covers the extension's permissions.

_Implementation guidance_

- Grep the extension's source for the APIs each permission unlocks; an unused
  permission is the easy win.
- `content_scripts` matches and `host_permissions` deserve the most scrutiny.
- This is a review with a committed result, not a refactor.

#### feat(integrations): an offline bundle a reviewer can verify without network access

Produce a single bundle containing an entry, its preimages, the expected
payloads and the verification steps, so a reviewer on an air-gapped machine can
check it with the CLI alone.

**Why this matters:** docs/air-gapped-signing.md describes the procedure. The
gap between a documented procedure and a usable one is the artefact that crosses
the gap: today the operator assembles it by hand, and a hand-assembled bundle is
where a payload gets mismatched.

_Acceptance criteria_

- One command produces a bundle containing everything needed to verify offline.
- One command verifies a bundle with no network access.
- A tampered bundle fails verification and says which part failed.
- The format is documented and versioned.

_Implementation guidance_

- The payload-preview function proposed elsewhere in this wave is the natural
  source of the expected payloads.
- Keep the bundle readable: an operator should be able to inspect it without
  this tool.
- docs/air-gapped-signing.md must describe the bundle, not a second procedure.

#### feat(integrations): a batch endpoint for the verification service

Accept many entries in one verification request and return a per-entry verdict,
so a caller checking a whole transaction's authorization entries makes one call.

**Why this matters:** The service verifies one entry per request, and a
transaction carries one entry per address that requires authorization. A caller
verifying a realistic transaction makes several round trips and then has to
correlate the answers itself, which is where a mismatched verdict gets
attributed to the wrong entry.

_Acceptance criteria_

- One request carries many entries and the response gives a verdict per entry,
  in the order submitted.
- A single malformed entry does not fail the whole batch; it gets its own
  verdict.
- The batch size is bounded and the bound is documented and configurable.
- server/openapi.yaml describes the endpoint and the committed-spec check
  passes.

_Implementation guidance_

- The existing single-entry endpoint must keep working unchanged; this is an
  addition.
- `cannot_check` has to stay distinct per entry: a batch verdict that collapses
  them would be the one dangerous outcome.
- server/openapi is a separate module with its own spec check; update both
  together.

#### feat(integrations): a Kubernetes readiness probe that reflects real readiness

Make the readiness probe fail while the service cannot actually serve a
verification, rather than reporting ready as soon as the process is up.

**Why this matters:** A probe that only checks the process is alive will route
traffic to an instance that cannot answer. For a service whose whole purpose is
to answer a verification question, readiness should mean it has answered one.

_Acceptance criteria_

- Readiness performs a real self-verification against a committed vector.
- The probe fails while that self-check fails.
- Liveness and readiness are distinct and both documented.
- The chart's probe configuration matches what the service implements.

_Implementation guidance_

- A self-check on every probe is wasteful: cache the result and state the
  refresh interval.
- docs/verification-service-runbook.md should describe what each probe means.
- The existing `/healthz` carries the version; decide whether this extends it or
  is separate.

#### feat(integrations): make the conformance runner usable by third-party implementations

Package the conformance runner so an independent implementation of this format
can run it and get a pass or fail report.

**Why this matters:** The runner exists and has no coverage floor, so it is not
currently treated as a product. A conformance suite someone else can run is what
makes the wire format verifiable beyond this repository, which matters more than
any single implementation's tests.

_Acceptance criteria_

- The runner can be pointed at an external implementation through a documented
  interface.
- It produces a machine-readable pass or fail report per case.
- The runner and the `conformance` package both gain coverage floors.
- A deliberately wrong implementation is shown to fail.

_Implementation guidance_

- docs/sdk-support.md is the right place to state what conformance means.
- A subprocess contract is simpler than a network one for an external
  implementation; pick one and document it.
- Do not claim another project conforms until it actually runs this and passes.

#### feat(integrations): fail the devcontainer build when it drifts from CI's toolchain

Assert the devcontainer installs the same Go, Node and Rust versions the
workflows pin, and fail when they diverge.

**Why this matters:** The devcontainer is how a contributor gets a working
environment. When it drifts from CI, the contributor's green run means nothing,
and the repository has already seen a case where a local toolchain difference
produced failures CI never showed.

_Acceptance criteria_

- The devcontainer's toolchain versions are derived from the same sources the
  workflows use.
- A drift between them fails a check.
- `devcontainer_test.go` covers the assertion.
- A contributor can see the expected versions without building the image.

_Implementation guidance_

- There are four rust-toolchain.toml files and a go.mod toolchain line; derive,
  do not duplicate.
- The ci-devcontainer workflow exists already; this is about what it asserts.
- The `doctor` command work in this wave reports the same information for a
  local machine.

#### feat(integrations): make the remote signer example a reference implementation worth copying

Harden the remote signer example into something adoptable: authentication,
request limits, structured logging and a refusal path, with its security
properties stated.

**Why this matters:** The example is excluded from coverage as documentation,
and it is also the thing an adopter will copy into production. An example that
omits authentication teaches the omission, and this one sits on the protocol
whose safety property is a digest refusal.

_Acceptance criteria_

- The example authenticates its caller and refuses unauthenticated requests.
- Request size and rate are bounded.
- The digest refusal is demonstrated in the example itself.
- The README states plainly what the example is and is not suitable for.

_Implementation guidance_

- remote/ holds the protocol; the example should not reimplement any of it.
- Keep it readable: an example that is production-grade and unreadable serves
  nobody.
- Do not claim it is production-ready; state what a deployer still has to add.

#### feat(integrations): one container image that serves every binding's smoke test

Build a single image containing the runtimes the binding smoke tests need, so
each binding is verified from a consumer's position without five separate
setups.

**Why this matters:** Five bindings each set up their own runtime in CI, which
is slow and makes the consumer test the one most likely to be skipped. A shared
image makes the from-the-outside test cheap enough to run on every pull request.

_Acceptance criteria_

- All five bindings' consumer smoke tests run from one image.
- The image is pinned by digest and built from a committed Dockerfile.
- Measured CI time for the packaging jobs improves, with numbers recorded.
- A binding whose smoke test is missing fails the job.

_Implementation guidance_

- Pin the runtimes inside the image to the versions the bindings claim to
  support.
- This interacts with the runtime budget: record the change there.
- Do not let the shared image become a place where a binding's real dependency
  is hidden.

#### feat(integrations): a fixture contract that exercises every credential arm on testnet

Extend the fixture contract set so each of the four credential arms, including a
contract delegate nested under an account, is exercised against a live host.

**Why this matters:** The golden vectors prove the bytes match the JS SDK; only
a live host proves the bytes are accepted. The delegates arm with a contract
delegate is the shape with the least live coverage and the most moving parts,
since the host calls `__check_auth` on a node this library cannot sign for.

_Acceptance criteria_

- Each credential arm is exercised by at least one live scenario.
- A contract delegate nested under an account delegate is covered.
- Each scenario records its transaction hash and the arm decoded from the
  submitted envelope.
- A scenario the host should reject is included and its raw error recorded.

_Implementation guidance_

- docs/FIXTURES.md and docs/fixture-quickstart.md describe the current fixtures;
  extend rather than replace.
- The modular-account contract is a test fixture, not a product: do not add
  policies or admin functions to it.
- CAP-71-01 requires two simulation runs for the delegates arm: record, then
  sign, then enforce.

### `area:protocol`

#### feat(protocol): track the host's rules from the Rust source rather than from reading it once

Derive the host rule constants from the pinned `rs-soroban-env` source, and fail
when the upstream value and this repository's copy disagree.

**Why this matters:** `hostrules.go` encodes limits read out of the host — the
maximum account signatures, the delegate depth, the expiration comparison. Each
was correct when it was read. A host release that changes one leaves this
library confidently enforcing a stale rule, and nothing notices until an entry
is rejected on-chain.

_Acceptance criteria_

- Each host-derived constant records the upstream file and the version it came
  from.
- A check compares the committed values against the pinned upstream source and
  fails on a difference.
- The check runs on a schedule, so an upstream change is noticed without a pull
  request.
- A deliberately wrong constant fails the check.

_Implementation guidance_

- testdata/host-probe already builds against the Rust host; it is the natural
  place to read the real values.
- Do not state a constant from memory; read it from the pinned source and cite
  the file.
- `MAX_ACCOUNT_SIGNATURES` and the delegate depth limit are the two with the
  clearest upstream homes.

#### feat(protocol): verify the expiration comparison against the host's own code

Pin the inclusive-versus-exclusive semantics of `signatureExpirationLedger` with
a test driven by the Rust host, not by a reading of it.

**Why this matters:** This library documents that the host rejects when
`current_ledger > signatureExpirationLedger`, so the expiration ledger itself is
still valid — and notes the JS doc comment calls it exclusive. The two readings
differ by one ledger, which is the difference between a signature that works and
one that does not, and the authority is the host.

_Acceptance criteria_

- A test exercises the boundary ledger against the real host and records the
  result.
- The documented semantics match what the host does.
- The test fails if a host upgrade changes the comparison.
- docs/host-rules.md cites the host source for the rule.

_Implementation guidance_

- `verify_and_consume_nonce` in the host's auth.rs is where this is decided;
  cite it.
- A single-ledger boundary needs the exact boundary tested, not a value near it.
- testdata/host-probe is the existing mechanism for asking the host directly.

#### feat(protocol): a compatibility statement per protocol version, generated and tested

For each protocol version the library supports, generate which credential arms,
invocation types and host rules apply, and test an entry against each.

**Why this matters:** `protocolmatrix.go` relates arms to protocol versions, and
`compat.go` checks compatibility. What a consumer needs is the matrix as an
answer: on this network, at this protocol version, is this entry valid. Today
they have to assemble that from two files and a document.

_Acceptance criteria_

- The matrix is generated from the code rather than maintained by hand.
- Each cell is exercised by a test against a real entry.
- An unsupported combination is refused with a clear error rather than silently
  accepted.
- docs/compatibility.md is generated from the same source.

_Implementation guidance_

- There is already a compatibility matrix JSON with no invoker; this issue and
  the generator-drift issue overlap, so coordinate.
- Protocol 28 includes CAP-71; do not restate version facts without checking the
  upgrade guide.
- Keep the arms' protocol requirements in one place, not three.

#### feat(protocol): prepare for the next protocol version behind a flag

Add a mechanism for supporting a not-yet-live protocol version's authorization
changes behind an explicit opt-in, so the library can be ready before the vote.

**Why this matters:** The library had to absorb CAP-71 while Protocol 28 was
still being voted on. The next time, the work should land behind a flag that
cannot affect a mainnet caller, rather than as a scramble after the vote.

_Acceptance criteria_

- A not-yet-live protocol's behaviour is reachable only by explicit opt-in.
- No default path changes for a caller on a live protocol version.
- A test asserts the opt-in is required and that the default output is
  unchanged.
- The flag's removal process is documented for when the version goes live.

_Implementation guidance_

- Nothing in this issue should touch the bytes emitted on a live protocol
  version: that is the whole safety property.
- Do not implement a specific future CAP here; build the seam and prove it with
  a no-op.
- A flag that is easy to leave on forever is a liability: say how it retires.

#### feat(protocol): report which CAP each validation rule enforces

Attach the governing CAP to every rule the validator enforces, and expose it on
the resulting error.

**Why this matters:** A rejected entry tells the caller what is wrong but not
which rule says so. For a protocol library, the citation is the answer: it lets
the caller read the normative text rather than trust this implementation's
paraphrase.

_Acceptance criteria_

- Every rule records the CAP and section it enforces.
- A validation error exposes that citation.
- A test fails when a rule is added without a citation.
- The citations are checked against the CAP list in the documentation.

_Implementation guidance_

- The host-rules enumeration added in Wave 11 is the right structure to extend.
- Cite CAP and section, not just a number: a bare CAP reference is not much
  better than none.
- Do not invent a citation for a rule that comes from the host implementation
  rather than a CAP; say so instead.

#### feat(protocol): detect an entry built for a different network before signing

Make the network mismatch impossible to reach a signer: check an entry's
provenance against the configured network passphrase at the point the preimage
is built.

**Why this matters:** The payload binds the network id, so signing with the
wrong passphrase yields a signature the target network rejects. The pinned
signer exists for this, but it is opt-in, and a caller who forgets it gets a
useless signature and a confusing on-chain failure.

_Acceptance criteria_

- A mismatch between the configured network and a caller-supplied expectation is
  refused with a sentinel error.
- The default path is unchanged for callers who supply no expectation.
- A test covers signing against both passphrases and asserts the payloads
  differ.
- docs/signing-flow.md describes the guard.

_Implementation guidance_

- Two golden vectors differ only by network passphrase; they are the ready-made
  test.
- The passphrase cannot be recovered from an entry, so this has to be a
  caller-supplied expectation, not inference.
- Read network_pinned_signer.go first: part of this may just be making it the
  documented default.

#### feat(protocol): validate an invocation tree against the host's depth and size limits

Refuse an invocation tree whose depth, argument count or encoded size exceeds
what the host accepts.

**Why this matters:** The delegate tree has a depth limit and this library
enforces it. The invocation tree — sub-invocations and their arguments — has
host limits too, and exceeding them produces an entry that fails at simulation
rather than at construction, after the caller has already paid to find out.

_Acceptance criteria_

- Depth, breadth and encoded size limits are enforced at construction.
- Each limit cites the host source or CAP it comes from.
- A test builds a tree exactly at each limit and one past it.
- The limits are part of the versioned rule set rather than hard-coded
  separately.

_Implementation guidance_

- Read the host's limits rather than picking a number that seems safe.
- internal/decodepolicy bounds decoding; this is the construction counterpart.
- A tree at the limit must still be accepted: an off-by-one here refuses valid
  work.

#### feat(protocol): assert the nonce's wire representation against the host

Confirm with the real host that a negative nonce and the maximum `int64` nonce
are accepted, and pin that with a test.

**Why this matters:** The nonce is a signed 64-bit integer and this library
generates it from eight random bytes, so negative values occur in normal
operation. The golden vectors include a negative nonce and `2^63-1`, which
proves the JS SDK agrees — it does not prove the host accepts them, and the host
is the authority.

_Acceptance criteria_

- Both boundary nonces are exercised against a real host.
- The result is recorded with the host version it was observed on.
- The test fails if a host upgrade changes the behaviour.
- The generation rule in invocation.go is documented as producing negative
  values by design.

_Implementation guidance_

- The committed vectors already cover the encoding side; this is specifically
  about host acceptance.
- testdata/host-probe and the e2e harness are the two ways to ask; pick one and
  say why.
- Never fall back to math/rand for nonce generation, whatever this work finds.

#### feat(protocol): make the arm-to-preimage mapping exhaustive by construction

Restructure the preimage switch so a new credential arm cannot compile without a
decision about its preimage variant.

**Why this matters:** A new credential arm added upstream would fall through to
the unsupported-credentials error, which is the right default but a silent one:
the library would reject a valid entry on a newer protocol and the reason would
look like a caller error. Making exhaustiveness a compile-time property moves
that to the moment the dependency is upgraded.

_Acceptance criteria_

- Adding an arm to the upstream XDR fails the build or a test until it is
  handled.
- The existing behaviour for every current arm is unchanged, proven by the
  golden vectors.
- The unsupported-arm error remains the fail-closed default at run time.
- A test simulates an unknown arm and asserts the refusal.

_Implementation guidance_

- arm.go already derives behaviour from a table; the table is where
  exhaustiveness can be enforced.
- Go has no exhaustive switch: a test over the generated enum values is the
  practical equivalent.
- This must not change a single emitted byte.

#### feat(protocol): a third independent preimage reference from the Python SDK

Generate preimages and payloads with the Python Stellar SDK and compare them
against the committed vectors, as a third independent reference.

**Why this matters:** The vectors are proven against the JS SDK, and a Rust host
reference is already filed as a Wave 11 issue. A third independent
implementation is what turns agreement into evidence: two implementations
agreeing can both be wrong in the same way, particularly where both read the
same prose.

_Acceptance criteria_

- Python-generated payloads are compared against every committed vector.
- A disagreement fails and names the vector and the differing bytes.
- The Python SDK version is pinned exactly.
- The job states clearly that it is a cross-check, not the source of truth.

_Implementation guidance_

- testdata/parity-python already exists with its own requirements file; extend
  it.
- The JS SDK remains the reference the vectors are generated from: this checks
  it, it does not replace it.
- A vector is never edited to make a cross-check pass; if they disagree, stop
  and report.

#### feat(protocol): record what the host does with an entry this library refuses

For each rule this library enforces, submit an entry violating it to a real host
and record the host's response.

**Why this matters:** The library fails closed, which is right, but every
refusal is a claim about what the host would have done. Confirming each claim
against the host turns the rule set from a careful reading into a tested
specification — and would catch any rule that is stricter than the host actually
is.

_Acceptance criteria_

- Each enforced rule has a recorded host response for a violating entry.
- A rule stricter than the host is identified and reported rather than silently
  kept.
- The results are committed with the host version and the transaction hashes.
- The run is repeatable and scheduled, not one-off.

_Implementation guidance_

- Some violations cannot be submitted because the SDK refuses to encode them;
  record that as the outcome rather than skipping.
- A rule stricter than the host is not necessarily wrong — fail-closed is the
  house rule — but it should be a decision, not an accident.
- This is the empirical counterpart to the host-rules documentation; keep them
  cross-referenced.

### `area:signers`

#### test(signers): run the conformance suite against every shipped decorator signer

Extend `TestShippedSignersConform` to cover the decorator and wrapper signers
that it does not reach today: rate limiting, network pinning, caching,
threshold, vault, policy and the ledger signer.

**Why this matters:** `signertest` exists because its checks are the contract
every Signer must meet, and the shipped test covers six signers — ed25519,
account multisig, SignerFunc, retry, fallback and quorum. Every other Signer in
the tree is unchecked against that contract, and a decorator is exactly where
the contract gets broken, because it is easy to forward `Sign` and forget
`Address`.

_Acceptance criteria_

- Each of ratelimit, network_pinned_signer, signer_cache, threshold, vault,
  policy and ledger runs through `signertest.Run`.
- Any signer that cannot satisfy the suite is either fixed or excluded with a
  stated reason in the test.
- Non-deterministic signers are configured as such rather than being skipped.
- The test fails if a new Signer is added to the root package without being
  listed.

_Implementation guidance_

- The current list is a table in signer_conformance_test.go; the enforcement
  part is what stops the next one being forgotten.
- signertest.Config already has a Deterministic flag; use it rather than
  loosening a check.
- A signer that needs a live backend belongs behind a fake, not behind a skip.

#### test(signers): run the conformance suite in every adapter module

Have each adapter module's tests run its signer through `signertest`, against a
fake backend so the suite needs no cloud credentials.

**Why this matters:** No adapter imports signertest today —
`grep -rl soroauth-go/signertest` returns only the root conformance test,
turnkey, frost and fireblocks. Six signers that hold real keys in real KMS
backends are therefore the least-checked implementations of the contract, which
is precisely backwards.

_Acceptance criteria_

- All six adapter modules run `signertest` in their own test suite.
- The suite runs against a fake backend and requires no credentials or network.
- Each adapter's `Address()` is asserted to match the key it actually signs
  with.
- A failure in the suite fails that module's CI job.

_Implementation guidance_

- The adapters are separate Go modules, so each needs signertest as a test
  dependency; check the module graph cost before adding it everywhere.
- fireblocks/fireblocks_test.go and turnkey/turnkey_test.go already do this
  against fakes; copy that shape.
- This can reasonably be one PR per adapter if the first one establishes the
  pattern.

#### feat(signers): a signer that refuses to sign the same payload twice

A decorator that records payloads it has signed and refuses a repeat, so an
accidental replay cannot be signed even when the caller asks for it.

**Why this matters:** The nonce tracker guards nonces; nothing guards payloads.
A retry loop that rebuilds and re-signs the same entry will happily produce the
same signature twice, and for the delegates arm — where the payload binds the
expiration — a repeat is a sign that something upstream is looping rather than
progressing.

_Acceptance criteria_

- A repeated payload is refused with a sentinel error rather than signed.
- The record is bounded and its retention rule is documented.
- Concurrent use is safe and covered under `-race`.
- A test proves the second identical request is refused and a different payload
  still signs.

_Implementation guidance_

- noncetracker.go is the closest existing analogue; follow its shape and its
  expiry thinking.
- Refusing a legitimate re-sign is a real risk: document when a caller should
  not wrap with this.
- The record holds payload hashes, never signatures or keys.

#### feat(signers): report a signer's capabilities rather than discovering them by failure

An optional interface a Signer can implement to declare what it supports:
deterministic output, batch signing, the credential arms it can sign for, and
whether it can be cancelled.

**Why this matters:** Today a caller learns a signer cannot do something by
asking and getting an error, sometimes after a network round trip. A planner
choosing among signers, and the conformance suite choosing which checks apply,
both need this as data up front.

_Acceptance criteria_

- The interface is optional: signers that do not implement it keep working.
- `signertest` uses the declaration to select which checks apply, instead of a
  hand-set flag.
- Every shipped signer declares its capabilities.
- A test asserts a declaration that disagrees with observed behaviour fails the
  suite.

_Implementation guidance_

- An optional interface checked with a type assertion is the Go idiom here; do
  not widen the Signer interface itself.
- The last criterion is the important one: a declaration nobody verifies is
  worse than none.
- planner.go is the likely first consumer; check what it needs before fixing the
  shape.

#### feat(signers): a hardware-wallet signer behind the existing Trezor adapter's interface

Generalise the Trezor adapter so a second hardware backend can be added without
duplicating the transport, confirmation and address-derivation logic.

**Why this matters:** The Trezor adapter is the only hardware path, and its
structure assumes one device family. A second device means either a copied
module or a refactor, and the copy is the option that silently diverges.

_Acceptance criteria_

- Transport, derivation and confirmation are separable from the device-specific
  encoding.
- The existing Trezor behaviour is unchanged, proven by its current tests.
- A second backend can be implemented without touching the shared code,
  demonstrated by a fake device.
- The conformance suite runs against the fake.

_Implementation guidance_

- Read adapters/trezor/signer.go before deciding where the seam is; do not
  design it from the outside.
- Hardware confirmation is a human step: the interface must not assume it can be
  automated away.
- Do not add a real second vendor in this issue; the fake proves the seam.

#### feat(signers): make the signer cache's invalidation rules explicit and testable

Document and enforce exactly what the signer cache caches, for how long, and
what invalidates an entry.

**Why this matters:** A cache in a signing path is a correctness risk, not just
a performance feature: a stale entry means signing with something other than
what the caller believes. The rules need to be stated and tested, not inferred
from the implementation.

_Acceptance criteria_

- The cache key, the lifetime and every invalidation trigger are documented in
  the doc comment.
- A test asserts a stale entry is never served after its documented lifetime.
- Concurrent access is safe under `-race`.
- A test proves nothing key-derived is retained after invalidation.

_Implementation guidance_

- Read signer_cache.go and write down the current behaviour before changing any
  of it.
- If the current rules are wrong, fix them in a separate commit from the
  documentation, so the change is reviewable.
- Caching an address is safe; caching a signature is not. Say which this does.

#### feat(signers): fail closed when a remote signer returns a well-formed but wrong-shaped ScVal

Validate the shape of the `ScVal` a remote signer returns against what the
credential arm requires, before writing it into an entry.

**Why this matters:** A remote signer returns an ScVal the library writes
verbatim. If a backend returns something structurally valid but wrong for the
arm — a map where the host wants the ed25519 signature vector — the error
surfaces on-chain after fees are paid rather than at the boundary where it can
be diagnosed.

_Acceptance criteria_

- A returned ScVal whose shape cannot satisfy a classic account's
  `check_account_authentication` is refused for a `G…` address.
- A contract address still accepts any shape, since only `__check_auth` defines
  validity.
- The refusal is a sentinel error and names the signer, not its payload.
- A test covers each remote signer with a deliberately wrong shape.

_Implementation guidance_

- The host requires the `AccountEd25519Signature` vector for a classic account;
  cite the host source for that rule.
- Do not reject a contract-account shape: that would break every smart-wallet
  signer.
- verify.go already reasons about this distinction; reuse its logic rather than
  restating it.

#### feat(signers): bound and document retry behaviour across every wrapper

Give the retry wrapper a total time bound as well as an attempt count, and make
the interaction between retry and rate limiting explicit.

**Why this matters:** `WithRetry` bounds attempts, not time, so a signer that is
slow rather than failing can exceed any deadline a caller had in mind. Stacked
with the rate limiter, the combined worst case is not stated anywhere, and in a
delegate tree it multiplies by the number of nodes.

_Acceptance criteria_

- Retry accepts a total time budget and respects the context deadline, whichever
  is tighter.
- The documented worst-case latency of retry composed with rate limiting is
  stated and tested.
- No retry is attempted once the remaining budget cannot accommodate another
  attempt.
- A test with a slow signer asserts the bound holds.

_Implementation guidance_

- Read ratelimit.go and the retry implementation in signer.go together; the
  composition is the point.
- Use the injectable clock rather than real sleeps so the test is fast and
  deterministic.
- Retrying a signature request is not always safe; document which errors are
  retryable and why.

#### feat(signers): a signer that requires an out-of-band approval before signing

A decorator that pauses for an external approval — a callback, a queue, a human
— and signs only after the approval names the same payload it is about to sign.

**Why this matters:** High-value signing wants a second pair of eyes. Without a
built-in shape, every adopter wires this themselves, and the mistake they all
make is approving a request by id rather than by payload, which approves
whatever arrives next.

_Acceptance criteria_

- Approval is bound to the payload hash, and a mismatch refuses to sign.
- A timeout on the approval refuses rather than signs.
- The approver sees the preimage, not only the hash, so the request is
  reviewable.
- A test proves an approval for one payload cannot authorize another.

_Implementation guidance_

- The Signer interface already passes the preimage for exactly this reason; use
  it.
- policy/ evaluates rules without human input; this is the complement, not a
  replacement.
- Keep the transport abstract: a channel or an interface, not an HTTP client.

#### feat(signers): verify a signer's address against its backend before first use

An optional preflight that asks a signer's backend which key it holds and
refuses if it disagrees with the `Address()` the signer reports.

**Why this matters:** A misconfigured KMS key id produces a signer that reports
one address and signs with another. Every signature it makes is useless, and the
failure appears as a host rejection far from the configuration that caused it.

_Acceptance criteria_

- The preflight is explicit and optional; no signer performs network I/O on
  construction.
- A disagreement between reported and actual key refuses with a sentinel error.
- Each adapter implements it, or documents why its backend cannot answer the
  question.
- A test with a fake backend covers both agreement and disagreement.

_Implementation guidance_

- Construction must stay I/O-free: that is a property callers rely on in tests.
- Some backends return a public key, some a key id; the check must work with
  whatever is available.
- This pairs with the non-exportability check already filed as a Wave 11 issue;
  keep them separable.

#### feat(signers): make threshold signing report which shares contributed

Report the set of participants whose shares produced a threshold signature, so
an operator can see who signed without inspecting the signature.

**Why this matters:** A threshold signature is deliberately indistinguishable
from a single-key one on the wire, which is the point. Off the wire, the
operator still needs to know which shares took part — for audit, for detecting a
participant that never contributes, and for diagnosing a quorum that only just
met.

_Acceptance criteria_

- The participant set is reported out of band, never embedded in the signature.
- The wire format is unchanged, asserted against the existing golden vectors.
- A test asserts the reported set matches the shares actually used.
- Nothing in the report identifies a share's secret material.

_Implementation guidance_

- frost/ holds the FROST implementation; threshold.go is the generic path.
  Decide which owns the reporting.
- transcript.go may already be the right channel for this.
- The wire format is fixed by the protocol: this issue must not change a single
  emitted byte.

#### feat(signers): a conformance check that a signer never mutates the preimage it is given

Add a check to the conformance suite that a Signer leaves the preimage it
receives byte-identical, and that it does not retain a reference to it.

**Why this matters:** The Signer interface hands out an `xdr.HashIdPreimage`
containing pointers and slices. A signer that mutates it corrupts the caller's
entry, and a signer that retains it keeps signing material alive longer than the
caller expects. Neither is currently checked by the suite whose job is to check
the contract.

_Acceptance criteria_

- The suite fails a signer that mutates any field of the preimage it was passed.
- The suite fails a signer that retains a reference observable after `Sign`
  returns.
- Every shipped signer passes the new check.
- A deliberately misbehaving signer in the suite's own tests proves the check
  bites.

_Implementation guidance_

- internal/xdrcopy exists because these structs alias; the same reasoning
  applies to what a signer receives.
- Detecting retention is the harder half: a finalizer or a mutation-after-return
  probe are both defensible.
- signertest/signertest_test.go already has a violating-signer pattern to copy.

#### feat(signers): document the trust boundary each shipped signer sits on

For every shipped signer, state where the private key lives, what the library
can see, what the backend can see, and what an attacker gets from each
component.

**Why this matters:** The library ships in-memory, KMS, HSM, hardware,
remote-HTTP, threshold and smart-account signers. Which of them ever has key
material in this process is the first question a security reviewer asks, and the
answer today requires reading seven implementations.

_Acceptance criteria_

- Every shipped signer appears with its key custody and trust boundary stated.
- The in-memory signer is explicitly marked as holding key material in process.
- A test fails when a Signer implementation is added without an entry.
- docs/threat-model.md links to it rather than restating it.

_Implementation guidance_

- docs/signers.md and docs/threat-model.md exist; this extends them rather than
  adding a third document.
- The enforcement test is what keeps it true; a hand-maintained table goes stale
  within a wave.
- Do not claim a backend is non-exportable without citing how that is verified.

### `area:testing`

#### test: raise the changelog gate's own coverage from 28.5%

Bring `scripts/changelog-check` to a coverage floor comparable to the other gate
scripts, covering the parsing and the pull-request fallback that are untested
today.

**Why this matters:** testdata/coverage/floors.json records this package at
28.5% and says so in its own reason text: "28.5% is low for something with that
authority — most of the parsing and the pull-request fallback are untested — and
raising it is worth doing". Every other gate script in this repository sits
between 71% and 96%. The gate decides whether a release is blocked.

_Acceptance criteria_

- The parsing of commit messages and of the CHANGELOG's Unreleased section is
  covered.
- The `GITHUB_EVENT_PATH` fallback is covered, including a malformed event
  payload.
- The floor in testdata/coverage/floors.json is raised with a fresh measurement
  in the reason.
- A commit carrying several issue references, and one carrying none, are both
  covered.

_Implementation guidance_

- The fallback only triggers when a commit carries no reference; a reference
  written in prose still counts, which is a real trap worth a test.
- Follow the floors file's own rule: raising a floor needs a fresh measurement
  named in the commit body.
- scripts/checkcov is the gate that enforces the floor; read it before changing
  the number.

#### test: raise the verification service's coverage above the error paths it must never get wrong

Raise the `server` package's coverage from 66.1%, concentrating on the paths
that decide verified, invalid and cannot-check.

**Why this matters:** The floors file states this package's contract as "it must
never report cannot-check as verified", and it carries the lowest floor of any
package in the repository bar one. The untested third is where that promise
either holds or quietly fails.

_Acceptance criteria_

- Every verdict path, including cannot-check for contract addresses, is covered.
- Malformed, oversized and truncated request bodies are covered.
- The floor is raised with a fresh measurement in the reason.
- A test asserts no request shape can produce `verified` for an unverifiable
  signature.

_Implementation guidance_

- docs/verification-limits.md states what the service can and cannot decide; the
  tests should mirror that document.
- server/openapi is a separate module and has its own spec check; keep the two
  in step.
- The last criterion is the one that matters; the percentage is a proxy for it.

#### test: cover the remote signing protocol's refusal paths

Raise `remote` above its 66.9% floor, focusing on the digest-mismatch refusal
that is the package's safety property.

**Why this matters:** The floors file names the refusal as the reason this
package matters: "the server recomputes the digest and refuses a mismatch; that
refusal is the safety property". A third of the package is unexercised, and a
refusal path that is never tested is a refusal path that can regress into an
acceptance.

_Acceptance criteria_

- A digest mismatch is refused, covered for every request shape the server
  accepts.
- Transport failures, partial reads and oversized bodies are covered.
- A test proves no malformed response can be read as a successful signature.
- The floor is raised with a fresh measurement.

_Implementation guidance_

- examples/remote-signer is the reference implementation of the other side; test
  against it.
- Fault injection against this package is a separate Wave 11 issue; keep the
  scopes distinct.
- A refusal must not leak the expected digest in a way that helps an attacker
  iterate.

#### test: give every untracked package a coverage floor or a stated exemption

Bring the ten packages that currently have neither a coverage floor nor an
exemption under the policy: `bindings/c/panicguard`, `cmd/soroauthwasi`,
`conformance`, `conformance/cmd/conformance-run`, `integrations/action`,
`internal/invariants`, `internal/wasmcore`, `scripts/cibudget`,
`scripts/vulnreport` and `testentry`.

**Why this matters:** The floors file's whole purpose is that no package's
coverage can regress unnoticed. Ten packages sit outside it, including
`internal/wasmcore`, which the browser and wasm paths depend on, and
`scripts/vulnreport`, which decides whether a published-artifact vulnerability
opens an issue.

_Acceptance criteria_

- Each of the ten packages has either a measured floor or an entry under
  `excluded` with a reason.
- `scripts/checkcov` fails when a package has neither, so the gap cannot
  reappear.
- Measurements follow the file's stated method and toolchain.
- The reason text for each floor says what breaks if that package regresses.

_Implementation guidance_

- The enforcement is the deliverable: without it, the next new package is
  untracked again.
- Some of these genuinely warrant exclusion; an honest exemption is a valid
  outcome.
- Use the toolchain go.mod pins, as the file's note requires, or the numbers
  will not be comparable.

#### test: stop node_modules from contributing a Go package to the build

Exclude `node_modules` from the Go package graph, and add a check that
`go list ./...` contains only this repository's own packages.

**Why this matters:** `go list ./...` currently reports
`github.com/soroauth/soroauth-go/node_modules/flatted/golang/pkg/flatted`. A
vendored Go package inside an npm dependency is in this module's package graph,
which means `go test ./...`, `go vet ./...` and the coverage gate all reach code
that arrived through npm and that nobody reviews as Go.

_Acceptance criteria_

- `go list ./...` reports no package under node_modules.
- A test or CI step fails if any third-party directory re-enters the Go package
  graph.
- `go vet ./...` and the coverage run cover the same set of packages the
  repository owns.
- The fix does not depend on node_modules being absent, since CI installs it.

_Implementation guidance_

- A directory containing a file named with a leading underscore or dot is
  skipped by the go tool; there are cleaner options, so pick one and document
  why.
- This is a supply-chain surface as much as a tidiness problem: say so in the
  commit body.
- Check whether the coverage floors measurement was ever affected by its
  presence.

#### test: make the supply-chain scanner fail closed when a helper cannot run

Report an unavailable or failing Python helper as a finding rather than as a
clean check, in check 1 as check 8 already does.

**Why this matters:** Check 1 runs
`python3 "$HERE/lib/trailing_code.py" 2>/dev/null` and then treats no output as
no finding. With the helper absent or erroring, the check prints
`ok no JS/TS file has code after its export` while a planted payload sits in the
diff — verified by moving the helper aside. Check 1 is the
payload-appended-after-export shape, the attack the check exists for. Check 8
handles this correctly with an `UNAVAILABLE*` branch, so the right pattern is
already in the same file.

_Acceptance criteria_

- A missing, unreadable or erroring helper produces a WARN or BLOCK, never an
  `ok`.
- The helper's own error text reaches the output instead of being discarded.
- A test moves the helper aside and asserts the check no longer reports clean.
- Check 8's existing behaviour is unchanged.

_Implementation guidance_

- Read the `UNAVAILABLE*` case in check 8 and mirror it; do not invent a second
  convention.
- `2>/dev/null` is doing the hiding; removing it is most of the fix.
- A clean run is a floor, not a guarantee — the scanner's own header says so,
  and this is what that means in practice.

#### test: close the obfuscation and exfiltration gaps in the supply-chain scanner

Extend check 2 (obfuscation and dynamic execution) and check 5 (exfiltration
channels) to catch shapes they miss today, and commit a fixture corpus that
proves each check bites.

**Why this matters:** Both checks report clean against patterns they are named
for: a `Buffer.from(…, 'base64').toString()` value passed to `exec()`, and a
curl POST exfiltration whose body is read from standard input. The probe was
still blocked overall by checks 1, 4 and 6, so the gate held — but two of the
twelve checks are thinner than their titles suggest.

_Acceptance criteria_

- Base64-decoded content reaching a dynamic execution sink is flagged.
- An HTTP POST piping file contents off-box is flagged.
- A committed fixture corpus exercises every one of the twelve checks, positive
  and negative.
- A test fails if any check reports clean on its own positive fixture.

_Implementation guidance_

- The scanner excludes itself from scanning via `is_scanner`; the fixtures must
  live somewhere that exclusion does not swallow.
- Checks 1 and 4-7 are behavioural and carry no indicator list by design; keep
  that property.
- False positives are the real cost here: a check that cries wolf gets clicked
  past, which the file's header already argues.

#### test: make ci-local-check actually catch an unclassified workflow step

Fail `make ci-local-check` when a workflow step is not classified in
`scripts/cilocal/manifest.json`, which it does not do today.

**Why this matters:** The check prints "34 workflows, every job and step is
classified" and passes. Adding a bogus step to `ci.yml` and re-running still
passes — verified. It does catch a _stale_ entry for a step that no longer
exists, so the asymmetry is the bug: the direction that matters, a new step
nobody classified, is unguarded.

_Acceptance criteria_

- A workflow step with no manifest entry fails the check.
- The existing stale-entry detection keeps working.
- The failure names the workflow, the job and the step.
- A test adds an unclassified step to a fixture workflow and asserts the
  failure.

_Implementation guidance_

- scripts/cilocal/workflow.go parses the workflows; the classification
  comparison is where the gap is.
- Reproduce the gap first with a bogus step, so the fix is demonstrably the fix.
- 39 workflows is enough that a manual audit is not a substitute for the check.

#### test: a negative-path corpus for every sentinel error, enforced

Guarantee that every exported sentinel error has at least one test producing it
through the public API, enforced by a meta-test rather than by convention.

**Why this matters:** The repository's rule is that every exported error has a
test that produces it. `errors_meta_test.go` already asserts properties of these
errors, but nothing proves each is reachable from outside the package, and an
unreachable sentinel is either dead code or a guard that no longer fires.

_Acceptance criteria_

- Every exported `Err*` is produced by at least one test through an exported
  function.
- The meta-test fails when a new sentinel is added without such a test.
- Any sentinel that is unreachable through the public API is removed or
  documented as internal-only.
- The enforcement does not depend on a hand-maintained list.

_Implementation guidance_

- The package's own AST gives the sentinel list; deriving it is what makes the
  check self-maintaining.
- Reachability has to be observed at run time, not inferred: record which
  sentinels the suite actually produced.
- errors_test.go holds the existing per-error tests; this is the gate above
  them.

#### test: prove the e2e scenarios still pass against the current testnet protocol

Re-run the full e2e scenario set against testnet, record a fresh `RESULTS.md`,
and report the RPC's protocol version alongside each transaction hash.

**Why this matters:** `RESULTS.md` is only meaningful if it came from a real
run, and testnet's protocol version moves. A results file recorded against an
older protocol does not establish that the current library still produces
entries the current host accepts, which is the entire claim the file exists to
support.

_Acceptance criteria_

- Every scenario runs and its transaction hash, ledger and observed credential
  arm are recorded.
- The RPC's reported protocol version appears in the results.
- The credential arm is decoded from the submitted envelope rather than assumed.
- The results file is committed only from a real run.

_Implementation guidance_

- e2e/README.md documents how to run these and what each scenario proves.
- Scenario E must still fail with the contract's own error; a pass there is a
  failure of the test.
- Do not edit a previous results file: add a dated run.

#### test: a differential fuzzer across the Go, Rust and Python implementations at once

Extend the differential fuzzer so one generated corpus is replayed through the
Go, Rust and Python implementations in a single run and any disagreement fails.

**Why this matters:** The parity fixtures exist per language, so a divergence
between Rust and Python that both differ from Go the same way is not currently
caught as a three-way disagreement. A single oracle run over one corpus is what
makes a parity claim about the whole set rather than about pairs.

_Acceptance criteria_

- One corpus drives all three implementations in a single CI job.
- Any disagreement fails and names the inputs and the differing outputs.
- The corpus is derived from the committed golden vectors, not generated fresh
  each run.
- A deliberately broken implementation is shown to fail the job.

_Implementation guidance_

- cmd/difffuzz already generates the corpus the other languages reproduce; read
  it before extending.
- docs/parity.md records the current arrangement and should be updated with it.
- Keep the job's runtime within the pull-request budget, or make it scheduled
  and say so.

#### test: assert the published wasm and the native build agree on every golden vector

Extend wasm parity so every committed golden vector, not only the fuzz-derived
expectations, is replayed through the wasm build and compared with native
output.

**Why this matters:** `testdata/wasm-parity/fuzz_expectations.json` records 230
seeds. The golden vectors are the artefact the library's correctness is actually
defined against, and the wasm build is what the browser example signs with, so
that is the comparison a browser user depends on.

_Acceptance criteria_

- Every golden vector is replayed through the wasm build.
- A byte difference in any vector fails the job and names the vector.
- `internal/wasmcore` gains a coverage floor as part of this work.
- The job runs on pull requests or is explicitly classified as advisory with a
  reason.

_Implementation guidance_

- examples/browser-passkey already drives wasmcore from a vector; that is the
  smallest existing precedent.
- The contract-credential vector cannot be signed, only decoded; the comparison
  must account for unsigned vectors.
- wasm/parity.mjs is the existing entry point; extend rather than duplicate.

#### test: a soak run that holds a delegate tree under signing load for an hour

Extend the soak test to cover delegated signing under sustained concurrent load,
asserting bounded memory and no goroutine growth.

**Why this matters:** The soak test covers the signing path; the delegates arm
allocates per node and holds a tree in memory, and that is where a leak would
show. A library used by a backend service signs continuously, so the property
that matters is behaviour at hour one, not at call one.

_Acceptance criteria_

- A sustained run signs delegate trees concurrently for a configurable duration.
- Heap and goroutine counts are asserted bounded, not merely recorded.
- The run is scheduled rather than on every pull request, and its budget is
  stated.
- A deliberate leak is shown to fail the run.

_Implementation guidance_

- docs/soak.md documents the current arrangement; keep it accurate.
- A soak test that only records numbers is a report, not a test; the assertion
  is the deliverable.
- The allocation regression traced to the delegate-tree validation path is the
  kind of thing this should have caught.

#### test: verify the CLI's exit codes are stable and documented

Pin every exit code the CLI can return, document what each means, and test that
each is reachable.

**Why this matters:** The CLI is the documented surface for payload, sign,
simulate and submit, and scripts branch on its exit status. An exit code that
changes meaning between versions breaks automation silently, and there is no
committed list of what the codes are.

_Acceptance criteria_

- Every exit code is documented with the condition that produces it.
- A test produces each code through the real binary.
- The codes are asserted stable, so a change requires updating the committed
  list deliberately.
- The JSON error output carries the same code as the exit status.

_Implementation guidance_

- cmd/soroauth/json_error.go and verbosity.go already shape error output; start
  there.
- `ExitUsageError` exists; enumerate the rest from the source rather than from
  memory.
- The man page and completions are generated: keep them in step.

#### test: adversarial inputs for every CLI flag that accepts base64

Feed malformed, truncated, oversized and deeply nested base64 entries to every
CLI flag that accepts one, and assert each is refused cleanly.

**Why this matters:** `--entry` and its siblings are the untrusted-input
boundary a user is most likely to paste into. The library's decode path is
fuzzed; the CLI's handling of a bad value — including how it reports it, and
whether it ever prints a secret while doing so — is not covered to the same
standard.

_Acceptance criteria_

- Every base64-accepting flag is covered with malformed, truncated and oversized
  input.
- No input produces a panic, a hang, or an unbounded allocation.
- No error output contains anything derived from a secret environment variable.
- Deeply nested delegate trees are refused by the documented bound rather than
  by exhaustion.

_Implementation guidance_

- internal/decodepolicy sets the input bound; the CLI must inherit it, not
  bypass it.
- adversarial_test.go has the fixture vocabulary; reuse it.
- The CLI never prints a secret, not even on error: that is a standing rule
  worth asserting here.

#### test: assert the Helm chart and Kubernetes manifests deploy and serve

Stand the verification service up from the committed chart in a throwaway
cluster and assert it answers a real verification request.

**Why this matters:** The chart and the manifests are committed deployment
artefacts. A lint pass proves they parse; it does not prove the service they
describe starts, finds its configuration and answers. A chart that deploys a
service which immediately crash-loops still lints clean.

_Acceptance criteria_

- A CI job deploys the chart into an ephemeral cluster and makes a successful
  verification request.
- A deliberately wrong value in the chart fails the job.
- The job covers both the Helm path and the raw manifests.
- Runtime is kept within a stated budget or the job is scheduled.

_Implementation guidance_

- There is already a kind-based job in this repository; reuse its shape rather
  than adding a second cluster story.
- docs/verification-service-runbook.md describes expected operational behaviour;
  assert against it.
- Keep the image under test the one the repository builds, not a published tag.

#### test: prove the attestation path rejects a forged authenticator certificate chain

Add negative tests that a forged, expired or wrongly-rooted attestation chain is
refused, with fixtures committed.

**Why this matters:** Attestation decides whether an authenticator is what it
claims to be. The positive path is covered; a verifier that accepts a chain it
should refuse is indistinguishable from one that works, until someone presents a
forged chain.

_Acceptance criteria_

- A chain with a forged signature is refused.
- A chain rooted outside the trusted set is refused.
- An expired certificate is refused, with the clock injected rather than real.
- Each refusal is a distinct, testable error rather than a generic parse
  failure.

_Implementation guidance_

- testdata/attestation already holds fixtures; extend that corpus rather than
  generating at test time.
- CBOR parsing and chain validation are separate failures; keep the tests
  separate too.
- Do not commit a real authenticator's certificate without checking what it
  identifies.

#### test: a regression corpus for every bug this library has fixed

Collect an input for each previously-fixed correctness bug into a permanent
corpus that runs on every pull request.

**Why this matters:** Fixes arrive with a test beside the code, which is right,
but those tests get refactored with the code they test. A frozen corpus of the
exact inputs that once produced wrong bytes is the artefact that survives
refactoring, and for a library producing signatures it is cheap insurance.

_Acceptance criteria_

- Each entry in the corpus names the issue or commit it came from.
- The corpus runs on every pull request and never mutates.
- A test fails if an entry is removed without a stated reason.
- Adding to the corpus is documented as part of fixing a correctness bug.

_Implementation guidance_

- testdata/frozen already exists for pinning; check whether this belongs inside
  it or beside it.
- The corpus is append-only by design: say so, and enforce it.
- CONTRIBUTING.md should gain the one line that makes this a habit.

#### test: assert generated files are reproducible from their sources

One check that regenerates every generated artefact in the repository and fails
on any drift.

**Why this matters:** Several generators exist — the fuzz corpus, the gRPC
stubs, the man page, the completions, the compatibility matrix, the docs site.
Some have drift checks and some do not, so whether a generated file matches its
source depends on which file it is.

_Acceptance criteria_

- Every generated artefact is enumerated in one place with the command that
  produces it.
- A single check regenerates all of them and fails on drift.
- A generated file with no registered generator fails the check.
- The enumeration is used by CI rather than duplicated in a workflow.

_Implementation guidance_

- `scripts/gen-matrix.sh` and `testdata/compatibility-matrix.json` currently
  have no invoker and no drift check; that is the clearest instance.
- The registry-with-enforcement pattern is used elsewhere in this repository;
  follow it.
- Reproducibility needs a fixed toolchain: state which versions the check
  assumes.

### `area:tooling`

#### ci: pin the stellar-cli install instead of piping a mutable branch into a shell

Replace the two
`curl -sSfL https://raw.githubusercontent.com/stellar/stellar-cli/main/install.sh | sh`
steps with a pinned, checksum-verified install.

**Why this matters:** Both steps fetch an install script from a mutable `main`
branch and pipe it straight into a shell, in a workflow that handles testnet
keys and submits transactions. Whoever controls that branch controls what runs
in this repository's CI. It is the same class of problem the action-pinning
check was added for, and the supply-chain scanner already flags it as a WARN on
every diff that touches the file.

_Acceptance criteria_

- The CLI is installed from a pinned release, verified against a published
  checksum.
- No workflow pipes a remote script into a shell.
- The supply-chain scanner's pipe-to-interpreter warning no longer fires on this
  file.
- The pinned version is visible in the workflow and updatable by Dependabot or a
  documented process.

_Implementation guidance_

- The repository pins every GitHub Action to a 40-character SHA; the same
  standard should apply to downloaded executables.
- stellar-cli publishes release assets with checksums; verify, do not just pin a
  tag.
- There are two occurrences in the file, not one.

#### ci: reconcile mutation/go.mod's Go version with the rest of the repository

Bring the mutation module's `go 1.27.1` directive into line with the toolchain
the repository pins, or document and handle the divergence everywhere it breaks
a job.

**Why this matters:** The root module declares `go 1.26.3` and
`actions/setup-go` pins `GOTOOLCHAIN=local`, so no job using the repository's
toolchain can build `mutation/`. It was observed failing osv-scanner's call
analysis with
`go.mod requires go >= 1.27.1 (running go 1.26.3; GOTOOLCHAIN=local)`, and the
same wall stands in front of anything else that tries to build it.

_Acceptance criteria_

- Every job that walks all modules can build the mutation module, or explicitly
  excludes it with a reason.
- The chosen Go version is consistent with the repository's stated floor and
  toolchain policy.
- A check fails when a module declares a Go version the repository's toolchain
  cannot satisfy.
- `make mutation` works from a clean checkout with the pinned toolchain.

_Implementation guidance_

- Eleven modules exist; the check should cover all of them, not just this one.
- Raising the root floor has consequences for consumers: the go.mod floor is set
  by go-stellar-sdk, so read that before moving it.
- Excluding the module is a legitimate answer if the reason is written down.

#### ci: tidy the four submodule go.mod files and keep them tidy

Run `go mod tidy` in the modules that are not tidy, and add a check that fails
when any module in the repository is untidy.

**Why this matters:** Four modules fail osv-scanner's call analysis with
`go: updates to go.mod needed; to update it: go mod tidy`, so reachability
information is unavailable for them and every advisory in those modules is
reported as if the vulnerable code were called. Tidying is not cosmetic here:
`go mod tidy` raises `go-stellar-sdk` from v0.7.3 to v0.9.0 in those modules and
`google.golang.org/grpc` from v1.75.0 to v1.83.2, so the modules are also
running behind the root.

_Acceptance criteria_

- All eleven modules are tidy.
- A CI check fails when any module becomes untidy.
- The dependency bumps tidying implies are reviewed, built and tested, not just
  applied.
- osv-scanner's call analysis runs for every Go module in the repository.

_Implementation guidance_

- Do this module by module: the grpc bump in particular needs its own test run.
- The advisory gate's reachability filtering depends on this working; say so in
  the commit body.
- Check whether the adapters intend to track the root's go-stellar-sdk version
  or pin independently.

#### ci: give scripts/gen-matrix.sh an invoker and a drift check

Run the compatibility-matrix generator in CI and fail when the committed matrix
differs from a fresh run.

**Why this matters:** The generator exists and the matrix is committed, but
nothing runs the generator, so the matrix goes stale silently — it already
reported `go-stellar-sdk v0.7.3` long after the root module moved to v0.9.0. A
compatibility table that is wrong is worse than none, because readers trust it.

_Acceptance criteria_

- CI regenerates the matrix and fails on any difference.
- The job is classified in the ci-local manifest and the runtime budget.
- A stale matrix cannot be merged.
- docs/compatibility.md and the matrix agree.

_Implementation guidance_

- The generator reads versions from the packages themselves; make sure the check
  does not depend on network access it cannot have.
- This is the clearest instance of the generated-file-drift problem; the general
  check is a separate issue in this wave.
- Keep the generator's output byte-stable, or the check will be noise.

#### ci: one workflow that proves a release can be rebuilt from its tag

Rebuild the most recent release from its tag in a clean environment and compare
every published artefact byte for byte.

**Why this matters:** The repository publishes checksums and claims
reproducibility, and `docs/reproducibility.md` documents the method. A claim
that is only verified at release time, by the same job that produced the
artefacts, is not independent verification — rebuilding later, from the tag
alone, is.

_Acceptance criteria_

- The rebuild runs from the tag with no artefacts carried over from the release
  job.
- Every published artefact is compared, including the wasm build and the
  container image digest.
- A mismatch fails and names the artefact.
- The job runs on a schedule, not only on release.

_Implementation guidance_

- scripts/reproduce.sh and scripts/reproduce-wasm.sh already exist; this is
  about running them independently.
- Container images are rarely bit-reproducible: state what is compared, digest
  or content.
- docs/reproducibility.md must say what the check does and does not establish.

#### ci: make the release preflight refuse a release whose vectors were not regenerated

Extend the preflight so it regenerates the golden vectors from the pinned JS SDK
and refuses the release on any drift, and raise its coverage from 71.4%.

**Why this matters:** The preflight already refuses a release when the CHANGELOG
or a workflow on the tagged commit is wrong. Vector drift is the failure that
would matter most — it means the published library emits different bytes than
the vectors claim — and the preflight is the last gate before a tag becomes a
release.

_Acceptance criteria_

- The preflight regenerates vectors with the pinned SDK and fails on drift.
- Its own coverage floor is raised with a fresh measurement.
- A deliberately drifted vector is shown to fail the preflight.
- The check cannot pass when the generator cannot run.

_Implementation guidance_

- The generator refuses to run unless the SDK version is exactly the pinned one;
  the preflight must surface that rather than swallow it.
- Never edit a vector to make a check pass — that rule applies to this work most
  of all.
- A gate that cannot run must fail, not skip.

#### ci: cut the pull-request workflow count without losing a gate

Consolidate the 39 workflows so a contributor sees a small number of meaningful
checks, without removing any check that currently runs.

**Why this matters:** Thirty-nine workflows is enough that a red check can hide
— the repository has already learned twice that a `paths:`-filtered workflow
shows no row at all, so a failure after merge is invisible on the pull request.
Fewer, clearer jobs make the gate legible and keep the runtime budget honest.

_Acceptance criteria_

- No check that runs today stops running.
- The required checks remain exactly the four the ruleset names.
- Every remaining workflow is classified in the ci-local manifest and the
  runtime budget.
- A contributor-facing document states which checks gate a pull request and
  which are advisory.

_Implementation guidance_

- scripts/cilocal/manifest.json and testdata/ci/runtime-budget.json both
  enumerate workflows; both must stay accurate.
- Consolidation that hides a path-filtered workflow's failures makes the problem
  worse, not better.
- Do this in reviewable steps, not one sweeping rename: a renamed required check
  disappears rather than fails.

#### ci: fail a pull request whose workflow changes would not run on it

Detect when a pull request edits a workflow that its own `paths:` filter or
trigger prevents from running, and say so on the pull request.

**Why this matters:** A `paths:`-filtered, push-only workflow shows no check row
on a pull request at all, so a change that breaks it looks green and goes red
only after merge. This repository has hit that twice: once with a broken
local-action reference and once with a job that could not resolve its action.
The check is cheap and the failure mode is invisible by construction.

_Acceptance criteria_

- A pull request editing a workflow that will not run on it is flagged with the
  reason.
- The flag names the trigger or path filter responsible.
- A fixture pull request in the repository's tests exercises both the flagged
  and unflagged cases.
- The check does not fire for workflows that legitimately only run on a tag or a
  schedule.

_Implementation guidance_

- scripts/cilocal already parses triggers and paths out of the workflows; the
  information is in hand.
- An advisory comment is enough; this does not need to be a required check.
- Say in the message how to run the workflow by hand, since several support
  workflow_dispatch.

#### ci: make Dependabot's volume manageable with grouped updates

Group Dependabot updates by ecosystem and risk so routine bumps arrive as a few
pull requests rather than a dozen.

**Why this matters:** Eleven Go modules, five bindings, several npm trees and
the Actions themselves produce a continuous stream of single-dependency pull
requests, each consuming a full CI run and a review. The cost is not the merge,
it is that a security-relevant bump looks exactly like a lint-tool patch bump in
a list of twelve.

_Acceptance criteria_

- Routine updates are grouped per ecosystem.
- Security updates remain ungrouped and clearly distinguishable.
- The configuration covers every module and package directory in the repository.
- A stated policy says which groups may merge on green and which need a human.

_Implementation guidance_

- A codeql-action group already exists; extend the pattern rather than replacing
  it.
- Grouping hides individual changelogs: keep the group small enough to still be
  reviewable.
- Check that every one of the eleven Go modules is actually covered today — some
  may not be.

#### ci: publish the runtime budget's actual numbers after every run

Measure the real critical path on each pull request and record it against the
committed budget, instead of comparing against numbers set once by hand.

**Why this matters:** The budget file's own note says it was set from observed
durations on 2026-11-25 and should be refreshed with evidence. Without a
measurement on every run, the budget drifts from reality and the check becomes a
formality — and the file explicitly forbids lowering coverage or removing a
check to fit the budget, which is only enforceable if the numbers are real.

_Acceptance criteria_

- Each run records the measured critical path.
- The check compares measurement against budget and fails when the budget is
  exceeded.
- A history of measurements is retained so a regression can be dated.
- Updating the budget requires a fresh measurement in the commit body, as the
  file already states.

_Implementation guidance_

- The cost-report workflow already gathers job timing; reuse it rather than
  measuring twice.
- `scripts/cibudget` has no coverage floor today; add one as part of this.
- Wall-clock on shared runners is noisy: state the method and the slack, as the
  coverage floors do.

#### ci: verify the Homebrew and Nix packaging actually installs a working binary

Install the CLI through both packaging paths in CI and assert the installed
binary runs and reports the expected version.

**Why this matters:** Both packaging definitions are committed and neither is
proven to produce a working install. A formula that builds but installs a binary
which cannot find its data, or reports the wrong version, is a bad first
impression for exactly the users who install from a package manager.

_Acceptance criteria_

- Both packaging paths install in CI and the installed binary runs.
- The installed binary reports the version the tag claims.
- A deliberately wrong formula fails the job.
- The job is scheduled or release-gated rather than on every pull request, with
  the reason stated.

_Implementation guidance_

- The release workflow already produces the artefacts these consume; depend on
  them rather than rebuilding.
- Nix needs a pinned nixpkgs to be reproducible; state which.
- `soroauth version` is the obvious assertion and it is already covered by the
  version test.

#### ci: validate the Terraform module plans cleanly against a real provider

Run `terraform validate` and a plan against the real AWS provider schema in CI,
rather than formatting checks alone.

**Why this matters:** The module is committed infrastructure. `fmt` and
`validate` without a provider catch syntax; they do not catch a resource
argument the provider rejects, which is the error an operator meets on their
first `apply`.

_Acceptance criteria_

- A plan runs against the pinned provider version with no credentials required.
- An invalid argument fails the job.
- The provider and Terraform versions are pinned and visible.
- The job does not require or accept cloud credentials.

_Implementation guidance_

- A plan against no credentials is possible with the provider's schema
  validation; do not create real infrastructure.
- The checksums for terraform, syft and cosign are already pinned in this
  repository; pin this the same way.
- If a real plan genuinely needs credentials, say so and limit the job to
  validation.

#### ci: assert the container image runs as a non-root user with no shell

Test the published image's runtime properties: non-root user, no shell, no
package manager, and only the binary and its data.

**Why this matters:** The image is the artefact the GitHub Action runs and that
users deploy. Its security properties are asserted nowhere, so a base-image
change that reintroduces a shell or root is invisible until someone scans the
published image.

_Acceptance criteria_

- A test asserts the image runs as a non-root UID.
- A test asserts no shell and no package manager are present.
- The image's contents are enumerated and compared against a committed list.
- A deliberate regression in the Dockerfile fails the job.

_Implementation guidance_

- The repository already produces SBOMs; the committed content list can be
  derived from one rather than hand-written.
- The GitHub Action depends on this image: check what it needs before removing
  anything.
- Scanning the published image is already a scheduled job; this is about
  properties, not vulnerabilities.

#### ci: make the secret scanner's allowlist self-verifying

Add a test that the generated gitleaks configuration still detects a freshly
generated Stellar secret seed, and still allowlists the public test addresses.

**Why this matters:** The allowlist is generated, and it has to do two things at
once: never flag the repository's public `G…` and `C…` addresses, and always
flag a real `S…` seed. Gitleaks' own defaults detect no Stellar seed at all, so
the custom rule is the only thing standing between a committed seed and a clean
scan. A generator with no test can lose either half silently.

_Acceptance criteria_

- A test generates a fresh seed and asserts the configuration flags it.
- A test asserts the repository's committed public addresses are not flagged.
- The test runs in CI, not only by hand.
- A deliberately broken allowlist fails the test.

_Implementation guidance_

- The allowlist deliberately excludes `S` from its address prefix regex; a test
  should pin that intent.
- Do not commit the generated seed the test produces.
- gitleaks must be pinned for the test to be meaningful; say which version.

#### ci: one place that lists every required check and keeps the ruleset honest

Check the live branch ruleset against a committed policy file, so a required
check that is renamed or removed fails loudly.

**Why this matters:** The Makefile's `CI_CHECK_INDEX` is a hand-maintained list
that has already drifted — it named jobs that do not exist and marked
non-required checks as required. A renamed required check does not fail, it
disappears, so drift between the ruleset and the repository's own documentation
is the dangerous direction.

_Acceptance criteria_

- The committed policy names the required checks and the ruleset settings that
  matter.
- A check compares the live ruleset against it and reports any difference.
- The Makefile's index is generated from, or verified against, the same source.
- The check does not require admin credentials to run in read-only mode.

_Implementation guidance_

- A branch-protection drift script already exists in this repository; build on
  it rather than starting over.
- The four required checks today are `vet and test`,
  `golden vectors are reproducible`, `contracts build and test` and
  `supply chain scan`; read them from the API, not from memory.
- `required_review_thread_resolution` is also load-bearing here: an unresolved
  CodeQL thread blocks merges while every check reads green.

#### ci: cache the Go build across jobs without caching a stale toolchain

Introduce a shared build cache across the Go jobs, keyed so a toolchain or
dependency change cannot serve a stale entry.

**Why this matters:** The repository runs many Go jobs across eleven modules,
each paying a cold build. A cache is the obvious saving, and the obvious hazard
is a key that ignores the toolchain, since this repository has already seen
statement counts differ between Go minor versions.

_Acceptance criteria_

- The cache key includes the toolchain version and the module graph.
- A toolchain change produces a cache miss, proven by a test run.
- Measured job time improves, with the before and after recorded.
- No job reads a cache written by a job with a different toolchain.

_Implementation guidance_

- `setup-go` has built-in caching; check what it already covers before adding
  another layer.
- The coverage measurement must not be served from a cache built under another
  toolchain.
- Record the saving in the runtime budget rather than claiming it.

#### ci: publish a signed provenance attestation for every release artefact

Attach build provenance to each published artefact and verify it in the
release-verification workflow.

**Why this matters:** The repository already signs SBOMs with cosign and
publishes checksums. Provenance closes the remaining question — which workflow
run, from which commit, produced this file — and it is the part a downstream
consumer can check without trusting the publisher.

_Acceptance criteria_

- Every release artefact carries a verifiable provenance attestation.
- `scripts/verify-release.sh` verifies provenance as well as checksums.
- The tamper demonstration in that script covers a forged attestation.
- docs/SBOM.md and the release documentation describe what a consumer can
  verify.

_Implementation guidance_

- cosign is already pinned here by checksum; reuse that installation path.
- Provenance that nothing verifies is decoration: the verification step is the
  deliverable.
- Do not claim the release is audited or production-proven anywhere in this
  work.

## Trivial — 100 points each (30 issues)

### `area:api`

#### feat(api): document and enforce which exported functions perform I/O

State in the package documentation which exported functions can block or perform
I/O, and which are pure, with a test that the pure ones take no context.

**Why this matters:** A caller cannot tell from a signature whether a function
will call a remote signer. The convention in this repository is that anything
taking a context may block, but nothing checks it, so the convention is a habit
rather than a guarantee.

_Acceptance criteria_

- doc.go states the rule explicitly.
- A test asserts every function documented as pure takes no `context.Context`.
- Any current exception is either fixed or listed with a reason.

_Implementation guidance_

- internal/doccheck already gates exported doc comments; this fits beside it.
- The test can read the package's own AST rather than maintaining a hand-written
  list.

### `area:docs`

#### docs: make the glossary complete and enforced

Check that every protocol term used across the documentation appears in the
glossary.

**Why this matters:** The documentation uses terms — preimage, arm, delegate,
nonce, strkey, muxed address, cannot-check — that a newcomer meets without a
definition. A glossary nobody checks covers the terms someone remembered to add.

**Good first issue.** Entry point: `docs/glossary.md`.

_Acceptance criteria_

- A check fails when a listed term appears in the docs but not the glossary.
- Each entry is one or two sentences and cites a CAP where one defines the term.

_Implementation guidance_

- scripts/docsite already walks the docs and checks links; add the term check
  there.
- Start from the terms already used in headings; a full prose scan will drown in
  false positives.

#### docs: a one-page quickstart that a reader can finish in five minutes

Trim the quickstart to the shortest path that produces a signed entry, with
everything else moved to a linked page.

**Why this matters:** The README has grown with the library. A first-time reader
needs one working path, and the fastest way to lose them is a quickstart that
explains four credential arms before the first line of code.

**Good first issue.** Entry point: `README.md`.

_Acceptance criteria_

- The quickstart is a single path that produces a signed entry.
- It is exercised by the repository's own tests so it cannot go stale.

_Implementation guidance_

- internal/readmesnippets already keeps README code honest; keep the snippet
  inside that mechanism.
- Everything removed should land somewhere linked, not be deleted.

#### docs: document every environment variable the library and CLI read

List every environment variable, what reads it, what it defaults to, and whether
it may hold a secret.

**Why this matters:** The CLI reads a secret seed from a named variable, the e2e
harness reads an RPC URL, and the helper-environment sanitizer decides which
variables reach a plugin. That set is currently discoverable only by grepping,
and one of those variables holds a key.

**Good first issue.** Entry point: `docs/README.md`.

_Acceptance criteria_

- Every variable is listed with its reader, default and whether it is
  secret-bearing.
- A check fails when the code reads a variable the document does not list.

_Implementation guidance_

- `sanitizeHelperEnv` in cmd/soroauth already enumerates part of this; use it as
  a source.
- The secret-bearing column is the important one: it tells a deployer what not
  to log.

#### docs: add a FAQ entry for every error a user can hit from the CLI

Ensure every error `soroauth explain-error` recognizes has a corresponding FAQ
entry, and that the two agree.

**Why this matters:** The CLI can already explain an error. A user who searches
instead of running the command should land on the same explanation, and two
descriptions of one error will diverge unless something checks them.

**Good first issue.** Entry point:
`docs/faq.md and cmd/soroauth/explain_error.go`.

_Acceptance criteria_

- Every error the explainer knows has a FAQ entry.
- A check fails when the explainer gains an error the FAQ does not cover.

_Implementation guidance_

- Generate the FAQ section from the explainer's table rather than maintaining
  both.
- cmd/soroauth/explain_error.go is the source of truth here.

#### docs: say what each test tag and build tag turns on

Document every build tag in the repository — `e2e` and any others — with what it
enables and what it requires.

**Why this matters:** `go test ./...` does not compile the e2e files, and a
contributor who does not know that will not understand why a change there passed
CI. Two breakages have already reached main through exactly that gap.

**Good first issue.** Entry point: `CONTRIBUTING.md`.

_Acceptance criteria_

- Every build tag is listed with what it enables and what it needs to run.
- A check fails when a new build tag appears undocumented.

_Implementation guidance_

- `go vet -tags e2e ./...` already runs in CI for this reason; the documentation
  should say why.
- Grep for `//go:build` to get the real list.

#### docs: a short page on how to read a golden vector

Explain the vector JSON schema field by field, and how to check one by hand with
the CLI.

**Why this matters:** The golden vectors are the correctness gate, and the rule
is that a vector is never edited by hand. A contributor who cannot read one will
either edit it anyway or avoid the tests that use it.

_Acceptance criteria_

- Every field of the vector schema is explained.
- The page shows how to verify one vector with the CLI alone.
- The never-edit-by-hand rule is stated with the reason.

_Implementation guidance_

- docs/fixture-quickstart.md covers fixtures for contracts; this is about the
  vectors.
- Use a real committed vector as the example.

#### docs: record the repository's own conventions in one place

Collect the conventions a contributor is expected to follow — enforced
registries, generated files, never editing a vector, deriving lists from source
— into one short section.

**Why this matters:** These conventions are real and enforced by tests, but each
is learned by tripping over its check. A contributor who knows the pattern
writes code that passes the first time.

_Acceptance criteria_

- Each convention is stated with the check that enforces it.
- A contributor can find, from this section, which file to update when adding a
  package, a workflow or a rule.

_Implementation guidance_

- The enforced registries include scripts/cilocal/manifest.json,
  testdata/ci/runtime-budget.json, testdata/coverage/floors.json, cspell.json
  and docs/README.md.
- Keep it a list with links, not an essay.

#### docs: state what the supply-chain scan does and does not establish

Document the twelve checks, what a clean result means, and the advisory policy's
two gating rules.

**Why this matters:** The scan is a required check and its result appears on
every pull request. Its own header says a clean run is a floor and not a
guarantee; that sentence belongs where a reviewer will read it, alongside what
the gating lockfiles and acknowledgements actually mean.

_Acceptance criteria_

- All twelve checks are listed with what each looks for.
- The gating-source and acknowledgement rules from .github/advisory-policy.json
  are explained.
- The document states plainly that a clean run is not a guarantee.

_Implementation guidance_

- The policy file carries its own reasoning; link and summarize rather than
  copying.
- An acknowledgement is a statement that vulnerable code is unreachable, not
  that an advisory is unimportant. Say that.

#### docs: a page listing every CAP this library implements

List each CAP the library implements or depends on, with what it governs and
where in the code it is enforced.

**Why this matters:** The repository's rule is that anything changing emitted
bytes cites the CAP requiring it. A contributor needs the list to follow the
rule, and a reviewer needs it to check the citation.

_Acceptance criteria_

- Each CAP is listed with its subject and the files that implement it.
- A check fails when a CAP is cited in code but missing from the list.

_Implementation guidance_

- CAP-46-11, CAP-71-01 and CAP-71-02 are the core three; grep the source for
  others already cited.
- Link to the CAP text rather than summarizing its normative content.

#### docs: document the muxed-address refusal and why it exists

State plainly that `M…` addresses are refused by `ParseAddress`, why, and what a
caller holding one should do.

**Why this matters:** A caller with a muxed address meets a refusal and no path
forward. The reason — address credentials must name the account itself — is a
protocol constraint, not a library limitation, and a user cannot tell which from
the error alone.

_Acceptance criteria_

- The refusal and its reason are stated.
- The page says what a caller should do with a muxed address instead.
- The muxed-address audit test is referenced as the enforcement.

_Implementation guidance_

- muxed_audit_test.go already asserts this; point at it.
- There is a golden vector with a muxed address inside an argument: that
  distinction is worth making explicit.

#### docs: explain the canonical JSON rules and what depends on them

State the canonical form's rules precisely and list what breaks if they change.

**Why this matters:** Canonical JSON underpins fixtures, fuzz expectations and
anything compared across implementations. Its rules are currently implicit in
the code, so a well-meaning change to key ordering or number formatting would
quietly invalidate committed expectations.

_Acceptance criteria_

- Key ordering, number formatting and string escaping rules are stated.
- Everything that depends on the canonical form is listed.
- The page states that changing the rules is a breaking change.

_Implementation guidance_

- canonical.go is the implementation; the document should match it exactly.
- A property test already asserts idempotence is being added in Wave 11;
  reference rather than duplicate.

#### docs: keep the docs index honest about every page's purpose

Require a one-line purpose for every page in the documentation index, and fail
when one is missing or a page is unlisted.

**Why this matters:** There are 43 documents under docs/. The index is already
enforced for presence by scripts/docsite; without a purpose line a reader has to
open several pages to find the one they need.

**Good first issue.** Entry point: `docs/README.md`.

_Acceptance criteria_

- Every page has a one-line purpose in the index.
- A page without one fails the docsite check.

_Implementation guidance_

- scripts/docsite already enforces that every page is listed; this extends that
  check rather than adding another.
- Keep purposes to one line: an index of paragraphs is not an index.

### `area:integrations`

#### chore(integrations): give the gRPC module a buf lint and breaking-change check

Run `buf lint` and `buf breaking` against the committed proto in CI.

**Why this matters:** The proto is a published interface and `buf.yaml` is
already committed, so the tooling is configured but not enforced. A breaking
field change in a proto is silent until a client fails to decode.

_Acceptance criteria_

- `buf lint` runs in CI and fails on a violation.
- `buf breaking` compares against the previous release and fails on a breaking
  change.

_Implementation guidance_

- generate.sh regenerates the stubs; the drift check for generated files is a
  separate issue in this wave.
- Pin the buf version as everything else here is pinned.

#### chore(integrations): assert the published wasm stays within its size budget per export

Break the wasm size budget down per export, so a growth can be attributed rather
than only detected.

**Why this matters:** The budget check catches total growth. In a browser
bundle, knowing which export grew is what makes the number actionable, and the
CLI already has the command that measures it.

_Acceptance criteria_

- The budget reports size per export as well as in total.
- A regression names the export responsible.

_Implementation guidance_

- `soroauth wasm-budget --json` already exists; extend its output rather than
  adding a tool.
- Keep the total budget as the gate; the breakdown is diagnostic.

#### chore(integrations): document which bindings are published and where

State for each binding whether it is published, to which registry, under what
name, and at what version.

**Why this matters:** Five bindings exist in the tree and a reader cannot tell
which are actually installable. The bindings index issue from Wave 11 covers
install status; this is the registry and naming half, which a consumer needs
before they can depend on one.

**Good first issue.** Entry point: `docs/sdk-support.md`.

_Acceptance criteria_

- Each binding's registry, package name and published version are stated.
- Unpublished bindings are marked as such rather than omitted.

_Implementation guidance_

- Wave 11's bindings index issue (#657) overlaps; coordinate so the two do not
  contradict.
- Do not list a version that the release pipeline has not actually published.

#### chore(integrations): pin the browser extension's test runner

Pin the extension's test dependencies to exact versions and commit a lockfile.

**Why this matters:** The extension signs with user keys and its tests are the
only thing standing behind that. An unpinned test runner means the thing
verifying the signing path changes under it without review.

**Good first issue.** Entry point: `integrations/browser-extension`.

_Acceptance criteria_

- Test dependencies are pinned exactly and a lockfile is committed.
- CI installs from the lockfile.

_Implementation guidance_

- The vector generator pins `@stellar/stellar-sdk` exactly and refuses to run
  otherwise; the same standard applies here.
- Check whether Dependabot covers this directory; if not, that is part of the
  fix.

#### chore(integrations): make the helm chart's values documented and validated

Add a JSON schema for the chart's values and document each one, so a wrong value
fails at install rather than at runtime.

**Why this matters:** The chart is the documented way to deploy the service. A
values schema turns a misconfiguration into an install-time error with a name,
instead of a crash-looping pod.

_Acceptance criteria_

- Every value is documented with its type, default and effect.
- A values schema rejects a wrong type or an unknown key at install time.

_Implementation guidance_

- Helm supports `values.schema.json` natively; no extra tooling is needed.
- The chart lint job already runs; the schema check belongs beside it.

### `area:protocol`

#### docs(protocol): note CAP-85's relevance once the Go SDK carries P28 helpers

Add a short note on CAP-85 and what it would mean for this library, to be
written once `go-stellar-sdk` exposes the Protocol 28 helpers it needs.

**Why this matters:** The library tracks protocol changes that affect
authorization, and this one is adjacent enough that a reader will ask. A note
that states the current position — and what is blocking a fuller answer — is
better than silence or a guess.

_Acceptance criteria_

- The note states what CAP-85 governs and whether it affects anything this
  library emits.
- If the Go SDK does not yet expose what is needed, that is stated as the reason
  the note is short.
- No claim is made about behaviour that has not been checked against the CAP
  text.

_Implementation guidance_

- Read the CAP before writing the note; do not summarize it from memory.
- If it turns out not to affect this library, say so plainly — that is a useful
  answer.

### `area:signers`

#### feat(signers): make SignerFunc's lack of verification impossible to miss

Return a distinguishable type from `SignerFunc` so a caller can detect an
unverified custom signer, and state the consequence in the doc comment.

**Why this matters:** `SignerFunc` cannot verify what it produces — the doc
comment says so. But a caller holding a `Signer` has no way to tell whether it
is the verified ed25519 implementation or an arbitrary function, which is the
distinction that matters when deciding whether to trust a signature without
checking it.

_Acceptance criteria_

- A caller can determine that a signer came from `SignerFunc`.
- The doc comment states plainly that no verification is possible and what that
  means for the caller.
- The existing behaviour and signature are unchanged.

_Implementation guidance_

- A named type implementing Signer is enough; no interface change is needed.
- The capability declaration issue in this wave may subsume this; coordinate
  rather than duplicating.

#### docs(signers): record why the azurekv adapter has one test file where the others have two

Bring the Azure Key Vault adapter's tests up to the shape the other five
adapters use, or record why its structure differs.

**Why this matters:** Five adapters carry two test files each and azurekv
carries one. Either it is missing a class of test the others have, or the
difference is deliberate and undocumented; both are worth resolving while the
adapters are being brought under the conformance suite.

_Acceptance criteria_

- Either the missing test exists, or a comment states why this adapter needs
  fewer.
- Whatever the other adapters assert about address derivation and error paths is
  asserted here too.

_Implementation guidance_

- Compare against adapters/gcpkms, which is the closest analogue in backend
  shape.
- Do not add a test that needs Azure credentials; the others use fakes.

#### feat(signers): a worked example of implementing a Signer from scratch

Add a complete, compiling example signer to the documentation, exercised by the
conformance suite in the repository's tests.

**Why this matters:** docs/adding-a-signer.md describes the steps; a contributor
still has to assemble a first implementation from prose. An example that the
test suite actually runs cannot drift from the interface.

_Acceptance criteria_

- The example compiles as part of the repository and runs through `signertest`.
- docs/adding-a-signer.md references it rather than carrying a second copy of
  the code.
- The example covers `Address`, `Sign` and the self-verification step.

_Implementation guidance_

- internal/readmesnippets is how this repository keeps documented code honest;
  use the same mechanism.
- Keep it minimal: an example that handles every case teaches nothing.

### `area:testing`

#### test: measure and gate the CLI's startup time

Record the time from process start to first output for the common subcommands,
and fail if it regresses past a committed budget.

**Why this matters:** The CLI is used in scripts and in CI, where startup cost
is paid on every invocation. There is a benchmark budget for the wasm build but
none for the binary's own startup, so a dependency that adds init work is
invisible until someone notices their pipeline got slower.

_Acceptance criteria_

- A committed budget covers at least `payload`, `inspect` and `version`.
- The measurement runs in CI and fails on regression beyond the budget.

_Implementation guidance_

- scripts/checkbench is the existing pattern for a committed performance budget.
- Startup time is noisy on shared runners: state the method and leave slack, as
  the coverage floors do.

#### test: assert every example in examples/ still compiles and runs

Build and, where they need no network, run every program under `examples/` as
part of CI.

**Why this matters:** Examples are documentation that can go stale silently.
`examples/opentelemetry` is its own module and `examples/remote-signer` is
excluded from coverage by design, so neither is guaranteed to still build
against the current library.

_Acceptance criteria_

- Every example builds in CI, including the ones in their own modules.
- Examples that need no network also run and are asserted to exit zero.

_Implementation guidance_

- The e2e and network-dependent examples should be built but not run; say which
  is which.
- `go vet ./...` does not reach a separate module, which is why this needs to be
  explicit.

#### test: fail the build when a test is skipped without a stated reason

A check that every `t.Skip` carries a reason, and that the total number of skips
does not grow silently.

**Why this matters:** A skip is how a test stops testing without anyone
noticing. Several tests in this repository skip on a missing tool or a platform,
which is legitimate, but an unexplained skip and a legitimate one look identical
in output.

_Acceptance criteria_

- Every `t.Skip` or `t.Skipf` call includes a reason string.
- A committed count of expected skips fails the check when it grows.

_Implementation guidance_

- internal/doccheck already walks the repository's own source for policy checks;
  add this beside it.
- A skip count that only ever goes up is the signal; the check should make
  raising it deliberate.

### `area:tooling`

#### chore(tooling): fail the build when a workflow uses a mutable container tag

Extend the action-pinning check to container images referenced by workflows,
requiring a digest rather than a tag.

**Why this matters:** Actions are now required to be pinned to a 40-character
SHA, and the check enforces it. Container images referenced by `container:` or
pulled in a `run:` step are the same mutable-reference risk and are not covered.

_Acceptance criteria_

- A workflow referencing an image by tag rather than digest fails the check.
- The check reports the file and line, as the action-pinning check does.

_Implementation guidance_

- The existing check is a grep anchored to `uses:` keys; this needs a different
  anchor, not a looser one.
- Prove it bites by introducing a tagged reference and reverting it, as the
  action check's commit did.

#### chore(tooling): make `make help` list every target the Makefile defines

Check that every non-internal target appears in `make help`, and fail when one
is missing.

**Why this matters:** `make help` is the documented entry point for contributors
and the Makefile has grown past forty targets. A target that exists but is not
listed is one nobody discovers, and the list is maintained by hand.

**Good first issue.** Entry point: `Makefile`.

_Acceptance criteria_

- A check fails when a target is defined but absent from `make help`.
- Internal targets are explicitly marked rather than silently omitted.

_Implementation guidance_

- `.PHONY` already enumerates most targets; the comparison can be derived rather
  than written out.
- CONTRIBUTING.md carries a table of targets too; keep the two from diverging.

#### chore(tooling): report the repository's own tool versions in one command

Have `soroauth doctor` report the versions of every tool the repository's
workflows depend on, next to the versions those workflows pin.

**Why this matters:** A contributor whose local Node, Rust or Go differs from
CI's gets a failure they cannot reproduce. The pinned versions are spread across
go.mod, four rust-toolchain.toml files, package.json files and the workflows
themselves.

_Acceptance criteria_

- `soroauth doctor` reports local versus pinned for each tool.
- A mismatch is reported clearly rather than as a failure.

_Implementation guidance_

- `scripts/record-tool-versions.sh` already gathers some of this; reuse it.
- doctor must not fail on a mismatch: it is a diagnostic, not a gate.

#### chore(tooling): make the CLI's man page and completions fail on drift

Ensure both generated artefacts are checked for drift in the same job, and that
a new subcommand cannot be added without regenerating them.

**Why this matters:** `make man-check` covers the man page. Completions are
generated from the same command tree and a new subcommand that reaches users
without completion support is a small, avoidable annoyance.

_Acceptance criteria_

- A new subcommand with stale completions fails CI.
- Both artefacts are regenerated by one documented command.

_Implementation guidance_

- The command tree is the single source; derive both from it rather than
  checking them independently.
- There are 24 command files today, so the check is worth more than the
  generation.

#### chore(tooling): record which CI jobs may be skipped and why

Require a reason string for every job or step the ci-local manifest marks as
skipped, and surface the reasons in `make ci-local` output.

**Why this matters:** The manifest already carries `skip` reasons for many
entries and the runner prints skips, but nothing requires a reason, so a skip
added without one looks the same as a deliberate exclusion.

**Good first issue.** Entry point: `scripts/cilocal/manifest.json`.

_Acceptance criteria_

- A manifest entry marked skip without a reason fails `make ci-local-check`.
- `make ci-local` prints each skip with its reason.

_Implementation guidance_

- The runtime budget file already requires reasons for exclusions; match that
  convention.
- `CI_LOCAL_FLAGS=-strict` already fails on skips; this is about the reasons,
  not the behaviour.
