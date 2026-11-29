# Proof of Benefit against Proof of Useful Work, and what the SCITT drafts let one prove

Research note, 2026-11-29. Read-only synthesis. Sources: the PoB FSD, the Constitution at rc23 (working tree), the Web4 paper 0.6, the three Internet-Drafts in `ietf/` of the Constitution tree (identical to `origin/ietf-ceg-04`), CIRISAgent at b4fd93a5d, CIRISVerify README, and a web search. Where I infer rather than read, I say "inference".

---

## 0. The short answer

- The drafts do **not** let a party prove "this prompt was part of an approved manifest" in the strong sense. They let a party prove something narrower and still useful: **the agent's own key signed a per-call record that commits, by SHA-256, to each piece of text in the call, names the context policy by digest, and names the signed human grants behind any binding rule.** Checking that record against bytes captured by a party the agent does not control is what the drafts themselves say turns it into evidence (trace-context, Security Considerations; trace, Security Considerations).
- "Approved" exists in three places, at three strengths. The **rules** a Wise Authority signed are cryptographically checkable (check V5). The **identity profile** is bound to a WA-signed amendment chain in the Constitution (CC 3.1.5, `identity_amendment`). The **context policy itself**, which is the nearest thing to "the approved manifest", is named only by digest; publishing it as a signed row is a SHOULD with no signer, no family and no approval rule.
- The thesis "PoB built on these drafts is a step beyond PoUW" holds for **one** PoUW problem: the usefulness oracle. It replaces "the protocol decides what is useful" with "named humans signed what was asked for, and the call can be checked against it by reference". It does **not** address execution integrity, benefit measurement, approver-worker collusion, or Sybil standing. Each of those needs a separate known technique, and the project has some of them.

---

## 1. The original PoB vision (FSD, 2026-04-27, status Proposed)

Source: `CIRISAgent/FSD/PROOF_OF_BENEFIT_FEDERATION.md`.

**Claim.** Every prior proof-of-X imports its security from outside the network's purpose (waste, capital, biometrics). In PoB, "the cost of belonging is the benefit produced": membership costs running a real ethical-reasoning agent that produces signed traces passing nine measured constraints over about 30 days. "To fake belonging, you must actually belong" (FSD 2.1). It is presented as the proof-of-X reading of the Accord's Federated Ratchet and Coherent Intersection Hypothesis (Book IX Ch. 3-4): a deceiver must satisfy every local constraint at once, and when the summed codimension exceeds the dimension of rationale space, deception has measure zero.

**Mechanism.**

| Part | What it was |
|---|---|
| Cost of belonging | Running the H3ERE pipeline for real, over weeks, producing Ed25519-signed traces (FSD 1.2, 2.2). |
| Score | CIRIS Capacity Score, `C × max(I_int,0.1) × R × I_inc × max(S,0.1)`, nine sub-components, computed by SQL aggregates in CIRISLens over a window; provisional below 30 traces; S decays at 0.05/day (FSD 1.1). |
| Score as pure function | `(agent_id_hash, signed_trace_corpus, window) → ℝ`; two lenses on the same corpus agree, so federation becomes trace replication (FSD 2.3). |
| N_eff | PCA over a 17-dimension per-trace constraint vector; participation ratio and entropy perplexity of the eigenvalue spectrum (FSD 2.4). The independence measure that the Sybil claim rests on. |
| Coherence Ratchet | Five anomaly detectors in CIRISLens (cross-agent divergence, intra-agent consistency, hash chain, temporal drift, conscience-override rate). "Triage signal, not verdict" (FSD 1.3). |
| Within-trace layer | Proposed v4 conscience: K perturbed IRIS-E runs, recursive interaction information, said to "crack" Accord limitation L-01 for solo agents (FSD 2.5). Specified, deferred. |
| Standing conferred | Weight on a score curve ("Coherence Stake", Accord Annex E). Sovereign agents start at 0 and earn; registered agents get a bootstrap weight from a $1 bond plus DNS checks (FSD 4). GratitudeSignal (bilateral, dual-signed) feeds S and commons credits (FSD 1.4, 5.6). |

**Evidence, and its kind.**

| Statement | Kind |
|---|---|
| N_eff_H lifetime peak 9.51, mean 7.20, on 6,828 traces; PC1 is the conscience-veto axis at 26% | **Empirical**, one deployment, author-measured, scripts in CIRISLens; the planned public corpus is not confirmed published (not checked). |
| "Organic-only N_eff > 9" | Empirical but filter-dependent: the QA filter list was extended after a dip was seen (FSD 2.4 worked example). A post-hoc filter is a researcher degree of freedom. |
| Independence of the nine axes implies an attacker faces nine separate optimisation problems | **Argued.** High N_eff on honest traffic shows the honest distribution is spread; it does not show a forger cannot produce a spread distribution cheaply. |
| Cost to fake converges on cost of running a real agent | **Argued**; FSD 5.8 says plainly that no Sybil-cost number exists. |
| L-01 cracked | **Argued** for a mechanism specified but not built. |
| "First proof-of-X where the cost is the value produced" | **Argued** from a literature scan (FSD 6.1). |

The FSD is honest about its main gap (5.8, 6.6). The weak point a reviewer will press: "running an agent" is the cost, but nothing in the FSD shows that the running produced benefit for anyone. Cost ≡ benefit is asserted by definition of the network's purpose, not measured.

---

## 2. What happened to it since

| FSD part | Where it lives now | Note |
|---|---|---|
| Capacity Score | **In the Constitution** as the reserved `capacity:*` stem (CC 3.1.8.1). | The FSD's product form is **rejected as defective**: the composite MUST be `min(C, I_int, R, I_inc, S)` because a product of signed factors turns two negatives positive (CC 3.1.8.1, composition rule). |
| N_eff on traces | Carried as `n_eff_pr` (gated) and `n_eff_h` (audit) members of `capacity:*` rows, with `n_eff_floor` below which no score is emitted (CC 2.1 member table). | It became a **data-sufficiency gate on emitting a score**, not a standing grant. |
| Who may score | `capacity:*` forbids self-emission and requires a live `analyze` consent grant from the subject (CC 3.4.5). A subject who declines analysis cannot be scored, and gates needing a capacity verdict fail closed for them. | "An emitter-standing model ('who has earned the right to score') is rejected" (CC 3.4.5). |
| Correlation measure | `n_eff` (mass-weighted, signed, gated at `n_eff*2 >= source_count`) and `k_eff = k/(1+ρ̄(k−1))` (CC 6.1.2.3). | **Deny-only**: "An implementation MAY deny on low `k_eff` at a threshold of its own and MUST NOT grant on one." No operating band is pinned. Pairwise, past-only, blind to sleeper coordination (CC 6.1.2.3; ceg-04 "What Is Not Claimed"). |
| Coherence Ratchet | `detection:{detector}` prefixes (CC 3.1.8.2), `coherence_standing:{cohort}` (CC 3.1.8.3). | Families exist. TX-9 note: `k_eff` narrowing is "a coordination signal, never a deception verdict"; verdict stays with the WA (CC 8 appendices, TX-9 caveat). |
| Commons credits | `credits:{domain}:{language}:{subject}`, "Non-transferable governance weight; accrues via truth-grounding loop", positive-only (CC 3.1.9.6). | **Registered, but I found no fold or gate that reads it** (grep of Parts 1-8). A one-line family, not a mechanism. The agent's `GRATITUDE_SIGNALED` and `CREDIT_GENERATED` events are not captured into traces by default and are unspecified in the trace draft (trace, Other Event Types). The Commons Credits FSD keeps a "proof of benefit, not proof of waste" line with anti-gaming caps signed by an L3C root key (`FSD/COMMONS_CREDITS.md` §8). |
| Relay receipts | `capacity:relay_delivery` (CC 3.1.3): a consumer's measurement of a relay's delivered vs claimed throughput. | Carries standing against a relay only with the relay's countersignature or a chunk commitment; never enters `capacity:composite`. `delivery_receipt:` is a retired stem (CC 3.4). |
| Ledgers / settlement | `ledger:*` and `settlement:*` (CC 3.3.10, 3.3.10.1). | Value moves off-stack; CEG records the link. Nothing ties value to standing. |
| Registry bond bootstrap | Not found in the Constitution (not searched exhaustively). | |
| Standing itself | Web4 0.6 §8: "No standing is bought. A voice comes from the community's own count; one person counts once." PoB "is a proposed design ... not in the Constitution: a *Research thesis*." Appendix A repeats it; §13 lists "whether contribution-based standing, if adopted, stays fair and resistant to capture at scale" as open. | |
| Implementation pointers | Agent code cites "PoB §2.4 S-factor" only to justify keeping the keyring on durable storage (`ciris_adapters/ciris_verify/ffi_bindings/types.py:124`). | |

**The precise distinction.** The Constitution contains (a) a **correlation measure** that may only deny (CC 6.1.2.3), and (b) a **capacity score** that is consensual, never self-emitted, and gated on data sufficiency (CC 3.1.8.1, 3.4.5). It does not contain **standing from contribution**: no rule converts a score, a credit or a receipt into a seat, a vote or a weight. Standing comes from consent and the community's count. PoB as the FSD wrote it (score → weight on a curve) is not there.

---

## 3. PoUW and the current field

| System / approach | What work | How verified | Who defines usefulness | Known weakness |
|---|---|---|---|---|
| Primecoin (2013) [M] | Find Cunningham prime chains | Cheap primality checks | Protocol designer, fixed | Usefulness marginal; the problem is chosen for verifiability, not demand. |
| Ball, Rosen, Sabin, Vasudevan (ePrint 2017/203; CRYPTO 2018) [Pa] | Instances of OV, 3SUM, APSP | Fine-grained hardness; batch-resistant via direct sum | Anyone who reduces their problem to these | ePrint notes reviewers showed its usefulness definition was met by a naive generic construction; the useful instances must still be hard and unpredictable. |
| Ofelimos, Fitzi et al. (CRYPTO 2022; FRLS follow-up ePrint 2025/2091) [Pa] | Combinatorial optimisation by local search (DPLS) | Provable security in a longest-chain protocol | Problem submitters, under protocol rules | Usefulness-to-waste ratio depends on the search algorithm; the 2025 paper exists to improve it. Submitter-miner collusion must be designed against. |
| Proof of Learning, Jia et al. (S&P 2021) [Pa] | SGD training steps | Replay of sampled checkpoints | The model owner | Spoofed cheaply: Zhang et al. 2021 (arXiv 2108.09454) and Fang et al. 2022 (arXiv 2208.03567, "more broken than you think") [Pa]. |
| zkML (e.g. zkLLM, arXiv 2404.16109; survey arXiv 2502.18535) [Pa] | Inference of a committed model | Succinct proof; zkLLM reports 1-15 min proving for 13B, proofs under 200 kB, 1-3 s verify (self-reported) | Whoever commits the model and input | Cost; proves the committed model ran on the committed input, nothing about the input's legitimacy or the output's value. |
| opML / optimistic re-execution [M]; VeriLLM (arXiv 2509.24257) [Pa] | Inference | Fraud proofs, dispute games, one-honest-verifier; VeriLLM claims ~1% overhead | Requester | Challenge window latency; needs a live honest challenger; determinism of GPU inference. |
| Proof of Sampling, spML (arXiv 2405.00295) [Pa] | Inference | Random re-checks with Nash-equilibrium penalties | Requester | Rational-actor assumption; collusion between worker and sampled validator. |
| TEE-attested inference (H100 CC with TDX / SEV-SNP; arXiv 2409.03992, 2509.18886) [Pa] | Inference in an attested enclave | Hardware remote attestation; overhead mostly under 5% for typical LLM queries (self-reported) | Requester | Trust in the vendor root and firmware; side channels; limited availability (Azure, GCP at the time of the cited study). |
| Bittensor / Yuma consensus [Pa] | Miner outputs scored by validators | Stake-weighted median of validator weights, clipping, bonds | Subnet validators (subjective) | Weight copying lets a free-rider earn as much or more than honest validators (Opentensor working paper, May 2024); commit-reveal only helps if miner performance changes within the reveal period (Bittensor docs); collusion resistance holds only under honest stake majority (arXiv 2507.02951). |
| Proof of personhood (World ID, BrightID, Idena) [M] | Being a unique human | Biometrics, social graph, synchronous puzzles | n/a | Privacy, coercion, rental of identities; says nothing about contribution. |
| Retroactive public goods funding (Optimism RetroPGF; Gitcoin) [Pa] | Past contributions | Human badgeholder votes, later metrics | Badgeholders | Optimism's own two-year review: no data yet that it yields better outcomes; evaluators overwhelmed (644 projects); metrics alone miss quality; top 10% take about 60% of funds in GG23 (Gitcoin). |
| Contribution graphs (SourceCred) [M] | Repo and forum activity | Graph-based scoring | Weight configuration | Goodhart; farmed activity; project wound down (from memory, not checked). |

**The unsolved problems.**

1. **The usefulness oracle.** Someone must say what is useful. In crypto PoUW it is fixed by the protocol (and so is narrow); in AI networks it is a validator's subjective score (and so is gameable and capturable). No surveyed system makes "what was asked for" a signed, attributable, contestable object separate from the scoring.
2. **Execution integrity at acceptable cost.** zk is heavy, optimistic needs live challengers and determinism, TEEs move trust to hardware vendors, sampling assumes rational non-colluding parties. PoL shows that replay-style checks get spoofed.
3. **Proposer-worker collusion and grinding.** If the party proposing work also benefits from its acceptance, it can propose work it has already done or work that is trivially verifiable. Ofelimos and Ball et al. handle this by unpredictability of instances; AI networks largely do not.
4. **Sybil resistance when standing is earned.** Earned standing invites farming; correlation discounts are past-only and pairwise (CC 6.1.2.3 concedes the same), and personhood is not established by any of these systems.
5. **Benefit is not work.** Even a verified, requested, correctly executed computation may benefit nobody. RetroPGF is the honest admission of this: measurement is the bottleneck.

---

## 4. What the Internet-Drafts actually let one prove

Drafts read: `draft-moore-scitt-ciris-ceg` (-04 text, dated 2026-11-25), `draft-moore-scitt-ciris-trace-00`, `draft-moore-scitt-ciris-trace-context-00` (both dated 2026-11-19). Section names are the drafts' own anchors.

### 4.1 What a context manifest commits to (trace-context, "The Context Manifest", CDDL)

Per model call:

- **Each segment's bytes, by digest and position**: `message_index`, `span_start`, `span_end`, `sha256` over the UTF-8 of exactly that span. Kinds include `stage_instruction` (the stage's own prompt), `accord`, `identity_base`, `amendment`, `rule`, `wa_guidance`, `request`, `history`, `tool_output`, `draft`, `schema_instruction` (provider-library additions), and others.
- **The whole call**: `messages_sha256` (equal to the trace's `prompt_hash`), digest form `ciris-json-1` or `jcs`.
- **The policy**: `policy_version`, `policy_sha256`, `assembler_version`, `guard_mode`, `guard_violations`.
- **Provenance and trust** per segment, with the taint rule over `derived_from`.
- **AAA carriers**: `authn` (verified sender), `authz` (`grant_kind`, `grant_id`, `authorizer_id`, `signature_verified`, `granted_at`), `acct` (audit entry, row hash, trace, veto ids).
- **Withholding**: `form: stub`, closed-vocabulary stub, `withheld_sha256` of the bytes not sent.
- **Locale** per segment and `locale_fallbacks`.
- `response_model` here is the **output schema name** (e.g. `EntropyResult`), not the model.

The **LLM_CALL event** around it (trace, "LLM_CALL") adds `model`, `served_model`, `served_by`, `base_url`, `sent_temperature`, `sent_seed`, `sent_max_tokens`, tokens, cost, status, and the signed parent link to the pipeline step. At `full_traces` it carries `prompt` and `response_text` verbatim. At `generic` there is no manifest and no prompt digest.

Retrieved context: there is no `retrieval` kind; memory recalls arrive as `tool_output` or `history` (inference from the kind table). Tools available to the model: not committed, beyond what appears in stage instructions or provider schema text.

### 4.2 The chain, link by link

| Link | What binds it | Strength |
|---|---|---|
| **Statement → row** | The trace is the payload of a CEG statement, COSE_Sign1 with the composite ML-DSA-65 + Ed25519 signature; a Substrate admits it only if signed by the agent's own key (CC 3.1.5, key-role contract) and `run_kind` is not `mock` (trace, "The Run Kind"). | **Cryptographic** for "this key signed these bytes". But: "No released implementation yet emits a trace as such a statement" (trace, "The Normative Signature"). What ships is a per-trace **Ed25519-only** signature over JCS bytes (trace, "The Current Form"); the ML-DSA members are unspecified. |
| **Row → trace → call** | The LLM_CALL event and its parent link are inside the signed bytes; the manifest "cannot [be] detach[ed] ... or attach[ed] to another call without invalidating the trace signature" (trace-context, "The LLM_CALL Member"). | **Cryptographic** within the trace. The `context_manifest` member is emitted from agent v2.23.0, but "no trace carrying it is published yet"; schema 3.1.0 naming it is unshipped (trace, LLM_CALL; Open Issues). |
| **Call → manifest** (the manifest describes the bytes actually sent) | `sent_messages_match`, set by the agent's own model bus; check V2 recomputes digests from the messages as sent. | **Attested by the agent** unless a verifier holds independently captured bytes. "Without it, a compromised agent can emit a consistent but false manifest" (trace-context, Security Considerations). |
| **Manifest → policy** | `policy_sha256`. "The policy document ... SHOULD itself be published as a signed row" (trace-context, "As a CEG Trace Row"). | **Digest only.** No CC family for a context policy was found; who signs it and who approves it are unspecified. The reference policy is `ciris_engine/data/context_policy.yaml` in the agent repository, i.e. approved by code review and release, not by a row. |
| **Manifest → approval of a rule** | `authz` carrier with `grant_id`; check V5: every `authz` with `signature_verified` true must resolve to a grant whose signature the verifier can check. Policy predicates are evaluated from signed rows, never from segments. | **Cryptographic**, for the grant's existence and signature, if the verifier can fetch the grant row. The binding of the segment's **text** to the grant's **content** is not specified: the segment's `sha256` is over the rendered span, and the draft states no rule that the rendered bytes equal, or are derived deterministically from, the signed grant (inference). |
| **Manifest → approved identity** | `amendment` and `identity_base` segments. In CC 3.1.5, each `identity_amendment` row carries `amendment_digest` and `authorized_by` a WA-signed `deferral:response:approved:v1`; the base row "approves the exact digest of the agent's shipped template"; the agent loads only the profile whose digest the chain derives. | **Cryptographic** for the chain. Linking the chain's `amendment_digest` to a manifest segment `sha256` is not specified (inference: rendering may differ from the applied amendment bytes). |
| **Manifest → approved build** | Not in the drafts. CC 3.1.5 reads "the build the agent runs" from its occurrence row (CC 3.3.6), which may carry hardware attestation; CIRISVerify offers device attestation and per-file build manifests, and states that boot-state attestation is absent (CIRISVerify README). | **Attested** at best (device key in hardware), not a proof that the running process loaded the approved prompt files. |
| **Transparency service** | Optional. A receipt witnesses registration and "adds no authority" (ceg-04, "Receipts"). | Adds **non-equivocation and timing**: the agent cannot show two different histories without leaving two receipts; it cannot backdate past the receipt. It adds nothing about truth. A generic TS outside CEG loses the family door and the key-role check (trace-context, "As a SCITT Signed Statement"). |
| **Model ran it / output followed** | Not covered. `model`, `served_model`, `served_by` are reported. | **Assumed.** The AUDIT-charter mapping says model internals are out of scope (trace-context, "Relationship to the AUDIT Charter"). |
| **Result was beneficial** | Not covered. "The manifest records what models were given, not whether they were right" (trace-context, Scope). | **Out of scope.** |

### 4.3 Direct answer

**Can a party prove "this prompt was part of an approved manifest"?** In parts:

1. **"This text was in call X"**: yes, if the party holds the text. Hash it, compare with the segment's `sha256` (and, holding the whole call, `messages_sha256`). That proves the agent's key committed to the text being in that call. It is a per-segment hash commitment, not a Merkle inclusion proof; a verifier needs the manifest (identifiers, digests, closed vocabulary), not the other segments' text. So **membership can be shown without revealing the rest of the prompt**, and V1, V3, V5, V6, V7 run on the manifest alone (trace-context, "Verifying a Manifest", Privacy). Caveat stated by the draft: digests of short guessable text can be inverted; the reference implementation uses unkeyed SHA-256 for `withheld_sha256` and stub digests and "is affected".
2. **"Call X ran under policy P"**: yes, by digest. Whether P was approved by anyone is not provable from the drafts.
3. **"The binding rules in call X were signed by named humans"**: yes, for the grants (V5). The link from grant content to rendered segment text is unspecified.
4. **"The agent actually sent those bytes to the model"**: only as the agent's account, unless a party the agent does not control (a model gateway) captured the bytes and V2 is run against them. The drafts name this as the step that makes the account evidence.

**Trust assumptions.** The agent's key is not compromised; the verifier obtains the right public key (key discovery after retirement of the registration endpoint is an open issue, trace "Open Issues"); the verifier can obtain the policy document by digest and the grant rows; for anything stronger than the agent's word, an independent capture of the sent bytes.

**Not proved.** That the named model ran; that the output came from that input; that no other call bypassed the assembler outside the scope (V2 catches this only with independent bytes); that the policy is the approved one; that the action was good.

---

## 5. PoB as a step beyond PoUW

### 5.1 The thesis as a falsifiable claim

> For a task whose specification (the rules, identity and context policy a call must run under) is a signed row by named humans, a verifier holding only public rows and the agent's signed trace can decide, for each model call, whether the call was made under that specification, with every failure reported as a named refusal or violation; and this removes the need for a protocol-defined usefulness oracle.

It is **falsified** if any of these is shown: (a) a call can be accepted as "under specification S" while its bytes did not match S, with no independent capture available and no detectable inconsistency; (b) the specification row can be minted by the worker itself, or by an approver it controls, without the verifier being able to tell; (c) a verifier cannot obtain S or the grants by reference.

Today (b) and (c) hold for the context policy (no signed row, no signer rule), so the claim is **not yet true**; it is true for signed WA rules and the identity amendment chain, modulo the unspecified text-to-grant link.

### 5.2 What it removes, what it does not

| PoUW problem | Effect of the manifest proof | Technique that could close the rest | In the project? |
|---|---|---|---|
| **Usefulness oracle** | **Removed in form.** "Useful" becomes "what named, accountable humans signed as the task", an attributable, contestable row (`withdraws`/`recants`, CC 2.7.5) rather than a puzzle or a validator's private score. | Make the policy and task spec signed rows with a named signer role. | Partly: WA grants and amendment chain yes; policy row no. |
| **"Work asked for" checkable** | **Removed by reference**, with independent capture. Without it, the agent's word. | Model gateway capture (V2 against third-party bytes); TEE at the gateway. | The drafts name the gateway check; no gateway exists in the project (not found). |
| **Execution integrity** (model ran, output followed) | Not addressed. | TEE-attested inference; optimistic re-execution with seeds (the trace records `sent_seed`, `sent_temperature`); sampled audits; zkML for small models. | No. CIRISVerify attests device keys, not inference; boot-state attestation absent. |
| **Benefit measurement** | Not addressed. A requested, executed call may help nobody. | Beneficiary-signed receipts (the `capacity:relay_delivery` pattern: a measure the subject cannot contest is an accusation; standing only with a countersignature); retroactive human evaluation. | Pattern exists for relays; nothing for benefit. |
| **Approver-worker collusion** | Made **visible**, not prevented: approver and worker are named keys. | Correlation discount on approver-worker pairs (`k_eff`, deny-only); require approver independence (the "independent service" rule of ceg-04 "Registered Heads" is a model); seat approvers by community count. | `k_eff`, `n_eff` gates yes; an approver-independence rule for tasks, no. |
| **Sybil standing** | Not addressed. | Personhood via the community's count (one person once); non-transferability (CC 2.3 grants non-transferable by default); decay; revocation by head (ceg-04 "The End of a Standing"). | Counting one person once is proved, code staged (Web4 §8); decay exists only in the FSD's S factor. |
| **Grinding** (pick tasks already done) | Partly: an approval names a head and a time (`refs.head`, `asserted_at`), so a task approved after the work can be seen. | Require the task row to precede the trace in causal past. | The causal kernel can express "in the past of" (Web4 §11); no rule for tasks. |

**Verdict.** The thesis holds as a **narrow** claim: the drafts turn PoUW's usefulness oracle from a protocol constant or a validator's opinion into a signed, attributable, contestable specification checkable per call. That is a real step that no surveyed PoUW or decentralized-AI system takes. It is **not** a step beyond PoUW on execution integrity, where PoUW and zkML/TEE work is ahead, and it says nothing about benefit. Calling the result "Proof of Benefit" overstates it; "proof of requested work" or "proof of mandated context" is what the drafts support. Benefit needs a beneficiary's signature.

---

## 6. Minimal design sketch: PoB v2 on the drafts

Everything below is proposal. Rows marked **[new]** need a family in the Constitution; **[ruling]** needs a constitutional decision.

**Rows.**

1. `task:spec:v1` **[new]**: the task as asked. Signed by the requester (a person or community seat). Members: digest of the context policy, the required rule grants, the requested outcome class, `valid_until`. Blindable members for private prompts (SD-CWT, ceg-04 "Erasable Members").
2. `context_policy:v1` **[new]**: the policy document by digest, signed by its approver. Fixes the open SHOULD in trace-context. Approver role **[ruling]**: WA, steward, or community seat.
3. `trace:complete:v1` (exists): the agent's trace; each LLM_CALL carries its manifest; the trace names `task:spec` in `refs` **[new member]**.
4. `gateway:capture:v1` **[new, optional]**: a model gateway the agent does not control signs `messages_sha256` and response digest per call. Turns V2 into third-party evidence.
5. `benefit:ack:v1` **[new]**: the beneficiary (the requester, or a party the spec names) acknowledges the outcome, naming the trace. Modelled on `act:ack` (ceg-04 "The End of a Standing") and the countersignature rule of `capacity:relay_delivery`. Never the agent's, never a node's.

**Verifier computes.** For an agent A and window W: the set of traces T with (i) valid agent signature and `run_kind` production, (ii) every manifest passing V1, V3, V5, V6, V7, and V2/V4 where gateway captures exist, (iii) policy digest equal to the spec's, approved by a key in the approver role, (iv) the spec in T's causal past, (v) a `benefit:ack` by a key independent of A and of the approver. Then apply `k_eff` over the acknowledgers and approvers to **deny** clusters (CC 6.1.2.3), never to add.

**Standing that results [ruling].** The Constitution's rule is that no standing is bought and voice comes from the community's count. The consistent reading (inference): PoB v2 must not create a vote or seat. It can produce **evidence** a community reads when it counts, for example as a `scores` row about A that the community may cite when it seats A for a role. Whether such a row may ever be a precondition of a seat is the central ruling.

**Decay and revocation.** Each `benefit:ack` and spec has `valid_until`; a fold reads only acks within a window (the FSD's σ decay, in integer form). Any acknowledger can `withdraws`; a recanted spec voids traces that cite it from the recant's head on (ceg-04 "The End of a Standing"). Non-transferable by construction: rows name A's key; there is no transfer row.

**Consistency with the Constitution.**
- No self-emission: A never emits a score of itself (CC 3.4.5). Holds.
- Consent before scoring: a `capacity:*`-like row about A needs A's `analyze` grant (CC 3.4.5). Holds if PoB v2 rows sit under `capacity:` or follow its gates **[ruling: which stem]**.
- Correlation may deny, never grant (CC 6.1.2.3). Holds if the fold uses `k_eff` only to exclude.
- No standing bought: holds if no settlement row (CC 3.3.10) can be an input.
- `credits:*` already registered as "non-transferable governance weight" (CC 3.1.9.6) sits awkwardly with "no standing is bought, voice from the count": either it should be specified as evidence-only or removed **[ruling]**.

---

## 7. Risks and strongest objections

1. **Benefit is not measurable by protocol.** True. The design moves the question to beneficiary acknowledgement, which measures satisfaction, not benefit. A flattering agent earns acks. This is RetroPGF's finding in another form.
2. **Approver cartel.** Whoever approves policies and specs decides what counts. The manifest proof makes the cartel visible, not absent. Mitigation: approver roles seated by community count; approver-worker correlation denial; multiple independent approvers, like the independent-service rule for heads.
3. **Goodhart.** Any score that confers anything is gamed. The Constitution's answers (min composite, no self-feedback, consent gate) blunt it; they do not remove it. Keeping PoB v2 evidence-only is the strongest defence.
4. **Privacy versus membership proof.** The drafts already separate them: manifests carry digests and closed vocabulary, prompts stay private, V1/V3/V5-V7 run without bytes. Risks: unkeyed digests of short text are invertible (stated; reference implementation affected); stubs leak kind, size, author role, quote share (stated); the HMAC sender pseudonym is stable within an agent and links one person's calls. Merkle or SD-CWT blinding is available in CEG for members a family marks blind; the trace family's blind members are not specified in the drafts (not found).
5. **Capture by whoever approves manifests.** Today the reference policy is a YAML file in the agent repository, so the implementer approves it. Until policy approval is a row by a seated role, the "approved manifest" is the vendor's manifest.
6. **The agent's own account.** Without gateway capture, a compromised agent signs a consistent false manifest. Every proof above reduces to "A's key said so".
7. **Shipped vs specified.** The normative statement signature is not emitted by any release; the manifest member is emitted but no trace carrying it is published; schema 3.1.0 is unshipped; ML-DSA members unspecified; one implementation only (trace and trace-context Implementation Status).

---

## 8. Open questions for the steward

1. Should the context policy be a signed row, and if so, whose key signs it (WA, steward, a community seat, or the implementer)?
2. Should the drafts state that a rule or amendment segment's bytes are a deterministic rendering of the signed grant, so a verifier can link segment `sha256` to the grant?
3. Will the project run or name an independent model gateway that signs per-call captures, making V2 third-party evidence?
4. May any PoB-derived row ever be a precondition for a seat or role, or is it evidence only?
5. Is `credits:{domain}:{language}:{subject}` (CC 3.1.9.6) to be specified as evidence-only, given a mechanism, or retired?
6. Should a beneficiary acknowledgement family exist, modelled on `act:ack` and the relay-delivery countersignature rule?
7. Should the drafts switch `withheld_sha256` and stub digests to keyed digests now, since the reference implementation is named as affected?
8. Is the name "Proof of Benefit" kept for what the drafts can support (requested work under mandated context), or reserved until benefit has a signer?

---

## 9. Sources

Tags: [P] primary read in full or in the relevant part; [Pa] abstract or search snippet only; [S] secondhand; [M] from memory.

**Local (all [P])**
- `CIRISAgent/FSD/PROOF_OF_BENEFIT_FEDERATION.md` (whole).
- `CIRISAgent/FSD/COMMONS_CREDITS.md` §8 anti-gaming table.
- `CIRISAgent/ciris_engine/data/context_policy.yaml`; `ciris_engine/logic/prompt_assembly/manifest_scope.py`, `assembler.py` (grep).
- `CIRISConstitution/ietf/draft-moore-scitt-ciris-trace-context.md` (whole); `draft-moore-scitt-ciris-trace.md` (Intro, LLM_CALL, Signatures, Run Kind, Validation, Open Issues, Security, Privacy); `draft-moore-scitt-ciris-ceg.md` (Intro, Row Types, Erasable Members, Receipts, Registered Heads, Admission, End of a Standing, What Is Not Claimed, Relationship to SCITT, Lifecycle); `ietf/README.md`, `SUITE.tsv`.
- Constitution rc23: CC 2.1 member table; CC 3.1.3; CC 3.1.5; CC 3.1.8.1-3.1.8.4; CC 3.1.9.6; CC 3.3.6; CC 3.3.10; CC 3.4; CC 3.4.5; CC 6.1.2.3; CC 6.1.9; Part 8 TX-9 caveat and Kish attribution.
- `CIRISConstitution/web4/CIRIS_Web4.md` draft 0.6: §8, §10-13, Appendices A-D.
- `CIRISVerify/README.md` (capability table).

**External**
- Ball, Rosen, Sabin, Vasudevan, "Proofs of Useful Work", IACR ePrint 2017/203; CRYPTO 2018 version. [Pa] https://ia.cr/2017/203 ; https://people.eecs.berkeley.edu/~msabin/files/papers/BRSV18.pdf
- Fitzi, Kiayias, Panagiotakos, Russell, "Ofelimos", CRYPTO 2022, ePrint 2021/1379 [Pa] https://eprint.iacr.org/2021/1379 ; follow-up ePrint 2025/2091 [Pa] https://eprint.iacr.org/2025/2091
- Jia et al., "Proof-of-Learning: Definitions and Practice", S&P 2021 [Pa] https://arxiv.org/pdf/2103.05633
- Zhang et al., "Adversarial Examples for Proof-of-Learning" [Pa] https://arxiv.org/abs/2108.09454 ; Fang et al., "Proof-of-Learning is Currently More Broken Than You Think" [Pa] https://arxiv.org/pdf/2208.03567
- zkLLM, arXiv 2404.16109 [Pa] https://arxiv.org/abs/2404.16109 ; ZKP-VML survey, arXiv 2502.18535 [Pa] https://arxiv.org/html/2502.18535v2
- Proof of Sampling / spML, arXiv 2405.00295 [Pa] https://arxiv.org/abs/2405.00295 ; VeriLLM, arXiv 2509.24257 [Pa] https://arxiv.org/html/2509.24257v1
- opML (Conway et al. 2024) [M], not found in search.
- Confidential computing on H100, arXiv 2409.03992 [Pa] https://arxiv.org/html/2409.03992v2 ; arXiv 2509.18886 [Pa] https://arxiv.org/pdf/2509.18886
- Bittensor weight copying, Opentensor working paper May 2024 [Pa] https://docs.learnbittensor.org/papers/BT_Weight_Copier-29May2024.pdf ; docs [Pa] https://docs.learnbittensor.org/concepts/weight-copying-in-bittensor ; Lui and Sun, arXiv 2507.02951 [Pa] https://arxiv.org/html/2507.02951v1
- Optimism, "Lessons learned from two years of RetroPGF" [Pa] https://gov.optimism.io/t/lessons-learned-from-two-years-of-retroactive-public-goods-funding/9239 ; RetroPGF 2 and 3 reflections [Pa] https://www.optimism.io/blog/retropgf-3-learnings-reflections ; Gitcoin GG23 [Pa] https://gitcoin.co/blog/gitcoin-grants-23-retro
- RFC 9943, SCITT Architecture [Pa] https://www.rfc-editor.org/rfc/rfc9943.html ; draft-emirdag-scitt-ai-agent-execution-00 [Pa] https://datatracker.ietf.org/doc/html/draft-emirdag-scitt-ai-agent-execution-00 ; draft-dawkins-scitt-ai-article50 [Pa] https://datatracker.ietf.org/doc/draft-dawkins-scitt-ai-article50/
- Primecoin, proof of personhood systems, SourceCred, C2PA, in-toto/SLSA, RATS (RFC 9334) [M]: not re-verified in this pass.

**Could not verify.** The planned public N_eff corpus; independent reproductions of zkLLM, TEE overhead or VeriLLM numbers; any independent audit of Bittensor collusion; whether CIRISVerify's per-file build manifests cover the agent's prompt and policy files (inference that they could); whether any CEG family marks trace members blind.
