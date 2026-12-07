# Cross-epoch handoff (attestation, certificate, barrier)

Status: active and unconditional. `MIN_PROTOCOL_VERSION` and
`MAX_PROTOCOL_VERSION` are both 7, so there is no version below which
the handoff is off; the feature flag that used to gate it and the
pre-v4 chain-sourced mode are both gone from the binary.
The handoff replaces the removed consensus vote on network-key outputs:
it is the cross-epoch agreement on exactly which off-chain artifacts the
next epoch inherits.

## The attestation

`HandoffAttestation { epoch, next_committee_pubkey_set_hash, items }`:

- `epoch` — the epoch the outgoing committee hands off FROM.
- `next_committee_pubkey_set_hash` — Blake2b256 over the BCS encoding of
  the next committee's `AuthorityName` set, deduplicated and sorted
  ascending (`hash_next_committee_pubkey_set`). An `AuthorityName` is the
  raw Ed25519 consensus key, so despite the field's name no BLS key takes
  part. It binds the attestation to the specific committee receiving the
  handoff: an attestation cannot be replayed against a different successor
  committee.
- `items` — `(HandoffItemKey, digest)` pairs, sorted strictly ascending
  by key:
  - `NetworkDkgOutput { key_id }` — the canonical network DKG output.
    Stable across epochs. Historically it migrated once per key, from a
    V1/V2 anchor to the aggregated V4
    `decentralized_party::dkg::PublicOutput`: every validator
    reconstructed the full V4 output from its anchor plus the cert-pinned
    reconfiguration output and flipped its perpetual digest mirror. That
    migration has completed on both live networks — every reporting
    validator's canonical-version gauge reads 4 — so the reconstruction
    machinery is gone and the mirror now simply caches the adopted anchor.
    Pre-aggregation V3 is not a representation this binary can read: a V3
    anchor and a V3 reconfiguration output are each a hard error, because
    the inkrypto types behind them were removed. A key whose live state
    was still V3 must have migrated to V4 before running this binary.
  - `NetworkReconfigurationOutput { key_id }` — this epoch's
    reconfiguration output. Its digest MUST come from the epoch-keyed
    perpetual slice (`network_reconfiguration_output_digest_by_epoch_and_key`,
    keyed by the reconfiguration SESSION's epoch, not the wall-clock
    epoch a validator happened to finalize in) — otherwise a
    late-finalized output crossing the epoch boundary lands under
    different epochs on different validators and peers cross-reject as
    `AttestationMismatch`, wedging EndOfPublish. A validator that has
    not recorded the epoch's output simply omits the item and is
    excluded from it by design (the computing validators are a quorum).
  - `ValidatorMpcData { validator }` — pins the exact mpc_data version
    consumed by this epoch's MPC sessions (the frozen set; see the
    announcements spec). Divergence guard: if the ready-signal quorum
    round is anchored for the epoch but the local frozen table is empty
    (freeze not yet fired, or a crash window lost it), the items builder
    DEFERS (errors → the sender retries) instead of emitting an
    attestation missing every `ValidatorMpcData` item — a missing
    signature aggregates as nothing, while a divergent one pollutes the
    aggregation bucket. A quorum-less epoch legitimately emits none,
    uniformly with peers.

    Second consumer since #2119: this item is also the record each
    validator resolves its OWN root seed against at the start of the
    epoch the cert opens. The `E-1 -> E` cert says which bundle `E`'s
    shares were dealt to, so it says which seed can decrypt them — which
    is what makes a seed rotation survivable (run `E` on the previous
    seed, announce the current one) and what makes a validator whose
    seed the cert does not name sit `E`'s MPC out rather than abort or
    compute wrongly. See "Seed rotation and per-epoch seed resolution"
    in the announcements spec. Resolution compares all encryption public keys
    in the hash-verified certified bundle against the production derivation for
    each configured seed. There is no legacy validator sampler fallback. It
    does not require regenerated proof bytes to match; the certified bundle and
    its normal proof verification remain unchanged.
- The attestation is built once per epoch when the validator's local
  view is complete (snapshot-ready), and it must be DETERMINISTIC
  across validators: every digest source above is consensus-anchored.

## Signing and EndOfPublish V2

- Signatures use the validator's **consensus Ed25519 key** — never the
  BLS authority key (authority keys are reserved for Sui Move-side
  artifacts).
- `EndOfPublishV2 { authority, handoff_signature }` bundles the
  validator's `HandoffSignatureMessage` into its EndOfPublish vote in
  ONE consensus message, so the two cannot be reordered relative to
  each other. The consumer splits them:
  1. The EndOfPublish vote is counted UNCONDITIONALLY and exactly like
     V1 — whether a peer's bundled attestation matches local state MUST
     NOT affect the vote tally (vote counting has to be deterministic
     across validators; only the signature half is subject to local
     verification).
  2. The signature half is routed to the handoff aggregator. A
     signature that cannot be verified yet (consensus pubkey provider
     not installed, expected attestation not yet built) is BUFFERED,
     not dropped; buffered signatures are re-verified when the
     missing dependency installs. On a RESTART the missing dependency
     (the expected attestation) is re-installed by the signature
     sender's own build path re-running each service iteration — NOT
     only by a fresh snapshot-ready transition — so buffered-quorum
     adoption is not the sole recovery path.
- **Restart recovery of the aggregator.** The expected-attestation
  install runs on the sender's service iteration even after this
  validator's own EndOfPublish vote is durably recorded — until the
  aggregator is built, at which point a steady-state early-out (vote
  recorded AND aggregator installed) stops the per-tick pass (the
  hydrate+build it runs re-hashes and rewrites full key blobs, so it
  must not run once per second until teardown). So a restart after our
  own EndOfPublishV2 was sequenced rebuilds the in-memory aggregator
  ONCE and re-mints+persists the certificate. Buffered-quorum adoption
  alone is NOT the recovery mechanism — it sees only signatures that
  arrive after the restart.

  WHERE THE ROWS COME FROM: the handoff signatures are in-memory epoch
  state, so a restart starts them empty and the rebuild is the boot replay
  re-folding the epoch's `EndOfPublishV2` bundles, not a read of surviving
  rows. The bundles buffer until this validator's expected
  attestation installs and are staged when it does, so the rows exist
  again — but under whichever commit the replay had reached at install
  time, which is not necessarily the commit the crashed run recorded
  them under. See `event-sourced-epoch.md`. SCOPE: this recovers a
  NON-divergent validator (the rebuilt attestation matches what the
  re-folded bundles endorse). A
  validator whose rebuilt attestation DIVERGES from the rows re-verifies
  none of them and mints nothing — its recovery is the barrier
  peer-fetch of the quorum's certificate, never local replay.
- **`handoff_signatures` row invariant.** `handoff_signatures` is a field
  of the in-memory `FoldedEpochState`, not a table. It holds ONLY rows
  that verify against the currently-installed expected attestation. A
  re-install that changes the attestation (e.g. a fresh hydration
  changed the items) drops the superseded rows from BOTH the aggregator
  and the recorded rows — because the deferred-close quorum gate
  (`handoff_signatures_meet_quorum`) sums the ROWS, not the aggregator.
  They therefore play two roles: the within-boot source for aggregator
  rebuild, and the close-gate quorum input; the second role is what makes
  stale-row hygiene load-bearing. The hygiene rule is about re-installs
  within one boot — a re-install can change the attestation mid-boot just
  as it once could across one. (If the close gate migrates to a
  sequence-pure tally, that second role is retired.)
  TRADEOFF (deliberate): the delete is destructive under
  divergence — a validator that adopted the quorum's attestation via
  buffered signatures and then installed a divergent local build deletes
  the quorum's rows, flips its own close gate true → false, and closes
  via the grace backstop instead of the quorum commit. The persisted
  certificate is NOT deleted, and the sender's steady-state early-out
  bounds the clobber to a single recovery pass. The non-destructive
  alternative (rows keyed by attestation digest, gate counts matching
  rows) is heavier schema surgery on a gate the planned sequence-pure
  close-gate rework retires — see
  `dev-docs/plans/handoff-barrier-escape-and-pure-close-gate.md`.
- **Rows move at the commit boundary, in memory.** No writer mutates the
  rows outside a commit. The consensus arm, the buffered drain and the
  stale-row cleanup all stage their mutations on the epoch store, and the
  next consensus commit folds them in through `ConsensusCommitOutput`.
  The close gate reads the folded rows OVERLAID with the rows the
  evaluating commit itself staged, so a signature sequenced by this commit
  still counts at this commit, and the gate is decided against state
  attributable to a commit rather than to whatever a concurrent writer had
  reached by the instant it looked.

  What this does NOT establish: which commit a drained row lands under
  still follows the local install, so two validators can still cross the
  quorum at different commits. Only the sequence-pure tally retires that.

  What it no longer costs is a crash window. When the rows were a durable
  table, a batch lost to a crash lost every row that drain had staged —
  consensus does not redeliver an already-processed bundle. Now nothing
  survives a crash to be torn: the boot replay re-folds the epoch's
  bundles from the consensus store and re-stages them. Atomicity at the
  commit boundary is purely about what a concurrent reader can observe.
  The certificate is the one piece that IS durable: it goes to perpetual
  storage the moment it is minted, so a quorum that formed before a crash
  survives it without waiting for the replay to re-derive it.
- **Deferred close**: after the EndOfPublish stake quorum is
  reached, the epoch close is deferred `end_of_publish_grace_rounds`
  (protocol config, default 50) consensus leader rounds past the quorum
  anchor (`end_of_publish_quorum_round`, an in-memory folded field
  re-derived by the replay) so more EndOfPublish votes and handoff
  signatures can land before the final checkpoint. The v3-era inline
  close, which fired at the quorum-crossing message, no longer exists in
  the binary.

  The close is NOT restart-idempotent via a persisted marker.
  The close marker is in-memory epoch state, so a restart starts
  it unset and re-decides the close from the replayed commits rather
  than short-circuiting on the crashed run's answer. Because the
  handoff-cert half of the gate depends on when this validator's
  expected attestation installs — which is not a function of the
  sequence — the re-decided close round can land earlier or later than
  the original. Close safety still rests where it always did:
  buffered-quorum adoption plus the grace-multiplied liveness backstop,
  not on a marker. `event-sourced-epoch.md` carries the full argument
  and names this as the least-margin part of that change.

## Certificate

`CertifiedHandoffAttestation { attestation, signatures }`:

- Aggregated independently by every validator from consensus-ordered
  signature messages; the certificate exists once signatures reaching a
  stake quorum agree on one attestation. A quorum present entirely in
  the buffer (signatures that arrived before the local expected
  attestation) also forms a certificate on drain.
- Persisted in the PERPETUAL store keyed by epoch
  (`insert_certified_handoff_attestation`) and kept forever — handoff
  certs are never pruned; they are the only cross-epoch trust anchor a
  later joiner can verify history against.
- Exactly one certificate per epoch is expected. Verification of a
  certificate for epoch E checks: epoch binding, every signature
  against the SIGNING committee (epoch E's committee — for a
  bootstrapping joiner that is the PRIOR committee), quorum stake, and
  `next_committee_pubkey_set_hash` against the entering committee.
  Consensus pubkeys are fixed at registration; members that have since
  left the active set are resolved from chain (their staking pool
  object persists) so churn cannot wrongly reject a valid certificate.
  Three properties of the chain-read prior committee
  (`fetch_previous_committee`) are load-bearing here:
  - **Snapshot-name keying.** The consensus-key map is keyed by each
    member's PRIOR-epoch snapshot name (resolved by validator id from
    the frozen `previous_committee`), never by the member's current
    on-chain protocol pubkey — a member that rotated its protocol key
    at the boundary signed under the old name, and current-name keying
    would silently drop its stake from the cert quorum.
  - **Lossy membership read.** A prior-committee member whose frozen
    snapshot `protocol_pubkey` bytes fail to parse is SKIPPED rather
    than panicking the reader. The member is then absent from
    `voting_rights`, so its signature resolves to weight 0 and
    verification skips that signature — costing its stake from the
    achievable quorum, not the certificate. Bootstrap fails only if
    enough members drop to leave the rest below quorum. The reader logs
    the dropped ids so a near-quorum loss is attributable to the corrupt
    records (near-unreachable trigger: the bytes are validated at
    registration; the pre-lossy behavior was a panic crash-loop).
  - **Skipping a signer is safe, and the quorum check is the gate.** A
    signature is skipped when the signer carries no weight in the
    verifying committee, or when its consensus pubkey no longer
    resolves. Neither can smuggle stake in — a skipped signature adds
    zero — so the below-quorum check remains the fail-closed gate, and a
    certificate verified against a wholly wrong committee accumulates
    nothing and is rejected there. Rejecting such a signer outright
    instead would make honest chain state fatal: a member that rotated
    its consensus key at the boundary, or one absent from the committee
    snapshot, has its signature in EVERY cert every honest peer serves,
    so every candidate would fail and a node with no persisted prior
    committee would shut itself down for the epoch. It would also let
    any peer kill an otherwise-valid certificate by appending one junk
    signer. A DUPLICATE signer is still fatal: it cannot arise from
    honest chain state and would risk double-counting stake.

## Consuming the certificate

1. **Joiner bootstrap (epoch start)**: a validator that does not hold
   the prior epoch's certificate fetches it from current-committee
   peers (`JoinerBootstrapVerifier`), verifies as above, persists it,
   and installs the network-key outputs it certifies. Outcomes:
   - `Verified` — persist + install.
   - `Rejected` (peers served certificates but NONE verified) — a
     genuine trust-anchor mismatch or eclipse: **fail closed** — the
     node must never anchor on an unverified cert. A single bad peer
     cannot cause this (every peer is tried). Enforcement today: the
     epoch-start bootstrap task logs at error and HALTS the process
     (`fail_closed_shutdown`), rather than limping without a verified
     anchor. The barrier's re-verification failure of a locally
     PERSISTED cert (local DB tampering/corruption — see step 2) halts
     the same way. Because this outcome is chain-derived and
     deterministic, every node in the same position halts identically —
     which is why verification skips a signature it cannot attribute
     rather than rejecting the certificate over it (see above): a defect
     that made honest chain state unverifiable would take out every
     joiner at that epoch at once.
   - `Unavailable` (no peer served one) — benign propagation lag;
     retry.
   A validator that already holds the certificate re-verifies it before
   it anchors anything (a persisted certificate is NEVER trusted
   blindly — defense against local DB tampering/corruption), then
   re-installs certified outputs (idempotent: locally-present digests
   skip the fetch).
2. **Prepare-then-start barrier (every path that starts a validator's
   epoch components)**: before entering epoch E+1, the validator blocks
   until the FULL verified handoff data for epoch E is local: the
   certificate (fetched and verified via the same verifier, anchored once
   per barrier entry) and every certified network-key output blob —
   reconfiguration outputs AND the canonical DKG outputs. Holding the
   certificate does NOT imply holding the outputs (a lagging validator
   can adopt the certificate from a buffered signature quorum without
   ever computing the outputs; a joiner or a freshly-booted process may
   hold neither), so the barrier installs missing outputs by digest.
   This is what prevents stale-share `InvalidParameters` signing failures
   after the boundary. The DKG items are part of the readiness predicate
   deliberately: a local mirror whose digest contradicts the certificate
   (the hydration-clobber shape below) can only be repaired here — the
   installer fetches the cert-pinned bytes from peers and re-caches them,
   and it only runs while the gate reads not-ready. When the gate skipped
   DKG items, a poisoned mirror passed the barrier instantly every epoch
   and stayed wedged permanently.

   THE THREE PATHS. Everything that starts a validator's epoch-specific
   components blocks here first, and nothing else does:
   - the CONTINUING validator at the reconfiguration seam, before it
     restarts consensus and the MPC service for the new epoch;
   - the FULLNODE PROMOTED into the committee at a boundary, before its
     validator components are constructed. This is the node with the
     weakest starting position — it computed none of the epoch's outputs,
     so it typically enters the barrier holding nothing;
   - the process BOOTING (or rebooting) straight into an epoch, before
     the same construction. Consensus startup is spawned from inside
     that construction, so the barrier is what keeps a restarting
     validator out of consensus until its key material is verified and
     local.

   INPUTS (all four, on every path). The anchor epoch — the epoch being
   entered, minus one. That epoch's committee, which signed the
   certificate and against which every signature on it is verified. A set
   of peers to ask for the certificate and the blobs. And the epoch store
   for the epoch being ENTERED, which is where both digest sources are
   read and where fetched outputs are cached.

   On the two reconfiguration paths the anchor epoch's committee and its
   peers come straight from the outgoing epoch store. A booting process
   has no store for the anchor epoch: it resolves that committee from the
   local committee store, falling back to
   `validator_set.previous_committee` on chain (the joiner bootstrap's own
   resolution), and it asks the ENTERING committee's peers — the set it
   can actually dial — exactly as the joiner bootstrap does.

   That chain fallback is the ONE not-ready condition the barrier does not
   wait out indefinitely, and the reason is that waiting cannot fix it:
   the fallback refuses to serve `validator_set.previous_committee` unless
   the on-chain epoch is exactly `anchor_epoch + 1` (otherwise it would
   hand back a committee for the wrong epoch), while the barrier's
   `anchor_epoch` is fixed at boot. Once the chain crosses the next
   boundary the condition is false forever, and a booting node cannot
   re-read the chain — the reconfiguration loop, the admin server and both
   watchdogs all start after node startup returns, which a blocked boot
   barrier delays. So the boot path gives up on that one condition after a
   bounded number of spaced attempts and FAILS STARTUP: the process exits
   without entering the epoch, and its supervisor restarts it into
   whichever epoch the chain has actually reached, where the anchor
   resolves. Every other not-ready condition stays unbounded, because for
   those, waiting is what makes them resolvable.

   Both digest sources are read from the store for the epoch being
   ENTERED, the only store a booting process has. That costs nothing on
   the reconfiguration paths: the reconfiguration digests live in the
   epoch-keyed PERPETUAL slice (keyed by the reconfiguration session's
   own epoch), which is process-wide and reads identically through any
   epoch store. For the DKG digests it is load-bearing: read through the
   entering store, its per-epoch table is empty and the merged view is
   the perpetual canonical mirror — the value the installer repairs. Read
   through an outgoing store, that store's per-epoch table wins, and it
   is exactly what the end-of-epoch hydration may have poisoned.

   SKIPS. A node LEAVING the committee does not prepare — it will never
   use the data. Entering epoch 0 at genesis is skipped: no predecessor
   epoch exists to be handed off from (the same `epoch >= 1` test the
   joiner bootstrap uses).

   Genesis is not always epoch 0, though, and the boot path has to handle
   that. A network can bring its validators up for the first time already
   at epoch 1 — the on-chain initialization advances the system before any
   validator process exists — and then epoch 0 never ran off-chain, minted
   no certificate, and never will. The chain says so directly:
   `validator_set.previous_committee` is EMPTY while the on-chain epoch
   matches. That is an ANSWER, not a failed read, and the barrier treats it
   as the genesis skip one epoch along — enter without a cross-epoch
   anchor, logged loudly, because on an established network the same
   reading would mean the chain lost its previous committee. Conflating it
   with a failed read wedges every validator on the network's own first
   epoch.

   Every certified key must have a `NetworkKeyId → ObjectID` mapping,
   independently of `noa_checkpoints`. Before the MPC manager exists, the
   barrier requests missing blobs through the running syncer's stranded-key
   recovery and derives mappings on rayon. The connector constructor first
   publishes the verified Sui system/coordinator objects that feed the syncer;
   their first publication cannot wait for the epoch execution loop, which
   starts only after the barrier. Changed inputs retry failed
   derivations; unchanged inputs are not spawned repeatedly. Every certified
   DKG and reconfiguration output must have both matching digest rows and
   hash-verified backing bytes in the perpetual store. A digest row alone
   cannot release startup. The material predicate itself requires mappings,
   so registration racing key selection cannot skip verification.

   The certificate's `ValidatorMpcData` items intersected with the entering
   committee must also be durable, hash-matching and structurally decodable.
   The barrier runs prior-cert peer repair inline; it cannot wait on an
   epoch task that starts only after the barrier. An in-memory P2P cache copy
   does not satisfy a missing durable blob.

   THE SIGNING KEY. The barrier resolves the epoch's NOA signing key from
   the certificate and immutable creation metadata (`dkg_at_epoch`) and
   returns it with `Ready` as a fixed constructor input. Missing metadata
   waits. Only a certificate naming no key produces `None`; missing local
   mappings or blobs never turn one validator's epoch into a keyless epoch.

   CRYPTOGRAPHIC PREPARATION. Before consensus replay or live rounds start,
   the MPC service ingests the certified validator bundle, instantiates all
   inherited network-key parameters, decrypts its AHE shares and finishes
   VSS cache derivation. The snapshot uses exact certificate-pinned bytes
   and the entering epoch's access structure: the live overlay can already
   contain the next committee's outputs on a restart. An MPC-inactive
   validator after a seed mismatch retains consensus participation without
   decrypting. Genesis and the first off-chain epoch have no inherited data;
   their own freeze and DKG must run during the epoch. The complete startup
   boundary and remaining dynamic inputs are in
   [`epoch-start-preparation.md`](epoch-start-preparation.md).

   FAIL-CLOSED. A contradicted anchor — peers served certificates and
   none verified, or a locally persisted one that no longer verifies —
   halts the node on every path, and the caller does not start the
   epoch's components. On the boot path the shutdown-signal subscriber is
   not installed until node startup returns, so the barrier also reports
   the halt to its caller, which fails the startup; the node runner exits
   the process on a start failure, so the outcome is the same halt.

   The block is indefinite by design and that has not changed — but it
   now applies to more nodes: an epoch whose certificate was minted on no
   validator (see
   `dev-docs/plans/handoff-barrier-escape-and-pure-close-gate.md`) wedges
   a restarting or joining validator too, not only a continuing one. A
   validator visibly not signing remains the accepted trade against one
   signing with the wrong shares. The operator-facing signals are the same
   on all three paths — the `handoff_prepare_waiting` gauge, the
   `handoff_prepare_retries_total` counter, and a warn that re-states what
   is still missing every ten SECONDS of wall clock (not every Nth retry:
   one retry is a second while only blobs are missing, but as long as the
   anchor fetch's whole attempt budget when no peer is serving the
   certificate, which is exactly when the breakdown is needed) — and they
   work on the boot path because the metrics server starts before node
   startup runs.
3. **Network-key adoption (steady state)**: each epoch, locally-held
   network-key outputs are adopted into the instantiation set only if
   their digests match the prior epoch's certificate
   (`adopt_cert_verified_keys`): a reconfigured key must match BOTH its
   DKG digest and its epoch-specific reconfiguration digest. The DKG
   digest is now stable across epochs (the one-per-key migration above is
   finished), so a mismatch against the prior epoch's certificate is never
   expected. Adoption is skipped either way: an ALREADY-ADOPTED key keeps
   its installed value rather than being dropped, exactly as a moved
   reconfiguration output is tolerated; only an UNADOPTED key
   contradicting the certificate is the security-relevant anomaly worth a
   warn (the output-quorum byte-equality tally remains the guard against a
   divergent output). A certificate READ ERROR skips adoption for the tick
   (retry) — it must
   not be conflated with a genuinely-absent certificate, which is an
   answer: a reconfigured key with no prior certificate is REJECTED
   (its output has no quorum anchor — a certificate is built durably
   every off-chain epoch, so absence alongside a reconfigured overlay
   entry is anomalous), while a DKG-only key (genesis, fresh key)
   adopts its deterministic local DKG output. Chain blob reads are
   gone from this path: v4 keeps chain writes for compatibility, and
   the certificate-gated off-chain copy is the sanctioned steady-state
   read path — the one exception is the un-instantiated
   restart-recovery read (third guard below). (Until issue #1751 the
   v3→v4 rolling upgrade bridged keys whose DKG or last
   reconfiguration ran under v3 by importing their blobs from chain
   and adopting them cert-less; that scaffolding is removed — a
   network with keys DKG'd under v3 can no longer upgrade into v4+.)

   Five adoption guards keep the installed parameter set identical
   across the committee (a validator that installs anything else
   honestly computes byte-divergent MPC outputs and is convicted
   malicious by the output-quorum byte-equality tally — silently
   reducing the committee's fault tolerance):
   - An overlay entry whose reconfiguration output is (transiently)
     EMPTY must not be adopted through the initial-DKG branch while
     the certificate pins a reconfiguration digest for the key:
     DKG-derived parameters are a set the committee never agreed to
     run this epoch. Skip and retry; the overlay re-merges every sync
     tick and the barrier installs the pinned blob by digest.
   - Adopted data whose `current_epoch` metadata differs from the
     manager's epoch is rejected BEFORE the (expensive, ~10s)
     instantiation spawns — a stale chain snapshot at the boundary
     otherwise burns the instantiation and blocks the same key's
     correct data behind the in-flight entry, widening the
     epoch-entry key gap during which sessions park.
   - Stranded-key recovery — two trigger shapes, one mechanism. First
     (joiner / cold start): an overlay entry with NO blobs at all for a
     key DKG'd in a PRIOR epoch, on a validator that holds nothing for
     it. The producer cache can never fill (this validator never
     computed the key's outputs), and the cert-pinned blob install
     (barrier) now runs on every start path but still cannot reach THIS
     key: the certificate names keys by `NetworkKeyId`, the caches are
     keyed by `ObjectID`, and a key this process has never instantiated
     that is not one of the compiled-in deployed keys has no translation
     between the two. The barrier flags this key for the syncer's
     chain-sourced read before startup in every mode. Adoption retains the
     same recovery mechanism for data arriving during the epoch. (Until
     issue #1751 removed the migration chain-read fallback, that fallback
     covered this shape implicitly; the deployed-release churn scenario's
     mirrored joiner — then `v125_churn` — caught the regression.)
     A key DKG'd THIS epoch is excluded — the healthy fresh-key
     bootstrap window. Second (mid-epoch restart, issue #1852). Once this
     epoch's reconfiguration completes, the off-chain copy of a key's
     reconfiguration output is the just-produced NEXT-committee output;
     adoption's produced-this-epoch guard correctly skips it (a running
     validator already holds this epoch's parameters and is only
     pre-staging the boundary flip), but for a validator holding
     nothing — restarted or freshly booted after that completion — the
     skip would strand the key un-instantiated all epoch, parking every
     session on it. When the guard skips a key the validator holds
     NOTHING for (not instantiated, no instantiation in flight, nothing
     adopted — the in-flight/adopted checks keep the healthy
     first-instantiation window out of the set), adoption flags it in a
     shared stranded-key set, and the sync task chain-reads exactly the
     flagged keys: a full read instead of the synthesize-empty fast
     path, serving the CHAIN's canonical current-epoch reconfiguration
     output (never overlaid by the off-chain copy) so adoption and
     instantiation proceed; a confirmed instantiation un-flags the key.
     The DKG blob still prefers the canonical off-chain mirror — the
     digest the certificate pins — because the chain's V1/V2 anchor
     would fail the DKG-digest gate and, via the handoff hydration
     path, file a divergent DKG digest for this epoch's attestation.
     When the validator holds that off-chain copy, the read does not
     fetch the chain's DKG table at all; it fetches that table, whole,
     only when the validator holds no copy.
     The set is empty in every healthy flow — non-validators never run
     adoption at all — so the v4 no-steady-state-chain-read invariant
     holds exactly (asserted by the
     `off_chain_metadata_v4_does_not_read_blobs_from_chain` cluster
     test), and both paths install the identical canonical output for
     the epoch (no fork surface). HISTORICAL RESIDUAL, no longer
     reachable: while the one-per-key canonical migration was in flight, a
     mid-epoch restart during a key's migration epoch was NOT recovered —
     the prior cert pinned the V1/V2 DKG digest while the restarted
     validator's mirror had already flipped to V4 (the pre-migration bytes
     no longer existing locally), so adoption warned and skipped until the
     next epoch's cert pinned V4. It was fail-closed, bounded to that one
     epoch, and left the epoch close unaffected (the validator still voted
     EndOfPublish). The migration has completed on both live networks and
     the machinery that performed the flip is gone, so no epoch can enter
     this state again.
   - Current-epoch validator MPC keys (mid-epoch restart, issue #1879).
     The manager's current-epoch key bundle
     (`validator_mpc_keys_by_party_id` — consumed by the within-epoch
     network DKG and by every VSS presign/sign public input) is sourced
     from the prior cert's `ValidatorMpcData` items ∩ current committee,
     assembled against the perpetual blob store
     (`try_ingest_current_epoch_keys_from_prior_handoff_cert`). The
     cert set IS the committee-agreed value of this epoch's bundle: it
     pins the prior epoch's frozen set, which is what the boundary-window
     delivery hands every continuing validator, and blobs are
     content-addressed, so the rebuild is byte-identical — and unlike
     the boundary window's process-local watch channel it survives a
     mid-epoch restart. With a cert present the freeze-gated channel
     delivery is NEVER consulted: post-freeze it carries the CURRENT
     epoch's frozen set, a possible strict superset of the boundary set
     (a late-attested joiner), and ingesting that superset would
     byte-diverge this validator's VSS presign inputs from the
     committee's. The channel remains the source only for the
     chain-true no-cert epochs (genesis, the first off-chain-enabled
     epoch), where the epoch's own freeze is the only agreed set. A
     cert READ ERROR retries without falling back to the channel; a
     missing cert-pinned blob defers ingestion (retry as propagation
     converges), never downgrades to the channel bundle. The deferral
     has an active repair (issue #1881): each per-epoch peer-blob
     fetcher pass also fetches the prior cert's `ValidatorMpcData`
     blobs missing locally from committee peers (any holder is
     authoritative — content-addressed, verified against the
     quorum-signed cert digest) into the perpetual store, so a store
     that never held a long-dark carried-forward member's blob heals
     instead of deferring forever; the missing count is exported as
     `ika_dwallet_mpc_prior_cert_blobs_missing`.
   - The hydration-clobber variant (issue #1852, never-instantiated
     shape) and its three defenses. Post-restart, until the per-epoch
     blob source installs, the sync task's full chain read publishes an
     overlay whose DKG blob is the chain's ORIGINAL V1/V2 anchor; with
     no later refetch trigger that overlay used to sit in the watch
     channel all epoch, and the end-of-epoch hydration pass cached it —
     overwriting the DURABLE perpetual canonical mirror. Every later
     epoch then failed the DKG-digest gate above before reaching the
     produced-this-epoch guard (so the stranded-key recovery never
     fired), permanently: the barrier read ready without checking DKG
     items, so its installer never repaired the mirror. Defenses, each
     independently sufficient for its layer: (1) hydration is
     fill-absence only — it never overwrites an existing per-key DKG
     digest (the instantiation mirror and the cert-anchored barrier
     install are strictly more authoritative than the overlay
     snapshot); (2) the sync task clears its per-key fetch memo
     whenever the blob-source identity changes, so a source-less
     chain-read overlay is re-merged within a tick of the install
     instead of persisting; (3) the barrier verifies and repairs DKG
     items (see the barrier section) — the only layer that heals an
     already-poisoned mirror.

## The network-owned-address signing key

The certificate has a fourth consumer, and the barrier evaluates it. The
epoch's network-owned-address (NOA) signing key — the network encryption key
every NOA sign demand's presign is drawn under and every NOA sign session
runs on — is a pure function of the prior epoch's certificate, fixed for the
epoch, resolved by the prepare-then-start barrier on every path that starts
a validator's epoch components, and handed to the MPC manager as a
constructor input (`dwallet_mpc::network_owned_address_signing_key::select`).
Nothing announces a choice. The rule: among the keys the epoch-E certificate
names (its `NetworkDkgOutput` items), the key with the largest
`dkg_at_epoch`, ties broken by the smaller `NetworkKeyId`, is epoch E+1's
NOA signing key. The certificate is the SOLE input to eligibility: a key
created by DKG during E+1 is not in that certificate and waits until E+2, and
an epoch with no certificate (genesis, or the first epoch of a fresh network)
has no NOA signing key — NOA signing waits for the first handoff.

The rule needs two local inputs. `dkg_at_epoch` is chain metadata, read from
the network-key syncer's overlay (every on-chain key, published within a
tick); a certified key whose metadata is not local yet is a not-ready
condition, and the barrier waits for it like any other. The `NetworkKeyId ->
ObjectID` translation is the process-global mapping: seeded with the
deployed keys, registered at instantiation or by the background derivation,
and — so that a restart does not lose it — written to the perpetual store
(`network_key_ids_by_object_id`) by the MPC manager and loaded back at boot
before the barrier runs. A certified key with no translation blocks startup while the barrier requests missing blobs and
runs the same identity derivation the adoption pass uses. A restart with no
persisted mapping repeats that recovery and resolves the same key before
replaying rounds. Missing local data is never converted to a keyless epoch:
NOA and global requests share a presign pool, so sitting out NOA assignments
would make later global checkpoints and post-restart assignments diverge.
Only the absence of certified keys produces a keyless epoch uniformly.
The internal presign pool's NOA pool-parameter role
and the presign-demand drain both read the manager's fixed key
(`internal-presign-pool.md`, "Which pool a demand draws from"). Under
`noa_checkpoints` OFF the pool role keeps the previous rule — the oldest
locally adopted key — so the live protocol version's internal-presign
sequence numbers do not move.

## Key invariants

1. One handoff per epoch, attested at EndOfPublish, verified against
   the signing (prior) committee only, kept forever.
2. EndOfPublish vote counting is independent of attestation
   verification — a malformed or mismatched bundled attestation can
   never block epoch advance by suppressing votes.
3. Every attestation digest source is consensus-anchored (epoch-keyed
   reconfiguration slice, frozen mpc-data set), so honest validators
   sign byte-identical attestations.
4. Fail closed on contradiction (`Rejected`, persisted-cert
   re-verification failure); fail open with retry on absence
   (`Unavailable`, read errors). The freeze is a cert CONSUMER too:
   `prior_epoch_mpc_data_digests` (carry-forward source) reads the prior
   cert's `ValidatorMpcData` items, and a READ ERROR there PROPAGATES —
   the commit fails and replays on restart — rather than degrading to an
   empty (shrunken) carry-forward map that would diverge this validator's
   frozen set from its peers'. An empty map is returned only for the
   chain-true no-cert epoch (genesis; historically also the v3→v4
   boundary epochs). The committee-uniformity of that empty-map case rests
   on invariant 5 holding on EVERY consensus-start path, which it now does:
   the barrier is wired into all three, so a validator cannot reach the
   freeze without the prior epoch's certificate — a joiner can no longer
   race its bootstrap fetch and freeze absent-cert. Both flavors of that
   fork (read error and absent cert) are closed.
5. The barrier guarantee: no validator participates in epoch E+1
   sessions without locally holding the verified epoch-E handoff
   artifacts. Enforced on all three paths that start a validator's
   epoch-specific components — the continuing-validator reconfigure
   seam, fullnode→validator promotion, and process startup into an
   epoch. The only no-anchor case is an epoch with no predecessor off-chain
   (genesis or the first off-chain epoch). Every certified key's mapping and
   material are ready before consensus starts in every mode. Active MPC
   validators also finish parameter and share preparation before that point;
   intentionally MPC-inactive validators still participate in consensus.
6. The network-owned-address signing key is a function of the prior
   epoch's certificate alone, resolved by the barrier and fixed for the
   epoch: no validator announces a choice, a key created after the
   certificate waits one epoch, and every validator resolves the same key
   (or all resolve no key) before consensus replay or live rounds start.

Code anchors: `crates/ika-types/src/handoff.rs` (types),
`crates/ika-core/src/handoff_cert.rs` (aggregation + verification),
`crates/ika-core/src/authority/authority_per_epoch_store.rs`
(EndOfPublish V2 processing, deferred close, epoch-keyed digest slice),
`crates/ika-core/src/epoch_tasks/handoff_signature_sender.rs`,
`crates/ika-core/src/epoch_tasks/joiner_bootstrap_verifier.rs`,
`crates/ika-node/src/lib.rs` (bootstrap at epoch start, and the
prepare-then-start barrier — `wait_for_handoff_data_ready`,
`prepare_handoff_anchor`, `all_cert_network_key_outputs_held_locally`,
`AnchorCommittee`, and its three call sites),
`crates/ika-core/src/dwallet_mpc/mpc_manager.rs`
(`adopt_cert_verified_keys`).
