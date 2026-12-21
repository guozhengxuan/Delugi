# Compact VOTE and on-demand descriptor recovery

This addendum replaces the proactive descriptor forwarding step in Delugi’s
metadata delivery lemma (§6, `ord:delivery`) for the opt-in compact V5
`recovery` profile with history lag three. The profile is bound into the
signing context. The pinned manuscript describes the original variant.

## Protocol

Let $f\ge 1$, $n\ge 3f+1$ and $q=n-f$. At most $f$ replicas are Byzantine.
Count distinct authenticated signers in the same protocol instance and
configuration. Assume unforgeable signatures, collision-resistant hashes,
canonical encodings, reliable authenticated links between correct replicas
with arbitrary reordering, process-lifetime retention and fair service.
Self-delivery is immediate.

The leader multicasts a signed header $H$ and $(x,\Pi,D_r)$. The unsigned
header binds the round $r$, hashes of the frontier descriptor $x$, availability
witness $\Pi$ and history $D_r$, and the exact decision summary. Its digest
$d$ identifies the proposal independently of the signature bytes.

A correct voter validates the entire proposal, including $Q(r,x,\Pi)$ and
the history, and applies the usual entry, outcome and single-vote guards.
Before sending, it retains $H$ and $x$ under $(r,d)$ for future requests.
It multicasts the original signed `VOTE(r,d)` with the signed $H$, omitting $x$.
Receivers authenticate the vote and the leader header independently. A bad
attachment cannot suppress a valid vote or establish a different binding.

On first classifying `Commit(r,d)`, directly or indirectly, a correct
replica missing $x$ queues one authenticated `GET_DESCRIPTOR(r,d)` broadcast
to all peers. It sends as soon as enabled unless $x$ has arrived in the
meantime. Neither the signed header nor cursor entry is a prerequisite.
Each correct voter for that exact pair replies
once per authenticated requester by authenticated unicast of
`DESCRIPTOR(signed leader header, x)`, even after closure or delivery.
The requester verifies the leader signature, matches the round and header
digest to the pending pair, and checks the descriptor size and hash against
the protocol limit and signed header. The first matching reply
or intervening valid local evidence supplies the metadata and wakes the
resolver. Invalid or unrelated replies leave the request pending.

## Metadata delivery lemma

Every direct or indirect commitment to $(r,d)$ has at least $q-f$ correct
voters who retain the same descriptor. Every correct replica that classifies
the commitment eventually obtains the matching signed header and descriptor,
even if all Byzantine replicas withhold replies. Compact votes preserve
agreement, protected proposal commitment and ordered delivery.

**Proof.** A direct certificate contains $q$ matching `CER` signatures,
including a correct signer. Trace the first correct `CER` in the causal past
of this evidence. Amplification from $f+1$ matching `CER` signatures would
require an earlier correct signer. Thus a quorum of $q$ matching votes
already existed. The argument also covers a direct certificate learned
inside a certified base, irrespective of the observer’s local outcome.

For an indirect commitment, descend through the rounds of a finite backward
scan. A positive decision at $r$ comes from a committed anchor $a\ge r+3$.
By induction the anchor has a vote quorum. A correct anchor voter checked
$D_a$ and its exact projection into the signed summary. Hence the positive
entry for $(r,d)$ has a valid `CER` proof, whether it is the pivot or a
neighbor of the pivot. Its trigger contains $q$ votes or $f+1$ matching
`CER` signatures. The same causal argument yields a vote quorum at $r$,
even if the resolving replica sees only the anchor header.

At least $q-f=n-2f\ge f+1$ of those voters are correct. Each retains $x$
before voting and multicasts the signed header. Two vote quorums intersect
in at least $2q-n>f$ identities, so distinct digests cannot both qualify.
The header digest and descriptor hash bind a unique $x$, so one matching
reply suffices. A replica that amplified a `CER` may lack $x$, and the
requester may never see the underlying vote quorum. Broadcasting reaches
all correct voters in either case.

The correct voters already held $x$ when the evidence for classification
was formed. A correct requester missing $x$ cannot itself be one of these
voters. Its single request therefore reaches at least $q-f$ other correct
holders, each able to respond immediately. Authentication prevents a faulty
peer from exhausting another replica’s one reply. Reliable links and fair
service deliver a matching reply even if every Byzantine peer remains
silent. The reply carries the leader’s signed header, so the requester can
verify it before receiving any compact vote. A valid matching proposal
that arrives first supplies the same bytes.

Reliable delivery brings each committed header to all correct replicas.
The backward scan uses only the header of a committed anchor. It can
therefore resolve earlier rounds while descriptors are missing. Under
Delugi’s progress and protected-leader hypotheses, round-robin rotation
yields arbitrarily late triples of consecutive direct commits. For a triple
starting at $s$, descend from $s-1$ to $1$. Once the larger rounds through
$s+2$ have resolved and their committed headers have arrived, the first
non-skipped anchor from $r+3$ is committed by $s+2$ and its summary covers
$r$ by the history coverage lemma. Thus every fixed prefix resolves.

Advance the cursor by induction over that prefix. It passes a skip and
waits at each commitment for the matching header and descriptor, which
eventually arrive, then emits `Deliver(r,d,x)` once. Neither exclusion
proof can pass a commitment, since both rule out every vote quorum.
Recovery messages provide no vote, history report or quorum credit.
A reply alone cannot validate a proposal, open a proposal-dependent progress
gate, authorize a skip or supply the direct certificate required for base
reuse. Thus the original certification, exclusion and agreement arguments
still apply. Batch retrieval and verified output follow descriptor delivery
as before.

For timing, assume that correct sends after GST arrive within $\delta$,
including serialization, and that enabled sends and local work take zero
time. For a missing descriptor at local classification time
$u\ge\mathrm{GST}$, a correct voter receives the request by $u+\delta$
and the requester has both $H$ and $x$ by $u+2\delta$. This bounds recovery
of that descriptor alone. Earlier cursor positions can still block release.
For a correct leader that atomically signs and multicasts the proposal at
$p\ge\mathrm{GST}$, every correct replica receives $x$ by $p+\delta$.
A decision may overtake that proposal and trigger a request at $u\ge p$.
Even without a reply, the remaining wait for $x$ is then at most
$\max(0,p+\delta-u)$. Thus reordering can cause a request and a brief
wait even with a correct leader. Only a Byzantine
leader that withholds or delays valid proposal data from a replica can
make that replica rely on recovery beyond the timely multicast bound.
For correct $L(r)$ and $r>r_{\mathrm{GST}}+3$, direct commitment still
occurs by $p+3\delta$ under synchronized entry with `PROG(r)` enabled
and by $p+5\delta$ otherwise. Pre-GST sends have only eventual delivery.
$\square$
