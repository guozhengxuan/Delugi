//! Shared view-change rules for both integrated Autobahn profiles.
//! Autobahn §5.3, §5.4 and Appendix A.1. Slots and views start at one in the artifact.
use super::*;

// Every lane starts at height one. Compact the contiguous prefix only, so a
// reordered header may still receive its first vote but never a second vote.
#[derive(Default)]
pub(super) struct LaneVotes(HashMap<PublicKey, (Height, HashSet<Height>)>);

impl LaneVotes {
    pub(super) fn record(&mut self, author: PublicKey, height: Height) -> bool {
        let (through, later) = self.0.entry(author).or_default();
        if height <= *through {
            return false;
        }
        if height != *through + 1 {
            return later.insert(height);
        }
        *through = height;
        while let Some(next) = through.checked_add(1) {
            if !later.remove(&next) {
                break;
            }
            *through = next;
        }
        true
    }
}

fn reap_completed(handlers: &mut HashMap<Height, Vec<CancelHandler>>) {
    // These ACKs have no application payload. Never cancel a live message
    // merely because another lane advanced its height.
    handlers.retain(|_, pending| {
        pending.retain_mut(|rx| {
            matches!(
                rx.try_recv(),
                Err(tokio::sync::oneshot::error::TryRecvError::Empty)
            )
        });
        !pending.is_empty()
    });
}

fn retire_slot_entries<K, V>(entries: &mut HashMap<(Slot, K), V>, slot: Slot) {
    entries.retain(|(s, _), _| *s != slot);
}

impl Core {
    pub(super) fn reap_acks(&mut self) {
        // The artifact's retired HotStuff feedback channel has no producer.
        // Delivery acknowledgement is independent of lane height or the
        // existence of new decisions. Do not expire unresolved sends by age.
        reap_completed(&mut self.cancel_handlers);
        reap_completed(&mut self.consensus_cancel_handlers);
    }

    // A valid COMMIT also proves the predecessor's PREPARE. A local PREPARE
    // can still be waiting for a lane tip when CONFIRM closes its vote. In
    // that case FirstViewTickets starts the successor timer at COMMIT, but
    // there is no proposal ticket to wake. Use the *installed* decision once
    // its tips are available, keeping the regular coverage and k checks.
    pub(super) fn queue_decided_predecessor(&mut self, decision: &ConsensusMessage) -> bool {
        let ConsensusMessage::Commit {
            slot,
            view,
            proposals,
            ..
        } = decision
        else {
            return false;
        };
        let Some(next) = slot.checked_add(1) else {
            return false;
        };
        if !self.voting_open(next, 1)
            || self.already_proposed_slots.contains(&next)
            || self.leader_elector.get_leader(next, 1) != self.name
            || self.committed_slots.get(slot).map(|qc| &qc.proposals) != Some(proposals)
        {
            return false;
        }
        // Legacy QCs omit the cut. A bare forwarded QC in that mode cannot
        // authorize a ticket without the original leader's signed request.
        if !crypto::threshold::enabled()
            && self.commit_auth.get(slot).map(|(pk, _)| *pk)
                != Some(self.leader_elector.get_leader(*slot, *view))
        {
            return false;
        }
        // Replace a waiting PREPARE (possibly from an old view) with the
        // certified cut. The decision is only a local ticket, never a vote.
        self.prepare_tickets.retain(|ticket| {
            !matches!(ticket,
                ConsensusMessage::Prepare { slot: s, .. }
                | ConsensusMessage::Commit { slot: s, .. } if s == slot)
        });
        self.prepare_tickets.push_back(decision.clone());
        true
    }

    pub(super) fn retire_decided_slot(&mut self, slot: Slot) {
        // Commits can arrive out of order, even within a pipeline stripe.
        // Keep the decision and its authentication for tickets and repair.
        debug_assert!(self.committed_slots.contains_key(&slot));
        retire_slot_entries(&mut self.consensus_instances, slot);
        retire_slot_entries(&mut self.qc_makers, slot);
        retire_slot_entries(&mut self.tc_makers, slot);
        self.consensus_cancel_handlers.remove(&slot);
        self.views.remove(&slot);
    }

    async fn answer_timeout(&mut self, slot: Slot, recipient: PublicKey) -> DagResult<()> {
        if let (Some(decision), Some((author, sig))) =
            (self.committed_slots.get(&slot), self.commit_auth.get(&slot))
        {
            // Replay the original signed request, not a newly signed cut or
            // an unauthenticated wrapper. The ordinary receiver verifies both
            // the original signature and the native commit certificate.
            let request = ConsensusRequest {
                author: *author,
                sig: sig.clone(),
                message: transform_commitQC(decision.clone()),
            };
            self.relay_decision(recipient, request).await?;
        }
        Ok(())
    }

    pub(super) async fn answer_pending_timeouts(&mut self, slot: Slot) -> DagResult<()> {
        // A timeout may reach us immediately before the leader's last commit.
        if let Some(waiters) = self.commit_waiters.remove(&slot) {
            for recipient in waiters {
                self.answer_timeout(slot, recipient).await?;
            }
        }
        Ok(())
    }

    fn current_view(&self, slot: Slot) -> View {
        self.views.get(&slot).copied().unwrap_or(1)
    }

    pub(super) fn voting_open(&self, slot: Slot, view: View) -> bool {
        self.first_view_tickets.open(
            slot,
            view,
            self.current_view(slot),
            self.committed_slots.contains_key(&slot),
        )
    }

    // Applies both to incoming shares and to the local fast-path timer.
    // A completed QC can still be delivered after a timeout.
    pub(super) fn collecting(&self, message: &ConsensusMessage) -> bool {
        match message {
            ConsensusMessage::Prepare { slot, view, .. }
            | ConsensusMessage::Confirm { slot, view, .. } => {
                self.voting_open(*slot, *view)
                    && self.leader_elector.get_leader(*slot, *view) == self.name
            }
            ConsensusMessage::Commit { .. } => false,
        }
    }

    fn advance_view(&mut self, slot: Slot, view: View) {
        let old = self.current_view(slot);
        if old >= view {
            return;
        }
        self.views.insert(slot, view);
        // A certified view supersedes earlier timeout reports. Avoid a full
        // round of redundant repair replies after a successful view change.
        self.commit_waiters.remove(&slot);
        self.timers.remove(&(slot, old));
        self.tc_makers.remove(&(slot, old));
        if self.timers.insert((slot, view)) {
            let delay = self.calculate_timeout(slot, view);
            self.timer_futures
                .push(Box::pin(Timer::new(slot, view, delay)));
        }
    }

    // Validate the complete ticket before changing any local state. A TC in a
    // PREPARE also justifies catching up to its view on a lagging replica.
    pub(super) fn valid_request(&mut self, msg: &ConsensusMessage, author: PublicKey) -> bool {
        let (slot, view, proposals) = match msg {
            ConsensusMessage::Commit { .. } => return verify_commit(msg, &self.committee),
            ConsensusMessage::Prepare {
                slot,
                view,
                proposals,
                ..
            }
            | ConsensusMessage::Confirm {
                slot,
                view,
                proposals,
                ..
            } => (*slot, *view, proposals),
        };
        if slot == 0
            || slot.checked_add(self.k).is_none()
            || slot.checked_add(view).is_none()
            || view < self.current_view(slot)
            || self.first_view_tickets.closed(slot, view)
            || self.committed_slots.contains_key(&slot)
            || self.leader_elector.get_leader(slot, view) != author
            || proposals.len() != self.committee.size()
            || proposals.keys().any(|key| self.committee.stake(key) == 0)
        {
            return false;
        }
        match msg {
            ConsensusMessage::Prepare { tc, qc_ticket, .. } => {
                if !self.first_view_tickets.can_prepare(slot, view) {
                    return false;
                }
                if let Some(tc) = tc {
                    if tc.slot != slot
                        || tc.view.checked_add(1) != Some(view)
                        || tc.verify(&self.committee).is_err()
                    {
                        return false;
                    }
                    let winning = tc.get_winning_proposals(&self.committee);
                    if !winning.is_empty() && &winning != proposals {
                        return false;
                    }
                } else {
                    if view != 1 {
                        return false;
                    }
                    if slot > self.k && !self.committed_slots.contains_key(&(slot - self.k)) {
                        let Some(ticket) = qc_ticket else {
                            return false;
                        };
                        if ticket.slot != slot - self.k
                            || !verify_commit(&transform_commitQC(ticket.clone()), &self.committee)
                        {
                            return false;
                        }
                    }
                }
            }
            ConsensusMessage::Confirm { .. } => {
                if self.first_view_tickets.has_confirmed(slot, view)
                    || !verify_confirm(msg, &self.committee)
                {
                    return false;
                }
            }
            ConsensusMessage::Commit { .. } => unreachable!(),
        }
        self.advance_view(slot, view);
        true
    }

    // Sign a single immutable report per view. Publish the closure before the
    // signature-service await, including when joining f+1 other reporters.
    async fn report_timeout(&mut self, slot: Slot, view: View) -> Option<Timeout> {
        if self.committed_slots.contains_key(&slot)
            || view < self.current_view(slot)
            || !self.first_view_tickets.close(slot, view)
        {
            return None;
        }
        self.timers.remove(&(slot, view));
        warn!(
            "Timeout reached for slot {}, view {}, leader {}",
            slot,
            view,
            self.leader_elector.get_leader(slot, view)
        );
        let timeout = Timeout::new(
            slot,
            view,
            self.high_qcs.get(&slot).cloned(),
            self.high_proposals.get(&slot).cloned(),
            self.name,
            self.signature_service.clone(),
        )
        .await;
        self.broadcast_timeout(&timeout).await;
        Some(timeout)
    }

    pub(super) async fn local_timeout_round(&mut self, slot: Slot, view: View) -> DagResult<()> {
        if self.timers.contains(&(slot, view)) && self.voting_open(slot, view) {
            if let Some(timeout) = self.report_timeout(slot, view).await {
                self.handle_timeout(&timeout).await?;
            }
        }
        Ok(())
    }

    pub(super) async fn handle_timeout(&mut self, timeout: &Timeout) -> DagResult<()> {
        let (slot, view) = (timeout.slot, timeout.view);
        if self.committed_slots.contains_key(&slot) {
            if timeout.author != self.name {
                timeout.verify(&self.committee)?;
                self.answer_timeout(slot, timeout.author).await?;
            }
            return Ok(());
        }
        if view < self.current_view(slot) {
            return Ok(());
        }
        timeout.verify(&self.committee)?;
        if timeout.author != self.name {
            self.commit_waiters
                .entry(slot)
                .or_default()
                .insert(timeout.author);
        }
        let maker = self
            .tc_makers
            .entry((slot, view))
            .or_insert_with(TCMaker::new);
        let mut tc = maker.append(timeout.clone(), &self.committee)?;
        if tc.is_none() && maker.should_relay(&self.committee, self.name) {
            if let Some(own) = self.report_timeout(slot, view).await {
                // Same verification as a local timer and a received TIMEOUT.
                own.verify(&self.committee)?;
                tc = self
                    .tc_makers
                    .get_mut(&(slot, view))
                    .ok_or(DagError::InvalidQCTicket)?
                    .append(own, &self.committee)?;
            }
        }
        if let Some(tc) = tc {
            self.enter_certified_view(&tc).await?;
        }
        Ok(())
    }

    pub(super) async fn handle_tc(&mut self, tc: &TC) -> DagResult<()> {
        tc.verify(&self.committee)
            .map_err(|_| DagError::InvalidQCTicket)?;
        self.enter_certified_view(tc).await
    }

    async fn enter_certified_view(&mut self, tc: &TC) -> DagResult<()> {
        if tc.view < self.current_view(tc.slot) || self.committed_slots.contains_key(&tc.slot) {
            return Ok(());
        }
        let next = tc.view + 1;
        self.advance_view(tc.slot, next);
        if self.voting_open(tc.slot, next)
            && self.name == self.leader_elector.get_leader(tc.slot, next)
        {
            let prepare = ConsensusMessage::Prepare {
                slot: tc.slot,
                view: next,
                tc: Some(tc.clone()),
                qc_ticket: None,
                proposals: tc.get_winning_proposals(&self.committee),
            };
            if self.use_ride_share {
                self.tx_info
                    .send(prepare)
                    .await
                    .map_err(|_| DagError::InvalidQCTicket)?;
            } else {
                self.send_consensus_req(prepare).await?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "recovery_tests.rs"]
mod recovery_tests;
