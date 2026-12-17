//! Shared view-change rules for both integrated Autobahn profiles.
//! Autobahn §5.3, §5.4 and Appendix A.1. Slots and views start at one in the artifact.
use super::*;

impl Core {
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
        if view < self.current_view(slot) || self.committed_slots.contains_key(&slot) {
            return Ok(());
        }
        timeout.verify(&self.committee)?;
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
