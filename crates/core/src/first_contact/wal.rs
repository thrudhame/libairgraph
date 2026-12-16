//! Private snapshot rows. Rebuild the derived keys from their stable inputs.
use super::*;
use crate::contract::WallTime;
use std::time::Duration;

#[derive(Debug)]
pub struct OutboundKnock {
    pub started: WallTime,
    pub thread: KnockThread,
}

impl OutboundKnock {
    pub(crate) fn in_window(&self, now: WallTime) -> bool {
        now >= self.started && now < self.post_until()
    }

    pub(crate) fn post_until(&self) -> WallTime {
        let seconds = self.thread.offer.terms.window_hours.saturating_mul(3600);
        WallTime(self.started.0.saturating_add(Duration::from_secs(seconds)))
    }

    pub(crate) fn value(&self) -> Value {
        let thread = &self.thread;
        Value::Array(vec![
            Value::Uint(self.started.0.as_secs()),
            thread.recipient.value(),
            Value::Array(thread.offer.fields()),
            b(thread.ephemeral.as_bytes()),
            b(thread.pq_seed.as_bytes()),
            b(&thread.ct_1),
            b(thread.pq_1.as_bytes()),
        ])
    }

    pub(crate) fn restore(value: &Value, local: &SelfIdentity) -> Result<Self, WireError> {
        let a = tuple(value, 7)?;
        let bad = |_| WireError::Schema("outbound knock authority");
        let recipient = Card::from_value(&a[1])?;
        let offer = KnockOffer::from_fields(tuple(&a[2], 10)?)?;
        validate_offer(&offer, recipient).map_err(bad)?;
        let ephemeral = EphemeralSecret::from_bytes(Secret::new(a[3].fixed()?));
        let pq_seed = Secret::<64>::new(a[4].fixed()?);
        let pq = PqCompanion::from_seed(Secret::new(*pq_seed.as_bytes()));
        if offer.sender != local.card()
            || offer.cert != local.local().cert
            || ephemeral.public_key().as_bytes() != &offer.ephemeral_public
            || pq.public_key() != &offer.pq_public
        {
            return Err(WireError::Schema("outbound knock ownership"));
        }
        let ct_1 = a[5].fixed()?;
        let pq_1 = Secret::new(a[6].fixed()?);
        let public = PersonaPublic::from_ed25519(&recipient.persona_pub).map_err(bad)?;
        let es = ephemeral.agree_persona(&public).map_err(bad)?;
        let keys = KnockKeys::derive(
            hash_canonical(&recipient.value()).map_err(bad)?,
            &ct_1,
            &offer,
            &es,
            &pq_1,
        )
        .map_err(bad)?;
        Ok(Self {
            started: WallTime(Duration::from_secs(a[0].uint()?)),
            thread: KnockThread {
                recipient,
                offer,
                ephemeral,
                pq_seed,
                ct_1,
                pq_1,
                keys,
            },
        })
    }
}

#[derive(Debug)]
pub struct InboundKnock {
    pub received: WallTime,
    pub opened: OpenedKnock,
}

impl InboundKnock {
    pub(crate) fn value(&self) -> Value {
        Value::Array(vec![
            Value::Uint(self.received.0.as_secs()),
            Value::Uint(self.opened.posted_epoch),
            Value::Array(self.opened.offer.fields()),
            b(&self.opened.ct_1),
            b(self.opened.pq_1.as_bytes()),
        ])
    }

    pub(crate) fn restore(value: &Value, local: &SelfIdentity) -> Result<Self, WireError> {
        let a = tuple(value, 5)?;
        let received = WallTime(Duration::from_secs(a[0].uint()?));
        let posted_epoch = a[1].uint()?;
        let offer = KnockOffer::from_fields(tuple(&a[2], 10)?)?;
        let ct_1 = a[3].fixed()?;
        let pq_1 = Secret::new(a[4].fixed()?);
        let bad = |_| WireError::Schema("inbound knock authority");
        validate_offer(&offer, local.card()).map_err(bad)?;
        let es = agree_persona_ephemeral(
            &local.local().persona_seed,
            &EphemeralPublic::from_bytes(offer.ephemeral_public),
        )
        .map_err(bad)?;
        let keys = KnockKeys::derive(
            hash_canonical(&local.card().value()).map_err(bad)?,
            &ct_1,
            &offer,
            &es,
            &pq_1,
        )
        .map_err(bad)?;
        Ok(Self {
            received,
            opened: OpenedKnock {
                offer,
                posted_epoch,
                ct_1,
                pq_1,
                keys,
            },
        })
    }
}
