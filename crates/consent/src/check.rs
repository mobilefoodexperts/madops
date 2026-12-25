// Copyright (c) 2026 Hachly Limited and contributors
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms: see LICENSE-EXCEPTION.md and NOTICE

use madops_base::json::iso_ms;
use serde_json::{Value, json};

use crate::businesses::Business;
use crate::channels::{Reach, channel_of};
use crate::contacts::{ContactInfo, Dest};
use crate::ledger::{Asked, EntryRow, carrier_block, consent_covers, standing_withdrawal};

pub struct Planned<'a> {
    pub channel: &'a str,
    pub purpose: &'a str,
    pub at: i64,
}

pub struct Facts<'a> {
    pub business: &'a Business,
    pub contact: Option<&'a ContactInfo>,
    pub holders_dnd: &'a [String],
    pub destination: Option<&'a Dest>,
    pub hash: Option<&'a str>,
    pub entries: &'a [EntryRow],
    pub informational_span: bool,
}

struct Refused {
    refusal: &'static str,
    rule: &'static str,
    message: String,
    fix: Option<&'static str>,
}

pub fn decide(facts: &Facts<'_>, planned: &Planned<'_>) -> Value {
    let at = iso_ms(planned.at);
    match refusal_of(facts, planned) {
        Some(r) => json!({
            "sendingBusinessId": facts.business.id,
            "at": at,
            "allowed": false,
            "refusal": r.refusal,
            "rule": r.rule,
            "message": r.message,
            "fix": r.fix,
        }),
        None => json!({
            "sendingBusinessId": facts.business.id,
            "at": at,
            "allowed": true,
            "refusal": null,
            "rule": null,
            "message": "Allowed: no opt-out or Do Not Disturb stands against it.",
            "fix": null,
        }),
    }
}

fn refusal_of(facts: &Facts<'_>, planned: &Planned<'_>) -> Option<Refused> {
    let channel = channel_of(planned.channel);
    let (Some(_), Some(hash)) = (facts.destination, facts.hash) else {
        let what = match channel.reach {
            Reach::Email => "email address".to_owned(),
            Reach::Phone => "phone number".to_owned(),
            Reach::Handle => format!("{} handle, phone number or email address", planned.channel),
        };
        return Some(Refused { refusal: "no-destination", rule: "no-destination", message: format!("The Contact has no {what} to reach."), fix: Some("Add one to the Contact first.") });
    };
    if planned.channel == "sms" || planned.channel == "mms" {
        if let Some(block) = carrier_block(facts.entries, hash) {
            return Some(Refused {
                refusal: "withdrawn",
                rule: "carrier-opt-out",
                message: format!("The person opted out by replying STOP ({}), so the carrier blocks texts to this number until they text START.", iso_ms(block.at)),
                fix: Some("Only the person can lift it, by texting START to your number. Consent given again on a form does not."),
            });
        }
    }
    let asked = Asked { channel: planned.channel, purpose: planned.purpose, informational_span: facts.informational_span };
    if let Some(withdrawal) = standing_withdrawal(facts.entries, &asked) {
        let how = withdrawal.words.as_deref().filter(|w| !w.is_empty()).map_or_else(String::new, |w| format!(" (\"{w}\")"));
        let what = if planned.purpose == "marketing" { "marketing".to_owned() } else { planned.purpose.replacen("informational:", "", 1) };
        return Some(Refused {
            refusal: "withdrawn",
            rule: "opt-out",
            message: format!("The person opted out of {what} on {} by {}{how}.", &iso_ms(withdrawal.at)[..10], withdrawal.source),
            fix: Some("Only the person's own act lifts it: a form they fill in or sign, or a keyword reply."),
        });
    }
    if facts.contact.is_some_and(|c| c.dnd.iter().any(|d| d == channel.dnd)) {
        return Some(Refused {
            refusal: "dnd",
            rule: "dnd",
            message: format!("Do Not Disturb (DND) is on for {} on this Contact.", channel.dnd),
            fix: Some("A User can turn Do Not Disturb off on the Contact; it never lifts an opt-out."),
        });
    }
    if facts.contact.is_none() && facts.holders_dnd.iter().any(|d| d == channel.dnd) {
        let what = if channel.reach == Reach::Email { "email address" } else { "number" };
        return Some(Refused {
            refusal: "dnd",
            rule: "dnd",
            message: format!("Do Not Disturb (DND) is on for {} on a Contact who holds this {what}.", channel.dnd),
            fix: Some("A User can turn Do Not Disturb off on that Contact; it never lifts an opt-out."),
        });
    }
    // MADOS_TEXT_MARKETING_CONSENT=required: a marketing text goes only to a number whose holder's yes is on record.
    // US and Canadian law ask for it. Replies, booking notices and other informational texts are not held to it.
    if (planned.channel == "sms" || planned.channel == "mms")
        && planned.purpose == "marketing"
        && consent_required()
        && !facts.entries.iter().any(|e| e.destination_hash == hash && consent_covers(e, planned.channel, planned.purpose))
    {
        return Some(Refused {
            refusal: "withdrawn",
            rule: "no-consent",
            message: "This person has not agreed to marketing texts, so none is sent.".to_owned(),
            fix: Some("They can agree with the consent box on a form. A reply you type yourself still goes."),
        });
    }
    None
}

fn consent_required() -> bool {
    static REQUIRED: std::sync::LazyLock<bool> = std::sync::LazyLock::new(|| std::env::var("MADOS_TEXT_MARKETING_CONSENT").as_deref() == Ok("required"));
    *REQUIRED
}
