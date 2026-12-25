// Copyright (c) 2026 Hachly Limited and contributors
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms: see LICENSE-EXCEPTION.md and NOTICE

use std::collections::HashSet;

use madops_base::context::{CallResult, Ctx};
use madops_base::db::Param;
use madops_base::error::Error;
use madops_base::json::iso_ms;
use madops_base::shared::phone::contact_zone;
use madops_base::shared::wall_clock::{DEFAULT_SEND_HOURS, OpenHours, add_days, date_of, instant_at, is_time_zone, shut_until, start_of_day};
use serde_json::{Value, json};

use crate::enrollments::EnrollmentRow;
use crate::js::{Obj, wall_parts};
use crate::program::{HELD, Pinned};
use crate::send_windows::windows_of;
use crate::store::{Scope, db_of};
use crate::timed::timed_now;
use crate::tools::acting::{Done, plain};

const WEEKDAYS: [&str; 7] = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];
const MONTHS: [&str; 12] = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];

pub fn in_words(at: i64, zone: &str) -> String {
    let parts = wall_parts(at, zone);
    format!(
        "{} {} {} {} at {:02}:{:02} ({zone} time)",
        WEEKDAYS[parts.weekday as usize % 7],
        parts.day,
        MONTHS[(parts.month as usize).saturating_sub(1) % 12],
        parts.year,
        parts.hour % 24,
        parts.minute
    )
}

pub struct Shut {
    pub until: String,
    pub reason: String,
}

pub async fn window_shut(ctx: &Ctx, row: &EnrollmentRow, pinned: &Pinned, contact: &Obj) -> Result<Option<Shut>, Error> {
    let purpose = if pinned.type_.is_empty() { "marketing".to_owned() } else { pinned.type_.clone() };
    let quiet: HashSet<String> = pinned
        .definition
        .get("settings")
        .and_then(|s| s.get("quietDates"))
        .and_then(Value::as_array)
        .map(|l| l.iter().filter_map(Value::as_str).map(str::to_owned).collect())
        .unwrap_or_default();
    let scope = Scope { account_id: row.account_id.clone(), sub_account_id: Some(row.sub_account_id.clone()) };
    let rules = windows_of(db_of(ctx)?, &scope).await?.into_iter().find(|w| w.get("purpose").and_then(Value::as_str) == Some(purpose.as_str()));
    let window = rules.as_ref().and_then(|r| r.get("window")).filter(|w| w.is_object()).cloned();
    let cap = if row.record_kind.as_deref() == Some("contact") && row.record_id.is_some() { rules.as_ref().and_then(|r| r.get("capPerDay")).and_then(Value::as_i64) } else { None };
    if window.is_none() && quiet.is_empty() && cap.is_none() {
        return Ok(None);
    }
    let zone = match contact_zone(contact.get("timeZone").and_then(Value::as_str), contact.get("phone").and_then(Value::as_str), ctx.now()) {
        Some(zone) => zone,
        None => {
            let setting = ctx.tools().call("settings.get", json!({ "key": "general.time-zone" })).await?;
            match setting {
                CallResult::Ok { data, .. } => match data.get("value") {
                    Some(Value::String(zone)) if is_time_zone(zone) => zone.clone(),
                    _ => "UTC".to_owned(),
                },
                CallResult::Err(_) => "UTC".to_owned(),
            }
        }
    };
    let now = timed_now();
    let today = date_of(now, &zone).into_string();
    let opens_text = window.as_ref().and_then(|w| w.get("opens")).and_then(Value::as_str).map(str::to_owned);
    let closes_text = window.as_ref().and_then(|w| w.get("closes")).and_then(Value::as_str).map(str::to_owned);
    let hours = match (&opens_text, &closes_text) {
        (Some(opens), Some(closes)) => Some(OpenHours { opens, closes }),
        _ => None,
    };
    if let Some(opens) = shut_until(hours, &quiet, &zone, now, None) {
        let until = iso_ms(opens);
        let why = if quiet.contains(&today) {
            format!("{today} is a quiet date of this workflow")
        } else {
            format!("it is outside the {purpose} send window ({} to {})", opens_text.clone().unwrap_or_default(), closes_text.clone().unwrap_or_default())
        };
        return Ok(Some(Shut { until, reason: format!("Waiting for the send window: {why} in {zone}; it sends {}.", in_words(opens, &zone)) }));
    }
    if let (Some(cap), Some(record_id)) = (cap, &row.record_id)
        && sent_today(ctx, record_id, &purpose, start_of_day(&today, &zone)).await? >= cap
    {
        let opens = opens_text.clone().unwrap_or_else(|| DEFAULT_SEND_HOURS.opens.to_owned());
        let from = instant_at(add_days(&today, 1).as_str(), &opens, &zone);
        let until = iso_ms(from);
        return Ok(Some(Shut {
            until,
            reason: format!(
                "Waiting for tomorrow: this Contact already got {cap} {purpose} message{} today, the most the send window allows in a day ({zone}); it sends from {}.",
                if cap == 1 { "" } else { "s" },
                in_words(from, &zone)
            ),
        }));
    }
    Ok(None)
}

async fn sent_today(ctx: &Ctx, contact_id: &str, purpose: &str, from: i64) -> Result<i64, Error> {
    let rows = db_of(ctx)?
        .query(
            "SELECT count(*) AS n FROM workflow_enrollments e
       JOIN workflows w ON w.account_id = e.account_id AND w.id = e.workflow_id
       CROSS JOIN LATERAL jsonb_array_elements(e.log) l
      WHERE e.account_id = $1 AND e.sub_account_id = $2 AND e.record_id = $3 AND NOT e.test
        AND coalesce(nullif(w.type, ''), 'marketing') = $4
        AND l ->> 'messageId' IS NOT NULL AND l ->> 'outcome' IN ('done', 'waiting', 'branched') AND (l ->> 'at')::timestamptz >= $5",
            &[Param::from(&ctx.tenant.account_id), Param::from(ctx.tenant.sub_account_id.clone()), Param::from(contact_id), Param::from(purpose), Param::from(iso_ms(from))],
        )
        .await?;
    Ok(rows.first().and_then(|r| r.i64("n")).unwrap_or(0))
}

pub async fn window_wait(ctx: &Ctx, row: &EnrollmentRow, pinned: &Pinned, record: &Obj, step: &Value, extra: Done) -> Result<Option<Done>, Error> {
    // MADOS_SEND_HOURS_EMAIL=off: send hours hold texts and calls, and an email goes at once at any hour.
    if step.get("channel").and_then(Value::as_str) == Some("email") && std::env::var("MADOS_SEND_HOURS_EMAIL").as_deref() == Ok("off") {
        return Ok(None);
    }
    let empty = Obj::new();
    let contact = if row.record_kind.as_deref() == Some("contact") { record } else { &empty };
    let Some(shut) = window_shut(ctx, row, pinned, contact).await? else { return Ok(None) };
    let step_id = step.get("id").and_then(Value::as_str);
    let base = plain(step_id, "waiting", Some(shut.reason.clone()));
    Ok(Some(Done {
        waiting: json!({ "kind": "send-window", "until": shut.until, "reason": shut.reason, "requestId": null }),
        until: Some(shut.until),
        engine_branch: Some(HELD.wait.to_owned()),
        outcome: base.outcome,
        reason: base.reason,
        next: base.next,
        ..extra
    }))
}
