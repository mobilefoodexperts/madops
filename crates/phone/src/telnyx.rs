// Copyright (c) 2026 Hachly Limited and contributors
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms: see LICENSE-EXCEPTION.md and NOTICE

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, LazyLock};

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use hmac::{Hmac, KeyInit, Mac};
use madops_base::Platform;
use madops_base::error::Error;
use madops_base::front::Incoming;
use madops_base::identity::ed25519::ed25519_verify;
use madops_base::ids::is_uuid;
use madops_base::json::stringify;
use madops_base::seams::declared::conversations::{TELNYX_STOP, telnyx_stop};
use madops_base::seams::declared::email::{AwsCall, AwsOutcome, AwsTransport};
use madops_base::seams::declared::platform::{OwnCarrierLine, OwnProviderCheck, OwnProviderChecked, OwnProviderEvents, OwnProviderKind, OwnProviderVerdict};
use madops_base::seams::declared::twilio::require_carrier_media;
use madops_base::seams::declared::{Done, Refused};
use madops_base::seams::engine::{SendOptions, SendRequest, SendResult};
use madops_base::shared::js::trim;
use regex::Regex;
use serde_json::{Map, Value, json};
use sha2::Sha256;

const HOST: &str = "api.telnyx.com";
const PAGE_SIZE: usize = 100;
pub static E164: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\+[1-9][0-9]{6,14}$").unwrap_or_else(|e| panic!("{e}")));
static VOICE_ID: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[0-9]{1,24}$").unwrap_or_else(|e| panic!("{e}")));
static KNOWN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(Telnyx (could not|refused|returned)|This connection supports)").unwrap_or_else(|e| panic!("{e}")));

pub fn object(value: Option<&Value>) -> Map<String, Value> {
    value.and_then(Value::as_object).cloned().unwrap_or_default()
}

pub fn field(row: &Map<String, Value>, key: &str) -> String {
    row.get(key).and_then(Value::as_str).unwrap_or("").to_owned()
}

pub fn hmac_bytes(key: &[u8], text: &str) -> Vec<u8> {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).unwrap_or_else(|e| panic!("hmac key: {e}"));
    mac.update(text.as_bytes());
    mac.finalize().into_bytes().to_vec()
}

fn public_key_of(value: &str) -> Option<Vec<u8>> {
    let bytes = STANDARD.decode(value).ok()?;
    (bytes.len() == 32 && STANDARD.encode(&bytes) == value).then_some(bytes)
}

pub struct MessageError {
    pub code: Option<String>,
    pub reason: Option<String>,
}

pub fn telnyx_message_error(errors: Option<&Value>) -> MessageError {
    let list: Vec<Map<String, Value>> = errors.and_then(Value::as_array).map(|items| items.iter().map(|i| object(Some(i))).collect()).unwrap_or_default();
    let null = Value::Null;
    let error = list.iter().find(|row| telnyx_stop(row.get("code").unwrap_or(&null), row.get("title").unwrap_or(&null))).or_else(|| list.first());
    let Some(error) = error else { return MessageError { code: None, reason: None } };
    let code = field(error, "code");
    let title = field(error, "title");
    if telnyx_stop(&Value::String(code.clone()), &Value::String(title.clone())) {
        return MessageError { code: Some(TELNYX_STOP.to_owned()), reason: Some(trim(&title).to_owned()) };
    }
    let code = if code == "21610" || code == TELNYX_STOP { Some(format!("Telnyx {code}")) } else { Some(code).filter(|c| !c.is_empty()) };
    let reason = String::from_utf16_lossy(&title.encode_utf16().take(200).collect::<Vec<u16>>());
    MessageError { code, reason: Some(reason).filter(|r| !r.is_empty()) }
}

pub fn telnyx_signed(raw: &[u8], request: &Incoming, public_key: &str, now: i64) -> bool {
    let Some(key) = public_key_of(public_key) else { return false };
    let Some(time) = request.header("telnyx-timestamp") else { return false };
    if time.len() != 10 || !time.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let Ok(seconds) = time.parse::<i64>() else { return false };
    if now.div_euclid(1000).abs_diff(seconds) > 300 {
        return false;
    }
    let Some(signature) = request.header("telnyx-signature-ed25519") else { return false };
    let Ok(bytes) = STANDARD.decode(&signature) else { return false };
    if bytes.len() != 64 || STANDARD.encode(&bytes) != signature {
        return false;
    }
    let message = [time.as_bytes(), b"|", raw].concat();
    ed25519_verify(&key, &message, &bytes)
}

/// A practice install sets MADOS_PRACTICE_CARRIER_CA to its own certificate file. The carrier client then trusts only
/// that certificate, so it can reach a stand-in for the carrier and never the real one. A file that is set but
/// cannot be read leaves nothing trusted, so every send fails instead of going out.
fn practice_ca() -> Option<Vec<u8>> {
    let path = std::env::var("MADOS_PRACTICE_CARRIER_CA").ok().filter(|p| !p.is_empty())?;
    Some(std::fs::read(path).unwrap_or_default())
}

pub fn transport(platform: &Platform) -> Arc<dyn AwsTransport> {
    if let Some(ca) = practice_ca() {
        return madops_base::aws::https_transport(Some(ca));
    }
    platform.seams.find::<dyn AwsTransport>().unwrap_or_else(|| madops_base::aws::https_transport(None))
}

pub enum Answered {
    Answer { status: u16, headers: BTreeMap<String, String>, body: String },
    NotWritten,
    Uncertain,
}

#[derive(Clone)]
pub struct Telnyx {
    pub platform: Platform,
}

impl Telnyx {
    pub fn base(&self) -> Result<String, Error> {
        Ok(self.platform.settings()?.hook_base.trim_end_matches('/').to_owned())
    }

    fn event_key(&self) -> Result<[u8; 32], Error> {
        self.platform.key("telnyx-events")
    }

    async fn call(&self, path: &str, api_key: &str, input: Option<&Value>, write: Option<&SendOptions>) -> Result<Answered, Error> {
        let transport = transport(&self.platform);
        let mut headers = BTreeMap::new();
        headers.insert("authorization".to_owned(), format!("Bearer {api_key}"));
        headers.insert("content-type".to_owned(), "application/json".to_owned());
        let may_write = write.map(|w| {
            let check = w.may_write.clone();
            Arc::new(move || check()) as Arc<dyn Fn() -> bool + Send + Sync>
        });
        let call = AwsCall {
            host: HOST.to_owned(),
            method: if input.is_some() { "POST" } else { "GET" }.to_owned(),
            path: format!("/v2{path}"),
            headers,
            body: input.map(|i| stringify(i).into_bytes()).unwrap_or_default(),
            timeout_ms: write.map(|w| w.timeout_ms.max(0) as u64).unwrap_or(10_000),
            may_write,
        };
        Ok(match transport.send(call).await {
            AwsOutcome::Answered(answer) => Answered::Answer { status: answer.status, headers: answer.headers, body: answer.body },
            AwsOutcome::NotWritten => Answered::NotWritten,
            AwsOutcome::Uncertain => Answered::Uncertain,
        })
    }

    async fn inventory(&self, path: &str, api_key: &str, optional: bool) -> Result<Vec<Map<String, Value>>, Error> {
        let mut rows = Vec::new();
        let mut page = 1usize;
        loop {
            let answer = self.call(&format!("{path}?page[number]={page}&page[size]={PAGE_SIZE}"), api_key, None, None).await?;
            let Answered::Answer { status, body, .. } = answer else { return Err(Error::other("Telnyx could not be reached. Check the connection again shortly.")) };
            if optional && page == 1 && status == 403 {
                return Ok(Vec::new());
            }
            if status != 200 {
                return Err(Error::other(format!("Telnyx refused the number inventory (HTTP {status}). Check the account and the API key\u{2019}s read access.")));
            }
            let parsed: Value = serde_json::from_str(&body).map_err(|e| Error::other(e.to_string()))?;
            let result = object(Some(&parsed));
            let Some(Value::Array(data)) = result.get("data") else { return Err(Error::other("Telnyx returned an unreadable number inventory.")) };
            let list: Vec<Map<String, Value>> = data.iter().map(|row| object(Some(row))).collect();
            let count = list.len();
            rows.extend(list);
            if rows.len() > 1_000 {
                return Err(Error::other("This connection supports up to 1,000 existing phone numbers."));
            }
            let total = object(result.get("meta")).get("total_pages").cloned();
            let done = match total.as_ref().and_then(Value::as_f64) {
                Some(total) => page as f64 >= total,
                None => count < PAGE_SIZE,
            };
            if done {
                break;
            }
            if count == 0 || page > 1_000 {
                return Err(Error::other("Telnyx returned an incomplete number inventory."));
            }
            page += 1;
        }
        Ok(rows)
    }

    pub async fn verify(&self, keys: &BTreeMap<String, String>) -> Result<OwnProviderVerdict, Error> {
        let refuse = |reason: &str| Ok(Done::Not(Refused { reason: reason.to_owned() }));
        let api_key = keys.get("apiKey").filter(|k| !k.is_empty());
        let Some(api_key) = api_key.filter(|_| keys.get("publicKey").and_then(|key| public_key_of(key)).is_some()) else {
            return refuse("Enter the Telnyx API key and the Base64 public webhook signing key from Keys & Credentials.");
        };
        let base = self.base()?;
        let checked: Result<OwnProviderVerdict, Error> = async {
            let voice_id = keys.get("voiceApplicationId").map(|v| v.trim().to_owned()).filter(|v| !v.is_empty());
            let (owned, messaging) = futures::join!(self.inventory("/phone_numbers", api_key, false), self.inventory("/phone_numbers/messaging", api_key, voice_id.is_some()));
            let (owned, messaging) = (owned?, messaging?);
            let mut organizations: Vec<String> = Vec::new();
            for row in &messaging {
                let id = field(row, "organization_id");
                if !id.is_empty() && !organizations.contains(&id) {
                    organizations.push(id);
                }
            }
            if organizations.len() > 1 {
                return refuse("Telnyx returned numbers from more than one organization.");
            }
            if let Some(voice_id) = &voice_id {
                if !VOICE_ID.is_match(voice_id) {
                    return refuse("Enter the numeric ID of the existing Telnyx Call Control application.");
                }
                let response = self.call(&format!("/call_control_applications/{voice_id}"), api_key, None, None).await?;
                let Answered::Answer { status: 200, body, .. } = response else {
                    return refuse("The Telnyx Call Control application could not be read. Check its ID and API key access.");
                };
                let parsed: Value = serde_json::from_str(&body).map_err(|e| Error::other(e.to_string()))?;
                let app = object(object(Some(&parsed)).get("data"));
                if field(&app, "id") != *voice_id
                    || app.get("active") != Some(&Value::Bool(true))
                    || app.get("webhook_api_version") != Some(&json!("2"))
                    || app.get("webhook_event_url") != Some(&json!(format!("{base}/telnyx/voice")))
                {
                    return refuse(&format!("Select an active Telnyx Call Control application with a v2 webhook at {base}/telnyx/voice."));
                }
            }
            let mut settings: HashMap<String, Map<String, Value>> = HashMap::new();
            for row in &messaging {
                settings.insert(field(row, "phone_number"), row.clone());
            }
            let mut lines: Vec<OwnCarrierLine> = Vec::new();
            for row in &owned {
                let number = field(row, "phone_number");
                let config = settings.get(&number);
                if row.get("status") != Some(&json!("active")) || !E164.is_match(&number) {
                    continue;
                }
                let voice_connection_id = voice_id.clone().filter(|id| field(row, "connection_id") == *id);
                let organized = config.is_some_and(|c| !field(c, "organization_id").is_empty());
                if !organized && voice_connection_id.is_none() {
                    continue;
                }
                let messaging_profile_id = match config {
                    Some(c) if organized => field(c, "messaging_profile_id"),
                    _ => String::new(),
                };
                let capabilities = object(config.and_then(|c| c.get("features")));
                let mut abilities = Vec::new();
                for channel in ["sms", "mms"] {
                    let feature = object(capabilities.get(channel));
                    if !messaging_profile_id.is_empty() && (feature.get("domestic_two_way") == Some(&Value::Bool(true)) || feature.get("international_outbound") == Some(&Value::Bool(true))) {
                        abilities.push(channel.to_owned());
                    }
                }
                if voice_connection_id.is_some() {
                    abilities.push("voice".to_owned());
                }
                if !abilities.is_empty() {
                    lines.push(OwnCarrierLine { number, abilities, messaging_profile_id: Some(messaging_profile_id).filter(|p| !p.is_empty()), voice_connection_id });
                }
            }
            let org = organizations.first().cloned().or_else(|| voice_id.as_ref().map(|id| format!("voice-app:{id}")));
            if !lines.is_empty() && org.is_none() {
                return refuse("Telnyx did not identify the organization that owns the numbers.");
            }
            let events = match &org {
                Some(org) => Some(OwnProviderEvents { provider: "telnyx".to_owned(), account: org.clone(), secret: URL_SAFE_NO_PAD.encode(hmac_bytes(&self.event_key()?, org)) }),
                None => None,
            };
            Ok(Done::Ok(OwnProviderChecked { numbers: lines.iter().map(|l| l.number.clone()).collect(), lines: Some(lines), events, host: None }))
        }
        .await;
        match checked {
            Ok(verdict) => Ok(verdict),
            Err(error) => {
                let reason = error.to_string();
                if KNOWN.is_match(&reason) { refuse(&reason) } else { refuse("The Telnyx number inventory could not be read.") }
            }
        }
    }

    pub fn callback(&self, reference: &str, profile: &str, from: &str, to: &str) -> Result<String, Error> {
        let url = format!("{}/telnyx/events", self.base()?);
        if !is_uuid(reference) {
            return Ok(url);
        }
        let proof = URL_SAFE_NO_PAD.encode(hmac_bytes(&self.event_key()?, &stringify(&json!([reference, profile, from, to]))));
        Ok(format!("{url}?ref={reference}&proof={proof}"))
    }

    pub fn receipt_ref(&self, url: &str, profile: &str, from: &str, to: &str) -> Option<String> {
        let query = url.split_once('?').map(|(_, q)| q.split('#').next().unwrap_or(""))?;
        let reference = query.split('&').find_map(|pair| pair.strip_prefix("ref=").map(str::to_owned))?;
        (is_uuid(&reference) && self.callback(&reference, profile, from, to).ok().as_deref() == Some(url)).then_some(reference)
    }

    pub async fn send_text(&self, request: &SendRequest, write: &SendOptions, api_key: &str, profile: &str) -> Result<SendResult, Error> {
        let refused = |reason: &str, code: Option<String>| Ok(SendResult::Refused { reason: reason.to_owned(), code });
        let from = request.from.clone().unwrap_or_default();
        if from.is_empty() || !E164.is_match(&from) || !E164.is_match(&request.to) || profile.is_empty() {
            return refused("The Telnyx sender needs an existing number on a messaging profile.", None);
        }
        let mut urls: Vec<String> = Vec::new();
        for file in request.media.clone().unwrap_or_default() {
            match &file.url {
                Some(url) if url.starts_with("https://") => urls.push(url.clone()),
                _ if !file.content_base64.is_empty() => {
                    let bytes = madops_base::js::node_base64(&file.content_base64);
                    let token = require_carrier_media(&self.platform.seams)?.put_media(&file.content_type, &bytes).await?;
                    urls.push(format!("{}/telnyx/media/{token}", self.base()?));
                }
                _ => return refused("The attachment carries no file to send.", None),
            }
        }
        let mut input = Map::new();
        input.insert("from".into(), json!(from));
        input.insert("to".into(), json!(request.to));
        input.insert("text".into(), json!(request.body));
        input.insert("type".into(), json!(if urls.is_empty() { "SMS" } else { "MMS" }));
        input.insert("messaging_profile_id".into(), json!(profile));
        if !urls.is_empty() {
            input.insert("media_urls".into(), json!(urls));
        }
        input.insert("webhook_url".into(), json!(self.callback(&request.reference, profile, &from, &request.to)?));
        input.insert("use_profile_webhooks".into(), json!(false));
        let answer = self.call("/messages", api_key, Some(&Value::Object(input)), Some(write)).await?;
        let (status, headers, body) = match answer {
            Answered::NotWritten => return Ok(SendResult::NotWritten),
            Answered::Uncertain => return Ok(SendResult::Uncertain),
            Answered::Answer { status, headers, body } => (status, headers, body),
        };
        if status == 429 {
            let text = headers.get("retry-after").map(|h| h.trim().to_owned());
            let seconds = text.map(|t| if t.is_empty() { Some(0.0) } else { t.parse::<f64>().ok() }).unwrap_or(None);
            return Ok(SendResult::Throttled { retry_after_seconds: seconds.filter(|s| s.is_finite() && *s > 0.0) });
        }
        if status >= 500 || status == 408 {
            return Ok(SendResult::Uncertain);
        }
        if !(200..300).contains(&status) {
            let reason = format!("Telnyx refused the message (HTTP {status}). Check the number\u{2019}s registration and messaging profile.");
            if status >= 400 && status != 401 {
                let errors = serde_json::from_str::<Value>(&body).ok().map(|v| object(Some(&v))).and_then(|o| o.get("errors").cloned());
                let error = telnyx_message_error(errors.as_ref());
                if error.code.as_deref() == Some(TELNYX_STOP) {
                    return refused(&error.reason.unwrap_or(reason), Some(TELNYX_STOP.to_owned()));
                }
                if error.code.as_deref() == Some("40300") {
                    return refused(&reason, error.code);
                }
            }
            return refused(&reason, Some(status.to_string()));
        }
        let id = serde_json::from_str::<Value>(&body).ok().map(|v| field(&object(object(Some(&v)).get("data").map(|d| d as &Value)), "id"));
        Ok(match id.filter(|id| !id.is_empty()) {
            Some(id) => SendResult::Sent { provider_id: Some(id), recipient: None },
            None => SendResult::Uncertain,
        })
    }
}

pub struct TelnyxCheck {
    pub telnyx: Telnyx,
}

#[async_trait]
impl OwnProviderCheck for TelnyxCheck {
    fn claims(&self, kind: OwnProviderKind, provider: &str) -> bool {
        kind == OwnProviderKind::Phone && provider == "telnyx"
    }

    async fn verify(&self, _provider: &str, keys: &BTreeMap<String, String>, _sub_account_id: Option<&str>) -> Result<OwnProviderVerdict, Error> {
        self.telnyx.verify(keys).await
    }
}
