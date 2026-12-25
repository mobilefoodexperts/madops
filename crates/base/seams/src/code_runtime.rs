// Copyright (c) 2026 Hachly Limited and contributors
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms: see LICENSE-EXCEPTION.md and NOTICE

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use futures::StreamExt;
use futures::stream::BoxStream;
use madops_base_core::context::Ctx;
use madops_base_core::error::{Error, ErrorCode, FieldProblem, NeedsPerson, ToolError};
use madops_base_core::json::{JsonObject, js_cmp};
use madops_base_core::script::Stopped;
use madops_base_core::seams::Seams;
use madops_base_core::tenant::{PrincipalKind, send_limit_may_hold};
use madops_base_core::tool::{BoxFuture, SensitiveKind};
use madops_base_core::urls;
use madops_base_schema::js_trim;
use madops_base_shared::network::{IpAddress, is_ip_address, is_public_address};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::Url;

#[cfg(feature = "harness")]
mod bridged;
#[cfg(feature = "harness")]
pub use bridged::BridgedNetwork;
mod failure;
mod https;
pub use https::send_pinned_https;
pub use failure::{NetworkIssue, ReachFailure};

pub fn deno_executable(package: &Path) -> PathBuf {
    let folder = package.join("node_modules/deno");
    let binary = folder.join("deno");
    if binary.is_file() {
        return binary;
    }
    let arch = if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        "x64"
    };
    let platform = if cfg!(target_os = "macos") {
        format!("darwin-{arch}")
    } else {
        format!("linux-{arch}-glibc")
    };
    let path = format!("@deno/{platform}/deno");
    let sibling = folder.join("..").join(&path);
    if sibling.is_file() {
        sibling
    } else {
        package.join("node_modules").join(path)
    }
}

pub const SEND_LIMIT_CHECK: &str = "send-limits.check";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CodeLimits {
    pub time_ms: u64,
    pub memory_bytes: u64,
    pub heap_mb: u64,
    pub output_bytes: u64,
    pub print_lines: u64,
    pub print_bytes: u64,
    pub line_bytes: u64,
    pub error_bytes: u64,
    pub response_bytes: u64,
    pub request_bytes: u64,
    pub fetches_at_once: u64,
    pub fetches_waiting: u64,
    pub poll_ms: u64,
}

pub const DEFAULT_LIMITS: CodeLimits = CodeLimits {
    time_ms: 5_000,
    memory_bytes: 256 * 1024 * 1024,
    heap_mb: 128,
    output_bytes: 1024 * 1024,
    print_lines: 200,
    print_bytes: 64 * 1024,
    line_bytes: 2_000,
    error_bytes: 4_000,
    response_bytes: 5 * 1024 * 1024,
    request_bytes: 1024 * 1024,
    fetches_at_once: 4,
    fetches_waiting: 32,
    poll_ms: 20,
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SomeCodeLimits {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heap_mb: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub print_lines: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub print_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fetches_at_once: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fetches_waiting: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub poll_ms: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolFailure {
    pub code: String,
    pub message: String,
    pub fields: Option<Vec<FieldProblem>>,
}

impl ToolFailure {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self { code: code.into(), message: message.into(), fields: None }
    }

    pub fn with_fields(mut self, fields: Vec<FieldProblem>) -> Self {
        self.fields = Some(fields);
        self
    }

    pub fn of(error: &ToolError) -> Self {
        Self { code: error.code.as_str().to_owned(), message: error.message.clone(), fields: None }
    }
}

impl std::fmt::Display for ToolFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ToolFailure {}

#[derive(Debug)]
pub enum CallToolError {
    Failure(ToolFailure),
    StopRun,
    Failed(Error),
}

impl From<ToolFailure> for CallToolError {
    fn from(failure: ToolFailure) -> Self {
        Self::Failure(failure)
    }
}

impl From<Error> for CallToolError {
    fn from(error: Error) -> Self {
        Self::Failed(error)
    }
}

pub type CallTool = Arc<dyn Fn(String, Value, Stopped) -> BoxFuture<Result<Value, CallToolError>> + Send + Sync>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldHosts {
    hosts: Vec<String>,
}

impl HeldHosts {
    pub fn hosts(&self) -> &[String] {
        &self.hosts
    }
}

pub const NO_HOSTS: HeldHosts = HeldHosts { hosts: Vec::new() };

#[derive(Clone)]
pub struct CodeRun {
    pub tenant: String,
    pub source: String,
    pub inputs: JsonObject,
    pub shared_inputs: Option<BTreeMap<String, Vec<u8>>>,
    pub node_threads: Option<bool>,
    pub secrets: BTreeMap<String, String>,
    pub reach: HeldHosts,
    pub call_tool: CallTool,
    pub limits: Option<SomeCodeLimits>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CodeLimit {
    Time,
    Memory,
    Output,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeRefusal {
    pub request: String,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CodeRunResult {
    pub ok: bool,
    pub outputs: Option<JsonObject>,
    pub error: Option<String>,
    pub limit: Option<CodeLimit>,
    pub printed: Vec<String>,
    pub refused: Vec<CodeRefusal>,
    pub cpu_ms: f64,
    pub wall_ms: f64,
    pub metered_ms: i64,
}

#[async_trait]
pub trait CodeRuntime: Send + Sync {
    async fn run(&self, run: CodeRun) -> Result<CodeRunResult, Error>;
    fn max_metered_ms(&self, limits: Option<&SomeCodeLimits>) -> i64;
    async fn close(&self);
}

pub fn register_code_runtime(seams: &Seams, runtime: Arc<dyn CodeRuntime>) {
    seams.put::<dyn CodeRuntime>(runtime);
}

pub fn code_runtime(seams: &Seams) -> Option<Arc<dyn CodeRuntime>> {
    seams.find::<dyn CodeRuntime>()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused {
    pub message: String,
}

impl Refused {
    pub fn new(message: impl Into<String>) -> Self {
        Self { message: message.into() }
    }
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Refused {}

#[derive(Debug)]
pub enum ReachError {
    Refused(Refused),
    Failed(Error),
}

impl ReachError {
    pub fn refused(message: impl Into<String>) -> Self {
        Self::Refused(Refused::new(message))
    }

    pub fn message(&self) -> String {
        match self {
            Self::Refused(refused) => refused.message.clone(),
            Self::Failed(error) => error.to_string(),
        }
    }
}

impl std::fmt::Display for ReachError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message())
    }
}

impl From<Error> for ReachError {
    fn from(error: Error) -> Self {
        Self::Failed(error)
    }
}

impl From<Refused> for ReachError {
    fn from(refused: Refused) -> Self {
        Self::Refused(refused)
    }
}

impl From<ReachError> for Error {
    fn from(error: ReachError) -> Self {
        match error {
            ReachError::Refused(refused) => Error::other(refused.message),
            ReachError::Failed(error) => error,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkRequest {
    pub url: String,
    pub method: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
}

pub struct NetworkResponse {
    pub status: u16,
    pub status_text: String,
    pub headers: Vec<(String, String)>,
    pub body: BoxStream<'static, Result<Vec<u8>, ReachError>>,
}

impl NetworkResponse {
    pub fn from_bytes(status: u16, status_text: impl Into<String>, headers: Vec<(String, String)>, body: Vec<u8>) -> Self {
        let chunks = if body.is_empty() { Vec::new() } else { vec![Ok(body)] };
        Self { status, status_text: status_text.into(), headers, body: futures::stream::iter(chunks).boxed() }
    }
}

#[async_trait]
pub trait Network: Send + Sync {
    async fn lookup(&self, host: &str) -> Result<Vec<String>, ReachError>;
    async fn send(&self, address: &str, request: NetworkRequest) -> Result<NetworkResponse, ReachError>;

    async fn lookup_detailed(&self, host: &str) -> Result<Vec<String>, ReachFailure> {
        self.lookup(host).await.map_err(Into::into)
    }

    async fn send_detailed(&self, address: &str, request: NetworkRequest) -> Result<NetworkResponse, ReachFailure> {
        self.send(address, request).await.map_err(Into::into)
    }
}

pub fn register_network(seams: &Seams, network: Arc<dyn Network>) {
    seams.put::<dyn Network>(network);
}

pub fn network_of(seams: &Seams) -> Option<Arc<dyn Network>> {
    #[cfg(feature = "harness")]
    if let Some(bridge) = madops_base_core::harness::bridge(seams) {
        return Some(Arc::new(BridgedNetwork(bridge)));
    }
    seams.find::<dyn Network>()
}

pub struct InternetNetwork(pub Arc<dyn Network>);

pub fn register_internet_network(seams: &Seams, network: Arc<dyn Network>) {
    seams.put(Arc::new(InternetNetwork(network)));
}

pub fn internet_network(seams: &Seams) -> Result<Arc<dyn Network>, Error> {
    #[cfg(feature = "harness")]
    if let Some(bridge) = madops_base_core::harness::bridge(seams) {
        return Ok(Arc::new(BridgedNetwork(bridge)));
    }
    seams
        .find::<InternetNetwork>()
        .map(|found| Arc::new(Gated(found.0.clone())) as Arc<dyn Network>)
        .ok_or_else(|| Error::other("No internet network is registered: the code-runtime crate provides it"))
}

struct Gated(Arc<dyn Network>);

#[async_trait]
impl Network for Gated {
    async fn lookup(&self, host: &str) -> Result<Vec<String>, ReachError> {
        self.0.lookup(host).await
    }

    async fn send(&self, address: &str, request: NetworkRequest) -> Result<NetworkResponse, ReachError> {
        madops_base_core::outside::before_host(address).await;
        self.0.send(address, request).await
    }

    async fn lookup_detailed(&self, host: &str) -> Result<Vec<String>, ReachFailure> {
        self.0.lookup_detailed(host).await
    }

    async fn send_detailed(&self, address: &str, request: NetworkRequest) -> Result<NetworkResponse, ReachFailure> {
        madops_base_core::outside::before_host(address).await;
        self.0.send_detailed(address, request).await
    }
}

#[derive(Default)]
pub struct AddressFetch {
    pub method: Option<String>,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
    pub stopped: Option<Stopped>,
}

pub async fn tenant_address_fetch(seams: &Seams, url: &str, init: AddressFetch) -> Result<FetchAnswer, ReachError> {
    let timeout_ms = if init.stopped.is_some() { None } else { Some(10_000) };
    address_fetch(seams, url, init, timeout_ms).await
}

pub async fn tenant_address_fetch_within(seams: &Seams, url: &str, init: AddressFetch, timeout_ms: u64) -> Result<FetchAnswer, ReachError> {
    address_fetch(seams, url, init, Some(timeout_ms)).await
}

async fn address_fetch(seams: &Seams, url: &str, init: AddressFetch, timeout_ms: Option<u64>) -> Result<FetchAnswer, ReachError> {
    let network = internet_network(seams).map_err(ReachError::Failed)?;
    let allow_hosts = Url::parse(url).ok().map(|parsed| parsed.host_str().unwrap_or("").to_owned()).into_iter().collect();
    let reach = Reach { network, allow_hosts, blocked: Vec::new(), max_response_bytes: 1024 * 1024, timeout_ms, stopped: init.stopped };
    let request = FetchRequest { url: url.to_owned(), method: init.method.unwrap_or_else(|| "GET".to_owned()), headers: init.headers, body: init.body };
    let answer = reach_out(&reach, request).await?;
    let status = if (200..=599).contains(&answer.status) { answer.status } else { 502 };
    let token = |name: &str| !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || "!#$%&'*+.^_`|~-".contains(c));
    let headers = answer.headers.into_iter().filter(|(name, _)| token(name)).collect();
    let body = if matches!(status, 204 | 205 | 304) { Vec::new() } else { answer.body };
    Ok(FetchAnswer { status, status_text: answer.status_text, headers, body })
}

pub fn normal_host(host: &str) -> Option<String> {
    let trimmed = js_trim(host).to_lowercase();
    if trimmed.is_empty() {
        return None;
    }
    let written = if trimmed.contains(':') && !trimmed.starts_with('[') { format!("[{trimmed}]") } else { trimmed };
    let url = Url::parse(&format!("https://{written}/")).ok()?;
    if !url.username().is_empty() || url.password().is_some_and(|p| !p.is_empty()) || url.port().is_some() {
        return None;
    }
    url.host_str().map(str::to_owned)
}

fn bare(host: &str) -> &str {
    host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host)
}

const CONNECTION_HEADERS: [&str; 11] = ["host", "connection", "keep-alive", "proxy-connection", "proxy-authorization", "transfer-encoding", "te", "trailer", "upgrade", "content-length", "expect"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FetchRequest {
    pub url: String,
    pub method: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FetchAnswer {
    pub status: u16,
    pub status_text: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

#[derive(Clone)]
pub struct Reach {
    pub network: Arc<dyn Network>,
    pub allow_hosts: BTreeSet<String>,
    pub blocked: Vec<(IpAddress, u32)>,
    pub max_response_bytes: usize,
    pub timeout_ms: Option<u64>,
    pub stopped: Option<Stopped>,
}

fn address_of(url: &Url) -> String {
    format!("{}//{}{}", protocol_of(url), host_of(url), url.path())
}

fn protocol_of(url: &Url) -> String {
    format!("{}:", url.scheme())
}

fn host_of(url: &Url) -> String {
    let host = url.host_str().unwrap_or("");
    match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    }
}

fn trim_http_space(value: &str) -> &str {
    value.trim_matches(|c| matches!(c, '\t' | '\n' | '\r' | ' '))
}

pub fn fetch_headers(raw: &[(String, String)]) -> Vec<(String, String)> {
    let mut names: Vec<String> = Vec::new();
    let mut values: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (name, value) in raw {
        let name = name.to_ascii_lowercase();
        if !values.contains_key(&name) {
            names.push(name.clone());
        }
        values.entry(name).or_default().push(trim_http_space(value).to_owned());
    }
    names.sort();
    let mut out = Vec::new();
    for name in names {
        let all = values.remove(&name).unwrap_or_default();
        if name == "set-cookie" {
            out.extend(all.into_iter().map(|value| (name.clone(), value)));
        } else {
            out.push((name, all.join(", ")));
        }
    }
    out
}

fn fetch_method(method: &str) -> String {
    let upper = method.to_ascii_uppercase();
    if ["DELETE", "GET", "HEAD", "OPTIONS", "POST", "PUT"].contains(&upper.as_str()) { upper } else { method.to_owned() }
}

pub async fn reach_out(reach: &Reach, request: FetchRequest) -> Result<FetchAnswer, ReachError> {
    reach_out_detailed(reach, request).await.map_err(Into::into)
}

pub async fn reach_out_detailed(reach: &Reach, request: FetchRequest) -> Result<FetchAnswer, ReachFailure> {
    let started = tokio::time::Instant::now();
    let Ok(url) = Url::parse(&request.url) else {
        return Err(ReachFailure::refused(format!("Refused {}: it is not a web address.", request.url)));
    };
    if url.scheme() != "https" {
        return Err(ReachFailure::refused(format!("Refused {}: code steps reach the outside over https only.", address_of(&url))));
    }
    if !url.username().is_empty() || url.password().is_some_and(|p| !p.is_empty()) {
        return Err(ReachFailure::refused(format!("Refused {}: an address with a user name or password in it is not allowed.", host_of(&url))));
    }
    let host = url.host_str().unwrap_or("").to_owned();
    if !reach.allow_hosts.contains(&host) {
        return Err(ReachFailure::refused(format!("Refused {host}: it is not one of the hosts this step lists.")));
    }
    let name = bare(&host);
    let addresses = if is_ip_address(name) { vec![name.to_owned()] } else { reach.network.lookup_detailed(name).await? };
    let blocked = !https::practice_host(name) && addresses.iter().any(|a| !is_public_address(a, &reach.blocked));
    let Some(address) = addresses.first().cloned() else {
        return Err(ReachFailure::refused(format!("Refused {host}: the name does not resolve.")));
    };
    if blocked {
        return Err(ReachFailure::refused(format!("Refused {host}: it points at a private, loopback or link-local address, which code steps never reach.")));
    }
    let headers = fetch_headers(&request.headers.into_iter().filter(|(name, _)| !CONNECTION_HEADERS.contains(&name.to_lowercase().as_str())).collect::<Vec<_>>());
    let body = request.body.filter(|_| request.method != "GET" && request.method != "HEAD");
    let outgoing = NetworkRequest { url: url.as_str().to_owned(), method: fetch_method(&request.method), headers, body };
    let max = reach.max_response_bytes;
    let work = async {
        let response = reach.network.send_detailed(&address, outgoing).await?;
        let headers = fetch_headers(&response.headers);
        let location: Vec<&str> = headers.iter().filter(|(name, _)| name == "location").map(|(_, value)| value.as_str()).collect();
        if (300..400).contains(&response.status) && !location.is_empty() {
            let location = location.join(", ");
            let target = urls::join(&url, &location).map(|to| address_of(&to)).unwrap_or(location);
            return Err(ReachFailure::refused(format!("Refused the redirect from {host} to {target}: code steps do not follow redirects.")));
        }
        let mut body: Vec<u8> = Vec::new();
        let mut parts = response.body;
        while let Some(part) = parts.next().await {
            let part = part?;
            if body.len() + part.len() > max {
                let megabytes = (max as f64 / 1024.0 / 1024.0).round() as i64;
                return Err(ReachFailure::refused(format!("Refused the answer from {host}: it is over the {megabytes} MB a code step may read.")));
            }
            body.extend_from_slice(&part);
        }
        Ok(FetchAnswer { status: response.status, status_text: response.status_text, headers, body })
    };
    let stopped = async {
        match reach.stopped.clone() {
            Some(mut stopped) => {
                if stopped.wait_for(|stop| *stop).await.is_err() {
                    std::future::pending::<()>().await;
                }
            }
            None => std::future::pending::<()>().await,
        }
    };
    let deadline = async {
        match reach.timeout_ms {
            Some(ms) => tokio::time::sleep_until(started + Duration::from_millis(ms)).await,
            None => std::future::pending::<()>().await,
        }
    };
    tokio::select! {
        biased;
        () = stopped => Err(NetworkIssue::new("AbortError", "This operation was aborted").into()),
        () = deadline => Err(NetworkIssue::new("TimeoutError", "The operation was aborted due to timeout").into()),
        answer = work => answer,
    }
}

pub type AskPerson = Arc<dyn Fn(String) -> BoxFuture<Result<(), Error>> + Send + Sync>;

fn js_slice(text: &str, units: usize) -> String {
    let mut out = String::new();
    let mut used = 0;
    for c in text.chars() {
        used += c.len_utf16();
        if used > units {
            break;
        }
        out.push(c);
    }
    out
}

async fn hold_outside_send_limit(ctx: &Ctx, to: &[String]) -> Result<(), Error> {
    let live = ctx.tenant.principal.kind == PrincipalKind::LiveAiAgent;
    if to.is_empty() || (!live && (ctx.approved || !send_limit_may_hold(&ctx.tenant, ctx.grant_id.as_deref()))) {
        return Ok(());
    }
    let mut unique: Vec<&String> = Vec::new();
    for host in to {
        if !unique.contains(&host) {
            unique.push(host);
        }
    }
    let judged = ctx.tools().call(SEND_LIMIT_CHECK, json!({ "to": unique })).await?;
    let data = match judged.into_result() {
        Ok(data) => data,
        Err(error) if error.code == ErrorCode::UnknownTool => return Ok(()),
        Err(error) if live => return Err(ToolError::forbidden(format!("Not sent: where this Live AI agent may send could not be read ({}).", error.message)).into()),
        Err(error) => return Err(needs_person(SensitiveKind::SendOutsideLimit, format!("The Send limit could not be read ({}), so this send waits for a person to approve it.", error.message))),
    };
    if data.get("holds").and_then(Value::as_bool) != Some(true) {
        return Ok(());
    }
    let outside: Vec<&str> = data.get("outside").and_then(Value::as_array).map(|list| list.iter().filter_map(Value::as_str).collect()).unwrap_or_default();
    let named = format!("{}{}", outside.iter().take(5).copied().collect::<Vec<_>>().join(", "), if outside.len() > 5 { " and others" } else { "" });
    if live {
        return Err(ToolError::forbidden(format!("A Live AI agent sends only to the Contact it is talking to, at what is stored for them: not to {named}.")).into());
    }
    let place = if ctx.tenant.started_on.is_none() { "the Sub-account's Users" } else { "the Sub-account's Users and the stored addresses its Record had when the run started" };
    Err(needs_person(SensitiveKind::SendOutsideLimit, format!("The Send limit is on, so a send to {named} waits for a person to approve it: an agent sends without one only to {place}.")))
}

fn needs_person(kind: SensitiveKind, message: String) -> Error {
    Error::NeedsPerson(NeedsPerson { kind, message, count: None, cost: None, later: false })
}

pub async fn hold_code_reach(ctx: &Ctx, hosts: &[String], what: &str, ask: Option<AskPerson>) -> Result<HeldHosts, Error> {
    let mut listed: Vec<String> = Vec::new();
    for host in hosts.iter().filter_map(|h| normal_host(h)) {
        if !listed.contains(&host) {
            listed.push(host);
        }
    }
    listed.sort_by(|a, b| js_cmp(a, b));
    if !listed.is_empty() {
        match hold_outside_send_limit(ctx, &listed).await {
            Ok(()) => {}
            Err(Error::NeedsPerson(needs)) => {
                let named = format!("{}{}", listed.iter().take(5).cloned().collect::<Vec<_>>().join(", "), if listed.len() > 5 { format!(" and {} more", listed.len() - 5) } else { String::new() });
                let reason = js_slice(&format!("{what} may send to {named} from code. {}", needs.message), 500);
                match ask {
                    None => return Err(needs_person(needs.kind, reason)),
                    Some(ask) => ask(reason).await?,
                }
            }
            Err(other) => return Err(other),
        }
    }
    Ok(HeldHosts { hosts: listed })
}

#[async_trait]
impl crate::networks::NetworkReach for Arc<dyn Network> {
    async fn reach(&self, reaching: crate::networks::Reaching) -> Result<crate::networks::Reached, crate::networks::ReachFailure> {
        let reach = Reach { network: self.clone(), allow_hosts: reaching.allow_hosts, blocked: Vec::new(), max_response_bytes: reaching.max_response_bytes, timeout_ms: Some(reaching.timeout_ms), stopped: None };
        match reach_out(&reach, FetchRequest { url: reaching.url, method: reaching.method, headers: reaching.headers, body: reaching.body }).await {
            Ok(answer) => Ok(crate::networks::Reached { status: answer.status, headers: answer.headers, body: answer.body }),
            Err(ReachError::Refused(refused)) => Err(crate::networks::ReachFailure::Refused(refused.message)),
            Err(other) if other.message() == "The operation was aborted due to timeout" => Err(crate::networks::ReachFailure::TimedOut),
            Err(other) => Err(crate::networks::ReachFailure::Failed(other.message())),
        }
    }
}
