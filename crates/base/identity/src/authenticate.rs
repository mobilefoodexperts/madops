// Copyright (c) 2026 Hachly Limited and contributors
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms: see LICENSE-EXCEPTION.md and NOTICE

use std::sync::{Arc, LazyLock};

use async_trait::async_trait;
use madops_base_core::clock::SharedClock;
use madops_base_core::context::ClientPlace;
use madops_base_core::db::{Database, Param, Row, TxOptions};
use madops_base_core::error::{Error, KeyEnded};
use madops_base_core::ids::is_uuid;
use madops_base_core::{params, staff_mcp};
use madops_base_core::tenant::{LimitedTo, Principal, PrincipalKind, TenantContext};
use madops_base_core::tool::{PublicToken, Surface};
use madops_base_shared::js;
use regex::Regex;
use serde_json::Value;

use crate::crypto::{hmac_sha256, random_b64url, same_bytes, sha256_hex};
use crate::forwarded::{ProxyTrust, edge_place, request_origin};
use crate::jwt::{JoseError, VerifyOptions, b64url, decode_jwt, jwt_verify};
use crate::provider::{JsonObject, OidcProvider, issued_to, issuer_for_host};
use crate::request::Request;
use crate::unassigned_staff::UNASSIGNED_STAFF_BRAND;

pub const SUB_ACCOUNT_HEADER: &str = "Sub-Account-Id";
pub const VISITOR_SESSION_HEADER: &str = "Visitor-Session";
pub const FRONT_ACCESS_PREFIX: &str = "mfa_";
pub const CREDENTIAL_PREFIXES: [&str; 2] = ["psk_", "psa_"];
pub const SCOPED_PREFIX: &str = "pss_";
pub const PORTAL_VISITOR_KINDS: &[&str] = &["memberships.portal"];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RefusalReason {
    NoToken,
    Malformed,
    Host,
    Issuer,
    Signature,
    Expired,
    Client,
    Audience,
    Subject,
    User,
    Brand,
    Grant,
    SubAccount,
    Opaque,
    Credential,
    KeyRevoked,
    KeyExpired,
    Scoped,
    Member,
    Restore,
    Path,
    Visitor,
}

impl RefusalReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NoToken => "no-token",
            Self::Malformed => "malformed",
            Self::Host => "host",
            Self::Issuer => "issuer",
            Self::Signature => "signature",
            Self::Expired => "expired",
            Self::Client => "client",
            Self::Audience => "audience",
            Self::Subject => "subject",
            Self::User => "user",
            Self::Brand => "brand",
            Self::Grant => "grant",
            Self::SubAccount => "sub-account",
            Self::Opaque => "opaque",
            Self::Credential => "credential",
            Self::KeyRevoked => "key-revoked",
            Self::KeyExpired => "key-expired",
            Self::Scoped => "scoped",
            Self::Member => "member",
            Self::Restore => "restore",
            Self::Path => "path",
            Self::Visitor => "visitor",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    pub id: String,
    pub sub_account_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantQuery {
    pub account_id: String,
    pub brand_id: String,
    pub user_id: String,
    pub client_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantByIdQuery {
    pub account_id: String,
    pub brand_id: String,
    pub user_id: String,
    pub grant_id: String,
}

#[async_trait]
pub trait GrantLookup: Send + Sync {
    async fn find(&self, query: &GrantQuery) -> Result<Option<Grant>, Error>;
    async fn by_id(&self, _query: &GrantByIdQuery) -> Option<Result<Option<Grant>, Error>> {
        None
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrontToken {
    pub client_id: String,
    pub host: String,
    pub account_id: String,
    pub brand_id: String,
    pub user_id: String,
    pub grant_id: String,
    pub signed_in_at: i64,
}

#[async_trait]
pub trait FrontTokens: Send + Sync {
    fn via(&self, request: &Request) -> bool;
    async fn find(&self, token: &str) -> Result<Option<FrontToken>, Error>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScopedHolder {
    User { user_id: String, opened_at: i64 },
    Member { member_id: String, permission_version: i64 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopedCredential {
    pub sub_account_id: String,
    pub tools: Vec<String>,
    pub object: String,
    pub expires_at: i64,
    pub origin: Option<String>,
    pub holder: ScopedHolder,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretQuery {
    pub account_id: String,
    pub brand_id: String,
    pub secret_hash: String,
}

#[async_trait]
pub trait ScopedCredentialLookup: Send + Sync {
    async fn find(&self, query: &SecretQuery) -> Result<Option<ScopedCredential>, Error>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortalMember {
    pub sub_account_id: String,
    pub contact_id: String,
    pub permission_version: i64,
    pub sessions_from: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberQuery {
    pub account_id: String,
    pub brand_id: String,
    pub host: String,
    pub subject: String,
}

#[async_trait]
pub trait MemberLookup: Send + Sync {
    async fn find(&self, query: &MemberQuery) -> Result<Option<PortalMember>, Error>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CredentialEnded {
    pub ended: KeyEnded,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Credential {
    pub app_id: String,
    pub sub_account_ids: Option<Vec<String>>,
    pub permission_version: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CredentialFound {
    Live(Credential),
    Ended(CredentialEnded),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientQuery {
    pub account_id: String,
    pub brand_id: String,
    pub client_id: String,
    pub sub_account_id: Option<String>,
}

#[async_trait]
pub trait CredentialLookup: Send + Sync {
    async fn find(&self, query: &SecretQuery) -> Result<Option<CredentialFound>, Error>;
    async fn find_client(&self, _query: &ClientQuery) -> Option<Result<Option<Credential>, Error>> {
        None
    }
}

#[async_trait]
pub trait SessionsFrom: Send + Sync {
    async fn sessions_from(&self) -> Result<Option<i64>, Error>;
}

pub type OnRefusal = Arc<dyn Fn(RefusalReason) + Send + Sync>;

#[derive(Clone)]
pub struct AuthenticateOptions {
    pub database: Database,
    pub clock: SharedClock,
    pub provider: Arc<dyn OidcProvider>,
    pub sessions_from: Option<Arc<dyn SessionsFrom>>,
    pub grants: Option<Arc<dyn GrantLookup>>,
    pub front: Option<Arc<dyn FrontTokens>>,
    pub credentials: Option<Arc<dyn CredentialLookup>>,
    pub scoped: Option<Arc<dyn ScopedCredentialLookup>>,
    pub members: Option<Arc<dyn MemberLookup>>,
    pub trust: ProxyTrust,
    pub mcp_path: Option<String>,
    pub clock_tolerance_seconds: Option<f64>,
    pub algorithms: Option<Vec<String>>,
    pub on_refusal: Option<OnRefusal>,
    pub visitor_session_key: Option<Vec<u8>>,
}

impl AuthenticateOptions {
    pub fn new(database: Database, clock: SharedClock, provider: Arc<dyn OidcProvider>) -> Self {
        Self {
            database,
            clock,
            provider,
            sessions_from: None,
            grants: None,
            front: None,
            credentials: None,
            scoped: None,
            members: None,
            trust: ProxyTrust::default(),
            mcp_path: None,
            clock_tolerance_seconds: None,
            algorithms: None,
            on_refusal: None,
            visitor_session_key: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Authenticated {
    pub tenant: TenantContext,
    pub surface: Surface,
    pub visitor_session: Option<String>,
    pub client_address: Option<String>,
    pub client_place: Option<ClientPlace>,
    pub client_agent: Option<String>,
}

impl Authenticated {
    fn signed_in(tenant: TenantContext, surface: Surface) -> Self {
        Self { tenant, surface, visitor_session: None, client_address: None, client_place: None, client_agent: None }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum SignedIn {
    Caller(Box<Authenticated>),
    KeyEnded(KeyEnded),
    Refused,
}

enum Stop {
    Refused(RefusalReason),
    Failed(Error),
}

impl From<Error> for Stop {
    fn from(error: Error) -> Self {
        Self::Failed(error)
    }
}

impl From<madops_base_core::db::DbError> for Stop {
    fn from(error: madops_base_core::db::DbError) -> Self {
        Self::Failed(error.into())
    }
}

type Step<T> = Result<T, Stop>;

fn refuse<T>(reason: RefusalReason) -> Step<T> {
    Err(Stop::Refused(reason))
}

static VISITOR_SESSION: LazyLock<Regex> = LazyLock::new(|| Regex::new("^vs1\\.([A-Za-z0-9_-]{22})\\.([A-Za-z0-9_-]{43})$").expect("visitor session pattern"));
static JWT_SHAPE: LazyLock<Regex> = LazyLock::new(|| Regex::new("^[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]*$").expect("jwt pattern"));
static BEARER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(&format!("^[Bb][Ee][Aa][Rr][Ee][Rr]{s}+({n}+){s}*$", s = js::SPACE_CLASS, n = js::NOT_SPACE_CLASS)).expect("bearer pattern"));
static DOT_SEGMENT: LazyLock<Regex> = LazyLock::new(|| Regex::new("(^|/)\\.{1,2}(/|$)").expect("dot segment pattern"));
static PUBLIC_TOKEN_KIND: LazyLock<Regex> = LazyLock::new(|| Regex::new("^[a-z][a-z0-9-]*(\\.[a-z0-9-]+)+$").expect("public token kind pattern"));

const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;

fn safe_integer(value: i64) -> bool {
    (-MAX_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&value)
}

fn told_of(reason: RefusalReason) -> SignedIn {
    match reason {
        RefusalReason::KeyRevoked => SignedIn::KeyEnded(KeyEnded::Revoked),
        RefusalReason::KeyExpired => SignedIn::KeyEnded(KeyEnded::Expired),
        _ => SignedIn::Refused,
    }
}

fn signed_in_seconds(claims: &JsonObject) -> f64 {
    match (claims.get("auth_time"), claims.get("iat")) {
        (Some(Value::Number(t)), _) => t.as_f64().unwrap_or(0.0),
        (_, Some(Value::Number(t))) => t.as_f64().unwrap_or(0.0),
        _ => 0.0,
    }
}

fn ended_before(claims: &JsonObject, sessions_from: Option<f64>) -> bool {
    match sessions_from {
        None => false,
        Some(from) => signed_in_seconds(claims) < (from / 1000.0).floor(),
    }
}

fn bearer(request: &Request) -> Option<String> {
    let value = request.header("authorization").unwrap_or_default();
    BEARER.captures(&value).and_then(|c| c.get(1)).map(|m| m.as_str().to_owned())
}

fn jose_refusal(error: JoseError) -> Stop {
    match error {
        JoseError::Expired => Stop::Refused(RefusalReason::Expired),
        JoseError::ClaimFailed(claim) => Stop::Refused(match claim.as_str() {
            "iss" => RefusalReason::Issuer,
            "aud" => RefusalReason::Audience,
            _ => RefusalReason::Malformed,
        }),
        JoseError::SignatureFailed
        | JoseError::NoMatchingKey
        | JoseError::MultipleMatchingKeys
        | JoseError::AlgNotAllowed
        | JoseError::JwsInvalid
        | JoseError::NotSupported => Stop::Refused(RefusalReason::Signature),
        JoseError::JwtInvalid => Stop::Refused(RefusalReason::Malformed),
        JoseError::Failed(error) => Stop::Failed(error),
    }
}

fn hex_value(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn js_decode(text: &str, reserved: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let byte_at = |k: usize| -> Option<u8> {
        if bytes.get(k) != Some(&b'%') {
            return None;
        }
        Some(hex_value(*bytes.get(k + 1)?)? * 16 + hex_value(*bytes.get(k + 2)?)?)
    };
    let mut out = String::new();
    let mut k = 0;
    while k < bytes.len() {
        if bytes[k] != b'%' {
            let c = text[k..].chars().next()?;
            out.push(c);
            k += c.len_utf8();
            continue;
        }
        let start = k;
        let b = byte_at(k)?;
        k += 3;
        if b < 0x80 {
            let c = char::from(b);
            if reserved.contains(c) {
                out.push_str(&text[start..k]);
            } else {
                out.push(c);
            }
            continue;
        }
        let n = if b & 0xE0 == 0xC0 {
            2
        } else if b & 0xF0 == 0xE0 {
            3
        } else if b & 0xF8 == 0xF0 {
            4
        } else {
            return None;
        };
        let mut octets = vec![b];
        for _ in 1..n {
            let next = byte_at(k)?;
            if next & 0xC0 != 0x80 {
                return None;
            }
            octets.push(next);
            k += 3;
        }
        out.push_str(std::str::from_utf8(&octets).ok()?);
    }
    Some(out)
}

fn routed_path(request: &Request) -> Option<String> {
    let raw = request.url.path();
    if !raw.contains('%') {
        return Some(raw.to_owned());
    }
    let routed = js_decode(raw, ";/?:@&=+$,#")?;
    let full = js_decode(raw, "")?;
    if routed != full || full.contains('%') || full.contains('\\') {
        return None;
    }
    if DOT_SEGMENT.is_match(&full) {
        return None;
    }
    Some(full)
}

fn surface_named(name: &str) -> Result<Surface, Error> {
    match name {
        "web" => Ok(Surface::Web),
        "cli" => Ok(Surface::Cli),
        "rest" => Ok(Surface::Rest),
        "mcp" => Ok(Surface::Mcp),
        other => Err(Error::other(format!("the sign-in client has surface {other}, which no caller signs in through"))),
    }
}

fn claim_text(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        other => match Param::from_value(other) {
            Param::Text(text) => text,
            Param::Null => String::new(),
        },
    }
}

fn audience_includes(claims: &JsonObject, wanted: &str) -> Result<bool, Error> {
    match claims.get("aud") {
        Some(Value::String(one)) => Ok(one == wanted),
        Some(Value::Array(many)) => Ok(many.iter().any(|a| a.as_str() == Some(wanted))),
        None | Some(Value::Null) => Ok(false),
        Some(Value::Number(_) | Value::Bool(_) | Value::Object(_)) => Err(Error::other("audience.includes is not a function")),
    }
}

fn client_id_claim(claims: &JsonObject) -> Option<&Value> {
    match claims.get("azp") {
        Some(Value::Null) | None => claims.get("client_id"),
        some => some,
    }
}

#[derive(Clone, Debug)]
struct HostBrand {
    account_id: String,
    brand_id: String,
}

#[derive(Clone, Debug)]
struct Host {
    brand: HostBrand,
    portal: bool,
    staff: bool,
    sub_account_id: Option<String>,
}

struct Standing {
    permission_version: i64,
    allowed: bool,
    sessions_from: Option<f64>,
}

#[derive(PartialEq, Eq)]
enum Place {
    Same,
    Other,
    Unknown,
}

pub async fn find_visitor_scope(database: &Database, account_id: &str, brand_id: &str, token: &PublicToken) -> Result<Option<String>, Error> {
    if !is_uuid(account_id) || !is_uuid(brand_id) {
        return Ok(None);
    }
    if !PUBLIC_TOKEN_KIND.is_match(&token.kind) || token.value.is_empty() || js::len16(&token.value) > 512 {
        return Ok(None);
    }
    let db = Database::borrow(&database.app).await?;
    let row = db
        .query_opt("SELECT tenancy.visitor_scope($1::uuid, $2::uuid, $3, $4)::text AS sub_account_id", params![account_id, brand_id, token.kind.as_str(), token.value.as_str()])
        .await?;
    Ok(row.and_then(|r| r.str("sub_account_id")).filter(|found| is_uuid(found)))
}

struct Inner {
    options: AuthenticateOptions,
    tolerance: f64,
    algorithms: Vec<String>,
    mcp_path: String,
    session_key: Vec<u8>,
}

#[derive(Clone)]
pub struct Authenticate {
    inner: Arc<Inner>,
}

pub fn create_authenticate(options: AuthenticateOptions) -> Authenticate {
    let session_key = options.visitor_session_key.clone().unwrap_or_else(|| crate::crypto::random_bytes(32));
    assert!(session_key.len() >= 32, "visitorSessionKey must be at least 32 bytes");
    let inner = Inner {
        tolerance: options.clock_tolerance_seconds.unwrap_or(30.0),
        algorithms: options.algorithms.clone().unwrap_or_else(|| vec!["RS256".to_owned()]),
        mcp_path: options.mcp_path.clone().unwrap_or_else(|| "/mcp".to_owned()),
        session_key,
        options,
    };
    Authenticate { inner: Arc::new(inner) }
}

async fn rows(database: &Database, sql: &str, params: &[Param]) -> Result<Vec<Row>, Error> {
    let db = Database::borrow(&database.app).await?;
    Ok(db.query(sql, params).await?)
}

impl Inner {
    fn now(&self) -> i64 {
        self.options.clock.now()
    }

    fn sign_session(&self, random: &str) -> String {
        b64url(&hmac_sha256(&self.session_key, format!("visitor-session\n{random}").as_bytes()))
    }

    fn visitor_session(&self, request: &Request) -> String {
        let sent = request.header(VISITOR_SESSION_HEADER).unwrap_or_default();
        if let Some(caps) = VISITOR_SESSION.captures(&sent) {
            if let (Some(random), Some(mac)) = (caps.get(1), caps.get(2)) {
                let expected = self.sign_session(random.as_str());
                if same_bytes(expected.as_bytes(), mac.as_str().as_bytes()) {
                    return caps.get(0).map_or(String::new(), |m| m.as_str().to_owned());
                }
            }
        }
        let random = random_b64url(16);
        format!("vs1.{random}.{}", self.sign_session(&random))
    }

    async fn host_of(&self, host: &str) -> Result<Option<Host>, Error> {
        let found = rows(
            &self.options.database,
            "SELECT account_id, brand_id, kind, account_id = tenancy.install_account_id() AS staff, sub_account_id FROM identity.host_brand($1)",
            params![host],
        )
        .await?;
        let Some(row) = found.first() else { return Ok(None) };
        let kind = row.str("kind");
        let portal = match kind.as_deref() {
            Some("app") => false,
            Some("portal") => true,
            _ => return Ok(None),
        };
        Ok(Some(Host {
            brand: HostBrand { account_id: row.string("account_id"), brand_id: row.string("brand_id") },
            portal,
            staff: row.bool("staff") == Some(true),
            sub_account_id: row.str("sub_account_id"),
        }))
    }

    async fn restored_from(&self) -> Result<Option<i64>, Error> {
        match &self.options.sessions_from {
            Some(from) => from.sessions_from().await,
            None => Ok(None),
        }
    }

    async fn signed_in_before_restore(&self, claims: &JsonObject) -> Step<bool> {
        let Some(from) = self.restored_from().await? else { return Ok(false) };
        Ok(signed_in_seconds(claims) < (from as f64 / 1000.0).floor())
    }

    async fn verify_jwt(&self, token: &str, issuer: &str) -> Step<JsonObject> {
        let Some(claimed) = decode_jwt(token) else { return refuse(RefusalReason::Malformed) };
        if claimed.get("iss").and_then(Value::as_str) != Some(issuer) {
            return refuse(RefusalReason::Issuer);
        }
        let options = VerifyOptions {
            issuer,
            algorithms: &self.algorithms,
            clock_tolerance_seconds: self.tolerance,
            now_ms: self.now(),
            required_claims: &["sub", "exp", "iat"],
        };
        jwt_verify(token, self.options.provider.as_ref(), &options).await.map_err(jose_refusal)
    }

    async fn standing(&self, brand: &HostBrand, user_id: &str, sub_account_id: Option<&str>, allow_agency_console: bool) -> Step<Standing> {
        let ctx = TenantContext::new(brand.account_id.clone(), None, Principal::new(PrincipalKind::User, user_id), 0);
        let sql = format!(
            "SELECT u.permission_version, u.reach, u.sessions_ended_at, u.signed_in_at,
                        EXISTS (SELECT 1 FROM sub_accounts s WHERE s.brand_id = $1::uuid AND tenancy.sub_account_live(s.account_id, s.id))
                          OR ($2::boolean AND $1::uuid IN ({UNASSIGNED_STAFF_BRAND})) AS reaches_brand,
                        EXISTS (SELECT 1 FROM sub_accounts s WHERE s.id = $3::uuid AND s.brand_id <> $1::uuid) AS other_brand
                 FROM users u WHERE u.account_id = $4::uuid AND u.id = $5::uuid"
        );
        let params: Vec<Param> = vec![
            Param::from(brand.brand_id.as_str()),
            Param::from(allow_agency_console),
            Param::from(sub_account_id),
            Param::from(brand.account_id.as_str()),
            Param::from(user_id),
        ];
        let found = Database::tenant_on(&self.options.database.app, &ctx, &TxOptions::default(), |db| async move {
            let row = db.query_opt(&sql, &params).await?;
            Ok(row.map(|row| {
                let ended_at = row.ms("sessions_ended_at");
                let signed_in_at = row.ms("signed_in_at");
                let sessions_from = ended_at.map(|ended| match signed_in_at {
                    Some(signed) if signed >= ended => ended as f64,
                    _ => f64::INFINITY,
                });
                let reach_all = row.str("reach").as_deref() == Some("all");
                Standing {
                    permission_version: row.i64("permission_version").unwrap_or(0),
                    allowed: (reach_all || row.bool("reaches_brand") == Some(true)) && row.bool("other_brand") != Some(true),
                    sessions_from,
                }
            }))
        })
        .await;
        match found {
            Ok(Some(standing)) => Ok(standing),
            Ok(None) => refuse(RefusalReason::User),
            Err(Error::Db(error)) if error.is_tenant_access() => refuse(RefusalReason::User),
            Err(error) => Err(Stop::Failed(error)),
        }
    }

    async fn brand_of_sub_account(&self, tenant: &TenantContext, sub_account_id: &str, brand_id: &str) -> Result<Place, Error> {
        let sub = sub_account_id.to_owned();
        let found = Database::tenant_on(&self.options.database.app, tenant, &TxOptions::default(), |db| async move {
            Ok(db.query_opt("SELECT brand_id FROM sub_accounts WHERE id = $1::uuid", params![sub.as_str()]).await?.map(|r| r.string("brand_id")))
        })
        .await;
        match found {
            Ok(None) => Ok(Place::Unknown),
            Ok(Some(found)) => Ok(if found == brand_id { Place::Same } else { Place::Other }),
            Err(Error::Db(error)) if error.is_tenant_access() => Ok(Place::Unknown),
            Err(error) => Err(error),
        }
    }

    fn tenant(&self, brand: &HostBrand, sub_account_id: Option<String>, principal: Principal, permission_version: i64) -> TenantContext {
        let mut tenant = TenantContext::new(brand.account_id.clone(), sub_account_id, principal, permission_version);
        tenant.brand_id = Some(brand.brand_id.clone());
        tenant
    }

    async fn as_app(&self, request: &Request, brand: &HostBrand, token: &str) -> Step<Authenticated> {
        let Some(credentials) = &self.options.credentials else { return refuse(RefusalReason::Credential) };
        let query = SecretQuery { account_id: brand.account_id.clone(), brand_id: brand.brand_id.clone(), secret_hash: sha256_hex(token) };
        let found = match credentials.find(&query).await? {
            None => return refuse(RefusalReason::Credential),
            Some(CredentialFound::Ended(ended)) => {
                return refuse(if ended.ended == KeyEnded::Revoked { RefusalReason::KeyRevoked } else { RefusalReason::KeyExpired });
            }
            Some(CredentialFound::Live(found)) => found,
        };
        let named = request.header(SUB_ACCOUNT_HEADER);
        if named.as_deref().is_some_and(|n| !is_uuid(n)) {
            return refuse(RefusalReason::SubAccount);
        }
        self.act_as_app(brand, &found, named).await
    }

    async fn as_scoped(&self, brand: &HostBrand, token: &str) -> Step<Authenticated> {
        let Some(scoped) = &self.options.scoped else { return refuse(RefusalReason::Scoped) };
        let query = SecretQuery { account_id: brand.account_id.clone(), brand_id: brand.brand_id.clone(), secret_hash: sha256_hex(token) };
        let Some(found) = scoped.find(&query).await? else { return refuse(RefusalReason::Scoped) };
        if found.expires_at <= self.now() || found.tools.is_empty() || found.object.is_empty() || !is_uuid(&found.sub_account_id) {
            return refuse(RefusalReason::Scoped);
        }
        let limited_to = LimitedTo { tools: found.tools.clone(), object: found.object.clone(), origin: found.origin.clone() };
        match &found.holder {
            ScopedHolder::Member { member_id, permission_version } => {
                if member_id.is_empty() || js::len16(member_id) > 200 || !safe_integer(*permission_version) {
                    return refuse(RefusalReason::Scoped);
                }
                let mut tenant = self.tenant(brand, Some(found.sub_account_id.clone()), Principal::new(PrincipalKind::Member, member_id.clone()), *permission_version);
                tenant.limited_to = Some(limited_to);
                match self.brand_of_sub_account(&tenant, &found.sub_account_id, &brand.brand_id).await? {
                    Place::Other => refuse(RefusalReason::Brand),
                    Place::Unknown => refuse(RefusalReason::Scoped),
                    Place::Same => Ok(Authenticated::signed_in(tenant, Surface::Rest)),
                }
            }
            ScopedHolder::User { user_id, opened_at } => {
                if !is_uuid(user_id) {
                    return refuse(RefusalReason::Scoped);
                }
                let standing = self.standing(brand, user_id, Some(&found.sub_account_id), false).await?;
                if !standing.allowed {
                    return refuse(RefusalReason::Brand);
                }
                if let Some(from) = standing.sessions_from {
                    if !(*opened_at as f64 >= from) {
                        return refuse(RefusalReason::Expired);
                    }
                }
                let mut tenant = self.tenant(brand, Some(found.sub_account_id.clone()), Principal::new(PrincipalKind::User, user_id.clone()), standing.permission_version);
                tenant.limited_to = Some(limited_to);
                Ok(Authenticated::signed_in(tenant, Surface::Rest))
            }
        }
    }

    async fn act_as_app(&self, brand: &HostBrand, found: &Credential, named: Option<String>) -> Step<Authenticated> {
        let sub_account_id = named.or_else(|| match found.sub_account_ids.as_deref() {
            Some([only]) => Some(only.clone()),
            _ => None,
        });
        let tenant = self.tenant(brand, sub_account_id.clone(), Principal::new(PrincipalKind::App, found.app_id.clone()), found.permission_version);
        if let Some(sub) = &sub_account_id {
            let covered = found.sub_account_ids.as_ref().is_none_or(|ids| ids.contains(sub));
            if covered && self.brand_of_sub_account(&tenant, sub, &brand.brand_id).await? == Place::Other {
                return refuse(RefusalReason::Brand);
            }
        }
        Ok(Authenticated::signed_in(tenant, Surface::Rest))
    }

    fn opaque_prefix(token: &str) -> bool {
        CREDENTIAL_PREFIXES.iter().any(|p| token.starts_with(p))
    }

    async fn host_client(&self, host: &str, client_id: &str) -> Result<Option<(String, String)>, Error> {
        let found = rows(&self.options.database, "SELECT surface, audience FROM identity.host_client($1, $2)", params![host, client_id]).await?;
        Ok(found.first().map(|row| (row.string("surface"), row.string("audience"))))
    }

    async fn subject_user(&self, host: &str, subject: &Value) -> Result<Option<String>, Error> {
        let found = rows(&self.options.database, "SELECT identity.subject_user($1, $2) AS id", &[Param::from(host), Param::from(subject)]).await?;
        Ok(found.first().and_then(|row| row.str("id")).filter(|id| !id.is_empty()))
    }

    async fn as_member(&self, brand: &HostBrand, host: &str, token: &str, issuer: &str, only_sub_account: Option<&str>) -> Step<Authenticated> {
        if token.starts_with(SCOPED_PREFIX) || Self::opaque_prefix(token) {
            return refuse(RefusalReason::Host);
        }
        if !JWT_SHAPE.is_match(token) {
            return refuse(RefusalReason::Malformed);
        }
        let claims = self.verify_jwt(token, issuer).await?;
        let client_id = match client_id_claim(&claims) {
            Some(Value::String(id)) if !id.is_empty() => id.clone(),
            _ => return refuse(RefusalReason::Client),
        };
        let Some((surface, audience)) = self.host_client(host, &client_id).await? else { return refuse(RefusalReason::Client) };
        if surface != "portal" {
            return refuse(RefusalReason::Host);
        }
        // An access token names its client in client_id, not azp (RFC 9068). The signature, the host's own client and
        // the audience are all checked here, so a token that names this client that way was issued to it.
        let names_client = claims.get("azp").is_none_or(Value::is_null) && claims.get("client_id").and_then(Value::as_str) == Some(client_id.as_str()) && audience_includes(&claims, &client_id)?;
        if !names_client && !issued_to(&claims, &client_id) {
            return refuse(RefusalReason::Client);
        }
        if !audience_includes(&claims, &audience)? {
            return refuse(RefusalReason::Audience);
        }
        let subject = match claims.get("sub") {
            None | Some(Value::Null) => return refuse(RefusalReason::Malformed),
            Some(sub) => claim_text(sub),
        };
        let Some(members) = &self.options.members else { return refuse(RefusalReason::Member) };
        let query = MemberQuery { account_id: brand.account_id.clone(), brand_id: brand.brand_id.clone(), host: host.to_owned(), subject };
        let found = members.find(&query).await?;
        let Some(found) = found.filter(|f| is_uuid(&f.sub_account_id) && is_uuid(&f.contact_id) && safe_integer(f.permission_version) && f.permission_version >= 1) else {
            return refuse(RefusalReason::Member);
        };
        if only_sub_account.is_some_and(|only| found.sub_account_id != only) {
            return refuse(RefusalReason::Member);
        }
        if ended_before(&claims, found.sessions_from.map(|f| f as f64)) {
            return refuse(RefusalReason::Member);
        }
        let tenant = self.tenant(brand, Some(found.sub_account_id.clone()), Principal::new(PrincipalKind::Member, found.contact_id.clone()), found.permission_version);
        if self.brand_of_sub_account(&tenant, &found.sub_account_id, &brand.brand_id).await? != Place::Same {
            return refuse(RefusalReason::Brand);
        }
        Ok(Authenticated::signed_in(tenant, Surface::Web))
    }

    async fn as_operator(&self, request: &Request, brand: &HostBrand, host: &str, token: &str, issuer: &str, on_mcp: bool) -> Step<Authenticated> {
        if on_mcp {
            return refuse(RefusalReason::Host);
        }
        if token.starts_with(SCOPED_PREFIX) {
            return refuse(RefusalReason::Scoped);
        }
        if Self::opaque_prefix(token) {
            return refuse(RefusalReason::Credential);
        }
        if !JWT_SHAPE.is_match(token) {
            return refuse(RefusalReason::Malformed);
        }
        if request.header(SUB_ACCOUNT_HEADER).is_some() {
            return refuse(RefusalReason::SubAccount);
        }
        let claims = self.verify_jwt(token, issuer).await?;
        let client_id = match client_id_claim(&claims) {
            Some(Value::String(id)) if !id.is_empty() => id.clone(),
            _ => return refuse(RefusalReason::Client),
        };
        let Some((surface, audience)) = self.host_client(host, &client_id).await?.filter(|(s, _)| s == "web" || s == "cli") else {
            return refuse(RefusalReason::Client);
        };
        if !audience_includes(&claims, &audience)? {
            return refuse(RefusalReason::Audience);
        }
        let subject = match claims.get("sub") {
            None | Some(Value::Null) => return refuse(RefusalReason::Malformed),
            Some(sub) => sub.clone(),
        };
        let Some(user_id) = self.subject_user(host, &subject).await? else { return refuse(RefusalReason::Subject) };
        if self.signed_in_before_restore(&claims).await? {
            return refuse(RefusalReason::Restore);
        }
        let standing = self.standing(brand, &user_id, None, false).await?;
        if !standing.allowed {
            return refuse(RefusalReason::Brand);
        }
        if ended_before(&claims, standing.sessions_from) {
            return refuse(RefusalReason::Expired);
        }
        let tenant = self.tenant(brand, None, Principal::new(PrincipalKind::Operator, user_id), standing.permission_version);
        Ok(Authenticated::signed_in(tenant, surface_named(&surface)?))
    }

    async fn staff_assistant(&self, tenant: &mut TenantContext, host: &str, client: &str, front: bool, signed_in: i64) -> Step<()> {
        if tenant.sub_account_id.is_some() {
            return refuse(RefusalReason::Grant);
        }
        let db = Database::borrow(&self.options.database.migrator).await?;
        let live = db.query_opt(
            "SELECT 1 FROM tenancy.cloud_grant($1, $2, $3, $4)
              WHERE CASE WHEN $5::boolean THEN front_client_id = $6 ELSE front_client_id IS NULL AND client_id = $6 END
                AND date_trunc('second', created_at) <= $7::timestamptz AND expires_at > $8::timestamptz",
            params![tenant.account_id.as_str(), tenant.principal.id.as_str(), tenant.principal.on_behalf_of.clone(), host, front, client,
                madops_base_core::json::iso_ms(signed_in), madops_base_core::json::iso_ms(self.now())],
        ).await?;
        if live.is_none() {
            return refuse(RefusalReason::Grant);
        }
        tenant.staff_mcp = true;
        Ok(())
    }

    async fn as_front(&self, brand: &HostBrand, host: &str, token: &str, staff: bool) -> Step<Authenticated> {
        let found = match &self.options.front {
            Some(front) => front.find(token).await?,
            None => None,
        };
        let Some(found) = found else { return refuse(RefusalReason::Grant) };
        if found.host != host || found.account_id != brand.account_id || found.brand_id != brand.brand_id {
            return refuse(RefusalReason::Host);
        }
        let grant = match &self.options.grants {
            Some(grants) => {
                let query = GrantByIdQuery { account_id: brand.account_id.clone(), brand_id: brand.brand_id.clone(), user_id: found.user_id.clone(), grant_id: found.grant_id.clone() };
                grants.by_id(&query).await.transpose()?.flatten()
            }
            None => None,
        };
        let Some(grant) = grant else { return refuse(RefusalReason::Grant) };
        if let Some(restored) = self.restored_from().await? {
            if found.signed_in_at < restored {
                return refuse(RefusalReason::Restore);
            }
        }
        let standing = self.standing(brand, &found.user_id, None, false).await?;
        if !standing.allowed {
            return refuse(RefusalReason::Brand);
        }
        if standing.sessions_from.is_some_and(|from| (found.signed_in_at as f64) < from) {
            return refuse(RefusalReason::Expired);
        }
        if let Some(sub) = &grant.sub_account_id {
            if !self.standing(brand, &found.user_id, Some(sub), false).await?.allowed {
                return refuse(RefusalReason::Brand);
            }
        }
        let principal = Principal { kind: PrincipalKind::ConnectedAssistant, id: grant.id.clone(), on_behalf_of: Some(found.user_id.clone()) };
        let mut tenant = self.tenant(brand, grant.sub_account_id, principal, standing.permission_version);
        if staff {
            self.staff_assistant(&mut tenant, host, &found.client_id, true, found.signed_in_at).await?;
        }
        Ok(Authenticated::signed_in(tenant, Surface::Mcp))
    }

    fn on_mcp(&self, path: &str) -> bool {
        path == self.mcp_path || path.starts_with(&format!("{}/", self.mcp_path))
    }

    async fn authenticate(&self, request: &Request) -> Step<Authenticated> {
        let Some(token) = bearer(request) else { return refuse(RefusalReason::NoToken) };
        let Some(origin) = request_origin(request, &self.options.trust) else { return refuse(RefusalReason::Host) };
        let Some(host) = self.host_of(&origin.host).await? else { return refuse(RefusalReason::Host) };
        let brand = host.brand.clone();
        let issuer = issuer_for_host(&origin.host);
        let Some(path) = routed_path(request) else { return refuse(RefusalReason::Path) };
        let on_mcp = self.on_mcp(&path);
        let staff_mcp = host.staff && path == self.mcp_path && staff_mcp::enabled() && !request.has_header(SUB_ACCOUNT_HEADER);
        if token.starts_with(FRONT_ACCESS_PREFIX) {
            if !on_mcp || !self.options.front.as_ref().is_some_and(|front| front.via(request)) {
                return refuse(RefusalReason::Opaque);
            }
            if host.portal || (host.staff && !staff_mcp) {
                return refuse(RefusalReason::Host);
            }
            return self.as_front(&brand, &origin.host, &token, staff_mcp).await;
        }
        if host.portal {
            if on_mcp {
                return refuse(RefusalReason::Host);
            }
            return self.as_member(&brand, &origin.host, &token, &issuer, host.sub_account_id.as_deref()).await;
        }
        if host.staff && !staff_mcp {
            return self.as_operator(request, &brand, &origin.host, &token, &issuer, on_mcp).await;
        }
        if token.starts_with(SCOPED_PREFIX) {
            if on_mcp {
                return refuse(RefusalReason::Opaque);
            }
            return self.as_scoped(&brand, &token).await;
        }
        if Self::opaque_prefix(&token) {
            if on_mcp {
                return refuse(RefusalReason::Opaque);
            }
            return self.as_app(request, &brand, &token).await;
        }
        if !JWT_SHAPE.is_match(&token) {
            return refuse(if on_mcp { RefusalReason::Opaque } else { RefusalReason::Malformed });
        }
        let claims = self.verify_jwt(&token, &issuer).await?;
        let client_id = match client_id_claim(&claims) {
            Some(Value::String(id)) if !id.is_empty() => id.clone(),
            _ => return refuse(RefusalReason::Client),
        };
        let subject = match claims.get("sub") {
            None | Some(Value::Null) => return refuse(RefusalReason::Malformed),
            Some(sub) => sub.clone(),
        };
        if staff_mcp && (!audience_includes(&claims, &client_id)? || claims.get("client_id").and_then(Value::as_str) != Some(&client_id)) {
            return refuse(RefusalReason::Audience);
        }
        let mut surface = "mcp".to_owned();
        let mut app_client_id: Option<String> = None;
        let user_id = if on_mcp {
            self.subject_user(&origin.host, &subject).await?
        } else {
            let found = rows(
                &self.options.database,
                "SELECT surface, audience, app_client_id, identity.subject_user($1, $3) AS user_id FROM identity.host_client($1, $2)",
                &[Param::from(origin.host.as_str()), Param::from(client_id.as_str()), Param::from(&subject)],
            )
            .await?;
            let Some(client) = found.first() else { return refuse(RefusalReason::Client) };
            if !audience_includes(&claims, &client.string("audience"))? {
                return refuse(RefusalReason::Audience);
            }
            surface = client.string("surface");
            app_client_id = client.str("app_client_id");
            client.str("user_id").filter(|id| !id.is_empty())
        };
        let Some(user_id) = user_id else { return refuse(RefusalReason::Subject) };
        if self.signed_in_before_restore(&claims).await? {
            return refuse(RefusalReason::Restore);
        }
        let named = if on_mcp { None } else { request.header(SUB_ACCOUNT_HEADER) };
        if named.as_deref().is_some_and(|n| !is_uuid(n)) {
            return refuse(RefusalReason::SubAccount);
        }
        if surface == "app" {
            let person = self.standing(&brand, &user_id, None, false).await?;
            if !person.allowed {
                return refuse(RefusalReason::Brand);
            }
            if ended_before(&claims, person.sessions_from) {
                return refuse(RefusalReason::Expired);
            }
            let found = match &self.options.credentials {
                Some(credentials) => {
                    let query = ClientQuery {
                        account_id: brand.account_id.clone(),
                        brand_id: brand.brand_id.clone(),
                        client_id: app_client_id.unwrap_or_else(|| client_id.clone()),
                        sub_account_id: named.clone(),
                    };
                    credentials.find_client(&query).await.transpose()?.flatten()
                }
                None => None,
            };
            let Some(found) = found else { return refuse(RefusalReason::Client) };
            return self.act_as_app(&brand, &found, named).await;
        }
        let standing = self.standing(&brand, &user_id, named.as_deref(), !on_mcp).await?;
        if !standing.allowed {
            return refuse(RefusalReason::Brand);
        }
        if ended_before(&claims, standing.sessions_from) {
            return refuse(RefusalReason::Expired);
        }
        if on_mcp {
            let grant = match &self.options.grants {
                Some(grants) => {
                    let query = GrantQuery { account_id: brand.account_id.clone(), brand_id: brand.brand_id.clone(), user_id: user_id.clone(), client_id: client_id.clone() };
                    grants.find(&query).await?
                }
                None => None,
            };
            let Some(grant) = grant else { return refuse(RefusalReason::Grant) };
            if let Some(sub) = &grant.sub_account_id {
                if !self.standing(&brand, &user_id, Some(sub), false).await?.allowed {
                    return refuse(RefusalReason::Brand);
                }
            }
            let principal = Principal { kind: PrincipalKind::ConnectedAssistant, id: grant.id.clone(), on_behalf_of: Some(user_id) };
            let mut tenant = self.tenant(&brand, grant.sub_account_id, principal, standing.permission_version);
            if staff_mcp {
                self.staff_assistant(&mut tenant, &origin.host, &client_id, false, (signed_in_seconds(&claims) * 1000.0) as i64).await?;
            }
            return Ok(Authenticated::signed_in(tenant, Surface::Mcp));
        }
        let tenant = self.tenant(&brand, named, Principal::new(PrincipalKind::User, user_id), standing.permission_version);
        Ok(Authenticated::signed_in(tenant, surface_named(&surface)?))
    }

    fn client_agent(request: &Request) -> Option<String> {
        request.header("user-agent").map(|agent| js::slice(&agent, 0, Some(500)))
    }

    fn place(request: &Request, trust: &ProxyTrust) -> ClientPlace {
        let place = edge_place(request, trust);
        ClientPlace { country: place.country, region: place.region, city: place.city }
    }

    async fn visitor(&self, request: &Request, token: &PublicToken) -> Step<Authenticated> {
        if request.has_header("authorization") {
            return refuse(RefusalReason::Visitor);
        }
        let Some(origin) = request_origin(request, &self.options.trust) else { return refuse(RefusalReason::Host) };
        let Some(host) = self.host_of(&origin.host).await? else { return refuse(RefusalReason::Host) };
        if host.portal && !PORTAL_VISITOR_KINDS.contains(&token.kind.as_str()) {
            return refuse(RefusalReason::Visitor);
        }
        let brand = host.brand.clone();
        let Some(path) = routed_path(request) else { return refuse(RefusalReason::Path) };
        if self.on_mcp(&path) {
            return refuse(RefusalReason::Visitor);
        }
        let Some(sub_account_id) = find_visitor_scope(&self.options.database, &brand.account_id, &brand.brand_id, token).await? else {
            return refuse(RefusalReason::Visitor);
        };
        if host.sub_account_id.as_ref().is_some_and(|only| *only != sub_account_id) {
            return refuse(RefusalReason::Visitor);
        }
        let session = self.visitor_session(request);
        let page = js::slice(&sha256_hex(&format!("{}\n{}", token.kind, token.value)), 0, Some(32));
        let visitor = js::slice(&sha256_hex(&session), 0, Some(32));
        let tenant = TenantContext::new(brand.account_id.clone(), Some(sub_account_id), Principal::new(PrincipalKind::Visitor, format!("page:{page}:{visitor}")), 1);
        Ok(Authenticated {
            tenant,
            surface: Surface::Rest,
            visitor_session: Some(session),
            client_address: origin.client_address,
            client_place: Some(Self::place(request, &self.options.trust)),
            client_agent: Self::client_agent(request),
        })
    }

    async fn host_visitor(&self, request: &Request, portal_page: bool) -> Step<Authenticated> {
        if request.has_header("authorization") {
            return refuse(RefusalReason::Visitor);
        }
        let Some(origin) = request_origin(request, &self.options.trust) else { return refuse(RefusalReason::Host) };
        let host = self.host_of(&origin.host).await?;
        let Some(host) = host.filter(|h| !h.portal || portal_page) else { return refuse(RefusalReason::Host) };
        let brand = host.brand.clone();
        let Some(path) = routed_path(request) else { return refuse(RefusalReason::Path) };
        if self.on_mcp(&path) {
            return refuse(RefusalReason::Visitor);
        }
        let session = self.visitor_session(request);
        let visitor = js::slice(&sha256_hex(&session), 0, Some(32));
        let tenant = self.tenant(&brand, None, Principal::new(PrincipalKind::Visitor, format!("host:{}:{visitor}", origin.host)), 1);
        Ok(Authenticated {
            tenant,
            surface: Surface::Rest,
            visitor_session: Some(session),
            client_address: origin.client_address,
            client_place: Some(Self::place(request, &self.options.trust)),
            client_agent: Self::client_agent(request),
        })
    }

    fn told(&self, reason: RefusalReason) {
        if let Some(on_refusal) = &self.options.on_refusal {
            on_refusal(reason);
        }
    }

    fn refusing(&self, step: Step<Authenticated>) -> Result<Option<Authenticated>, Error> {
        match step {
            Ok(found) => Ok(Some(found)),
            Err(Stop::Refused(reason)) => {
                self.told(reason);
                Ok(None)
            }
            Err(Stop::Failed(error)) => Err(error),
        }
    }
}

impl Authenticate {
    pub async fn authenticate(&self, request: &Request) -> Result<SignedIn, Error> {
        match self.inner.authenticate(request).await {
            Ok(found) => Ok(SignedIn::Caller(Box::new(found))),
            Err(Stop::Refused(reason)) => {
                self.inner.told(reason);
                Ok(told_of(reason))
            }
            Err(Stop::Failed(error)) => Err(error),
        }
    }

    pub async fn visitor(&self, request: &Request, token: &PublicToken) -> Result<Option<Authenticated>, Error> {
        let step = self.inner.visitor(request, token).await;
        self.inner.refusing(step)
    }

    pub async fn host_visitor(&self, request: &Request, portal: bool) -> Result<Option<Authenticated>, Error> {
        let step = self.inner.host_visitor(request, portal).await;
        self.inner.refusing(step)
    }

    pub async fn sub_account(&self, tenant: &TenantContext, sub_account_id: &str) -> Result<bool, Error> {
        let Some(brand_id) = &tenant.brand_id else { return Ok(false) };
        let principal = &tenant.principal;
        let Some(on_behalf_of) = principal.on_behalf_of.as_deref().filter(|_| is_uuid(sub_account_id) && principal.kind == PrincipalKind::ConnectedAssistant) else {
            return Ok(false);
        };
        let brand = HostBrand { account_id: tenant.account_id.clone(), brand_id: brand_id.clone() };
        match self.inner.standing(&brand, on_behalf_of, Some(sub_account_id), false).await {
            Ok(standing) => Ok(standing.allowed),
            Err(Stop::Refused(_)) => Ok(false),
            Err(Stop::Failed(error)) => Err(error),
        }
    }
}
