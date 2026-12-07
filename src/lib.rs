//! Stripe API client for Laravel for Rust: customers, subscriptions, products, prices, Checkout
//! sessions, billing portal, invoices, payment intents, events, and webhook signature
//! verification.

use std::fmt;

use hmac::{Hmac, KeyInit, Mac};
use laravel::config::{Config, Env};
use laravel::container::Registrar;
use laravel::foundation::ServiceProvider;
use laravel::http::client::{self, PendingRequest};
use laravel::time::Timestamp;
use serde_json::{Map, Value, json};
use sha2::Sha256;

/// Package config, read from `STRIPE_*` env vars.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StripeConfig {
    /// Secret key, `STRIPE_SECRET`.
    pub secret: String,
    /// Publishable key, `STRIPE_KEY` (for your frontend; never sent by this client).
    pub key: Option<String>,
    /// `STRIPE_BASE_URL`, default `https://api.stripe.com`.
    pub base_url: String,
    /// Pinned API version, `STRIPE_API_VERSION` (sent as `Stripe-Version`).
    pub api_version: Option<String>,
    /// Endpoint signing secret, `STRIPE_WEBHOOK_SECRET`.
    pub webhook_secret: Option<String>,
    /// `STRIPE_DEFAULT_LIMIT`, default 10.
    pub default_limit: u32,
}

impl Default for StripeConfig {
    fn default() -> Self {
        Self {
            secret: String::new(),
            key: None,
            base_url: "https://api.stripe.com".into(),
            api_version: None,
            webhook_secret: None,
            default_limit: 10,
        }
    }
}

/// A failed call.
#[derive(Debug)]
pub enum StripeError {
    /// A required argument is missing, or no webhook secret is set; nothing was sent.
    InvalidArgument(&'static str),
    /// Stripe refused the call: `error.message` (or `error.code`), `error.code`, the HTTP status
    /// and the whole body (`body["error"]["type"]`, `["param"]`, `["decline_code"]`, ...).
    Api {
        status: u16,
        code: Option<String>,
        message: String,
        body: Value,
    },
    Http(client::Error),
}

impl fmt::Display for StripeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArgument(message) => f.write_str(message),
            Self::Api { message, .. } => f.write_str(message),
            Self::Http(error) => write!(f, "Stripe request failed: {error}"),
        }
    }
}

impl std::error::Error for StripeError {}

pub type Result<T> = std::result::Result<T, StripeError>;

/// Flattens JSON into Stripe's bracketed form fields (`items[0][price]=..`, `metadata[k]=..`),
/// like PHP's `http_build_query`; nulls are dropped.
#[must_use]
pub fn form_fields(value: &Value) -> Vec<(String, String)> {
    fn walk(key: String, value: &Value, out: &mut Vec<(String, String)>) {
        match value {
            Value::Null => {}
            Value::Bool(b) => out.push((key, b.to_string())),
            Value::Number(n) => out.push((key, n.to_string())),
            Value::String(s) => out.push((key, s.clone())),
            Value::Array(items) => {
                for (i, item) in items.iter().enumerate() {
                    walk(format!("{key}[{i}]"), item, out);
                }
            }
            Value::Object(map) => {
                for (k, v) in map {
                    walk(format!("{key}[{k}]"), v, out);
                }
            }
        }
    }
    let mut out = Vec::new();
    if let Value::Object(map) = value {
        for (k, v) in map {
            walk(k.clone(), v, &mut out);
        }
    }
    out
}

/// `attributes` with `required` written under it (attributes win, like PHP's `array_merge`).
fn merged(required: Value, attributes: Value) -> Value {
    let mut map = match required {
        Value::Object(map) => map,
        _ => Map::new(),
    };
    if let Value::Object(attributes) = attributes {
        map.extend(attributes);
    }
    Value::Object(map)
}

fn is_empty(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Array(a) => a.is_empty(),
        Value::Object(o) => o.is_empty(),
        _ => false,
    }
}

/// Stripe API client.
#[derive(Debug, Clone, Default)]
pub struct Stripe {
    config: StripeConfig,
}

#[allow(clippy::missing_errors_doc)]
impl Stripe {
    #[must_use]
    pub fn new(config: StripeConfig) -> Self {
        Self { config }
    }

    async fn send(&self, request: impl FnOnce(PendingRequest) -> PendingRequest) -> Result<Value> {
        let mut pending = PendingRequest::new()
            .base_url(self.config.base_url.trim_end_matches('/'))
            .token(&self.config.secret)
            .accept_json();
        if let Some(version) = self.config.api_version.as_deref().filter(|v| !v.is_empty()) {
            pending = pending.header("Stripe-Version", version);
        }
        let response = request(pending).send().await.map_err(StripeError::Http)?;
        let body: Value = response.json().unwrap_or(Value::Null);
        if response.failed() {
            let status = response.status().as_u16();
            let field = |name: &str| body["error"][name].as_str().map(str::to_owned);
            let code = field("code");
            let message = field("message")
                .or_else(|| code.clone())
                .unwrap_or_else(|| format!("Stripe API error (HTTP {status})."));
            return Err(StripeError::Api {
                status,
                code,
                message,
                body,
            });
        }
        Ok(body)
    }

    /// GET with params flattened into the query string.
    pub async fn get(&self, path: &str, params: Value) -> Result<Value> {
        let query = form_fields(&params);
        self.send(|r| r.get(path).query(query)).await
    }

    /// POST as a form, the way Stripe takes writes.
    pub async fn post(&self, path: &str, body: Value) -> Result<Value> {
        let fields = form_fields(&body);
        self.send(|r| r.post(path).form(fields)).await
    }

    pub async fn delete(&self, path: &str) -> Result<Value> {
        self.send(|r| r.delete(path)).await
    }

    #[must_use]
    pub const fn customers(&self) -> Resource<'_> {
        Resource(self, "/v1/customers")
    }

    #[must_use]
    pub const fn subscriptions(&self) -> Resource<'_> {
        Resource(self, "/v1/subscriptions")
    }

    #[must_use]
    pub const fn products(&self) -> Resource<'_> {
        Resource(self, "/v1/products")
    }

    #[must_use]
    pub const fn prices(&self) -> Resource<'_> {
        Resource(self, "/v1/prices")
    }

    #[must_use]
    pub const fn checkout_sessions(&self) -> Resource<'_> {
        Resource(self, "/v1/checkout/sessions")
    }

    #[must_use]
    pub const fn invoices(&self) -> Resource<'_> {
        Resource(self, "/v1/invoices")
    }

    #[must_use]
    pub const fn payment_intents(&self) -> Resource<'_> {
        Resource(self, "/v1/payment_intents")
    }

    #[must_use]
    pub const fn events(&self) -> Resource<'_> {
        Resource(self, "/v1/events")
    }

    pub async fn create_customer(&self, email: &str, attributes: Value) -> Result<Value> {
        if email.is_empty() {
            return Err(StripeError::InvalidArgument(
                "The \"email\" attribute is required.",
            ));
        }
        self.customers()
            .create(merged(json!({ "email": email }), attributes))
            .await
    }

    /// The first customer with this email, if any.
    pub async fn find_customer_by_email(&self, email: &str) -> Result<Option<Value>> {
        let mut found = self
            .customers()
            .list(json!({ "email": email, "limit": 1 }))
            .await?;
        Ok(match found["data"][0].take() {
            Value::Null => None,
            customer => Some(customer),
        })
    }

    /// `items` like `[{"price": "price_.."}]`.
    pub async fn create_subscription(
        &self,
        customer_id: &str,
        items: Value,
        attributes: Value,
    ) -> Result<Value> {
        if is_empty(&items) {
            return Err(StripeError::InvalidArgument(
                "At least one item is required to create a subscription.",
            ));
        }
        self.subscriptions()
            .create(merged(
                json!({ "customer": customer_id, "items": items }),
                attributes,
            ))
            .await
    }

    /// Now, or at the end of the period (`cancel_at_period_end`).
    pub async fn cancel_subscription(&self, id: &str, at_period_end: bool) -> Result<Value> {
        if at_period_end {
            self.subscriptions()
                .update(id, json!({ "cancel_at_period_end": true }))
                .await
        } else {
            self.subscriptions().delete(id).await
        }
    }

    /// Undo a cancel at period end.
    pub async fn resume_subscription(&self, id: &str) -> Result<Value> {
        self.subscriptions()
            .update(id, json!({ "cancel_at_period_end": false }))
            .await
    }

    pub async fn create_product(&self, name: &str, attributes: Value) -> Result<Value> {
        if name.is_empty() {
            return Err(StripeError::InvalidArgument(
                "The \"name\" attribute is required.",
            ));
        }
        self.products()
            .create(merged(json!({ "name": name }), attributes))
            .await
    }

    /// `unit_amount` in the currency's smallest unit; currency is lowercased.
    pub async fn create_price(
        &self,
        product_id: &str,
        unit_amount: u64,
        currency: &str,
        attributes: Value,
    ) -> Result<Value> {
        if product_id.is_empty() {
            return Err(StripeError::InvalidArgument(
                "The \"product\" attribute is required.",
            ));
        }
        self.prices()
            .create(merged(
                json!({ "product": product_id, "unit_amount": unit_amount, "currency": currency.to_lowercase() }),
                attributes,
            ))
            .await
    }

    /// `mode`: `payment`, `subscription` or `setup`.
    pub async fn create_checkout_session(
        &self,
        line_items: Value,
        mode: &str,
        success_url: &str,
        attributes: Value,
    ) -> Result<Value> {
        if is_empty(&line_items) {
            return Err(StripeError::InvalidArgument(
                "At least one line item is required to create a checkout session.",
            ));
        }
        self.checkout_sessions()
            .create(merged(
                json!({ "line_items": line_items, "mode": mode, "success_url": success_url }),
                attributes,
            ))
            .await
    }

    pub async fn expire_checkout_session(&self, id: &str) -> Result<Value> {
        self.checkout_sessions()
            .action(id, "expire", json!({}))
            .await
    }

    pub async fn checkout_line_items(&self, id: &str, params: Value) -> Result<Value> {
        self.get(&format!("/v1/checkout/sessions/{id}/line_items"), params)
            .await
    }

    /// A customer portal session; redirect to its `url`.
    pub async fn billing_portal_session(
        &self,
        customer_id: &str,
        return_url: &str,
        attributes: Value,
    ) -> Result<Value> {
        self.post(
            "/v1/billing_portal/sessions",
            merged(
                json!({ "customer": customer_id, "return_url": return_url }),
                attributes,
            ),
        )
        .await
    }

    /// `amount` in the currency's smallest unit; currency is lowercased.
    pub async fn create_payment_intent(
        &self,
        amount: u64,
        currency: &str,
        attributes: Value,
    ) -> Result<Value> {
        self.payment_intents()
            .create(merged(
                json!({ "amount": amount, "currency": currency.to_lowercase() }),
                attributes,
            ))
            .await
    }

    /// Checks a `Stripe-Signature` header (`t=..,v1=..[,v1=..]`) against the raw body:
    /// HMAC-SHA256 of `t.body` with the webhook secret, constant-time compared with each `v1`,
    /// and `t` within `tolerance` seconds (0 = no age check).
    pub fn verify_webhook(&self, payload: &[u8], signature: &str, tolerance: u64) -> Result<bool> {
        let secret = self
            .config
            .webhook_secret
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or(StripeError::InvalidArgument(
                "No Stripe webhook secret configured. Set STRIPE_WEBHOOK_SECRET.",
            ))?;
        let pairs = signature
            .split(',')
            .filter_map(|pair| pair.split_once('='))
            .map(|(k, v)| (k.trim(), v.trim()));
        let mut timestamp = None;
        let mut candidates = Vec::new();
        for (key, value) in pairs {
            match key {
                "t" => timestamp = Some(value),
                "v1" => candidates.push(value),
                _ => {}
            }
        }
        let Some(ts) = timestamp.filter(|_| !candidates.is_empty()) else {
            return Ok(false);
        };
        let Ok(seconds) = ts.parse::<i64>() else {
            return Ok(false);
        };
        if tolerance > 0 && Timestamp::now().as_second().abs_diff(seconds) > tolerance {
            return Ok(false);
        }
        let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(secret.as_bytes()) else {
            return Ok(false);
        };
        mac.update(ts.as_bytes());
        mac.update(b".");
        mac.update(payload);
        Ok(candidates.into_iter().any(|candidate| {
            hex::decode(candidate).is_ok_and(|expected| mac.clone().verify_slice(&expected).is_ok())
        }))
    }
}

/// One collection (`/v1/customers`, `/v1/invoices`, ...).
pub struct Resource<'a>(&'a Stripe, &'static str);

#[allow(clippy::missing_errors_doc)]
impl Resource<'_> {
    /// `limit` (default from config) unless `params` sets it; `customer`, `status`, `type`,
    /// `starting_after`, ... as Stripe takes them.
    pub async fn list(&self, params: Value) -> Result<Value> {
        let params = merged(json!({ "limit": self.0.config.default_limit }), params);
        self.0.get(self.1, params).await
    }

    pub async fn get(&self, id: &str) -> Result<Value> {
        self.0.get(&format!("{}/{id}", self.1), json!({})).await
    }

    pub async fn create(&self, attributes: Value) -> Result<Value> {
        self.0.post(self.1, attributes).await
    }

    /// Stripe updates with POST.
    pub async fn update(&self, id: &str, attributes: Value) -> Result<Value> {
        self.0.post(&format!("{}/{id}", self.1), attributes).await
    }

    pub async fn delete(&self, id: &str) -> Result<Value> {
        self.0.delete(&format!("{}/{id}", self.1)).await
    }

    /// Set `active=false` (products, prices).
    pub async fn archive(&self, id: &str) -> Result<Value> {
        self.update(id, json!({ "active": false })).await
    }

    /// `POST {path}/{id}/{action}`: invoices `pay`/`send`/`void`, payment intents
    /// `confirm`/`capture`/`cancel`, checkout sessions `expire`.
    pub async fn action(&self, id: &str, action: &str, attributes: Value) -> Result<Value> {
        self.0
            .post(&format!("{}/{id}/{action}", self.1), attributes)
            .await
    }
}

/// Reads `STRIPE_*` and registers a shared [`Stripe`] (`Inject<Stripe>`).
pub struct StripeServiceProvider;

impl ServiceProvider for StripeServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        let defaults = StripeConfig::default();
        let filled = |key: &str| env.get::<String>(key).filter(|v| !v.is_empty());
        config.set(StripeConfig {
            secret: filled("STRIPE_SECRET").unwrap_or_default(),
            key: filled("STRIPE_KEY"),
            base_url: filled("STRIPE_BASE_URL").unwrap_or(defaults.base_url),
            api_version: filled("STRIPE_API_VERSION"),
            webhook_secret: filled("STRIPE_WEBHOOK_SECRET"),
            default_limit: env
                .get("STRIPE_DEFAULT_LIMIT")
                .unwrap_or(defaults.default_limit),
        });
    }

    fn register(&self, app: &mut Registrar) {
        let config = app.config().section::<StripeConfig>().clone();
        app.instance(Stripe::new(config));
    }
}
