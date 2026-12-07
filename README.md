![Laravel Rust Stripe](banners/laravel-rust-stripe.png)

# Laravel Rust Stripe

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-rust-stripe?style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-stripe/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-rust-stripe/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-stripe/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-rust-stripe?style=flat-square)](LICENSE.md)

[Stripe](https://stripe.com/) API client for [Laravel for Rust](https://laravel.com/rust): customers, subscriptions, products, prices, Checkout sessions, billing portal, invoices, payment intents, events, and webhook signature verification.

Rust port of [jeffersongoncalves/laravel-stripe](https://github.com/jeffersongoncalves/laravel-stripe). Every failure is an `Err`: missing required arguments are caught before sending, and Stripe errors carry `error.code`. Writes go out as Stripe's bracketed form fields (`items[0][price]=..`), built from plain `serde_json` values.

> Laravel for Rust is in beta (0.x). This crate follows it and may break with it until 1.0.

## Installation

```toml
[dependencies]
laravel-rust-stripe = { git = "https://github.com/jeffersongoncalves/laravel-rust-stripe" }
```

```rust
providers.add(laravel_rust_stripe::StripeServiceProvider);
```

| Env | Default | |
|---|---|---|
| `STRIPE_SECRET` | empty | Secret key (bearer) |
| `STRIPE_KEY` | unset | Publishable key, for your frontend |
| `STRIPE_API_VERSION` | unset | Sent as `Stripe-Version` |
| `STRIPE_WEBHOOK_SECRET` | unset | Endpoint signing secret |
| `STRIPE_DEFAULT_LIMIT` | `10` | |
| `STRIPE_BASE_URL` | `https://api.stripe.com` | |

## Usage

```rust
use laravel::container::Inject;
use laravel_rust_stripe::Stripe;
use serde_json::json;

async fn checkout(stripe: Inject<Stripe>) -> laravel::Result<String> {
    let customer = match stripe.find_customer_by_email("ann@example.com").await? {
        Some(customer) => customer,
        None => stripe.create_customer("ann@example.com", json!({ "name": "Ann" })).await?,
    };
    let session = stripe
        .create_checkout_session(
            json!([{ "price": "price_123", "quantity": 1 }]),
            "subscription",
            "https://acme.com/thanks",
            json!({ "customer": customer["id"] }),
        )
        .await?;
    Ok(session["url"].as_str().unwrap_or_default().to_owned())
}
```

Collections (`customers()`, `subscriptions()`, `products()`, `prices()`, `checkout_sessions()`, `invoices()`, `payment_intents()`, `events()`) share `list(params)`, `get(id)`, `create(attrs)`, `update(id, attrs)`, `delete(id)`, `archive(id)` and `action(id, name, attrs)` (invoices `pay`/`send`/`void`, payment intents `confirm`/`capture`/`cancel`).

| Shortcuts | |
|---|---|
| `create_customer(email, attrs)`, `find_customer_by_email(email)` | |
| `create_subscription(customer, items, attrs)`, `cancel_subscription(id, at_period_end)`, `resume_subscription(id)` | |
| `create_product(name, attrs)`, `create_price(product, unit_amount, currency, attrs)` | |
| `create_checkout_session(line_items, mode, success_url, attrs)`, `expire_checkout_session`, `checkout_line_items` | |
| `billing_portal_session(customer, return_url, attrs)`, `create_payment_intent(amount, currency, attrs)` | |

Every call returns the API's JSON as `serde_json::Value`; `get/post/delete` reach any other endpoint, and `form_fields(&value)` exposes the form flattening.

## Webhooks

```rust
let valid = stripe.verify_webhook(&raw_body, stripe_signature_header, 300)?;
```

Checks the `Stripe-Signature` header (`t=..,v1=..`): HMAC-SHA256 of `t.body` with `STRIPE_WEBHOOK_SECRET`, constant-time compared with each `v1`, timestamp within `tolerance` seconds (0 disables the check).

## Errors

`Result<_, StripeError>`: `InvalidArgument` (missing argument or webhook secret; nothing was sent), `Api { status, code, message, body }` (`body["error"]["type"]`, `["param"]`, ...), `Http(..)`.

## Testing

```bash
cargo test
```

## License

The MIT License (MIT). See [LICENSE](LICENSE.md).
