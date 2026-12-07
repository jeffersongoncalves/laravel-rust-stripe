use hmac::{Hmac, KeyInit, Mac};
use laravel::config::Env;
use laravel::http::client;
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use laravel_rust_stripe::{Stripe, StripeConfig, StripeError, form_fields};
use serde_json::json;
use sha2::Sha256;

fn stripe() -> Stripe {
    Stripe::new(StripeConfig {
        secret: "sk_test".into(),
        api_version: Some("2026-11-17".into()),
        webhook_secret: Some("whsec".into()),
        ..StripeConfig::default()
    })
}

fn app() -> Application {
    Application::configure()
        .replace_env(Env::default())
        .create()
}

#[test]
fn flattens_form_fields() {
    let fields = form_fields(&json!({
        "customer": "cus_1",
        "items": [{ "price": "price_1", "quantity": 2 }],
        "metadata": { "plan": "pro" },
        "trial": true,
        "skip": null,
    }));
    let pairs: Vec<(&str, &str)> = fields
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    assert_eq!(
        pairs,
        [
            ("customer", "cus_1"),
            ("items[0][price]", "price_1"),
            ("items[0][quantity]", "2"),
            ("metadata[plan]", "pro"),
            ("trial", "true"),
        ]
    );
}

#[tokio::test]
async fn calls_the_api() {
    app()
        .scope(async || {
            let http = client::fake()
                .with("*/v1/customers?*", json!({ "data": [{ "id": "cus_1" }] }))
                .with("*", json!({ "id": "sub_1" }));
            let stripe = stripe();
            let customer = stripe.find_customer_by_email("ann@acme.com").await?;
            assert_eq!(customer.unwrap()["id"], "cus_1");
            stripe
                .create_subscription(
                    "cus_1",
                    json!([{ "price": "price_1" }]),
                    json!({ "metadata": { "plan": "pro" } }),
                )
                .await?;
            stripe.cancel_subscription("sub_1", true).await?;
            stripe.cancel_subscription("sub_1", false).await?;
            stripe.invoices().action("in_1", "pay", json!({})).await?;

            let sent = http.sent();
            assert_eq!(
                sent[0].url(),
                "https://api.stripe.com/v1/customers?limit=1&email=ann%40acme.com"
            );
            assert_eq!(sent[0].header("authorization"), Some("Bearer sk_test"));
            assert_eq!(sent[0].header("stripe-version"), Some("2026-11-17"));
            assert_eq!(
                sent[1].body(),
                b"customer=cus_1&items%5B0%5D%5Bprice%5D=price_1&metadata%5Bplan%5D=pro"
            );
            assert_eq!(sent[2].body(), b"cancel_at_period_end=true");
            assert_eq!(sent[3].method(), "DELETE");
            assert_eq!(
                sent[3].url(),
                "https://api.stripe.com/v1/subscriptions/sub_1"
            );
            assert_eq!(sent[4].url(), "https://api.stripe.com/v1/invoices/in_1/pay");
            Ok::<(), laravel::Error>(())
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn errors() {
    app()
        .scope(async || {
            let _http = client::fake().with(
                "*",
                client::response().status(402).json(json!({
                    "error": { "type": "card_error", "code": "card_declined", "param": "source", "message": "Your card was declined." }
                })),
            );
            let stripe = stripe();
            assert!(matches!(stripe.create_customer("", json!({})).await, Err(StripeError::InvalidArgument(_))));
            assert!(matches!(
                stripe.create_checkout_session(json!([]), "payment", "https://x", json!({})).await,
                Err(StripeError::InvalidArgument(_))
            ));
            match stripe.create_payment_intent(1000, "USD", json!({})).await {
                Err(StripeError::Api { status, code, message, body }) => {
                    assert_eq!(status, 402);
                    assert_eq!((body["error"]["type"].as_str(), code.as_deref()), (Some("card_error"), Some("card_declined")));
                    assert_eq!(message, "Your card was declined.");
                }
                other => panic!("{other:?}"),
            }
            Ok::<(), laravel::Error>(())
        })
        .await
        .unwrap();
}

fn sign(t: i64, body: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(b"whsec").unwrap();
    mac.update(format!("{t}.{body}").as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

#[test]
fn verifies_webhook_signatures() {
    let stripe = stripe();
    let body = r#"{"type":"invoice.paid"}"#;
    let now = Timestamp::now().as_second();
    let good = format!("t={now},v1=deadbeef,v1={}", sign(now, body));
    assert!(stripe.verify_webhook(body.as_bytes(), &good, 300).unwrap());
    assert!(!stripe.verify_webhook(b"tampered", &good, 300).unwrap());
    let old = format!("t={},v1={}", now - 600, sign(now - 600, body));
    assert!(!stripe.verify_webhook(body.as_bytes(), &old, 300).unwrap());
    assert!(stripe.verify_webhook(body.as_bytes(), &old, 0).unwrap());
    assert!(
        !stripe
            .verify_webhook(body.as_bytes(), &format!("t={now}"), 300)
            .unwrap()
    );
    assert!(matches!(
        Stripe::new(StripeConfig::default()).verify_webhook(b"", "", 300),
        Err(StripeError::InvalidArgument(_))
    ));
}
