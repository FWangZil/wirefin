//! Deterministic, anonymized multi-node microservice `.pcapng` showcase generator.
//!
//! Uses strictly RFC 1918 `10.10.x.x` addresses and fictional service names (`api-gateway`,
//! `order-svc`, `catalog-svc`, `auth-svc`, `checkout-svc`, `payment-svc`, `inventory-svc`,
//! `Redis`, `MySQL`, `Kafka`, `PostgreSQL`, `coredns`) across four capture nodes (`gw-01`,
//! `order-01`, `payment-01`, `inventory-01`). Safe for public screenshots, README showcases,
//! and regression tests.

use std::sync::Arc;

use wirefin_core::{LinkType, PacketId, ProcessInfo, RawPacket};
use wirefin_protocol::TcpFlags;

/// Builds a deterministic multi-node microservice capture featuring:
/// - Four capture vantage points (`gw-01`, `order-01`, `payment-01`, `inventory-01`)
/// - SkyWalking `sw8` multi-hop healthy/slow order placement trace
/// - W3C `traceparent` + `baggage` multi-hop checkout failure cascade (`502` → `500`)
/// - Dual-vantage transit capture (`gw-01` & `order-01` with `+12ms` clock skew)
/// - Full L7 protocol mix: HTTP/1.1 JSON, Redis RESP2, MySQL, PostgreSQL, Kafka RecordBatch v2, DNS
/// - Realistic health states: healthy green, amber latency (`142ms` / `410ms`), red HTTP `500`/`502` & TCP retransmission
pub fn build_demo_topology_packets() -> Vec<RawPacket> {
    let mut b = Builder::new(1_735_400_000_000_000_000);

    let edge_ip = [10, 10, 0, 10];
    let dns_ip = [10, 10, 0, 53];
    let gw_ip = [10, 10, 1, 10];
    let order_ip = [10, 10, 2, 11];
    let catalog_ip = [10, 10, 2, 12];
    let auth_ip = [10, 10, 2, 13];
    let checkout_ip = [10, 10, 2, 14];
    let payment_ip = [10, 10, 3, 21];
    let inventory_ip = [10, 10, 3, 22];
    let pricing_ip = [10, 10, 2, 15];
    let coupon_ip = [10, 10, 2, 16];
    let user_ip = [10, 10, 2, 17];
    let notify_ip = [10, 10, 3, 25];
    let shipping_ip = [10, 10, 3, 26];
    let redis_ip = [10, 10, 4, 31];
    let mysql_ip = [10, 10, 4, 32];
    let kafka_ip = [10, 10, 4, 33];
    let pg_ip = [10, 10, 4, 34];

    let gw_node = "gw-01";
    let order_node = "order-01";
    let pay_node = "payment-01";
    let inv_node = "inventory-01";

    let nginx = proc_info(1012, "nginx");
    let java_gw = proc_info(2104, "api-gateway");
    let java_order = proc_info(3208, "order-svc");
    let java_pay = proc_info(4310, "payment-svc");

    // ------------------------------------------------------------------
    // 0. Clean internal DNS lookups (strictly overlays when "含 DNS" is ON)
    // ------------------------------------------------------------------
    b.dns_pair(
        gw_node,
        gw_ip,
        dns_ip,
        51001,
        0x3001,
        "order-svc.internal",
        order_ip,
        0,
        4,
        nginx.clone(),
    );
    b.dns_pair(
        gw_node,
        gw_ip,
        dns_ip,
        51002,
        0x3002,
        "catalog-svc.internal",
        catalog_ip,
        10,
        3,
        nginx.clone(),
    );
    b.dns_pair(
        order_node,
        order_ip,
        dns_ip,
        51003,
        0x3003,
        "payment-svc.internal",
        payment_ip,
        20,
        5,
        java_order.clone(),
    );
    b.dns_pair(
        order_node,
        order_ip,
        dns_ip,
        51004,
        0x3004,
        "mysql.internal",
        mysql_ip,
        30,
        2,
        java_order.clone(),
    );
    b.dns_pair(
        pay_node,
        payment_ip,
        dns_ip,
        51005,
        0x3005,
        "redis.internal",
        redis_ip,
        40,
        2,
        java_pay.clone(),
    );

    // ------------------------------------------------------------------
    // 1. Auth & Catalog read paths (multi-request Keep-Alive flows)
    // ------------------------------------------------------------------
    let auth_tid = "7d8e9f00112233445566778899aabbcc";
    let auth_exchanges = [
        (
            http_req(
                "GET",
                "/.well-known/openid-configuration",
                "auth-svc:8080",
                &[
                    ("baggage", "caller.service=api-gateway"),
                    ("traceparent", &format!("00-{auth_tid}-1122334455667700-01")),
                ],
                "",
            ),
            http_resp(
                "200 OK",
                r#"{"issuer":"https://auth.internal","token_endpoint":"/oauth/token"}"#,
            ),
            12,
            false,
        ),
        (
            http_req(
                "POST",
                "/oauth/token",
                "auth-svc:8080",
                &[
                    ("Content-Type", "application/json"),
                    ("baggage", "caller.service=api-gateway"),
                    ("traceparent", &format!("00-{auth_tid}-1122334455667701-01")),
                ],
                r#"{"grant_type":"client_credentials","scope":"orders.write"}"#,
            ),
            http_resp(
                "200 OK",
                r#"{"token_type":"Bearer","expires_in":3600,"scope":"orders.write"}"#,
            ),
            38,
            false,
        ),
        (
            http_req(
                "POST",
                "/oauth/introspect",
                "auth-svc:8080",
                &[
                    ("Content-Type", "application/json"),
                    ("baggage", "caller.service=api-gateway"),
                    ("traceparent", &format!("00-{auth_tid}-1122334455667702-01")),
                ],
                r#"{"token_hint":"sess-991a"}"#,
            ),
            http_resp(
                "200 OK",
                r#"{"active":true,"sub":"svc-checkout","exp":1735403600}"#,
            ),
            148, // amber latency highlight
            false,
        ),
        (
            http_req(
                "GET",
                "/oauth/jwks.json",
                "auth-svc:8080",
                &[
                    ("baggage", "caller.service=api-gateway"),
                    ("traceparent", &format!("00-{auth_tid}-1122334455667703-01")),
                ],
                "",
            ),
            http_resp(
                "200 OK",
                r#"{"keys":[{"kid":"k-2026-01","kty":"EC","crv":"P-256"}]}"#,
            ),
            19,
            false,
        ),
    ];
    b.http_keepalive_flow(
        gw_node,
        gw_ip,
        auth_ip,
        42001,
        8080,
        100,
        &auth_exchanges,
        java_gw.clone(),
        FlowClose::Fin,
    );

    let cat_tid = "8e9f00112233445566778899aabbccdd";
    let cat_exchanges = [
        (
            http_req(
                "GET",
                "/api/v1/products/sku-42",
                "catalog-svc:8080",
                &[
                    ("baggage", "caller.service=api-gateway"),
                    ("traceparent", &format!("00-{cat_tid}-2233445566778801-01")),
                ],
                "",
            ),
            http_resp(
                "200 OK",
                r#"{"sku":"sku-42","name":"Edge Router Pro","price_cents":24900,"in_stock":true}"#,
            ),
            24,
            false,
        ),
        (
            http_req(
                "GET",
                "/api/v1/products/sku-42/specs",
                "catalog-svc:8080",
                &[
                    ("baggage", "caller.service=api-gateway"),
                    ("traceparent", &format!("00-{cat_tid}-2233445566778802-01")),
                ],
                "",
            ),
            http_resp(
                "200 OK",
                r#"{"ports":"8x2.5G+2x10G","poe_budget_w":180,"rack_u":1}"#,
            ),
            18,
            false,
        ),
    ];
    b.http_keepalive_flow(
        gw_node,
        gw_ip,
        catalog_ip,
        42002,
        8080,
        160,
        &cat_exchanges,
        java_gw.clone(),
        FlowClose::Fin,
    );

    // catalog-svc -> Redis (3-command pipeline: GET + TTL + GET)
    b.tcp_keepalive_exchanges(
        gw_node,
        catalog_ip,
        redis_ip,
        42100,
        6379,
        166,
        &[
            (
                b"*2\r\n$3\r\nGET\r\n$14\r\nproduct:sku-42\r\n".as_slice(),
                b"$29\r\n{\"sku\":\"sku-42\",\"price\":2490}\r\n".as_slice(),
                3,
                false,
            ),
            (
                b"*2\r\n$3\r\nTTL\r\n$14\r\nproduct:sku-42\r\n".as_slice(),
                b":284\r\n".as_slice(),
                2,
                false,
            ),
            (
                b"*2\r\n$3\r\nGET\r\n$19\r\nproduct:sku-42:spec\r\n".as_slice(),
                b"$22\r\n{\"ports\":\"8x2.5G+10G\"}\r\n".as_slice(),
                4,
                false,
            ),
        ],
        None,
        FlowClose::KeepOpen,
    );

    // catalog-svc -> pricing-svc & user-svc -> coupon-svc
    let price_req = http_req(
        "GET",
        "/v1/discounts/sku-42",
        "pricing-svc:8080",
        &[
            ("baggage", "caller.service=catalog-svc"),
            ("traceparent", &format!("00-{cat_tid}-2233445566778803-01")),
        ],
        "",
    );
    let price_resp = http_resp("200 OK", r#"{"discount_pct":10,"tier":"vip"}"#);
    b.http_flow(
        gw_node,
        catalog_ip,
        pricing_ip,
        42101,
        8080,
        171,
        11,
        &price_req,
        &price_resp,
        None,
        false,
        false,
    );

    let coupon_req = http_req(
        "POST",
        "/v1/coupons/apply",
        "coupon-svc:8080",
        &[
            ("Content-Type", "application/json"),
            ("baggage", "caller.service=pricing-svc"),
            ("traceparent", &format!("00-{cat_tid}-2233445566778804-01")),
        ],
        r#"{"code":"WINTER10","sku":"sku-42"}"#,
    );
    let coupon_resp = http_resp("200 OK", r#"{"valid":true,"deduct_cents":2490}"#);
    b.http_flow(
        gw_node,
        pricing_ip,
        coupon_ip,
        42102,
        8080,
        175,
        16,
        &coupon_req,
        &coupon_resp,
        None,
        false,
        false,
    );

    let user_req = http_req(
        "GET",
        "/v1/profiles/acme-retail",
        "user-svc:8080",
        &[
            ("baggage", "caller.service=api-gateway"),
            ("traceparent", &format!("00-{auth_tid}-1122334455667704-01")),
        ],
        "",
    );
    let user_resp = http_resp(
        "200 OK",
        r#"{"account":"acme-retail","tier":"enterprise","region":"cn-west"}"#,
    );
    b.http_flow(
        gw_node,
        gw_ip,
        user_ip,
        42103,
        8080,
        195,
        22,
        &user_req,
        &user_resp,
        java_gw.clone(),
        false,
        false,
    );

    // ------------------------------------------------------------------
    // 2. Trace #1 (SkyWalking sw8): edge -> api-gateway -> order-svc
    //    -> payment-svc / inventory-svc -> MySQL / Kafka / Redis / PostgreSQL
    // ------------------------------------------------------------------
    let sw8_trace_id = "sw8-order-20261229-a1b2c3d4";
    let sw8_edge = encode_sw8(
        sw8_trace_id,
        "seg-edge-01",
        0,
        "edge-proxy",
        "edge-proxy-1",
        "/api/v1/orders",
        "api-gateway:8080",
    );
    let sw8_gw_order = encode_sw8(
        sw8_trace_id,
        "seg-gw-01",
        1,
        "api-gateway",
        "gw-01",
        "/api/v1/orders",
        "order-svc:8080",
    );
    let sw8_order_pay = encode_sw8(
        sw8_trace_id,
        "seg-order-01",
        2,
        "order-svc",
        "order-01",
        "/v1/charges",
        "payment-svc:8080",
    );
    let sw8_order_inv = encode_sw8(
        sw8_trace_id,
        "seg-order-01",
        3,
        "order-svc",
        "order-01",
        "/v1/reserve",
        "inventory-svc:8080",
    );

    let edge_order_exchanges = [
        (
            http_req("GET", "/healthz", "api-gateway:8080", &[], ""),
            http_resp("200 OK", r#"{"status":"ok","node":"gw-01"}"#),
            4,
            false,
        ),
        (
            http_req(
                "POST",
                "/api/v1/cart/validate",
                "api-gateway:8080",
                &[("Content-Type", "application/json"), ("sw8", &sw8_edge)],
                r#"{"sku":"sku-42","qty":2}"#,
            ),
            http_resp("200 OK", r#"{"valid":true,"subtotal_cny":49800}"#),
            18,
            false,
        ),
        (
            http_req(
                "POST",
                "/api/v1/orders",
                "api-gateway:8080",
                &[("Content-Type", "application/json"), ("sw8", &sw8_edge)],
                r#"{"sku":"sku-42","qty":2,"customer":"acme-retail"}"#,
            ),
            http_resp("201 Created", r#"{"order_id":"ORD-90421","status":"confirmed"}"#),
            215,
            false,
        ),
        (
            http_req(
                "GET",
                "/api/v1/orders/ORD-90421",
                "api-gateway:8080",
                &[("sw8", &sw8_edge)],
                "",
            ),
            http_resp(
                "200 OK",
                r#"{"order_id":"ORD-90421","payment":"paid","shipping":"scheduled"}"#,
            ),
            31,
            false,
        ),
    ];
    b.http_keepalive_flow(
        gw_node,
        edge_ip,
        gw_ip,
        43001,
        8080,
        240,
        &edge_order_exchanges,
        nginx,
        FlowClose::Fin,
    );

    // Dual-vantage transit hop captured on BOTH gw-01 (true time) and order-01 (+12ms clock skew)
    let gw_order_req = format!(
        "POST /api/v1/orders HTTP/1.1\r\nHost: order-svc:8080\r\nContent-Type: application/json\r\nsw8: {sw8_gw_order}\r\nContent-Length: 49\r\n\r\n{{\"sku\":\"sku-42\",\"qty\":2,\"customer\":\"acme-retail\"}}"
    );
    let gw_order_resp = concat!(
        "HTTP/1.1 201 Created\r\n",
        "Content-Type: application/json\r\n",
        "Content-Length: 45\r\n\r\n",
        r#"{"order_id":"ORD-90421","status":"confirmed"}"#
    );
    b.http_flow(
        gw_node,
        gw_ip,
        order_ip,
        43002,
        8080,
        248,
        185,
        gw_order_req.as_bytes(),
        gw_order_resp.as_bytes(),
        java_gw.clone(),
        false,
        false,
    );
    b.http_flow(
        order_node,
        gw_ip,
        order_ip,
        43002,
        8080,
        260, // +12ms clock offset relative to gw-01
        185,
        gw_order_req.as_bytes(),
        gw_order_resp.as_bytes(),
        java_order.clone(),
        false,
        false,
    );

    // order-svc -> MySQL (3-statement transaction: BEGIN / INSERT / COMMIT)
    b.mysql_tx_flow(
        order_node,
        order_ip,
        mysql_ip,
        43101,
        266,
        &[
            ("BEGIN", 2),
            (
                "INSERT INTO orders (id, sku, qty, status) VALUES ('ORD-90421', 'sku-42', 2, 'pending') /*traceparent='00-4bf92f3577b34da6a3ce929d0e0e4701-00f067aa0ba90211-01'*/",
                18,
            ),
            ("COMMIT", 4),
        ],
        java_order.clone(),
    );

    // order-svc -> payment-svc (92ms healthy)
    let pay_ok_req = format!(
        "POST /v1/charges HTTP/1.1\r\nHost: payment-svc:8080\r\nContent-Type: application/json\r\nsw8: {sw8_order_pay}\r\nContent-Length: 43\r\n\r\n{{\"order_id\":\"ORD-90421\",\"amount_cny\":49800}}"
    );
    let pay_ok_resp = concat!(
        "HTTP/1.1 200 OK\r\n",
        "Content-Type: application/json\r\n",
        "Content-Length: 44\r\n\r\n",
        r#"{"charge_id":"CHG-7710","state":"succeeded"}"#
    );
    b.http_flow(
        pay_node,
        order_ip,
        payment_ip,
        43003,
        8080,
        280,
        92,
        pay_ok_req.as_bytes(),
        pay_ok_resp.as_bytes(),
        java_pay.clone(),
        false,
        false,
    );

    // payment-svc -> Redis idempotency check + TTL + ledger lock
    b.tcp_keepalive_exchanges(
        pay_node,
        payment_ip,
        redis_ip,
        43102,
        6379,
        288,
        &[
            (
                b"*3\r\n$5\r\nSETNX\r\n$13\r\nidem:pay-7710\r\n$1\r\n1\r\n".as_slice(),
                b":1\r\n".as_slice(),
                2,
                false,
            ),
            (
                b"*3\r\n$6\r\nEXPIRE\r\n$13\r\nidem:pay-7710\r\n$3\r\n300\r\n".as_slice(),
                b":1\r\n".as_slice(),
                2,
                false,
            ),
            (
                b"*2\r\n$3\r\nGET\r\n$14\r\nrate:acme:card\r\n".as_slice(),
                b"$2\r\n14\r\n".as_slice(),
                3,
                false,
            ),
        ],
        java_pay.clone(),
        FlowClose::KeepOpen,
    );

    // order-svc -> inventory-svc (142ms amber latency)
    let inv_req = format!(
        "POST /v1/reserve HTTP/1.1\r\nHost: inventory-svc:8080\r\nContent-Type: application/json\r\nsw8: {sw8_order_inv}\r\nContent-Length: 39\r\n\r\n{{\"order_id\":\"ORD-90421\",\"sku\":\"sku-42\"}}"
    );
    let inv_resp = concat!(
        "HTTP/1.1 200 OK\r\n",
        "Content-Type: application/json\r\n",
        "Content-Length: 38\r\n\r\n",
        r#"{"reserved":2,"warehouse":"cn-west-2"}"#
    );
    b.http_flow(
        inv_node,
        order_ip,
        inventory_ip,
        43004,
        8080,
        290,
        142,
        inv_req.as_bytes(),
        inv_resp.as_bytes(),
        None,
        false,
        false,
    );

    // inventory-svc -> PostgreSQL (28ms)
    b.postgres_flow(
        inv_node,
        inventory_ip,
        pg_ip,
        43103,
        305,
        28,
        "UPDATE stock SET reserved = reserved + 2 WHERE sku = 'sku-42'",
        "UPDATE 1",
        None,
    );
    // inventory-svc -> notify-svc (links 10.10.3.22 to inventory-svc in service topology)
    let sw8_inv_notify = encode_sw8(
        sw8_trace_id,
        "seg-inv-01",
        4,
        "inventory-svc",
        "inventory-01",
        "/v1/events/reserved",
        "notify-svc:8080",
    );
    let notify_body = r#"{"sku":"sku-42","qty":2}"#;
    let notify_req = format!(
        "POST /v1/events/reserved HTTP/1.1\r\nHost: notify-svc:8080\r\nContent-Type: application/json\r\nsw8: {sw8_inv_notify}\r\nContent-Length: {}\r\n\r\n{notify_body}",
        notify_body.len()
    );
    let notify_resp = http_resp("202 Accepted", r#"{"queued":true}"#);
    b.http_flow(
        inv_node,
        inventory_ip,
        notify_ip,
        43105,
        8080,
        336,
        14,
        notify_req.as_bytes(),
        &notify_resp,
        None,
        false,
        false,
    );

    // inventory-svc -> shipping-svc (dispatch label creation)
    let sw8_inv_ship = encode_sw8(
        sw8_trace_id,
        "seg-inv-01",
        5,
        "inventory-svc",
        "inventory-01",
        "/v1/shipments",
        "shipping-svc:8080",
    );
    let ship_req = http_req(
        "POST",
        "/v1/shipments",
        "shipping-svc:8080",
        &[("Content-Type", "application/json"), ("sw8", &sw8_inv_ship)],
        r#"{"order_id":"ORD-90421","warehouse":"cn-west-2","carrier":"sf-express"}"#,
    );
    let ship_resp = http_resp("201 Created", r#"{"waybill":"SF202612290042","eta_days":2}"#);
    b.http_flow(
        inv_node,
        inventory_ip,
        shipping_ip,
        43106,
        8080,
        345,
        36,
        &ship_req,
        &ship_resp,
        None,
        false,
        false,
    );

    // order-svc -> Kafka Produce v7 with W3C traceparent header in RecordBatch v2 (12ms)
    b.kafka_produce_flow(
        order_node,
        order_ip,
        kafka_ip,
        43104,
        412,
        12,
        "order.events",
        r#"{"order_id":"ORD-90421","event":"order.confirmed"}"#,
        "00-4bf92f3577b34da6a3ce929d0e0e4701-00f067aa0ba90212-01",
        java_order,
    );

    // ------------------------------------------------------------------
    // 3. Trace #2 (W3C traceparent + baggage): checkout 502/500 failure cascade
    //    with slow MySQL + TCP retransmission on payment-svc
    // ------------------------------------------------------------------
    let w3c_tid = "4bf92f3577b34da6a3ce929d0e0e4736";
    let co_exchanges = [
        (
            http_req(
                "GET",
                "/api/v1/carts/CART-8812",
                "checkout-svc:8080",
                &[
                    ("baggage", "caller.service=api-gateway"),
                    ("traceparent", &format!("00-{w3c_tid}-00f067aa0ba902b5-01")),
                ],
                "",
            ),
            http_resp(
                "200 OK",
                r#"{"cart_id":"CART-8812","items":3,"amount_cny":199900}"#,
            ),
            16,
            false,
        ),
        (
            http_req(
                "POST",
                "/api/v1/carts/CART-8812/quote",
                "checkout-svc:8080",
                &[
                    ("Content-Type", "application/json"),
                    ("baggage", "caller.service=api-gateway"),
                    ("traceparent", &format!("00-{w3c_tid}-00f067aa0ba902b6-01")),
                ],
                r#"{"coupon":"WINTER10","region":"cn-west"}"#,
            ),
            http_resp(
                "200 OK",
                r#"{"payable_cny":179910,"tax_cny":0,"quote_id":"Q-4410"}"#,
            ),
            134, // amber latency
            false,
        ),
        (
            http_req(
                "POST",
                "/api/v1/checkout",
                "checkout-svc:8080",
                &[
                    ("Content-Type", "application/json"),
                    ("baggage", "caller.service=api-gateway"),
                    ("traceparent", &format!("00-{w3c_tid}-00f067aa0ba902b7-01")),
                ],
                r#"{"cart_id":"CART-8812","method":"card_vip"}"#,
            ),
            http_resp(
                "500 Internal Server Error",
                r#"{"error":"payment_upstream_failed","code":"UPSTREAM_BAD_GATEWAY"}"#,
            ),
            642, // red slow error
            true, // TCP retransmission
        ),
        (
            http_req(
                "POST",
                "/api/v1/checkout/retry",
                "checkout-svc:8080",
                &[
                    ("Content-Type", "application/json"),
                    ("baggage", "caller.service=api-gateway"),
                    ("traceparent", &format!("00-{w3c_tid}-00f067aa0ba902ba-01")),
                ],
                r#"{"cart_id":"CART-8812","attempt":2}"#,
            ),
            http_resp(
                "503 Service Unavailable",
                r#"{"error":"circuit_breaker_open","retry_after_s":15}"#,
            ),
            512, // red error
            false,
        ),
    ];
    b.http_keepalive_flow(
        gw_node,
        gw_ip,
        checkout_ip,
        44001,
        8080,
        520,
        &co_exchanges,
        java_gw,
        FlowClose::Rst,
    );

    let pay_err_req = format!(
        "POST /v1/charges HTTP/1.1\r\nHost: payment-svc:8080\r\nContent-Type: application/json\r\nbaggage: caller.service=checkout-svc\r\ntraceparent: 00-{w3c_tid}-11f067aa0ba902b8-01\r\nContent-Length: 43\r\n\r\n{{\"cart_id\":\"CART-8812\",\"amount_cny\":199900}}"
    );
    let pay_err_resp = concat!(
        "HTTP/1.1 502 Bad Gateway\r\n",
        "Content-Type: application/json\r\n",
        "Content-Length: 48\r\n\r\n",
        r#"{"error":"ledger_lock_timeout","retryable":true}"#
    );
    b.http_flow(
        pay_node,
        checkout_ip,
        payment_ip,
        44002,
        8080,
        545,
        548,
        pay_err_req.as_bytes(),
        pay_err_resp.as_bytes(),
        java_pay.clone(),
        true,  // include TCP retransmission on downstream request
        false, // finish cleanly
    );

    // payment-svc -> MySQL slow query (410ms amber latency + retry)
    b.mysql_flow(
        pay_node,
        payment_ip,
        mysql_ip,
        44101,
        560,
        410,
        &format!(
            "SELECT balance, hold_amount FROM accounts WHERE tenant_id = 'acme' FOR UPDATE /*traceparent='00-{w3c_tid}-22f067aa0ba902b9-01'*/"
        ),
        java_pay,
    );

    b.packets
}

fn proc_info(pid: u32, name: &str) -> Option<ProcessInfo> {
    Some(ProcessInfo {
        pid,
        name: name.to_string(),
        exe_path: None,
    })
}

fn http_req(
    method: &str,
    path: &str,
    host: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> Vec<u8> {
    let mut s = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\n");
    for (k, v) in headers {
        s.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() {
        s.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    s.push_str("\r\n");
    s.push_str(body);
    s.into_bytes()
}

fn http_resp(status: &str, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

#[derive(Clone, Copy)]
enum FlowClose {
    KeepOpen,
    Fin,
    Rst,
}

struct Builder {
    base_ns: u64,
    next_id: u64,
    packets: Vec<RawPacket>,
}

impl Builder {
    fn new(base_ns: u64) -> Self {
        Self {
            base_ns,
            next_id: 1,
            packets: Vec::new(),
        }
    }

    fn push(&mut self, pkt: RawPacket) {
        self.packets.push(pkt);
    }

    #[allow(clippy::too_many_arguments)]
    fn tcp(
        &mut self,
        node: &str,
        offset_ms: u64,
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        sport: u16,
        dport: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
        process: Option<ProcessInfo>,
    ) {
        let mut frame = Vec::with_capacity(54 + payload.len());
        frame.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]);
        frame.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x02]);
        frame.extend_from_slice(&0x0800u16.to_be_bytes());
        let l4_len = 20 + payload.len();
        frame.push(0x45);
        frame.push(0x00);
        frame.extend_from_slice(&((20 + l4_len) as u16).to_be_bytes());
        frame.extend_from_slice(&[0, 1, 0, 0, 64, 6, 0, 0]);
        frame.extend_from_slice(&src_ip);
        frame.extend_from_slice(&dst_ip);
        frame.extend_from_slice(&sport.to_be_bytes());
        frame.extend_from_slice(&dport.to_be_bytes());
        frame.extend_from_slice(&seq.to_be_bytes());
        frame.extend_from_slice(&ack.to_be_bytes());
        frame.push(0x50);
        frame.push(flags);
        frame.extend_from_slice(&65535u16.to_be_bytes());
        frame.extend_from_slice(&[0, 0, 0, 0]);
        frame.extend_from_slice(payload);
        let len = frame.len() as u32;
        let id = PacketId(self.next_id);
        self.next_id += 1;
        self.push(RawPacket {
            id,
            timestamp_ns: self.base_ns + offset_ms * 1_000_000,
            link_type: LinkType::Ethernet,
            wire_len: len,
            data: Arc::from(frame),
            process,
            iface: Some("eth0".to_string()),
            capture_node: Some(node.to_string()),
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn tcp_keepalive_exchanges(
        &mut self,
        node: &str,
        client: [u8; 4],
        server: [u8; 4],
        sport: u16,
        dport: u16,
        start_ms: u64,
        exchanges: &[(&[u8], &[u8], u64, bool)],
        process: Option<ProcessInfo>,
        close: FlowClose,
    ) {
        self.tcp(
            node,
            start_ms,
            client,
            server,
            sport,
            dport,
            1,
            0,
            TcpFlags::SYN,
            &[],
            process,
        );
        self.tcp(
            node,
            start_ms + 2,
            server,
            client,
            dport,
            sport,
            1000,
            2,
            TcpFlags::SYN | TcpFlags::ACK,
            &[],
            None,
        );
        self.tcp(
            node,
            start_ms + 3,
            client,
            server,
            sport,
            dport,
            2,
            1001,
            TcpFlags::ACK,
            &[],
            None,
        );

        let mut t = start_ms + 4;
        let mut cseq = 2u32;
        let mut sseq = 1001u32;

        for (req, resp, latency_ms, with_retrans) in exchanges {
            self.tcp(
                node,
                t,
                client,
                server,
                sport,
                dport,
                cseq,
                sseq,
                TcpFlags::PSH | TcpFlags::ACK,
                req,
                None,
            );
            if *with_retrans {
                self.tcp(
                    node,
                    t + (*latency_ms / 4).max(18).min(120),
                    client,
                    server,
                    sport,
                    dport,
                    cseq,
                    sseq,
                    TcpFlags::PSH | TcpFlags::ACK,
                    req,
                    None,
                );
            }
            cseq = cseq.wrapping_add(req.len() as u32);
            t += *latency_ms;
            self.tcp(
                node,
                t,
                server,
                client,
                dport,
                sport,
                sseq,
                cseq,
                TcpFlags::PSH | TcpFlags::ACK,
                resp,
                None,
            );
            sseq = sseq.wrapping_add(resp.len() as u32);
            t += 1;
            self.tcp(
                node,
                t,
                client,
                server,
                sport,
                dport,
                cseq,
                sseq,
                TcpFlags::ACK,
                &[],
                None,
            );
            t += 4;
        }

        match close {
            FlowClose::KeepOpen => {}
            FlowClose::Fin => {
                self.tcp(
                    node,
                    t,
                    client,
                    server,
                    sport,
                    dport,
                    cseq,
                    sseq,
                    TcpFlags::FIN | TcpFlags::ACK,
                    &[],
                    None,
                );
                self.tcp(
                    node,
                    t + 1,
                    server,
                    client,
                    dport,
                    sport,
                    sseq,
                    cseq + 1,
                    TcpFlags::FIN | TcpFlags::ACK,
                    &[],
                    None,
                );
                self.tcp(
                    node,
                    t + 2,
                    client,
                    server,
                    sport,
                    dport,
                    cseq + 1,
                    sseq + 1,
                    TcpFlags::ACK,
                    &[],
                    None,
                );
            }
            FlowClose::Rst => {
                self.tcp(
                    node,
                    t,
                    server,
                    client,
                    dport,
                    sport,
                    sseq,
                    cseq,
                    TcpFlags::RST | TcpFlags::ACK,
                    &[],
                    None,
                );
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn http_keepalive_flow(
        &mut self,
        node: &str,
        client: [u8; 4],
        server: [u8; 4],
        sport: u16,
        dport: u16,
        start_ms: u64,
        exchanges: &[(Vec<u8>, Vec<u8>, u64, bool)],
        process: Option<ProcessInfo>,
        close: FlowClose,
    ) {
        let refs: Vec<(&[u8], &[u8], u64, bool)> = exchanges
            .iter()
            .map(|(q, r, l, rt)| (q.as_slice(), r.as_slice(), *l, *rt))
            .collect();
        self.tcp_keepalive_exchanges(
            node, client, server, sport, dport, start_ms, &refs, process, close,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn mysql_tx_flow(
        &mut self,
        node: &str,
        client: [u8; 4],
        server: [u8; 4],
        sport: u16,
        start_ms: u64,
        statements: &[(&str, u64)],
        process: Option<ProcessInfo>,
    ) {
        let ok = [7u8, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0];
        let mut reqs = Vec::with_capacity(statements.len());
        for (sql, _) in statements {
            let mut req = Vec::with_capacity(5 + sql.len());
            let len = (1 + sql.len()) as u32;
            req.push((len & 0xff) as u8);
            req.push(((len >> 8) & 0xff) as u8);
            req.push(((len >> 16) & 0xff) as u8);
            req.push(0);
            req.push(0x03);
            req.extend_from_slice(sql.as_bytes());
            reqs.push(req);
        }
        let refs: Vec<(&[u8], &[u8], u64, bool)> = reqs
            .iter()
            .zip(statements.iter())
            .map(|(q, (_, lat))| (q.as_slice(), ok.as_slice(), *lat, false))
            .collect();
        self.tcp_keepalive_exchanges(
            node,
            client,
            server,
            sport,
            3306,
            start_ms,
            &refs,
            process,
            FlowClose::KeepOpen,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn http_flow(
        &mut self,
        node: &str,
        client: [u8; 4],
        server: [u8; 4],
        sport: u16,
        dport: u16,
        start_ms: u64,
        latency_ms: u64,
        req: &[u8],
        resp: &[u8],
        process: Option<ProcessInfo>,
        with_retrans: bool,
        with_rst: bool,
    ) {
        self.tcp(
            node,
            start_ms,
            client,
            server,
            sport,
            dport,
            1,
            0,
            TcpFlags::SYN,
            &[],
            process,
        );
        self.tcp(
            node,
            start_ms + 2,
            server,
            client,
            dport,
            sport,
            1000,
            2,
            TcpFlags::SYN | TcpFlags::ACK,
            &[],
            None,
        );
        self.tcp(
            node,
            start_ms + 3,
            client,
            server,
            sport,
            dport,
            2,
            1001,
            TcpFlags::ACK,
            &[],
            None,
        );
        self.tcp(
            node,
            start_ms + 4,
            client,
            server,
            sport,
            dport,
            2,
            1001,
            TcpFlags::PSH | TcpFlags::ACK,
            req,
            None,
        );
        if with_retrans {
            self.tcp(
                node,
                start_ms + 120,
                client,
                server,
                sport,
                dport,
                2,
                1001,
                TcpFlags::PSH | TcpFlags::ACK,
                req,
                None,
            );
        }
        let next_client_seq = 2 + req.len() as u32;
        self.tcp(
            node,
            start_ms + 4 + latency_ms,
            server,
            client,
            dport,
            sport,
            1001,
            next_client_seq,
            TcpFlags::PSH | TcpFlags::ACK,
            resp,
            None,
        );
        let next_server_seq = 1001 + resp.len() as u32;
        if with_rst {
            self.tcp(
                node,
                start_ms + 5 + latency_ms,
                server,
                client,
                dport,
                sport,
                next_server_seq,
                next_client_seq,
                TcpFlags::RST | TcpFlags::ACK,
                &[],
                None,
            );
        } else {
            self.tcp(
                node,
                start_ms + 5 + latency_ms,
                client,
                server,
                sport,
                dport,
                next_client_seq,
                next_server_seq,
                TcpFlags::ACK,
                &[],
                None,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn mysql_flow(
        &mut self,
        node: &str,
        client: [u8; 4],
        server: [u8; 4],
        sport: u16,
        start_ms: u64,
        latency_ms: u64,
        sql: &str,
        process: Option<ProcessInfo>,
    ) {
        let mut req = Vec::with_capacity(5 + sql.len());
        let len = (1 + sql.len()) as u32;
        req.push((len & 0xff) as u8);
        req.push(((len >> 8) & 0xff) as u8);
        req.push(((len >> 16) & 0xff) as u8);
        req.push(0); // seq 0
        req.push(0x03); // COM_QUERY
        req.extend_from_slice(sql.as_bytes());
        // OK_Packet (7 bytes payload, seq 1)
        let ok = [7u8, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0];
        self.http_flow(
            node, client, server, sport, 3306, start_ms, latency_ms, &req, &ok, process, false,
            false,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn postgres_flow(
        &mut self,
        node: &str,
        client: [u8; 4],
        server: [u8; 4],
        sport: u16,
        start_ms: u64,
        latency_ms: u64,
        sql: &str,
        tag: &str,
        process: Option<ProcessInfo>,
    ) {
        let mut req = Vec::with_capacity(6 + sql.len());
        req.push(b'Q');
        req.extend_from_slice(&((5 + sql.len()) as u32).to_be_bytes());
        req.extend_from_slice(sql.as_bytes());
        req.push(0);

        let mut resp = Vec::new();
        resp.push(b'C'); // CommandComplete
        resp.extend_from_slice(&((5 + tag.len()) as u32).to_be_bytes());
        resp.extend_from_slice(tag.as_bytes());
        resp.push(0);
        resp.push(b'Z'); // ReadyForQuery
        resp.extend_from_slice(&5u32.to_be_bytes());
        resp.push(b'I');

        self.http_flow(
            node, client, server, sport, 5432, start_ms, latency_ms, &req, &resp, process, false,
            false,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn kafka_produce_flow(
        &mut self,
        node: &str,
        client: [u8; 4],
        server: [u8; 4],
        sport: u16,
        start_ms: u64,
        latency_ms: u64,
        topic: &str,
        json_val: &str,
        traceparent: &str,
        process: Option<ProcessInfo>,
    ) {
        let req = build_kafka_produce_frame(topic, json_val, traceparent);
        // ProduceResponse v7 (corr=42, throttle=0, 1 topic, 1 partition p0 error=0)
        let mut resp_body = Vec::new();
        resp_body.extend_from_slice(&42i32.to_be_bytes()); // corr
        resp_body.extend_from_slice(&1i32.to_be_bytes()); // topics
        resp_body.extend_from_slice(&(topic.len() as i16).to_be_bytes());
        resp_body.extend_from_slice(topic.as_bytes());
        resp_body.extend_from_slice(&1i32.to_be_bytes()); // partitions
        resp_body.extend_from_slice(&0i32.to_be_bytes()); // p0
        resp_body.extend_from_slice(&0i16.to_be_bytes()); // error_code = 0
        resp_body.extend_from_slice(&100i64.to_be_bytes()); // base_offset
        resp_body.extend_from_slice(&(-1i64).to_be_bytes()); // log_append_time
        resp_body.extend_from_slice(&0i32.to_be_bytes()); // throttle_time_ms
        let mut resp = Vec::with_capacity(4 + resp_body.len());
        resp.extend_from_slice(&(resp_body.len() as u32).to_be_bytes());
        resp.extend_from_slice(&resp_body);

        self.http_flow(
            node, client, server, sport, 9092, start_ms, latency_ms, &req, &resp, process, false,
            false,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn dns_pair(
        &mut self,
        node: &str,
        client: [u8; 4],
        dns_ip: [u8; 4],
        sport: u16,
        txid: u16,
        domain: &str,
        answer: [u8; 4],
        start_ms: u64,
        latency_ms: u64,
        process: Option<ProcessInfo>,
    ) {
        self.dns(
            node,
            start_ms,
            client,
            dns_ip,
            sport,
            53,
            txid,
            false,
            domain,
            None,
            process,
        );
        self.dns(
            node,
            start_ms + latency_ms,
            dns_ip,
            client,
            53,
            sport,
            txid,
            true,
            domain,
            Some(answer),
            None,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn dns(
        &mut self,
        node: &str,
        offset_ms: u64,
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        sport: u16,
        dport: u16,
        txid: u16,
        is_resp: bool,
        domain: &str,
        answer: Option<[u8; 4]>,
        process: Option<ProcessInfo>,
    ) {
        let mut dns = Vec::new();
        dns.extend_from_slice(&txid.to_be_bytes());
        dns.extend_from_slice(&(if is_resp { 0x8180u16 } else { 0x0100u16 }).to_be_bytes());
        dns.extend_from_slice(&1u16.to_be_bytes());
        dns.extend_from_slice(&(if answer.is_some() { 1u16 } else { 0u16 }).to_be_bytes());
        dns.extend_from_slice(&[0, 0, 0, 0]);
        for label in domain.split('.') {
            dns.push(label.len() as u8);
            dns.extend_from_slice(label.as_bytes());
        }
        dns.push(0);
        dns.extend_from_slice(&1u16.to_be_bytes());
        dns.extend_from_slice(&1u16.to_be_bytes());
        if let Some(ip) = answer {
            dns.extend_from_slice(&[0xc0, 0x0c]);
            dns.extend_from_slice(&1u16.to_be_bytes());
            dns.extend_from_slice(&1u16.to_be_bytes());
            dns.extend_from_slice(&60u32.to_be_bytes());
            dns.extend_from_slice(&4u16.to_be_bytes());
            dns.extend_from_slice(&ip);
        }

        let mut udp = Vec::new();
        udp.extend_from_slice(&sport.to_be_bytes());
        udp.extend_from_slice(&dport.to_be_bytes());
        udp.extend_from_slice(&((8 + dns.len()) as u16).to_be_bytes());
        udp.extend_from_slice(&0u16.to_be_bytes());
        udp.extend_from_slice(&dns);

        let mut frame = Vec::with_capacity(34 + udp.len());
        frame.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]);
        frame.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x02]);
        frame.extend_from_slice(&0x0800u16.to_be_bytes());
        frame.push(0x45);
        frame.push(0x00);
        frame.extend_from_slice(&((20 + udp.len()) as u16).to_be_bytes());
        frame.extend_from_slice(&[0, 1, 0, 0, 64, 17, 0, 0]);
        frame.extend_from_slice(&src_ip);
        frame.extend_from_slice(&dst_ip);
        frame.extend_from_slice(&udp);
        let len = frame.len() as u32;
        let id = PacketId(self.next_id);
        self.next_id += 1;
        self.push(RawPacket {
            id,
            timestamp_ns: self.base_ns + offset_ms * 1_000_000,
            link_type: LinkType::Ethernet,
            wire_len: len,
            data: Arc::from(frame),
            process,
            iface: Some("eth0".to_string()),
            capture_node: Some(node.to_string()),
        });
    }
}

fn write_zigzag_varint(buf: &mut Vec<u8>, value: i64) {
    let mut n = ((value << 1) ^ (value >> 63)) as u64;
    while n >= 0x80 {
        buf.push(((n as u8) & 0x7f) | 0x80);
        n >>= 7;
    }
    buf.push(n as u8);
}

fn build_kafka_produce_frame(topic: &str, json_val: &str, traceparent: &str) -> Vec<u8> {
    let mut rec_body = Vec::new();
    rec_body.push(0); // attributes
    write_zigzag_varint(&mut rec_body, 0); // ts delta
    write_zigzag_varint(&mut rec_body, 0); // off delta
    write_zigzag_varint(&mut rec_body, -1); // null key
    write_zigzag_varint(&mut rec_body, json_val.len() as i64);
    rec_body.extend_from_slice(json_val.as_bytes());
    write_zigzag_varint(&mut rec_body, 1); // 1 header
    write_zigzag_varint(&mut rec_body, 11);
    rec_body.extend_from_slice(b"traceparent");
    write_zigzag_varint(&mut rec_body, traceparent.len() as i64);
    rec_body.extend_from_slice(traceparent.as_bytes());

    let mut records_bytes = Vec::new();
    write_zigzag_varint(&mut records_bytes, rec_body.len() as i64);
    records_bytes.extend_from_slice(&rec_body);

    let batch_len = (49 + records_bytes.len()) as i32;
    let mut batch = Vec::new();
    batch.extend_from_slice(&0i64.to_be_bytes()); // baseOffset
    batch.extend_from_slice(&batch_len.to_be_bytes());
    batch.extend_from_slice(&0i32.to_be_bytes()); // leader epoch
    batch.push(2u8); // magic = 2
    batch.extend_from_slice(&0u32.to_be_bytes()); // crc
    batch.extend_from_slice(&0i16.to_be_bytes()); // codec = none
    batch.extend_from_slice(&0i32.to_be_bytes()); // lastOffsetDelta
    batch.extend_from_slice(&1_735_400_000_000i64.to_be_bytes());
    batch.extend_from_slice(&1_735_400_000_000i64.to_be_bytes());
    batch.extend_from_slice(&(-1i64).to_be_bytes());
    batch.extend_from_slice(&(-1i16).to_be_bytes());
    batch.extend_from_slice(&(-1i32).to_be_bytes());
    batch.extend_from_slice(&1i32.to_be_bytes()); // recordsCount
    batch.extend_from_slice(&records_bytes);

    let mut body = Vec::new();
    body.extend_from_slice(&0i16.to_be_bytes()); // Produce
    body.extend_from_slice(&7i16.to_be_bytes()); // v7
    body.extend_from_slice(&42i32.to_be_bytes()); // corr
    body.extend_from_slice(&9i16.to_be_bytes());
    body.extend_from_slice(b"order-svc");
    body.extend_from_slice(&(-1i16).to_be_bytes()); // txn_id null
    body.extend_from_slice(&1i16.to_be_bytes()); // acks
    body.extend_from_slice(&3000i32.to_be_bytes()); // timeout_ms
    body.extend_from_slice(&1i32.to_be_bytes()); // topics
    body.extend_from_slice(&(topic.len() as i16).to_be_bytes());
    body.extend_from_slice(topic.as_bytes());
    body.extend_from_slice(&1i32.to_be_bytes()); // partitions
    body.extend_from_slice(&0i32.to_be_bytes()); // p0
    body.extend_from_slice(&(batch.len() as i32).to_be_bytes());
    body.extend_from_slice(&batch);

    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
    frame.extend_from_slice(&body);
    frame
}

fn encode_sw8(
    trace_id: &str,
    segment_id: &str,
    span_idx: u32,
    parent_service: &str,
    parent_instance: &str,
    parent_endpoint: &str,
    target_addr: &str,
) -> String {
    format!(
        "1-{}-{}-{span_idx}-{}-{}-{}-{}",
        base64_encode(trace_id.as_bytes()),
        base64_encode(segment_id.as_bytes()),
        base64_encode(parent_service.as_bytes()),
        base64_encode(parent_instance.as_bytes()),
        base64_encode(parent_endpoint.as_bytes()),
        base64_encode(target_addr.as_bytes()),
    )
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}
