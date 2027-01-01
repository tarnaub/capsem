use super::*;
use axum::http::Method;
use std::collections::BTreeSet;
use std::time::{Duration, UNIX_EPOCH};

const FORBIDDEN_FIELDS: &[&str] = &[
    "request_headers",
    "response_headers",
    "request_body_preview",
    "response_body_preview",
    "query",
    "credential_ref",
];

const EXPECTED_DNS_FIELDS: &[&str] = &[
    "event_id",
    "timestamp",
    "qname",
    "qtype",
    "rcode",
    "answer_ip",
    "decision",
    "matched_rule",
    "source_proto",
    "process_name",
    "upstream_resolver_ms",
    "policy_mode",
    "policy_action",
    "policy_rule",
    "trace_id",
    "turn_id",
];

const EXPECTED_NETWORK_FIELDS: &[&str] = &[
    "event_id",
    "timestamp",
    "domain",
    "port",
    "decision",
    "process_name",
    "pid",
    "method",
    "path",
    "status_code",
    "bytes_sent",
    "bytes_received",
    "duration_ms",
    "conn_type",
    "matched_rule",
    "policy_mode",
    "policy_action",
    "policy_rule",
    "trace_id",
    "turn_id",
];

fn seed_history_events_db(db_path: &std::path::Path) {
    let writer = capsem_logger::DbWriter::open(db_path, 32).unwrap();
    let base = UNIX_EPOCH + Duration::from_secs(1_767_225_600); // 2026-01-01T00:00:00Z
    for i in 0u64..5 {
        let trace = if i < 3 { "trace-alpha" } else { "trace-beta" };
        writer.write_blocking(capsem_logger::WriteOp::DnsEvent(capsem_logger::DnsEvent {
            event_id: Some(
                [
                    "f00000000001",
                    "100000000002",
                    "e00000000003",
                    "000000000004",
                    "900000000005",
                ][i as usize]
                    .into(),
            ),
            timestamp: base
                + Duration::from_secs(i * 10)
                + if i == 0 {
                    Duration::from_millis(500)
                } else {
                    Duration::ZERO
                },
            qname: format!("host-{i}.example.com"),
            qtype: if i % 2 == 0 { 1 } else { 28 },
            qclass: 1,
            rcode: if i == 4 { 3 } else { 0 },
            answer_ip: (i != 4).then(|| format!("203.0.113.{}", i + 1)),
            decision: if i == 4 { "denied".into() } else { "allowed".into() },
            matched_rule: Some("*.example.com".into()),
            source_proto: Some("udp".into()),
            process_name: Some("curl".into()),
            upstream_resolver_ms: 5 + i,
            trace_id: Some(trace.into()),
            policy_mode: Some("enforce".into()),
            policy_action: Some(if i == 4 { "block".into() } else { "allow".into() }),
            policy_rule: Some(format!("policy.dns.rule_{i}")),
            policy_reason: Some("SECRET_POLICY_REASON".into()),
            credential_ref: Some(
                "credential:blake3:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            ),
        }));
        writer.write_blocking(capsem_logger::WriteOp::NetEvent(capsem_logger::NetEvent {
            event_id: Some(
                [
                    "c00000000001",
                    "200000000002",
                    "b00000000003",
                    "000000000004",
                    "800000000005",
                ][i as usize]
                    .into(),
            ),
            timestamp: base
                + Duration::from_secs(i * 10)
                + if i == 0 {
                    Duration::from_millis(500)
                } else {
                    Duration::ZERO
                },
            domain: format!("api-{i}.example.com"),
            port: 443,
            decision: if i == 4 {
                capsem_logger::Decision::Denied
            } else {
                capsem_logger::Decision::Allowed
            },
            process_name: Some("curl".into()),
            pid: Some(1000 + i as u32),
            method: Some("POST".into()),
            path: Some(format!("/v1/item/{i}")),
            query: Some(format!("api_key=SECRET_QUERY_{i}")),
            status_code: Some(if i == 4 { 403 } else { 200 }),
            bytes_sent: 100 + i * 10,
            bytes_received: 200 + i * 20,
            duration_ms: 15 + i,
            matched_rule: Some("*.example.com".into()),
            request_headers: Some(format!("Authorization: Bearer SECRET_REQ_HEADER_{i}")),
            response_headers: Some(format!("Set-Cookie: sid=SECRET_RESP_HEADER_{i}")),
            request_body: Some(format!("SECRET_REQ_BODY_{i}").into_bytes()),
            response_body: Some(format!("SECRET_RESP_BODY_{i}").into_bytes()),
            conn_type: Some("https".into()),
            policy_mode: Some("enforce".into()),
            policy_action: Some(if i == 4 { "block".into() } else { "allow".into() }),
            policy_rule: Some(format!("policy.net.rule_{i}")),
            policy_reason: Some("SECRET_POLICY_REASON".into()),
            trace_id: Some(trace.into()),
            credential_ref: Some(
                "credential:blake3:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            ),
        }));
    }
    writer.shutdown_blocking();

    // Populate turn_id directly on rows 2 and 3 to exercise the turn_id filter.
    let conn = rusqlite::Connection::open(db_path).unwrap();
    conn.execute(
        "UPDATE dns_events SET turn_id = 'turn-42' WHERE event_id IN ('100000000002', 'e00000000003')",
        [],
    )
    .unwrap();
    conn.execute(
        "UPDATE net_events SET turn_id = 'turn-42' WHERE event_id IN ('200000000002', 'b00000000003')",
        [],
    )
    .unwrap();
}

fn assert_no_forbidden_leak(body: &serde_json::Value, expected_fields: &[&str]) {
    let raw = serde_json::to_string(body).unwrap();
    for secret in [
        "SECRET_QUERY",
        "SECRET_REQ_HEADER",
        "SECRET_RESP_HEADER",
        "SECRET_REQ_BODY",
        "SECRET_RESP_BODY",
        "SECRET_POLICY_REASON",
        "credential:blake3:",
    ] {
        assert!(!raw.contains(secret), "response leaked sensitive value {secret}: {raw}");
    }
    let expected: BTreeSet<&str> = expected_fields.iter().copied().collect();
    for event in body["events"].as_array().unwrap() {
        let obj = event.as_object().unwrap();
        for forbidden in FORBIDDEN_FIELDS {
            assert!(
                !obj.contains_key(*forbidden),
                "forbidden field `{forbidden}` present in event: {event}"
            );
        }
        let actual: BTreeSet<&str> = obj.keys().map(String::as_str).collect();
        assert_eq!(actual, expected, "event keys must match strict allowlist: {event}");
    }
}

#[tokio::test]
async fn history_dns_and_network_cursor_pagination_sanitization_and_filters() {
    let (state, _dir) = make_test_state_with_tempdir();
    let session_dir = state.run_dir.join("sessions/bm5-history-vm");
    std::fs::create_dir_all(&session_dir).unwrap();
    let db_path = session_dir.join("session.db");
    tokio::task::spawn_blocking(move || seed_history_events_db(&db_path))
        .await
        .unwrap();
    insert_fake_instance_with_session_dir(&state, "bm5-history-vm", std::process::id(), session_dir);
    let app = build_service_router(Arc::clone(&state));

    // 1. Cursor pagination across all 5 DNS events with limit=2 (2 + 2 + 1).
    let mut collected_dns = Vec::new();
    let mut cursor: Option<String> = None;
    let mut pages = 0;
    loop {
        let uri = match &cursor {
            Some(after) => format!("/vms/bm5-history-vm/history/dns?limit=2&after={after}"),
            None => "/vms/bm5-history-vm/history/dns?limit=2".into(),
        };
        let (status, body) = route_request(app.clone(), Method::GET, &uri, None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_no_forbidden_leak(&body, EXPECTED_DNS_FIELDS);
        let parsed: api::DnsHistoryResponse = serde_json::from_value(body.clone()).unwrap();
        for ev in &parsed.events {
            collected_dns.push(ev.event_id.clone());
        }
        pages += 1;
        if parsed.has_more {
            assert!(parsed.next_after.is_some());
            cursor = parsed.next_after;
        } else {
            assert!(parsed.next_after.is_none());
            assert!(body.get("next_after").is_none());
            break;
        }
    }
    assert_eq!(pages, 3);
    assert_eq!(
        collected_dns,
        vec![
            "f00000000001",
            "100000000002",
            "e00000000003",
            "000000000004",
            "900000000005",
        ]
    );

    // 2. Cursor pagination across all 5 network events with limit=2 + strict sanitization check.
    let mut collected_net = Vec::new();
    let mut cursor: Option<String> = None;
    let mut pages = 0;
    loop {
        let uri = match &cursor {
            Some(after) => format!("/vms/bm5-history-vm/history/network?limit=2&after={after}"),
            None => "/vms/bm5-history-vm/history/network?limit=2".into(),
        };
        let (status, body) = route_request(app.clone(), Method::GET, &uri, None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_no_forbidden_leak(&body, EXPECTED_NETWORK_FIELDS);
        let parsed: api::NetworkHistoryResponse = serde_json::from_value(body.clone()).unwrap();
        for ev in &parsed.events {
            collected_net.push(ev.event_id.clone());
        }
        pages += 1;
        if parsed.has_more {
            cursor = parsed.next_after;
        } else {
            assert!(parsed.next_after.is_none());
            break;
        }
    }
    assert_eq!(pages, 3);
    assert_eq!(
        collected_net,
        vec![
            "c00000000001",
            "200000000002",
            "b00000000003",
            "000000000004",
            "800000000005",
        ]
    );

    // 3. Filters: trace_id, turn_id, since, until.
    let (status, body) = route_request(
        app.clone(),
        Method::GET,
        "/vms/bm5-history-vm/history/dns?trace_id=trace-beta",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let dns_beta: api::DnsHistoryResponse = serde_json::from_value(body).unwrap();
    assert_eq!(
        dns_beta.events.iter().map(|e| e.event_id.as_str()).collect::<Vec<_>>(),
        vec!["000000000004", "900000000005"]
    );

    let (status, body) = route_request(
        app.clone(),
        Method::GET,
        "/vms/bm5-history-vm/history/network?turn_id=turn-42",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let net_turn: api::NetworkHistoryResponse = serde_json::from_value(body).unwrap();
    assert_eq!(
        net_turn.events.iter().map(|e| e.event_id.as_str()).collect::<Vec<_>>(),
        vec!["200000000002", "b00000000003"]
    );

    let since = &net_turn.events[0].timestamp;
    let until = &net_turn.events[1].timestamp;
    let (status, body) = route_request(
        app.clone(),
        Method::GET,
        &format!("/vms/bm5-history-vm/history/network?since={since}&until={until}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let net_window: api::NetworkHistoryResponse = serde_json::from_value(body).unwrap();
    assert_eq!(
        net_window
            .events
            .iter()
            .map(|e| e.event_id.as_str())
            .collect::<Vec<_>>(),
        vec!["200000000002", "b00000000003"]
    );

    // 4. Unknown valid cursor returns empty page; invalid limit/cursor returns 400 Bad Request.
    let (status, body) = route_request(
        app.clone(),
        Method::GET,
        "/vms/bm5-history-vm/history/dns?after=ffffffffffff",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let empty: api::DnsHistoryResponse = serde_json::from_value(body).unwrap();
    assert!(empty.events.is_empty());
    assert!(!empty.has_more);
    assert!(empty.next_after.is_none());

    for bad_uri in [
        "/vms/bm5-history-vm/history/dns?limit=0",
        "/vms/bm5-history-vm/history/dns?limit=1001",
        "/vms/bm5-history-vm/history/dns?after=not-hex",
        "/vms/bm5-history-vm/history/network?limit=0",
        "/vms/bm5-history-vm/history/network?limit=1001",
        "/vms/bm5-history-vm/history/network?after=BADCURSOR123",
    ] {
        let (status, body) = route_request(app.clone(), Method::GET, bad_uri, None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad_uri} -> {body}");
    }

    // 5. Positive upper-bound check: limit=1000 succeeds (requests 1001 rows from ledger <= MAX_LEDGER_QUERY_ROWS).
    for uri in [
        "/vms/bm5-history-vm/history/dns?limit=1000",
        "/vms/bm5-history-vm/history/network?limit=1000",
    ] {
        let (status, body) = route_request(app.clone(), Method::GET, uri, None).await;
        assert_eq!(status, StatusCode::OK, "{uri} -> {body}");
        assert_eq!(body["events"].as_array().unwrap().len(), 5);
        assert_eq!(body["has_more"], false);
    }

    // 6. RFC 3339 normalization: whole-second Z includes .500000Z, and timezone offsets normalize to UTC.
    let (status, body) = route_request(
        app.clone(),
        Method::GET,
        "/vms/bm5-history-vm/history/dns?since=2026-01-01T00:00:00Z&until=2026-01-01T00:00:01Z",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let dns_frac: api::DnsHistoryResponse = serde_json::from_value(body).unwrap();
    assert_eq!(
        dns_frac.events.iter().map(|e| e.event_id.as_str()).collect::<Vec<_>>(),
        vec!["f00000000001"],
        "whole-second Z bound must include .500000Z event"
    );

    let (status, body) = route_request(
        app.clone(),
        Method::GET,
        "/vms/bm5-history-vm/history/network?since=2026-01-01T01:00:10%2B01:00&until=2026-01-01T01:00:20%2B01:00",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let net_offset: api::NetworkHistoryResponse = serde_json::from_value(body).unwrap();
    assert_eq!(
        net_offset
            .events
            .iter()
            .map(|e| e.event_id.as_str())
            .collect::<Vec<_>>(),
        vec!["200000000002", "b00000000003"],
        "timezone offset bounds must normalize to UTC"
    );

    for bad_ts in [
        "/vms/bm5-history-vm/history/dns?since=not-a-timestamp",
        "/vms/bm5-history-vm/history/network?until=2026-13-99",
    ] {
        let (status, body) = route_request(app.clone(), Method::GET, bad_ts, None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad_ts} -> {body}");
    }

    // 7. Operator role required: unsealed caller must be rejected with 403 Forbidden.
    for uri in ["/vms/bm5-history-vm/history/dns", "/vms/bm5-history-vm/history/network"] {
        let req = axum::http::Request::builder()
            .method(Method::GET)
            .uri(uri)
            .header("x-capsem-actor", "operator")
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = tower::ServiceExt::oneshot(app.clone(), req).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "{uri} must reject unsealed caller"
        );
    }
}
