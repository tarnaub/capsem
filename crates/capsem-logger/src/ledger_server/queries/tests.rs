use super::*;
use crate::{SecurityAskEvent, SecurityAskPending, SecurityAskStatus, WriteOp};

fn pending() -> SecurityAskEvent {
    SecurityAskEvent::pending(SecurityAskPending {
        timestamp_unix_ms: 1_789_000_000_001,
        ask_id: "0123456789ac".into(),
        event_id: "0123456789ab".into(),
        event_type: "process.exec".into(),
        rule_id: "test.ask".into(),
        rule_name: "Ask".into(),
        rule_json: "{}".into(),
        event_json: r#"{"event_type":"process.exec","process":{"command":"fixture-secret"}}"#.into(),
    })
}

#[tokio::test]
async fn named_ask_query_returns_one_latest_record_and_preserves_created_time() {
    let dir = tempfile::tempdir().unwrap();
    let db = DbHandle::open(&dir.path().join("session.db")).unwrap();
    let pending = pending();
    db.write(WriteOp::SecurityAskEvent(pending.clone())).await.unwrap();
    let mut denied = pending
        .with_status(SecurityAskStatus::Denied)
        .with_reason("user_denied");
    denied.timestamp_unix_ms += 100;
    db.write(WriteOp::SecurityAskEvent(denied)).await.unwrap();
    db.flush().await.unwrap();
    let sets = execute(
        &db,
        LedgerQuery::SecurityAsks {
            limit: 10,
            ask_id: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(sets.len(), 1);
    assert_eq!(sets[0].rows.len(), 1);
    let wire = serde_json::to_string(&sets).unwrap();
    assert!(!wire.contains("fixture-secret"));
    let status = sets[0].columns.iter().position(|column| column == "status").unwrap();
    assert_eq!(sets[0].rows[0][status], LedgerValue::Text("denied".into()));
    let created = sets[0]
        .columns
        .iter()
        .position(|column| column == "created_at_unix_ms")
        .unwrap();
    assert_eq!(sets[0].rows[0][created], LedgerValue::Integer(1_789_000_000_001));
    let missing = execute(
        &db,
        LedgerQuery::SecurityAsks {
            limit: 1,
            ask_id: Some("aaaaaaaaaaaa".into()),
        },
    )
    .await
    .unwrap();
    assert!(missing[0].rows.is_empty());
}

#[tokio::test]
async fn resolution_without_payload_cannot_replace_original_ask_forensics() {
    let dir = tempfile::tempdir().unwrap();
    let db = DbHandle::open(&dir.path().join("session.db")).unwrap();
    let pending = pending();
    let id = pending.event_id.clone();
    db.write(WriteOp::SecurityAskEvent(pending.clone())).await.unwrap();
    db.flush().await.unwrap();
    let before = db.read_bodies(&id).await.unwrap();
    assert_eq!(before.len(), 1);
    let mut approved = pending
        .with_status(SecurityAskStatus::Approved)
        .with_resolver("gateway_user");
    approved.event_json = "{}".into();
    approved.timestamp_unix_ms += 10;
    db.write(WriteOp::SecurityAskEvent(approved)).await.unwrap();
    db.flush().await.unwrap();
    let after = db.read_bodies(&id).await.unwrap();
    assert_eq!(after.len(), before.len());
    assert_eq!(after[0].bytes, before[0].bytes);
}

#[test]
fn ask_query_rejects_unbounded_or_malformed_intent() {
    use capsem_proto::ledger::LedgerOperation;
    for query in [
        LedgerQuery::SecurityAsks { limit: 0, ask_id: None },
        LedgerQuery::SecurityAsks {
            limit: 1,
            ask_id: Some("not-an-id".into()),
        },
        LedgerQuery::DnsHistory {
            limit: 0,
            after: None,
            trace_id: None,
            turn_id: None,
            since: None,
            until: None,
        },
        LedgerQuery::DnsHistory {
            limit: 10,
            after: Some("not-valid-hex".into()),
            trace_id: None,
            turn_id: None,
            since: None,
            until: None,
        },
        LedgerQuery::NetworkHistory {
            limit: 10,
            after: None,
            trace_id: None,
            turn_id: None,
            since: Some(
                "2027-01-01
00:00:00Z"
                    .into(),
            ),
            until: None,
        },
    ] {
        assert!(crate::ledger_protocol::LedgerCommand::Query { query }
            .validate()
            .is_err());
    }
}

#[tokio::test]
async fn dns_and_network_history_queries_strictly_exclude_sensitive_columns() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("session.db");
    let writer = crate::DbWriter::open(&db_path, 16).unwrap();
    writer.write_blocking(WriteOp::DnsEvent(crate::DnsEvent {
        event_id: Some("aa0000000001".into()),
        timestamp: std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_001),
        qname: "api.example.com".into(),
        qtype: 1,
        qclass: 1,
        rcode: 0,
        answer_ip: Some("203.0.113.10".into()),
        decision: "allowed".into(),
        matched_rule: Some("*.example.com".into()),
        source_proto: Some("udp".into()),
        process_name: Some("curl".into()),
        upstream_resolver_ms: 12,
        trace_id: Some("trace-1".into()),
        policy_mode: Some("enforce".into()),
        policy_action: Some("allow".into()),
        policy_rule: Some("policy.dns.allow_example".into()),
        policy_reason: Some("secret-internal-reason".into()),
        credential_ref: Some(
            "credential:blake3:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
        ),
    }));
    writer.write_blocking(WriteOp::NetEvent(crate::NetEvent {
        event_id: Some("bb0000000001".into()),
        timestamp: std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_002),
        domain: "api.example.com".into(),
        port: 443,
        decision: crate::Decision::Allowed,
        process_name: Some("curl".into()),
        pid: Some(4242),
        method: Some("POST".into()),
        path: Some("/v1/messages".into()),
        query: Some("api_key=TOP_SECRET_QUERY".into()),
        status_code: Some(200),
        bytes_sent: 128,
        bytes_received: 512,
        duration_ms: 45,
        matched_rule: Some("*.example.com".into()),
        request_headers: Some("Authorization: Bearer TOP_SECRET_HEADER".into()),
        response_headers: Some("Set-Cookie: session=TOP_SECRET_COOKIE".into()),
        request_body: Some(b"TOP_SECRET_REQUEST_BODY".to_vec()),
        response_body: Some(b"TOP_SECRET_RESPONSE_BODY".to_vec()),
        conn_type: Some("https".into()),
        policy_mode: Some("enforce".into()),
        policy_action: Some("allow".into()),
        policy_rule: Some("policy.net.allow_example".into()),
        policy_reason: Some("secret-internal-reason".into()),
        trace_id: Some("trace-1".into()),
        credential_ref: Some(
            "credential:blake3:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
        ),
    }));
    writer.shutdown_blocking();

    let db = crate::DbHandle::open(&db_path).unwrap();
    let dns = execute(
        &db,
        LedgerQuery::DnsHistory {
            limit: 10,
            after: None,
            trace_id: None,
            turn_id: None,
            since: None,
            until: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        dns[0].columns,
        vec![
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
        ]
    );
    let net = execute(
        &db,
        LedgerQuery::NetworkHistory {
            limit: 10,
            after: None,
            trace_id: None,
            turn_id: None,
            since: None,
            until: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        net[0].columns,
        vec![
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
        ]
    );
    for forbidden in [
        "request_headers",
        "response_headers",
        "request_body_preview",
        "response_body_preview",
        "query",
        "credential_ref",
    ] {
        assert!(!dns[0].columns.iter().any(|c| c == forbidden));
        assert!(!net[0].columns.iter().any(|c| c == forbidden));
    }
    assert_eq!(dns[0].rows.len(), 1);
    assert_eq!(net[0].rows.len(), 1);
    let serialized = serde_json::to_string(&(&dns, &net)).unwrap();
    for secret in [
        "TOP_SECRET_QUERY",
        "TOP_SECRET_HEADER",
        "TOP_SECRET_COOKIE",
        "TOP_SECRET_REQUEST_BODY",
        "TOP_SECRET_RESPONSE_BODY",
        "credential:blake3:",
    ] {
        assert!(!serialized.contains(secret), "leaked {secret}");
    }
}
