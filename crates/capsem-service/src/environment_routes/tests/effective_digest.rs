use super::*;
use crate::environment_launch::EnvironmentBinding;
use crate::tests::{insert_fake_instance_with_session_dir, OperatorRequestExt};
use axum::{body::Body, http::Request};
use capsem_api::environments::EnvironmentEffectiveDigestResponse;
use capsem_logger::events::EnvironmentRevisionParent;
use serde_json::json;
use std::sync::Arc;
use tower::ServiceExt;

fn snapshot_tree(
    root: &std::path::Path,
) -> std::collections::BTreeMap<std::path::PathBuf, (u64, Option<std::time::SystemTime>)> {
    let mut out = std::collections::BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if let Ok(meta) = entry.metadata() {
                if meta.is_dir() {
                    stack.push(path);
                } else {
                    out.insert(path, (meta.len(), meta.modified().ok()));
                }
            }
        }
    }
    out
}

fn effective_digest_path(environment: u64, revision: u64) -> String {
    format!(
        "/environments/{}/revisions/{}/effective-digest",
        id(environment),
        id(revision)
    )
}

#[tokio::test]
async fn effective_digest_matches_live_policy_and_info_exposes_atomic_environment() {
    let state = make_test_state();
    seed(&state).await;
    let app = crate::router_runtime::build_service_router(state.clone());

    // 1. VM without environment binding omits the `environment` key.
    let plain_dir = state.run_dir.join("sessions/bm2-plain-vm");
    std::fs::create_dir_all(&plain_dir).unwrap();
    insert_fake_instance_with_session_dir(&state, "bm2-plain-vm", std::process::id(), plain_dir);
    let (status, plain_info) = route_request(app.clone(), Method::GET, "/vms/bm2-plain-vm/info", None).await;
    assert_eq!(status, StatusCode::OK, "{plain_info}");
    assert!(
        plain_info.get("environment").is_none(),
        "VM without environment binding must omit `environment`: {plain_info}"
    );

    // 2. Compute effective digest strictly in memory (no writes) for committed revision (1, 2).
    let revision_ref = EnvironmentRevisionParent {
        environment_id: id(1),
        revision_id: id(2),
    };
    let before_files = snapshot_tree(&state.run_dir);
    let (status, digest_body) = route_request(app.clone(), Method::POST, &effective_digest_path(1, 2), None).await;
    assert_eq!(status, StatusCode::OK, "{digest_body}");
    assert_eq!(
        snapshot_tree(&state.run_dir),
        before_files,
        "effective-digest must be strictly read-only and write no files"
    );
    let effective: EnvironmentEffectiveDigestResponse = serde_json::from_value(digest_body.clone()).unwrap();
    assert_eq!(effective.environment_id, id(1));
    assert_eq!(effective.revision_id, id(2));
    assert!(
        effective.policy_digest.starts_with("blake3:") && effective.policy_digest.len() == 7 + 64,
        "unexpected policy_digest format: {}",
        effective.policy_digest
    );
    assert!(
        effective.corporate_policy_id.starts_with("blake3:") && effective.corporate_policy_id.len() == 7 + 64,
        "unexpected corporate_policy_id format: {}",
        effective.corporate_policy_id
    );

    // 3. Compile the exact same revision through the real launch path and bind it to a running VM.
    let bound_dir = state.run_dir.join("sessions/bm2-bound-vm");
    std::fs::create_dir_all(&bound_dir).unwrap();
    let launch_state = Arc::clone(&state);
    let launch_dir = bound_dir.clone();
    let launch_ref = revision_ref.clone();
    let launched = tokio::task::spawn_blocking(move || {
        launch_state.prepare_environment_policy("bm2-bound-vm", &launch_dir, Some(&launch_ref))
    })
    .await
    .unwrap()
    .expect("launch compilation must succeed");

    // Concordance check: effective-digest == live published policy digest & corporate_policy_id.
    assert_eq!(effective.policy_digest, launched.policy.digest);
    assert_eq!(
        Some(effective.corporate_policy_id.as_str()),
        launched.policy.corporate_policy_id.as_deref()
    );

    insert_fake_instance_with_session_dir(&state, "bm2-bound-vm", std::process::id(), bound_dir);
    let generation = {
        let mut instances = state.instances.lock().unwrap();
        let instance = instances.get_mut("bm2-bound-vm").unwrap();
        let mut binding = EnvironmentBinding::starting(revision_ref.clone(), launched.policy.digest.clone());
        binding.corporate_policy_id = launched.policy.corporate_policy_id.clone().unwrap_or_default();
        binding.acknowledged = false;
        instance.environment = Some(binding);
        let generation = instance.generation;
        drop(instances);
        generation
    };

    // Unacknowledged binding reports acknowledged=false and keeps boot/live/digests unset.
    let (status, pre_ack) = route_request(app.clone(), Method::GET, "/vms/bm2-bound-vm/info", None).await;
    assert_eq!(status, StatusCode::OK, "{pre_ack}");
    assert_eq!(pre_ack["environment"]["environment_id"], id(1));
    assert_eq!(pre_ack["environment"]["generation"], generation.to_string());
    assert_eq!(pre_ack["environment"]["acknowledged"], false);
    assert!(pre_ack["environment"]["policy_digest"].is_null());
    assert!(pre_ack["environment"].get("corporate_policy_id").is_none());

    // Mark acknowledged under state.instances.lock() and verify atomic snapshot on GET /vms/{id}/info.
    {
        let mut instances = state.instances.lock().unwrap();
        let binding = instances.get_mut("bm2-bound-vm").unwrap().environment.as_mut().unwrap();
        binding.acknowledged = true;
        drop(instances);
    }

    let (status, info_body) = route_request(app.clone(), Method::GET, "/vms/bm2-bound-vm/info", None).await;
    assert_eq!(status, StatusCode::OK, "{info_body}");
    let env = &info_body["environment"];
    assert_eq!(env["environment_id"], id(1));
    assert_eq!(env["boot"], json!({ "environment_id": id(1), "revision_id": id(2) }));
    assert_eq!(
        env["live_policy"],
        json!({ "environment_id": id(1), "revision_id": id(2) })
    );
    assert_eq!(env["desired"], json!({ "environment_id": id(1), "revision_id": id(2) }));
    assert_eq!(env["generation"], generation.to_string());
    assert_eq!(env["owner_generation"], generation.to_string());
    assert_eq!(env["policy_digest"], effective.policy_digest);
    assert_eq!(env["corporate_policy_id"], effective.corporate_policy_id);
    assert_eq!(env["acknowledged"], true);
    assert_eq!(env["pending_restart"], false);
}

#[tokio::test]
async fn effective_digest_requires_operator_and_rejects_unknown_or_invalid_revisions() {
    let state = make_test_state();
    seed(&state).await;
    let app = crate::router_runtime::build_service_router(state.clone());

    // Unknown revision -> 404 Not Found.
    let (status, body) = route_request(app.clone(), Method::POST, &effective_digest_path(1, 99), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");

    // Invalid UUIDs -> 400 Bad Request.
    for bad in [
        format!("/environments/not-a-uuid/revisions/{}/effective-digest", id(2)),
        format!("/environments/{}/revisions/not-a-uuid/effective-digest", id(1)),
        format!(
            "/environments/{}/revisions/{}/effective-digest",
            id(1),
            uuid::Uuid::nil()
        ),
    ] {
        let (status, body) = route_request(app.clone(), Method::POST, &bad, None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad} -> {body}");
    }

    // Delegated caller with Inspect scope must be rejected (operator role required).
    let (_access, bearer) = delegate(&state, capsem_api::AgentOperation::Inspect, vec![id(1)]);
    let request = Request::builder()
        .method(Method::POST)
        .uri(effective_digest_path(1, 2))
        .header("authorization", &bearer)
        .body(Body::empty())
        .unwrap();
    let response = app.clone().operator_request(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    // Unauthenticated (no sealed peer) request must also be rejected.
    let unsealed = Request::builder()
        .method(Method::POST)
        .uri(effective_digest_path(1, 2))
        .header("x-capsem-actor", "operator")
        .body(Body::empty())
        .unwrap();
    assert_eq!(app.oneshot(unsealed).await.unwrap().status(), StatusCode::FORBIDDEN);
}
