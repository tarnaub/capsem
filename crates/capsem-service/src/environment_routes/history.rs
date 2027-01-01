//! History and edit validation require operator access to archived content.
use super::*;
use axum::extract::Query;
use capsem_api::environments::{
    EnvironmentEffectiveDigestResponse, EnvironmentRevisionDetailResponse, EnvironmentRevisionListQuery,
    EnvironmentRevisionListResponse, EnvironmentRevisionReference, EnvironmentTomlValidationRequest,
    EnvironmentTomlValidationResponse,
};
use capsem_core::environment::EnvironmentPolicyInputs;

fn bad_query(error: impl Into<String>) -> AppError {
    AppError::new(StatusCode::BAD_REQUEST, error.into())
}

pub(crate) async fn list(
    actor: AuthenticatedActor,
    State(state): State<Arc<ServiceState>>,
    Path(id): Path<String>,
    Query(query): Query<EnvironmentRevisionListQuery>,
) -> Result<Json<EnvironmentRevisionListResponse>, AppError> {
    actor.require_operator()?;
    if !uuid::Uuid::parse_str(&id).is_ok_and(|value| !value.is_nil() && value.to_string() == id) {
        return Err(bad_query("canonical environment UUID required"));
    }
    let limit = query.validated_limit().map_err(bad_query)?;
    state
        .environments
        .list_history(id, query.before, limit)
        .await
        .map(Json)
        .map_err(unavailable)
}

fn exact_reference((environment_id, revision_id): (String, String)) -> Result<EnvironmentRevisionReference, AppError> {
    let reference = EnvironmentRevisionReference {
        environment_id,
        revision_id,
    };
    reference.validate().map_err(bad_query)?;
    Ok(reference)
}

pub(crate) async fn info(
    actor: AuthenticatedActor,
    State(state): State<Arc<ServiceState>>,
    Path(path): Path<(String, String)>,
) -> Result<Json<EnvironmentRevisionDetailResponse>, AppError> {
    actor.require_operator()?;
    let reference = exact_reference(path)?;
    state
        .environments
        .revision_detail(&reference.environment_id, &reference.revision_id)
        .await
        .map_err(unavailable)?
        .map(Json)
        .ok_or_else(|| AppError::new(StatusCode::NOT_FOUND, "committed environment revision not found".into()))
}

pub(crate) async fn validate_toml(
    actor: AuthenticatedActor,
    State(state): State<Arc<ServiceState>>,
    Path(path): Path<(String, String)>,
    Json(request): Json<EnvironmentTomlValidationRequest>,
) -> Result<Json<EnvironmentTomlValidationResponse>, AppError> {
    actor.require_operator()?;
    let base = exact_reference(path)?;
    let current = state
        .environments
        .load_current(&base.environment_id)
        .await
        .map_err(|error| match error {
            EnvironmentFileError::Changed | EnvironmentFileError::RecoveryRequired => {
                AppError::new(StatusCode::CONFLICT, error.to_string())
            }
            _ => unavailable(error),
        })?;
    if current.revision.revision_id != base.revision_id {
        return Err(AppError::new(
            StatusCode::CONFLICT,
            "environment changed since the TOML draft was opened".into(),
        ));
    }
    let specification = tokio::task::spawn_blocking(move || current.document.draft_from_toml(&request.toml))
        .await
        .map_err(unavailable)?
        .map_err(bad_query)?;
    Ok(Json(EnvironmentTomlValidationResponse { base, specification }))
}

/// Compile a committed environment revision with the current corporate policy
/// strictly in memory (no writes, no reloads) and return its effective digest.
pub(crate) async fn effective_digest(
    actor: AuthenticatedActor,
    State(state): State<Arc<ServiceState>>,
    Path(path): Path<(String, String)>,
) -> Result<Json<EnvironmentEffectiveDigestResponse>, AppError> {
    actor.require_operator()?;
    let reference = exact_reference(path)?;
    if state
        .environments
        .revision_detail(&reference.environment_id, &reference.revision_id)
        .await
        .map_err(unavailable)?
        .is_none()
    {
        return Err(AppError::new(
            StatusCode::NOT_FOUND,
            "committed environment revision not found".into(),
        ));
    }
    let snapshot = state
        .environments
        .load_revision(&reference.environment_id, &reference.revision_id)
        .await
        .map_err(|error| match error {
            EnvironmentFileError::InvalidIdentity => bad_query(error.to_string()),
            EnvironmentFileError::Changed
            | EnvironmentFileError::RecoveryRequired
            | EnvironmentFileError::Unverified => AppError::new(StatusCode::CONFLICT, error.to_string()),
            _ => unavailable(error),
        })?;
    let corporate = state
        .off_worker(|_| capsem_core::net::policy_config::load_corp_policy_files().map_err(anyhow::Error::msg))
        .await?
        .map_err(unavailable)?;
    let corporate_policy_id = crate::active_policy::corporate_policy_id(&corporate).map_err(unavailable)?;
    let inputs = EnvironmentPolicyInputs::new(&snapshot.specification, &snapshot.specification, &corporate);
    let policy = super::launch_policy(&state, &inputs).await.map_err(|error| {
        AppError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("effective policy compilation failed: {error:#}"),
        )
    })?;
    let policy_digest = state
        .off_worker(move |_| crate::active_policy::compute_active_policy_digest(&policy))
        .await?
        .map_err(|error| {
            AppError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                format!("effective policy digest failed: {error:#}"),
            )
        })?;
    Ok(Json(EnvironmentEffectiveDigestResponse {
        environment_id: reference.environment_id,
        revision_id: reference.revision_id,
        policy_digest,
        corporate_policy_id,
    }))
}
