use axum::{
    body::Bytes,
    extract::{Path, State},
    http::{header, HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use axum_server::tls_rustls::RustlsConfig;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use chrono::Utc;
use ed25519_dalek::{PublicKey as Ed25519PublicKey, Signature as Ed25519Signature, Verifier as Ed25519Verifier};
use p256::ecdsa::{Signature as EcdsaSignature, VerifyingKey as EcdsaVerifyingKey};
use p256::pkcs8::DecodePublicKey;
use p256::PublicKey as P256PublicKey;
use pem::parse as parse_pem;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use similar::TextDiff;
use sqlx::{mysql::MySqlPoolOptions, MySql, MySqlPool, QueryBuilder, Row};
use std::{
    collections::HashMap,
    collections::HashSet,
    net::SocketAddr,
    path::{Path as FsPath, PathBuf},
    sync::Arc,
};
use tokio::net::TcpListener;
use tokio::{fs, io::AsyncWriteExt};
use tower_http::services::ServeDir;

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    mysql_ok: Option<bool>,
}

#[derive(Serialize)]
struct RefSummary {
    name: String,
    head: String,
}

#[derive(Serialize)]
struct HashResponse {
    hash: String,
}

#[derive(Serialize)]
struct ErrorResponse {
    error: String,
}

#[derive(Clone)]
struct AppState {
    data_dir: PathBuf,
    api_keys: HashMap<String, String>,
    require_auth: bool,
    schema: Option<Schema>,
    protected_refs: Vec<String>,
    require_approval: bool,
    policy: Option<Policy>,
    tenants: HashSet<String>,
    default_tenant: String,
    require_tenant: bool,
    multi_tenant: bool,
    mysql_pool: Option<MySqlPool>,
}

#[derive(Deserialize, Serialize)]
struct Commit {
    parent: Option<String>,
    object: String,
    author: String,
    message: String,
    timestamp: String,
}

#[derive(Deserialize)]
struct CommitEnvelope {
    #[serde(rename = "ref")]
    ref_name: String,
    commit: String,
    signature: String,
    public_key: String,
    #[serde(default)]
    alg: Option<String>,
    #[serde(default)]
    public_key_pem: Option<String>,
}

#[derive(Serialize)]
struct RefDetail {
    name: String,
    head: String,
}

#[derive(Serialize)]
struct DiffResponse {
    from: String,
    to: String,
    diff: String,
}

#[derive(Serialize, Deserialize)]
struct Proposal {
    id: String,
    ref_name: String,
    commit_hash: String,
    commit: Commit,
    public_key: String,
    created_at: String,
    status: String,
}

#[derive(Serialize)]
struct ProposalSummary {
    id: String,
    ref_name: String,
    commit_hash: String,
    author: String,
    created_at: String,
    status: String,
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt::init();

    let api_keys = load_api_keys();
    let require_auth = std::env::var("SCVS_REQUIRE_AUTH")
        .map(|value| value == "true" || value == "1")
        .unwrap_or(false);
    let tenants = load_tenants();
    let default_tenant = std::env::var("SCVS_DEFAULT_TENANT").unwrap_or_else(|_| "default".to_string());
    let require_tenant = std::env::var("SCVS_REQUIRE_TENANT")
        .map(|value| value == "true" || value == "1")
        .unwrap_or(false);
    let multi_tenant = std::env::var("SCVS_MULTI_TENANT")
        .map(|value| value == "true" || value == "1")
        .unwrap_or(false)
        || require_tenant
        || !tenants.is_empty();

    let schema = load_schema().expect("failed to load schema");
    let protected_refs = load_protected_refs();
    let require_approval = std::env::var("SCVS_REQUIRE_APPROVAL")
        .map(|value| value == "true" || value == "1")
        .unwrap_or(false);
    let policy = load_policy().expect("failed to load policy");
    let data_dir = data_dir();

    initialize_storage(&data_dir, multi_tenant, &tenants, &default_tenant)
        .await
        .expect("failed to initialize storage layout");

    let mysql_pool = match std::env::var("SCVS_MYSQL_URL") {
        Ok(url) => Some(
            init_mysql(&url, multi_tenant, &tenants, &default_tenant)
                .await
                .expect("failed to init mysql metadata"),
        ),
        Err(_) => None,
    };

    let state = Arc::new(AppState {
        data_dir,
        api_keys,
        require_auth,
        schema,
        protected_refs,
        require_approval,
        policy,
        tenants,
        default_tenant,
        require_tenant,
        multi_tenant,
        mysql_pool,
    });

    let app = Router::new()
        .route("/health", get(health))
        .nest_service("/ui", ServeDir::new("web").append_index_html_on_directories(true))
        .route("/api/v1/refs", get(list_refs))
        .route("/api/v1/refs/:name", get(get_ref))
        .route("/api/v1/objects", post(create_object))
        .route("/api/v1/objects/:hash", get(get_object))
        .route("/api/v1/commits", post(create_commit))
        .route("/api/v1/commits/:hash", get(get_commit))
        .route("/api/v1/audit", get(get_audit))
        .route("/api/v1/diff", get(get_diff))
        .route("/api/v1/proposals", post(create_proposal))
        .route("/api/v1/proposals", get(list_proposals))
        .route("/api/v1/proposals/:id", get(get_proposal))
        .route("/api/v1/proposals/:id/approve", post(approve_proposal))
        .with_state(state);

    let bind_addr = std::env::var("SCVS_BIND_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".to_string());
    let addr: SocketAddr = bind_addr.parse().expect("invalid SCVS_BIND_ADDR");
    let tls_cert = std::env::var("SCVS_TLS_CERT").ok();
    let tls_key = std::env::var("SCVS_TLS_KEY").ok();

    if let (Some(cert_path), Some(key_path)) = (tls_cert, tls_key) {
        let config = RustlsConfig::from_pem_file(cert_path, key_path)
            .await
            .expect("failed to load TLS cert/key");
        tracing::info!("listening on https://{}", addr);
        axum_server::bind_rustls(addr, config)
            .serve(app.into_make_service())
            .await
            .expect("server failed");
    } else {
        tracing::info!("listening on http://{}", addr);
        let listener = TcpListener::bind(addr)
            .await
            .expect("failed to bind address");
        axum::serve(listener, app.into_make_service())
            .await
            .expect("server failed");
    }
}

async fn health(State(state): State<Arc<AppState>>) -> Json<HealthResponse> {
    let mysql_ok = if let Some(pool) = &state.mysql_pool {
        let ok = sqlx::query("SELECT 1")
            .execute(pool)
            .await
            .is_ok();
        Some(ok)
    } else {
        None
    };

    let status = match mysql_ok {
        Some(true) | None => "ok",
        Some(false) => "degraded",
    };

    Json(HealthResponse { status, mysql_ok })
}

async fn list_refs(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<RefSummary>>, AppError> {
    let tenant = resolve_tenant_name(&state, &headers)?;
    let data_dir = tenant_data_dir(&state, &headers).await?;
    authorize_read(&state, &headers)?;
    if let Some(pool) = &state.mysql_pool {
        let rows = sqlx::query("SELECT name, head FROM refs WHERE tenant = ? ORDER BY name")
            .bind(&tenant)
            .fetch_all(pool)
            .await
            .map_err(|err| AppError::internal(format!("mysql list refs failed: {err}")))?;
        let refs = rows
            .into_iter()
            .map(|row| RefSummary {
                name: row.get::<String, _>("name"),
                head: row.get::<String, _>("head"),
            })
            .collect();
        Ok(Json(refs))
    } else {
        let refs_dir = data_dir.join("refs");
        let mut entries = fs::read_dir(&refs_dir)
            .await
            .map_err(|err| AppError::internal(err.to_string()))?;

        let mut refs = Vec::new();
        while let Some(entry) = entries
            .next_entry()
            .await
            .map_err(|err| AppError::internal(err.to_string()))?
        {
            let name = entry.file_name().to_string_lossy().to_string();
            let head = fs::read_to_string(entry.path())
                .await
                .unwrap_or_else(|_| zero_hash().to_string());
            refs.push(RefSummary { name, head });
        }

        refs.sort_by(|a, b| a.name.cmp(&b.name));

        Ok(Json(refs))
    }
}

async fn get_ref(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Result<Json<RefDetail>, AppError> {
    let tenant = resolve_tenant_name(&state, &headers)?;
    let data_dir = tenant_data_dir(&state, &headers).await?;
    authorize_read(&state, &headers)?;
    let head = read_ref_head(&state, &tenant, &data_dir, &name).await?;
    Ok(Json(RefDetail { name, head }))
}

async fn create_object(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<HashResponse>, AppError> {
    let data_dir = tenant_data_dir(&state, &headers).await?;
    authorize_write(&state, &headers)?;
    let hash = sha256_hex(&body);
    let obj_path = object_path(&data_dir, &hash);
    if !obj_path.exists() {
        fs::write(&obj_path, &body)
            .await
            .map_err(|err| AppError::internal(err.to_string()))?;
    }

    Ok(Json(HashResponse { hash }))
}

async fn get_object(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(hash): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    let data_dir = tenant_data_dir(&state, &headers).await?;
    authorize_read(&state, &headers)?;
    let obj_path = object_path(&data_dir, &hash);
    let bytes = fs::read(&obj_path)
        .await
        .map_err(|_| AppError::not_found("object not found"))?;

    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, "application/octet-stream".parse().unwrap());
    Ok((headers, bytes))
}

async fn get_commit(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(hash): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    let data_dir = tenant_data_dir(&state, &headers).await?;
    authorize_read(&state, &headers)?;
    let commit_path = commit_path(&data_dir, &hash);
    let bytes = fs::read(&commit_path)
        .await
        .map_err(|_| AppError::not_found("commit not found"))?;

    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
    Ok((headers, bytes))
}

async fn create_commit(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<CommitEnvelope>,
) -> Result<Json<HashResponse>, AppError> {
    let tenant = resolve_tenant_name(&state, &headers)?;
    let data_dir = tenant_data_dir(&state, &headers).await?;
    authorize_write(&state, &headers)?;
    if requires_approval(&state, &payload.ref_name) {
        return Err(AppError::forbidden("approval required for ref"));
    }
    let decoded = decode_envelope(&payload)?;
    let commit_bytes = decoded.commit_bytes;
    let commit = decoded.commit;
    let audit_key = decoded.public_key;

    let object_bytes = fs::read(object_path(&data_dir, &commit.object))
        .await
        .map_err(|_| AppError::bad_request("object not found"))?;
    validate_schema(&state, &object_bytes)?;
    validate_policy(&state, &object_bytes)?;

    let head = read_ref_head(&state, &tenant, &data_dir, &payload.ref_name).await?;
    if is_zero_hash(&head) {
        if commit.parent.is_some() {
            return Err(AppError::conflict("parent must be null on empty ref"));
        }
    } else if commit.parent.as_deref() != Some(head.as_str()) {
        return Err(AppError::conflict("parent does not match ref head"));
    }

    let commit_hash = sha256_hex(&commit_bytes);
    let commit_path = commit_path(&data_dir, &commit_hash);
    if !commit_path.exists() {
        fs::write(&commit_path, &commit_bytes)
            .await
            .map_err(|err| AppError::internal(err.to_string()))?;
    }

    write_ref_head(&state, &tenant, &data_dir, &payload.ref_name, &commit_hash).await?;
    append_audit_log(
        &state,
        &tenant,
        &data_dir,
        &payload.ref_name,
        &commit_hash,
        &commit,
        &audit_key,
    )
    .await?;

    Ok(Json(HashResponse { hash: commit_hash }))
}

async fn create_proposal(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<CommitEnvelope>,
) -> Result<Json<ProposalSummary>, AppError> {
    let tenant = resolve_tenant_name(&state, &headers)?;
    let data_dir = tenant_data_dir(&state, &headers).await?;
    authorize_write(&state, &headers)?;
    let decoded = decode_envelope(&payload)?;
    let commit_bytes = decoded.commit_bytes;
    let commit = decoded.commit;
    let audit_key = decoded.public_key;

    let object_bytes = fs::read(object_path(&data_dir, &commit.object))
        .await
        .map_err(|_| AppError::bad_request("object not found"))?;
    validate_schema(&state, &object_bytes)?;
    validate_policy(&state, &object_bytes)?;

    let head = read_ref_head(&state, &tenant, &data_dir, &payload.ref_name).await?;
    if is_zero_hash(&head) {
        if commit.parent.is_some() {
            return Err(AppError::conflict("parent must be null on empty ref"));
        }
    } else if commit.parent.as_deref() != Some(head.as_str()) {
        return Err(AppError::conflict("parent does not match ref head"));
    }

    let commit_hash = sha256_hex(&commit_bytes);
    let commit_path = commit_path(&data_dir, &commit_hash);
    if !commit_path.exists() {
        fs::write(&commit_path, &commit_bytes)
            .await
            .map_err(|err| AppError::internal(err.to_string()))?;
    }

    let proposal = Proposal {
        id: commit_hash.clone(),
        ref_name: payload.ref_name.clone(),
        commit_hash: commit_hash.clone(),
        commit,
        public_key: audit_key,
        created_at: Utc::now().to_rfc3339(),
        status: "pending".to_string(),
    };
    write_proposal(&state, &tenant, &data_dir, &proposal).await?;
    append_proposal_audit_log(&state, &tenant, &data_dir, &proposal).await?;

    Ok(Json(ProposalSummary {
        id: proposal.id,
        ref_name: proposal.ref_name,
        commit_hash: proposal.commit_hash,
        author: proposal.commit.author,
        created_at: proposal.created_at,
        status: proposal.status,
    }))
}

async fn list_proposals(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<ProposalSummary>>, AppError> {
    let tenant = resolve_tenant_name(&state, &headers)?;
    let data_dir = tenant_data_dir(&state, &headers).await?;
    authorize_read(&state, &headers)?;
    if let Some(pool) = &state.mysql_pool {
        let rows = sqlx::query(
            "SELECT id, ref_name, commit_hash, author, created_at, status FROM proposals WHERE tenant = ? ORDER BY created_at",
        )
        .bind(&tenant)
        .fetch_all(pool)
        .await
        .map_err(|err| AppError::internal(format!("mysql list proposals failed: {err}")))?;

        let proposals = rows
            .into_iter()
            .map(|row| ProposalSummary {
                id: row.get::<String, _>("id"),
                ref_name: row.get::<String, _>("ref_name"),
                commit_hash: row.get::<String, _>("commit_hash"),
                author: row.get::<String, _>("author"),
                created_at: row.get::<String, _>("created_at"),
                status: row.get::<String, _>("status"),
            })
            .collect();

        Ok(Json(proposals))
    } else {
        let proposals_dir = data_dir.join("proposals");
        let mut entries = fs::read_dir(&proposals_dir)
            .await
            .map_err(|err| AppError::internal(err.to_string()))?;
        let mut proposals = Vec::new();
        while let Some(entry) = entries
            .next_entry()
            .await
            .map_err(|err| AppError::internal(err.to_string()))?
        {
            let bytes = fs::read(entry.path())
                .await
                .map_err(|err| AppError::internal(err.to_string()))?;
            let proposal: Proposal = serde_json::from_slice(&bytes)
                .map_err(|_| AppError::internal("invalid proposal data"))?;
            proposals.push(ProposalSummary {
                id: proposal.id,
                ref_name: proposal.ref_name,
                commit_hash: proposal.commit_hash,
                author: proposal.commit.author,
                created_at: proposal.created_at,
                status: proposal.status,
            });
        }
        proposals.sort_by(|a, b| a.created_at.cmp(&b.created_at));
        Ok(Json(proposals))
    }
}

async fn get_proposal(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Proposal>, AppError> {
    let tenant = resolve_tenant_name(&state, &headers)?;
    let data_dir = tenant_data_dir(&state, &headers).await?;
    authorize_read(&state, &headers)?;
    let proposal = read_proposal(&state, &tenant, &data_dir, &id).await?;
    Ok(Json(proposal))
}

async fn approve_proposal(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<HashResponse>, AppError> {
    let tenant = resolve_tenant_name(&state, &headers)?;
    let data_dir = tenant_data_dir(&state, &headers).await?;
    authorize_approve(&state, &headers)?;
    let mut proposal = read_proposal(&state, &tenant, &data_dir, &id).await?;
    if proposal.status != "pending" {
        return Err(AppError::conflict("proposal already processed"));
    }

    let head = read_ref_head(&state, &tenant, &data_dir, &proposal.ref_name).await?;
    if is_zero_hash(&head) {
        if proposal.commit.parent.is_some() {
            return Err(AppError::conflict("parent must be null on empty ref"));
        }
    } else if proposal.commit.parent.as_deref() != Some(head.as_str()) {
        return Err(AppError::conflict("parent does not match ref head"));
    }

    write_ref_head(&state, &tenant, &data_dir, &proposal.ref_name, &proposal.commit_hash).await?;
    proposal.status = "approved".to_string();
    write_proposal(&state, &tenant, &data_dir, &proposal).await?;
    append_approval_audit_log(&state, &tenant, &data_dir, &proposal).await?;

    Ok(Json(HashResponse {
        hash: proposal.commit_hash,
    }))
}

async fn get_audit(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::extract::Query(params): axum::extract::Query<AuditQuery>,
) -> Result<Json<Vec<serde_json::Value>>, AppError> {
    let tenant = resolve_tenant_name(&state, &headers)?;
    let data_dir = tenant_data_dir(&state, &headers).await?;
    authorize_read(&state, &headers)?;
    if let Some(pool) = &state.mysql_pool {
        let mut qb = QueryBuilder::<MySql>::new(
            "SELECT event_json FROM audit_events WHERE tenant = ",
        );
        qb.push_bind(&tenant);
        if let Some(ref_filter) = params.reference.as_deref() {
            qb.push(" AND reference = ");
            qb.push_bind(ref_filter);
        }
        if let Some(author_filter) = params.author.as_deref() {
            qb.push(" AND author = ");
            qb.push_bind(author_filter);
        }
        qb.push(" ORDER BY id DESC LIMIT ");
        qb.push_bind(params.limit as i64);

        let rows = qb
            .build()
            .fetch_all(pool)
            .await
            .map_err(|err| AppError::internal(format!("mysql audit query failed: {err}")))?;

        let mut events = Vec::new();
        for row in rows {
            let json = row.get::<String, _>("event_json");
            if let Ok(value) = serde_json::from_str::<serde_json::Value>(&json) {
                events.push(value);
            }
        }
        events.reverse();
        Ok(Json(events))
    } else {
        let log_path = data_dir.join("audit.log");
        if !log_path.exists() {
            return Ok(Json(Vec::new()));
        }

        let contents = fs::read_to_string(log_path)
            .await
            .map_err(|err| AppError::internal(err.to_string()))?;

        let mut events = Vec::new();
        for line in contents.lines().rev() {
            if line.trim().is_empty() {
                continue;
            }
            match serde_json::from_str::<serde_json::Value>(line) {
                Ok(value) => {
                    if !audit_matches(&value, &params) {
                        continue;
                    }
                    events.push(value)
                }
                Err(_) => continue,
            }
            if events.len() >= params.limit {
                break;
            }
        }

        events.reverse();
        Ok(Json(events))
    }
}

async fn get_diff(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::extract::Query(params): axum::extract::Query<DiffQuery>,
) -> Result<Json<DiffResponse>, AppError> {
    let tenant = resolve_tenant_name(&state, &headers)?;
    let data_dir = tenant_data_dir(&state, &headers).await?;
    authorize_read(&state, &headers)?;

    let from_bytes = resolve_target_bytes(&state, &tenant, &data_dir, &params.from).await?;
    let to_bytes = resolve_target_bytes(&state, &tenant, &data_dir, &params.to).await?;

    let from_text = String::from_utf8(from_bytes)
        .map_err(|_| AppError::bad_request("diff requires UTF-8 text content"))?;
    let to_text = String::from_utf8(to_bytes)
        .map_err(|_| AppError::bad_request("diff requires UTF-8 text content"))?;

    let diff = TextDiff::from_lines(&from_text, &to_text)
        .unified_diff()
        .header("from", "to")
        .to_string();

    Ok(Json(DiffResponse {
        from: params.from,
        to: params.to,
        diff,
    }))
}

async fn ensure_storage_layout(data_dir: &FsPath) -> Result<(), std::io::Error> {
    fs::create_dir_all(data_dir.join("objects")).await?;
    fs::create_dir_all(data_dir.join("commits")).await?;
    fs::create_dir_all(data_dir.join("refs")).await?;
    fs::create_dir_all(data_dir.join("proposals")).await?;
    ensure_default_refs(data_dir).await?;
    Ok(())
}

async fn ensure_default_refs(data_dir: &FsPath) -> Result<(), std::io::Error> {
    for name in ["dev", "staging", "prod"] {
        let path = data_dir.join("refs").join(name);
        if !path.exists() {
            fs::write(path, zero_hash()).await?;
        }
    }
    Ok(())
}

fn data_dir() -> PathBuf {
    std::env::var("SCVS_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("data"))
}

fn load_protected_refs() -> Vec<String> {
    let value = std::env::var("SCVS_PROTECTED_REFS").unwrap_or_else(|_| "prod".to_string());
    value
        .split(',')
        .map(|item| item.trim().to_string())
        .filter(|item| !item.is_empty())
        .collect()
}

fn load_tenants() -> HashSet<String> {
    let value = match std::env::var("SCVS_TENANTS") {
        Ok(value) => value,
        Err(_) => return HashSet::new(),
    };
    value
        .split(',')
        .map(|item| item.trim().to_string())
        .filter(|item| !item.is_empty())
        .collect()
}

async fn initialize_storage(
    base_dir: &FsPath,
    multi_tenant: bool,
    tenants: &HashSet<String>,
    default_tenant: &str,
) -> Result<(), std::io::Error> {
    fs::create_dir_all(base_dir).await?;
    if !multi_tenant {
        return ensure_storage_layout(base_dir).await;
    }

    let tenants_dir = base_dir.join("tenants");
    fs::create_dir_all(&tenants_dir).await?;
    if tenants.is_empty() {
        let tenant_dir = tenants_dir.join(default_tenant);
        return ensure_storage_layout(&tenant_dir).await;
    }
    for tenant in tenants {
        let tenant_dir = tenants_dir.join(tenant);
        ensure_storage_layout(&tenant_dir).await?;
    }
    Ok(())
}

async fn init_mysql(
    url: &str,
    multi_tenant: bool,
    tenants: &HashSet<String>,
    default_tenant: &str,
) -> Result<MySqlPool, AppError> {
    let pool = MySqlPoolOptions::new()
        .max_connections(5)
        .connect(url)
        .await
        .map_err(|err| AppError::internal(format!("mysql connect failed: {err}")))?;

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS refs (
            tenant VARCHAR(128) NOT NULL,
            name VARCHAR(128) NOT NULL,
            head CHAR(64) NOT NULL,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
            PRIMARY KEY (tenant, name)
        )
        "#,
    )
    .execute(&pool)
    .await
    .map_err(|err| AppError::internal(format!("mysql init refs failed: {err}")))?;

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS audit_events (
            id BIGINT AUTO_INCREMENT PRIMARY KEY,
            tenant VARCHAR(128) NOT NULL,
            reference VARCHAR(128) NULL,
            author VARCHAR(128) NULL,
            event_json TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            INDEX idx_audit_tenant (tenant),
            INDEX idx_audit_ref (reference),
            INDEX idx_audit_author (author)
        )
        "#,
    )
    .execute(&pool)
    .await
    .map_err(|err| AppError::internal(format!("mysql init audit failed: {err}")))?;

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS proposals (
            id CHAR(64) NOT NULL PRIMARY KEY,
            tenant VARCHAR(128) NOT NULL,
            ref_name VARCHAR(128) NOT NULL,
            commit_hash CHAR(64) NOT NULL,
            author VARCHAR(128) NOT NULL,
            created_at VARCHAR(64) NOT NULL,
            status VARCHAR(32) NOT NULL,
            public_key TEXT NOT NULL,
            commit_json TEXT NOT NULL,
            INDEX idx_proposals_tenant (tenant),
            INDEX idx_proposals_ref (ref_name)
        )
        "#,
    )
    .execute(&pool)
    .await
    .map_err(|err| AppError::internal(format!("mysql init proposals failed: {err}")))?;

    ensure_default_refs_db(&pool, multi_tenant, tenants, default_tenant).await?;

    Ok(pool)
}

async fn ensure_default_refs_db(
    pool: &MySqlPool,
    multi_tenant: bool,
    tenants: &HashSet<String>,
    default_tenant: &str,
) -> Result<(), AppError> {
    let tenant_list: Vec<String> = if multi_tenant {
        if tenants.is_empty() {
            vec![default_tenant.to_string()]
        } else {
            tenants.iter().cloned().collect()
        }
    } else {
        vec![default_tenant.to_string()]
    };

    for tenant in tenant_list {
        for name in ["dev", "staging", "prod"] {
            sqlx::query(
                r#"
                INSERT INTO refs (tenant, name, head)
                VALUES (?, ?, ?)
                ON DUPLICATE KEY UPDATE head = head
                "#,
            )
            .bind(&tenant)
            .bind(name)
            .bind(zero_hash())
            .execute(pool)
            .await
            .map_err(|err| AppError::internal(format!("mysql seed refs failed: {err}")))?;
        }
    }
    Ok(())
}

async fn tenant_data_dir(state: &AppState, headers: &HeaderMap) -> Result<PathBuf, AppError> {
    if !state.multi_tenant {
        return Ok(state.data_dir.clone());
    }

    let tenant = tenant_from_headers(state, headers)?;
    if !state.tenants.is_empty() && !state.tenants.contains(&tenant) {
        return Err(AppError::forbidden("unknown tenant"));
    }

    let tenant_dir = state.data_dir.join("tenants").join(&tenant);
    ensure_storage_layout(&tenant_dir)
        .await
        .map_err(|err| AppError::internal(err.to_string()))?;
    Ok(tenant_dir)
}

fn tenant_from_headers(state: &AppState, headers: &HeaderMap) -> Result<String, AppError> {
    let header_value = headers
        .get("x-tenant")
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);

    if let Some(tenant) = header_value {
        return Ok(tenant);
    }

    if state.require_tenant {
        return Err(AppError::bad_request("missing tenant"));
    }

    Ok(state.default_tenant.clone())
}

fn resolve_tenant_name(state: &AppState, headers: &HeaderMap) -> Result<String, AppError> {
    if state.multi_tenant || state.require_tenant {
        return tenant_from_headers(state, headers);
    }
    Ok(state.default_tenant.clone())
}

fn load_schema() -> Result<Option<Schema>, String> {
    let path = match std::env::var("SCVS_SCHEMA_PATH") {
        Ok(path) => path,
        Err(_) => return Ok(None),
    };
    let bytes = std::fs::read(&path)
        .map_err(|err| format!("failed to read schema {}: {}", path, err))?;
    let schema: Schema = serde_json::from_slice(&bytes)
        .map_err(|err| format!("failed to parse schema {}: {}", path, err))?;
    Ok(Some(schema))
}

fn load_policy() -> Result<Option<Policy>, String> {
    let path = match std::env::var("SCVS_POLICY_PATH") {
        Ok(path) => path,
        Err(_) => return Ok(None),
    };
    let bytes = std::fs::read(&path)
        .map_err(|err| format!("failed to read policy {}: {}", path, err))?;
    let policy: Policy = serde_json::from_slice(&bytes)
        .map_err(|err| format!("failed to parse policy {}: {}", path, err))?;
    Ok(Some(policy))
}

fn validate_schema(state: &AppState, bytes: &[u8]) -> Result<(), AppError> {
    let schema = match &state.schema {
        Some(schema) => schema,
        None => return Ok(()),
    };

    let value = parse_config_value(bytes)?;
    schema.validate(&value)
}

fn validate_policy(state: &AppState, bytes: &[u8]) -> Result<(), AppError> {
    let policy = match &state.policy {
        Some(policy) => policy,
        None => return Ok(()),
    };

    let value = parse_config_value(bytes)?;
    policy.validate(&value)
}

fn parse_config_value(bytes: &[u8]) -> Result<serde_json::Value, AppError> {
    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(bytes) {
        return Ok(value);
    }
    if let Ok(value) = serde_yaml::from_slice::<serde_json::Value>(bytes) {
        return Ok(value);
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| AppError::bad_request("config must be UTF-8"))?;
    let toml_value: toml::Value = toml::from_str(text)
        .map_err(|_| AppError::bad_request("invalid JSON/YAML/TOML content"))?;
    serde_json::to_value(toml_value)
        .map_err(|_| AppError::bad_request("invalid TOML content"))
}

#[derive(Clone, Deserialize)]
struct Schema {
    #[serde(default)]
    required: Vec<String>,
    #[serde(default)]
    properties: HashMap<String, String>,
}

#[derive(Clone, Deserialize)]
struct Policy {
    #[serde(default)]
    rules: Vec<PolicyRule>,
}

#[derive(Clone, Deserialize)]
#[serde(tag = "type")]
enum PolicyRule {
    #[serde(rename = "max_number")]
    MaxNumber { path: String, max: f64 },
    #[serde(rename = "deny_value")]
    DenyValue { path: String, value: serde_json::Value },
}

impl Policy {
    fn validate(&self, value: &serde_json::Value) -> Result<(), AppError> {
        let mut errors = Vec::new();
        for rule in &self.rules {
            match rule {
                PolicyRule::MaxNumber { path, max } => {
                    if let Some(current) = get_value_at_path(value, path) {
                        if let Some(number) = current.as_f64() {
                            if number > *max {
                                errors.push(format!("policy violation: {} > {} at {}", number, max, path));
                            }
                        } else {
                            errors.push(format!("policy violation: {} is not a number", path));
                        }
                    }
                }
                PolicyRule::DenyValue { path, value: denied } => {
                    if let Some(current) = get_value_at_path(value, path) {
                        if current == denied {
                            errors.push(format!("policy violation: {} equals denied value", path));
                        }
                    }
                }
            }
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(AppError::bad_request(format!(
                "policy validation failed: {}",
                errors.join("; ")
            )))
        }
    }
}

impl Schema {
    fn validate(&self, value: &serde_json::Value) -> Result<(), AppError> {
        let mut errors = Vec::new();

        for path in &self.required {
            if get_value_at_path(value, path).is_none() {
                errors.push(format!("missing required field: {}", path));
            }
        }

        for (path, expected) in &self.properties {
            if let Some(actual) = get_value_at_path(value, path) {
                if !matches_type(actual, expected) {
                    errors.push(format!(
                        "field {} expected {}, got {}",
                        path,
                        expected,
                        json_type(actual)
                    ));
                }
            }
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(AppError::bad_request(format!(
                "schema validation failed: {}",
                errors.join("; ")
            )))
        }
    }
}

fn get_value_at_path<'a>(value: &'a serde_json::Value, path: &str) -> Option<&'a serde_json::Value> {
    let mut current = value;
    for segment in path.split('.') {
        match current {
            serde_json::Value::Object(map) => {
                current = map.get(segment)?;
            }
            _ => return None,
        }
    }
    Some(current)
}

fn matches_type(value: &serde_json::Value, expected: &str) -> bool {
    match expected {
        "string" => value.is_string(),
        "number" => value.is_number(),
        "integer" => value.as_i64().is_some() || value.as_u64().is_some(),
        "boolean" => value.is_boolean(),
        "object" => value.is_object(),
        "array" => value.is_array(),
        _ => false,
    }
}

fn json_type(value: &serde_json::Value) -> &'static str {
    match value {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "boolean",
        serde_json::Value::Number(_) => "number",
        serde_json::Value::String(_) => "string",
        serde_json::Value::Array(_) => "array",
        serde_json::Value::Object(_) => "object",
    }
}

fn load_api_keys() -> HashMap<String, String> {
    let mut keys = HashMap::new();
    let value = match std::env::var("SCVS_API_KEYS") {
        Ok(value) => value,
        Err(_) => return keys,
    };

    for entry in value.split(',') {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.splitn(2, ':');
        let key = parts.next().unwrap_or("").trim();
        let role = parts.next().unwrap_or("").trim();
        if !key.is_empty() && !role.is_empty() {
            keys.insert(key.to_string(), role.to_string());
        }
    }

    keys
}

fn object_path(data_dir: &FsPath, hash: &str) -> PathBuf {
    data_dir.join("objects").join(hash)
}

fn commit_path(data_dir: &FsPath, hash: &str) -> PathBuf {
    data_dir.join("commits").join(hash)
}

async fn read_ref_head(
    state: &AppState,
    tenant: &str,
    data_dir: &FsPath,
    name: &str,
) -> Result<String, AppError> {
    if let Some(pool) = &state.mysql_pool {
        let row = sqlx::query("SELECT head FROM refs WHERE tenant = ? AND name = ?")
            .bind(tenant)
            .bind(name)
            .fetch_optional(pool)
            .await
            .map_err(|err| AppError::internal(format!("mysql read ref failed: {err}")))?;
        let Some(row) = row else {
            return Err(AppError::not_found("ref not found"));
        };
        return Ok(row.get::<String, _>("head"));
    }

    let path = data_dir.join("refs").join(name);
    if !path.exists() {
        return Err(AppError::not_found("ref not found"));
    }
    let head = fs::read_to_string(path)
        .await
        .map_err(|err| AppError::internal(err.to_string()))?;
    Ok(head.trim().to_string())
}

async fn write_ref_head(
    state: &AppState,
    tenant: &str,
    data_dir: &FsPath,
    name: &str,
    head: &str,
) -> Result<(), AppError> {
    if let Some(pool) = &state.mysql_pool {
        sqlx::query(
            "INSERT INTO refs (tenant, name, head) VALUES (?, ?, ?) \
             ON DUPLICATE KEY UPDATE head = VALUES(head), updated_at = CURRENT_TIMESTAMP",
        )
        .bind(tenant)
        .bind(name)
        .bind(head)
        .execute(pool)
        .await
        .map_err(|err| AppError::internal(format!("mysql write ref failed: {err}")))?;
        return Ok(());
    }

    let path = data_dir.join("refs").join(name);
    let mut file = fs::File::create(path)
        .await
        .map_err(|err| AppError::internal(err.to_string()))?;
    file.write_all(head.as_bytes())
        .await
        .map_err(|err| AppError::internal(err.to_string()))?;
    Ok(())
}

async fn resolve_target_bytes(
    state: &AppState,
    tenant: &str,
    data_dir: &FsPath,
    target: &str,
) -> Result<Vec<u8>, AppError> {
    if let Some(stripped) = target.strip_prefix("ref:") {
        return resolve_ref_bytes(state, tenant, data_dir, stripped).await;
    }
    if let Some(stripped) = target.strip_prefix("commit:") {
        return resolve_commit_bytes(data_dir, stripped).await;
    }
    if let Some(stripped) = target.strip_prefix("object:") {
        return resolve_object_bytes(data_dir, stripped).await;
    }

    if state.mysql_pool.is_some() {
        if read_ref_head(state, tenant, data_dir, target).await.is_ok() {
            return resolve_ref_bytes(state, tenant, data_dir, target).await;
        }
    } else {
        let ref_path = data_dir.join("refs").join(target);
        if ref_path.exists() {
            return resolve_ref_bytes(state, tenant, data_dir, target).await;
        }
    }

    if is_hash(target) {
        let commit_path = commit_path(data_dir, target);
        if commit_path.exists() {
            return resolve_commit_bytes(data_dir, target).await;
        }
        let object_path = object_path(data_dir, target);
        if object_path.exists() {
            return resolve_object_bytes(data_dir, target).await;
        }
    }

    Err(AppError::not_found("target not found"))
}

async fn resolve_ref_bytes(
    state: &AppState,
    tenant: &str,
    data_dir: &FsPath,
    name: &str,
) -> Result<Vec<u8>, AppError> {
    let head = read_ref_head(state, tenant, data_dir, name).await?;
    if is_zero_hash(&head) {
        return Err(AppError::bad_request("ref is empty"));
    }
    resolve_commit_bytes(data_dir, &head).await
}

async fn resolve_commit_bytes(data_dir: &FsPath, hash: &str) -> Result<Vec<u8>, AppError> {
    let commit_path = commit_path(data_dir, hash);
    let commit_bytes = fs::read(&commit_path)
        .await
        .map_err(|_| AppError::not_found("commit not found"))?;
    let commit: Commit = serde_json::from_slice(&commit_bytes)
        .map_err(|_| AppError::bad_request("invalid commit payload"))?;
    resolve_object_bytes(data_dir, &commit.object).await
}

async fn resolve_object_bytes(data_dir: &FsPath, hash: &str) -> Result<Vec<u8>, AppError> {
    let object_path = object_path(data_dir, hash);
    let bytes = fs::read(&object_path)
        .await
        .map_err(|_| AppError::not_found("object not found"))?;
    Ok(bytes)
}

async fn append_audit_log(
    state: &AppState,
    tenant: &str,
    data_dir: &FsPath,
    ref_name: &str,
    commit_hash: &str,
    commit: &Commit,
    public_key: &str,
) -> Result<(), AppError> {
    #[derive(Serialize)]
    struct AuditEvent<'a> {
        timestamp: String,
        action: &'a str,
        reference: &'a str,
        commit: &'a str,
        object: &'a str,
        author: &'a str,
        public_key: &'a str,
    }

    let event = AuditEvent {
        timestamp: Utc::now().to_rfc3339(),
        action: "commit.create",
        reference: ref_name,
        commit: commit_hash,
        object: &commit.object,
        author: &commit.author,
        public_key,
    };

    append_audit_event(state, tenant, data_dir, &event).await
}

async fn append_audit_event<T: Serialize>(
    state: &AppState,
    tenant: &str,
    data_dir: &FsPath,
    event: &T,
) -> Result<(), AppError> {
    let line = serde_json::to_string(event)
        .map_err(|err| AppError::internal(err.to_string()))?;

    if let Some(pool) = &state.mysql_pool {
        let value = serde_json::to_value(event)
            .map_err(|err| AppError::internal(err.to_string()))?;
        let reference = value.get("reference").and_then(|v| v.as_str()).map(str::to_string);
        let author = value.get("author").and_then(|v| v.as_str()).map(str::to_string);
        sqlx::query(
            "INSERT INTO audit_events (tenant, reference, author, event_json) VALUES (?, ?, ?, ?)",
        )
        .bind(tenant)
        .bind(reference)
        .bind(author)
        .bind(&line)
        .execute(pool)
        .await
        .map_err(|err| AppError::internal(format!("mysql append audit failed: {err}")))?;
        return Ok(());
    }

    let log_path = data_dir.join("audit.log");
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)
        .await
        .map_err(|err| AppError::internal(err.to_string()))?;

    file.write_all(line.as_bytes())
        .await
        .map_err(|err| AppError::internal(err.to_string()))?;
    file.write_all(b"\n")
        .await
        .map_err(|err| AppError::internal(err.to_string()))?;
    Ok(())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn zero_hash() -> &'static str {
    "0000000000000000000000000000000000000000000000000000000000000000"
}

fn is_zero_hash(value: &str) -> bool {
    value == zero_hash()
}

fn is_hash(value: &str) -> bool {
    value.len() == 64 && value.chars().all(|c| c.is_ascii_hexdigit())
}

fn authorize_write(state: &AppState, headers: &HeaderMap) -> Result<(), AppError> {
    if state.api_keys.is_empty() && !state.require_auth {
        return Ok(());
    }

    let api_key = headers
        .get("x-api-key")
        .and_then(|value| value.to_str().ok())
        .map(str::to_string)
        .ok_or_else(|| AppError::unauthorized("missing api key"))?;

    let role = state
        .api_keys
        .get(&api_key)
        .map(String::as_str)
        .ok_or_else(|| AppError::unauthorized("invalid api key"))?;

    if matches!(role, "write" | "approve") {
        Ok(())
    } else {
        Err(AppError::forbidden("insufficient role"))
    }
}

fn authorize_read(state: &AppState, headers: &HeaderMap) -> Result<(), AppError> {
    if state.api_keys.is_empty() && !state.require_auth {
        return Ok(());
    }

    let api_key = headers
        .get("x-api-key")
        .and_then(|value| value.to_str().ok())
        .map(str::to_string)
        .ok_or_else(|| AppError::unauthorized("missing api key"))?;

    let role = state
        .api_keys
        .get(&api_key)
        .map(String::as_str)
        .ok_or_else(|| AppError::unauthorized("invalid api key"))?;

    if matches!(role, "read" | "write" | "approve") {
        Ok(())
    } else {
        Err(AppError::forbidden("insufficient role"))
    }
}

fn authorize_approve(state: &AppState, headers: &HeaderMap) -> Result<(), AppError> {
    if state.api_keys.is_empty() && !state.require_auth {
        return Ok(());
    }

    let api_key = headers
        .get("x-api-key")
        .and_then(|value| value.to_str().ok())
        .map(str::to_string)
        .ok_or_else(|| AppError::unauthorized("missing api key"))?;

    let role = state
        .api_keys
        .get(&api_key)
        .map(String::as_str)
        .ok_or_else(|| AppError::unauthorized("invalid api key"))?;

    if matches!(role, "approve") {
        Ok(())
    } else {
        Err(AppError::forbidden("insufficient role"))
    }
}

fn requires_approval(state: &AppState, ref_name: &str) -> bool {
    if state.require_approval {
        return true;
    }
    state
        .protected_refs
        .iter()
        .any(|name| name == ref_name)
}

struct DecodedEnvelope {
    commit_bytes: Vec<u8>,
    commit: Commit,
    public_key: String,
}

fn decode_envelope(payload: &CommitEnvelope) -> Result<DecodedEnvelope, AppError> {
    let commit_bytes = BASE64
        .decode(payload.commit.as_bytes())
        .map_err(|_| AppError::bad_request("invalid commit encoding"))?;
    let signature_bytes = BASE64
        .decode(payload.signature.as_bytes())
        .map_err(|_| AppError::bad_request("invalid signature encoding"))?;
    let alg = payload
        .alg
        .as_deref()
        .unwrap_or("ed25519")
        .to_lowercase();

    let public_key = match alg.as_str() {
        "ed25519" => {
            let public_key_bytes = BASE64
                .decode(payload.public_key.as_bytes())
                .map_err(|_| AppError::bad_request("invalid public key encoding"))?;
            let signature_bytes: [u8; 64] = signature_bytes
                .try_into()
                .map_err(|_| AppError::bad_request("invalid signature"))?;
            let public_key_bytes: [u8; 32] = public_key_bytes
                .try_into()
                .map_err(|_| AppError::bad_request("invalid public key"))?;

            let signature = Ed25519Signature::from_bytes(&signature_bytes)
                .map_err(|_| AppError::bad_request("invalid signature"))?;
            let verifying_key = Ed25519PublicKey::from_bytes(&public_key_bytes)
                .map_err(|_| AppError::bad_request("invalid public key"))?;

            verifying_key
                .verify(&commit_bytes, &signature)
                .map_err(|_| AppError::unauthorized("signature verification failed"))?;

            payload.public_key.clone()
        }
        "ecdsa-p256" => {
            let pem = payload
                .public_key_pem
                .as_deref()
                .ok_or_else(|| AppError::bad_request("missing public_key_pem"))?;
            let pem_block = parse_pem(pem)
                .map_err(|_| AppError::bad_request("invalid public key pem"))?;
            let public_key = P256PublicKey::from_public_key_der(&pem_block.contents)
                .map_err(|_| AppError::bad_request("invalid public key pem"))?;
            let verifying_key = EcdsaVerifyingKey::from(public_key);
            let signature = EcdsaSignature::from_der(&signature_bytes)
                .map_err(|_| AppError::bad_request("invalid signature"))?;
            verifying_key
                .verify(&commit_bytes, &signature)
                .map_err(|_| AppError::unauthorized("signature verification failed"))?;
            pem.to_string()
        }
        _ => return Err(AppError::bad_request("unsupported signature algorithm")),
    };

    let commit: Commit = serde_json::from_slice(&commit_bytes)
        .map_err(|_| AppError::bad_request("invalid commit payload"))?;

    Ok(DecodedEnvelope {
        commit_bytes,
        commit,
        public_key,
    })
}

async fn write_proposal(
    state: &AppState,
    tenant: &str,
    data_dir: &FsPath,
    proposal: &Proposal,
) -> Result<(), AppError> {
    if let Some(pool) = &state.mysql_pool {
        let commit_json = serde_json::to_string(&proposal.commit)
            .map_err(|err| AppError::internal(err.to_string()))?;
        sqlx::query(
            r#"
            INSERT INTO proposals
                (id, tenant, ref_name, commit_hash, author, created_at, status, public_key, commit_json)
            VALUES
                (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON DUPLICATE KEY UPDATE
                ref_name = VALUES(ref_name),
                commit_hash = VALUES(commit_hash),
                author = VALUES(author),
                created_at = VALUES(created_at),
                status = VALUES(status),
                public_key = VALUES(public_key),
                commit_json = VALUES(commit_json)
            "#,
        )
        .bind(&proposal.id)
        .bind(tenant)
        .bind(&proposal.ref_name)
        .bind(&proposal.commit_hash)
        .bind(&proposal.commit.author)
        .bind(&proposal.created_at)
        .bind(&proposal.status)
        .bind(&proposal.public_key)
        .bind(commit_json)
        .execute(pool)
        .await
        .map_err(|err| AppError::internal(format!("mysql write proposal failed: {err}")))?;
        return Ok(());
    }

    let path = proposal_path(data_dir, &proposal.id);
    let bytes = serde_json::to_vec(proposal)
        .map_err(|err| AppError::internal(err.to_string()))?;
    fs::write(path, bytes)
        .await
        .map_err(|err| AppError::internal(err.to_string()))?;
    Ok(())
}

async fn read_proposal(
    state: &AppState,
    tenant: &str,
    data_dir: &FsPath,
    id: &str,
) -> Result<Proposal, AppError> {
    if let Some(pool) = &state.mysql_pool {
        let row = sqlx::query(
            "SELECT id, ref_name, commit_hash, author, created_at, status, public_key, commit_json \
             FROM proposals WHERE tenant = ? AND id = ?",
        )
        .bind(tenant)
        .bind(id)
        .fetch_optional(pool)
        .await
        .map_err(|err| AppError::internal(format!("mysql read proposal failed: {err}")))?;
        let Some(row) = row else {
            return Err(AppError::not_found("proposal not found"));
        };
        let commit_json = row.get::<String, _>("commit_json");
        let commit: Commit = serde_json::from_str(&commit_json)
            .map_err(|_| AppError::internal("invalid proposal data"))?;
        return Ok(Proposal {
            id: row.get::<String, _>("id"),
            ref_name: row.get::<String, _>("ref_name"),
            commit_hash: row.get::<String, _>("commit_hash"),
            commit,
            public_key: row.get::<String, _>("public_key"),
            created_at: row.get::<String, _>("created_at"),
            status: row.get::<String, _>("status"),
        });
    }

    let path = proposal_path(data_dir, id);
    let bytes = fs::read(&path)
        .await
        .map_err(|_| AppError::not_found("proposal not found"))?;
    serde_json::from_slice(&bytes).map_err(|_| AppError::internal("invalid proposal data"))
}

fn proposal_path(data_dir: &FsPath, id: &str) -> PathBuf {
    data_dir.join("proposals").join(format!("{}.json", id))
}

async fn append_proposal_audit_log(
    state: &AppState,
    tenant: &str,
    data_dir: &FsPath,
    proposal: &Proposal,
) -> Result<(), AppError> {
    #[derive(Serialize)]
    struct AuditEvent<'a> {
        timestamp: String,
        action: &'a str,
        reference: &'a str,
        commit: &'a str,
        object: &'a str,
        author: &'a str,
        public_key: &'a str,
        proposal: &'a str,
    }

    let event = AuditEvent {
        timestamp: Utc::now().to_rfc3339(),
        action: "proposal.create",
        reference: &proposal.ref_name,
        commit: &proposal.commit_hash,
        object: &proposal.commit.object,
        author: &proposal.commit.author,
        public_key: &proposal.public_key,
        proposal: &proposal.id,
    };

    append_audit_event(state, tenant, data_dir, &event).await
}

async fn append_approval_audit_log(
    state: &AppState,
    tenant: &str,
    data_dir: &FsPath,
    proposal: &Proposal,
) -> Result<(), AppError> {
    #[derive(Serialize)]
    struct AuditEvent<'a> {
        timestamp: String,
        action: &'a str,
        reference: &'a str,
        commit: &'a str,
        object: &'a str,
        author: &'a str,
        public_key: &'a str,
        proposal: &'a str,
    }

    let event = AuditEvent {
        timestamp: Utc::now().to_rfc3339(),
        action: "proposal.approve",
        reference: &proposal.ref_name,
        commit: &proposal.commit_hash,
        object: &proposal.commit.object,
        author: &proposal.commit.author,
        public_key: &proposal.public_key,
        proposal: &proposal.id,
    };

    append_audit_event(state, tenant, data_dir, &event).await
}

#[derive(Debug)]
struct AppError {
    status: StatusCode,
    message: String,
}

#[derive(Deserialize)]
struct AuditQuery {
    #[serde(default = "default_audit_limit")]
    limit: usize,
    #[serde(rename = "ref")]
    reference: Option<String>,
    author: Option<String>,
}

#[derive(Deserialize)]
struct DiffQuery {
    from: String,
    to: String,
}

fn default_audit_limit() -> usize {
    50
}

fn audit_matches(value: &serde_json::Value, params: &AuditQuery) -> bool {
    if let Some(ref_filter) = params.reference.as_deref() {
        let reference = value.get("reference").and_then(|v| v.as_str());
        if reference != Some(ref_filter) {
            return false;
        }
    }
    if let Some(author_filter) = params.author.as_deref() {
        let author = value.get("author").and_then(|v| v.as_str());
        if author != Some(author_filter) {
            return false;
        }
    }
    true
}

impl AppError {
    fn bad_request(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: message.into(),
        }
    }

    fn unauthorized(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            message: message.into(),
        }
    }

    fn not_found(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            message: message.into(),
        }
    }

    fn conflict(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::CONFLICT,
            message: message.into(),
        }
    }

    fn forbidden(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            message: message.into(),
        }
    }

    fn internal(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: message.into(),
        }
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> axum::response::Response {
        let body = Json(ErrorResponse {
            error: self.message,
        });
        (self.status, body).into_response()
    }
}
