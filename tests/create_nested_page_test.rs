//! Client tests for `create_page_nested`: a page with a Markdown body is imported at the
//! space root and then moved under its parent, against a mock Docmost.

use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};

use anyhow::Result;
use axum::{Json, Router, extract::State, http::StatusCode, routing::post};
use docmost_mcp::{
    docmost_client::{DocmostClient, PagePlacement},
    startup_config::normalize_base_url,
    storage::state_store::StateStore,
    types::{StartupConfig, StoredConfig, StoredSession},
};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;

const SPACE: &str = "space-1";
const PARENT_UUID: &str = "parent-uuid";
const NEW_PAGE: &str = "imported-1";

#[derive(Clone, Default)]
struct Mock {
    /// Route name of every request, in order.
    hits: Arc<Mutex<Vec<String>>>,
    /// Body of the last `/api/pages/move` request.
    move_body: Arc<Mutex<Option<Value>>>,
    /// The imported page's current parent, as the info route reports it.
    new_page_parent: Arc<Mutex<Option<String>>>,
    /// The move endpoint answers 500.
    fail_move: Arc<AtomicBool>,
    /// The move endpoint answers 200 but leaves the page where it is.
    ignore_move: Arc<AtomicBool>,
    /// The move endpoint moves the page, then answers 500 anyway.
    move_then_fail: Arc<AtomicBool>,
    /// The info route answers 500 for the new page.
    fail_new_page_info: Arc<AtomicBool>,
}

impl Mock {
    fn hit(&self, route: &str) {
        self.hits.lock().unwrap().push(route.to_string());
    }
    fn hits(&self) -> Vec<String> {
        self.hits.lock().unwrap().clone()
    }
}

async fn spawn(temp: &TempDir) -> Result<(DocmostClient, Mock)> {
    unsafe {
        std::env::set_var("DOCMOST_DISABLE_KEYRING", "1");
    }
    let mock = Mock::default();
    let app = Router::new()
        .route("/api/pages/info", post(info_route))
        .route("/api/pages/import", post(import_route))
        .route("/api/pages/create", post(create_route))
        .route("/api/pages/sidebar-pages", post(sidebar_route))
        .route("/api/pages/move", post(move_route))
        .with_state(mock.clone());
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let address = listener.local_addr()?;
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let base_url = normalize_base_url(&format!("http://{address}"));

    let store = StateStore::new(Some(temp.path().to_path_buf()))?;
    store
        .write_config(&StoredConfig {
            base_url: base_url.clone(),
            email: "jane@example.com".to_string(),
            last_authenticated_at: "2026-03-12T00:00:00.000Z".to_string(),
        })
        .await?;
    store
        .write_session(&StoredSession {
            token: "seed-token".to_string(),
            expires_at: None,
            saved_at: "2026-03-12T00:00:00.000Z".to_string(),
        })
        .await?;
    let auth_manager = docmost_mcp::auth::manager::AuthManager::new(
        StartupConfig {
            base_url: Some(base_url),
            interactive_auth: false,
        },
        Some(temp.path().to_path_buf()),
    )?;
    Ok((DocmostClient::new(auth_manager), mock))
}

fn page_envelope(page: Value) -> Json<Value> {
    Json(json!({ "data": page, "success": true, "status": 200 }))
}

/// "parent-slug" resolves to the parent in SPACE, "other-space-parent" to a page in
/// another space, the imported page reports its current parent, anything else is a 404.
async fn info_route(
    State(mock): State<Mock>,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    mock.hit("info");
    let page = match body["pageId"].as_str().unwrap_or_default() {
        "parent-slug" | PARENT_UUID => json!({ "id": PARENT_UUID, "spaceId": SPACE }),
        "other-space-parent" => json!({ "id": "other-uuid", "spaceId": "space-2" }),
        NEW_PAGE if mock.fail_new_page_info.load(Ordering::SeqCst) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "message": "info exploded" })),
            );
        }
        NEW_PAGE => json!({
            "id": NEW_PAGE, "slugId": "islug-1", "title": "Child", "spaceId": SPACE,
            "parentPageId": *mock.new_page_parent.lock().unwrap(),
        }),
        _ => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "message": "Page not found" })),
            );
        }
    };
    (StatusCode::OK, page_envelope(page))
}

async fn import_route(State(mock): State<Mock>) -> Json<Value> {
    mock.hit("import");
    page_envelope(
        json!({ "id": NEW_PAGE, "slugId": "islug-1", "title": "Child", "spaceId": SPACE }),
    )
}

async fn create_route(State(mock): State<Mock>, Json(body): Json<Value>) -> Json<Value> {
    mock.hit("create");
    page_envelope(json!({
        "id": "created-1", "title": body["title"], "spaceId": SPACE,
        "parentPageId": body.get("parentPageId"),
    }))
}

async fn sidebar_route(State(mock): State<Mock>) -> Json<Value> {
    mock.hit("sidebar");
    page_envelope(json!({ "items": [{ "id": "c1", "slugId": "cs1", "position": "a0" }] }))
}

async fn move_route(
    State(mock): State<Mock>,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    mock.hit("move");
    *mock.move_body.lock().unwrap() = Some(body.clone());
    if mock.fail_move.load(Ordering::SeqCst) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "message": "move exploded" })),
        );
    }
    if !mock.ignore_move.load(Ordering::SeqCst) {
        *mock.new_page_parent.lock().unwrap() = body["parentPageId"].as_str().map(String::from);
    }
    if mock.move_then_fail.load(Ordering::SeqCst) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "message": "moved, then exploded" })),
        );
    }
    (StatusCode::OK, page_envelope(json!({ "id": NEW_PAGE })))
}

#[tokio::test]
async fn body_with_parent_is_imported_then_moved_under_parent_uuid() -> Result<()> {
    let temp = TempDir::new()?;
    let (client, mock) = spawn(&temp).await?;

    let created = client
        .create_page_nested(SPACE, "Child", Some("Hello"), Some("parent-slug"))
        .await?;

    assert_eq!(created.nest_error, None);
    assert_eq!(created.page.id.as_deref(), Some(NEW_PAGE));
    assert_eq!(created.page.parent_page_id.as_deref(), Some(PARENT_UUID));
    let move_body = mock
        .move_body
        .lock()
        .unwrap()
        .clone()
        .expect("a move request");
    assert_eq!(move_body["pageId"], json!(NEW_PAGE));
    // The slug was resolved: the move names the parent's UUID.
    assert_eq!(move_body["parentPageId"], json!(PARENT_UUID));
    let hits = mock.hits();
    let import_at = hits.iter().position(|h| h == "import").expect("import hit");
    assert_eq!(hits[0], "info", "parent checked before import: {hits:?}");
    assert!(
        hits[import_at..].contains(&"move".to_string()),
        "move after import: {hits:?}"
    );
    assert!(!hits.contains(&"create".to_string()), "{hits:?}");
    Ok(())
}

#[tokio::test]
async fn missing_parent_fails_before_anything_is_created() -> Result<()> {
    let temp = TempDir::new()?;
    let (client, mock) = spawn(&temp).await?;

    let error = client
        .create_page_nested(SPACE, "Child", Some("Hello"), Some("no-such-page"))
        .await
        .expect_err("a missing parent must be an error");

    let message = format!("{error:#}");
    assert!(message.contains("No page was created"), "{message}");
    let hits = mock.hits();
    assert!(!hits.contains(&"import".to_string()), "{hits:?}");
    assert!(!hits.contains(&"move".to_string()), "{hits:?}");
    Ok(())
}

#[tokio::test]
async fn parent_in_another_space_fails_before_anything_is_created() -> Result<()> {
    let temp = TempDir::new()?;
    let (client, mock) = spawn(&temp).await?;

    let error = client
        .create_page_nested(SPACE, "Child", Some("Hello"), Some("other-space-parent"))
        .await
        .expect_err("a parent in another space must be an error");

    let message = format!("{error:#}");
    assert!(message.contains("space-2"), "{message}");
    assert!(message.contains("No page was created"), "{message}");
    assert!(!mock.hits().contains(&"import".to_string()));
    Ok(())
}

#[tokio::test]
async fn failed_move_returns_the_created_page_with_nest_error() -> Result<()> {
    let temp = TempDir::new()?;
    let (client, mock) = spawn(&temp).await?;
    mock.fail_move.store(true, Ordering::SeqCst);

    let created = client
        .create_page_nested(SPACE, "Child", Some("Hello"), Some("parent-slug"))
        .await
        .expect("a failed move after a successful import is not an error");

    assert_eq!(created.page.id.as_deref(), Some(NEW_PAGE));
    let nest_error = created.nest_error.expect("nest_error set");
    assert!(
        nest_error.reason.contains("move exploded"),
        "{nest_error:?}"
    );
    // Re-read after the failure: still at the root.
    assert_eq!(nest_error.placement, PagePlacement::Root);
    Ok(())
}

#[tokio::test]
async fn move_that_does_not_take_effect_is_reported() -> Result<()> {
    let temp = TempDir::new()?;
    let (client, mock) = spawn(&temp).await?;
    mock.ignore_move.store(true, Ordering::SeqCst);

    let created = client
        .create_page_nested(SPACE, "Child", Some("Hello"), Some("parent-slug"))
        .await?;

    let nest_error = created.nest_error.expect("nest_error set");
    assert!(
        nest_error.reason.contains("accepted the move"),
        "{nest_error:?}"
    );
    assert_eq!(nest_error.placement, PagePlacement::Root);
    Ok(())
}

#[tokio::test]
async fn move_that_errors_after_taking_effect_counts_as_nested() -> Result<()> {
    // Docmost moved the page, but the call still failed: the re-read shows the page under
    // the parent, so this is a plain success, not a warning to move it again.
    let temp = TempDir::new()?;
    let (client, mock) = spawn(&temp).await?;
    mock.move_then_fail.store(true, Ordering::SeqCst);

    let created = client
        .create_page_nested(SPACE, "Child", Some("Hello"), Some("parent-slug"))
        .await?;

    assert_eq!(created.nest_error, None);
    assert_eq!(created.page.parent_page_id.as_deref(), Some(PARENT_UUID));
    Ok(())
}

#[tokio::test]
async fn location_is_unknown_when_the_page_cannot_be_read_back() -> Result<()> {
    let temp = TempDir::new()?;
    let (client, mock) = spawn(&temp).await?;
    mock.fail_new_page_info.store(true, Ordering::SeqCst);

    let created = client
        .create_page_nested(SPACE, "Child", Some("Hello"), Some("parent-slug"))
        .await
        .expect("the page was created, so this is not an error");

    assert_eq!(created.page.id.as_deref(), Some(NEW_PAGE));
    let nest_error = created.nest_error.expect("nest_error set");
    assert_eq!(nest_error.placement, PagePlacement::Unknown);
    Ok(())
}

#[tokio::test]
async fn title_only_with_parent_uses_create_and_skips_move() -> Result<()> {
    let temp = TempDir::new()?;
    let (client, mock) = spawn(&temp).await?;

    let created = client
        .create_page_nested(SPACE, "Folder", None, Some(PARENT_UUID))
        .await?;

    assert_eq!(created.nest_error, None);
    assert_eq!(created.page.parent_page_id.as_deref(), Some(PARENT_UUID));
    assert_eq!(mock.hits(), vec!["create".to_string()]);
    Ok(())
}
