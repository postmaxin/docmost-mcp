use anyhow::{Context, Result, anyhow};
use serde_json::Value;

use super::{CursorListResult, into_page};
use crate::{
    debug::debug_log,
    position::generate_jittered_key_between,
    types::{DocmostComment, DocmostPage, DocmostPageListItem, DocmostSpace},
};

/// A page made by [`super::DocmostClient::create_page_nested`].
#[derive(Debug)]
pub struct CreatedPage {
    pub page: DocmostPage,
    /// Set when the page was created but is not confirmed to be under the requested
    /// parent. The page itself exists either way.
    pub nest_error: Option<NestError>,
}

/// Why a created page is not confirmed under its parent, and where it is.
#[derive(Debug, PartialEq, Eq)]
pub struct NestError {
    pub reason: String,
    pub placement: PagePlacement,
}

/// Where a created page is after a failed nesting step, as last read from Docmost.
#[derive(Debug, PartialEq, Eq)]
pub enum PagePlacement {
    /// At the space root.
    Root,
    /// Under this page, which is not the requested parent.
    Parent(String),
    /// Docmost could not be asked: the page may or may not be under the parent.
    Unknown,
}

impl PagePlacement {
    fn of(page: &DocmostPage) -> Self {
        match page.parent_page_id.as_deref() {
            None => Self::Root,
            Some(parent) => Self::Parent(parent.to_string()),
        }
    }
}

/// Write operations (page create/update + structural moves). Split from the read
/// methods to keep each file within the size limit; all share `DocmostClient`'s
/// private request plumbing (accessible from this child module).
impl super::DocmostClient {
    /// Create a Docmost page.
    ///
    /// When `markdown` body content is supplied it is routed through the **import**
    /// endpoint (`POST /api/pages/import`), which is the only mechanism that actually
    /// persists page body content — including the Yjs `ydoc` the editor reads from —
    /// across Docmost versions (the JSON `create`/`update` `content` field is silently
    /// dropped on older servers such as v0.25.x). Title-only pages use the plain create
    /// endpoint.
    ///
    /// `parent_page_id` is honored only for title-only pages: the import endpoint always
    /// creates the page at the space root and exposes no parent parameter on v0.25.x.
    pub async fn create_page(
        &self,
        space_id: &str,
        title: &str,
        markdown: Option<&str>,
        parent_page_id: Option<&str>,
    ) -> Result<DocmostPage> {
        if let Some(markdown) = markdown.filter(|markdown| !markdown.trim().is_empty()) {
            // Docmost's importer takes the first level-1 heading as the page title and
            // strips it from the body, so prepend `# {title}` to set the title exactly.
            let document = format!("# {title}\n\n{markdown}");
            return self.import_markdown_page(space_id, &document).await;
        }

        let mut payload = serde_json::json!({
            "spaceId": space_id,
            "title": title,
        });
        if let Some(parent_page_id) = parent_page_id {
            payload["parentPageId"] = Value::String(parent_page_id.to_string());
        }

        self.request::<DocmostPage>("/api/pages/create", payload, true)
            .await
    }

    /// Create a page and nest it under `parent_page_id`, even when it has a Markdown body.
    ///
    /// A body goes through the import endpoint, which always creates at the space root, so
    /// this checks the parent first (it must exist and be in `space_id`, else nothing is
    /// created), imports, then moves the page under the parent. A move that fails after
    /// the import does NOT make this an error: the page exists, and an error would invite
    /// a retry that creates a duplicate. It comes back in [`CreatedPage::nest_error`].
    pub async fn create_page_nested(
        &self,
        space_id: &str,
        title: &str,
        markdown: Option<&str>,
        parent_page_id: Option<&str>,
    ) -> Result<CreatedPage> {
        let has_body = markdown.is_some_and(|markdown| !markdown.trim().is_empty());
        let Some(parent) = parent_page_id.filter(|_| has_body) else {
            // Title-only pages (or no parent): the plain create endpoint nests directly.
            let page = self
                .create_page(space_id, title, markdown, parent_page_id)
                .await?;
            return Ok(CreatedPage {
                page,
                nest_error: None,
            });
        };

        // Docmost answers an unknown page with a 404, which surfaces as an error here.
        let parent_page = self
            .get_page(parent)
            .await
            .with_context(|| {
                format!("Could not look up parent page {parent}. No page was created.")
            })?
            .ok_or_else(|| anyhow!("Parent page not found: {parent}. No page was created."))?;
        let parent_uuid = parent_page.id.clone().ok_or_else(|| {
            anyhow!("Docmost returned no ID for parent page {parent}. No page was created.")
        })?;
        if parent_page.space_id.as_deref() != Some(space_id) {
            return Err(anyhow!(
                "Parent page {parent} is in space {}, not {space_id}. No page was created.",
                parent_page.space_id.as_deref().unwrap_or("(unknown)")
            ));
        }

        let page = self.create_page(space_id, title, markdown, None).await?;
        // Both the move and the re-read accept a slug ID, so fall back to it.
        let Some(page_id) = page.id.clone().or_else(|| page.slug_id.clone()) else {
            return Ok(CreatedPage {
                page,
                nest_error: Some(NestError {
                    reason: "Docmost returned no ID or slug ID for the new page".to_string(),
                    // The import endpoint always creates at the space root.
                    placement: PagePlacement::Root,
                }),
            });
        };
        // Check where the page really ended up, not only whether the move call succeeded.
        // The move can fail before, during or after Docmost moves the page (its re-read
        // can fail too), so after an error, ask Docmost where the page is now.
        let (reason, latest) = match self.move_page(&page_id, Some(&parent_uuid)).await {
            Ok(moved) => (
                format!("Docmost accepted the move, but the page's parent is not {parent_uuid}"),
                Some(moved),
            ),
            Err(error) => (
                format!("{error:#}"),
                self.get_page(&page_id).await.ok().flatten(),
            ),
        };
        let placement = latest
            .as_ref()
            .map_or(PagePlacement::Unknown, PagePlacement::of);
        if placement == PagePlacement::Parent(parent_uuid) {
            return Ok(CreatedPage {
                page: latest.unwrap_or(page),
                nest_error: None,
            });
        }
        Ok(CreatedPage {
            page: latest.unwrap_or(page),
            nest_error: Some(NestError { reason, placement }),
        })
    }

    /// Upload a Markdown document to Docmost's import endpoint, creating a new page with
    /// fully-persisted body content (`content` + `textContent` + `ydoc`). Sends a
    /// multipart form with a `spaceId` text field and a `file` part (the `.md` bytes);
    /// mirrors [`Self::request`]'s bearer auth and single 401-retry.
    pub async fn import_markdown_page(
        &self,
        space_id: &str,
        markdown: &str,
    ) -> Result<DocmostPage> {
        debug_log(
            "api",
            "Importing Docmost page",
            Some(&serde_json::json!({ "spaceId": space_id })),
        );
        let response = self
            .send_multipart("/api/pages/import", || {
                Ok(reqwest::multipart::Form::new()
                    .text("spaceId", space_id.to_string())
                    .part(
                        "file",
                        reqwest::multipart::Part::bytes(markdown.as_bytes().to_vec())
                            // Docmost validates the import type by file extension, not MIME,
                            // so the name MUST end in `.md`.
                            .file_name("page.md")
                            .mime_str("text/markdown")?,
                    ))
            })
            .await?;
        super::parse_response(response).await
    }

    pub async fn update_page(
        &self,
        page_id: &str,
        title: Option<&str>,
        content: Option<&Value>,
    ) -> Result<DocmostPage> {
        let mut payload = serde_json::json!({ "pageId": page_id });
        if let Some(title) = title {
            payload["title"] = Value::String(title.to_string());
        }
        if let Some(content) = content {
            // Docmost only applies a content change when `content`, `operation`, and
            // `format` are all present; `operation` has no server-side default.
            payload["content"] = content.clone();
            payload["operation"] = Value::String("replace".to_string());
            payload["format"] = Value::String("json".to_string());
        }

        self.request::<DocmostPage>("/api/pages/update", payload, true)
            .await
    }

    /// Duplicate a page. With `space_id`, Docmost's `duplicate` endpoint copies the page
    /// into that space instead — this is how "copy to another space" is expressed. The
    /// server duplicates the stored content (including the Yjs `ydoc`), so the new page's
    /// body persists without going through the import path.
    pub async fn duplicate_page(
        &self,
        page_id: &str,
        space_id: Option<&str>,
    ) -> Result<DocmostPage> {
        let mut payload = serde_json::json!({ "pageId": page_id });
        if let Some(space_id) = space_id {
            payload["spaceId"] = Value::String(space_id.to_string());
        }
        self.request::<DocmostPage>("/api/pages/duplicate", payload, true)
            .await
    }

    /// Move a page (and its subtree) to a different space. Docmost's `move-to-space`
    /// endpoint returns no body, so this resolves to `()` on success.
    pub async fn move_page_to_space(&self, page_id: &str, space_id: &str) -> Result<()> {
        self.request_discard(
            "/api/pages/move-to-space",
            serde_json::json!({ "pageId": page_id, "spaceId": space_id }),
        )
        .await
    }

    /// Move a page under `parent_page_id` (or to the space root when `None`), appended at
    /// the end of that parent's children. This mirrors how the Docmost server positions a
    /// new page — `generateJitteredKeyBetween(lastSiblingPosition, null)` — so the moved
    /// page lands after the current last sibling. Returns the page's state after the move.
    pub async fn move_page(
        &self,
        page_id: &str,
        parent_page_id: Option<&str>,
    ) -> Result<DocmostPage> {
        let page = self
            .get_page(page_id)
            .await?
            .ok_or_else(|| anyhow!("Page to move not found: {page_id}"))?;
        let space_id = page
            .space_id
            .as_deref()
            .ok_or_else(|| anyhow!("Page {page_id} is not in a space"))?;

        // Resolve the target parent to its canonical UUID: the sidebar filter matches the
        // `parentPageId` column (a UUID), so a slug would find no children and place the
        // page at the space root of that branch. Resolving also validates the parent exists.
        let parent_uuid = match parent_page_id {
            Some(parent) => Some(
                self.get_page(parent)
                    .await?
                    .and_then(|page| page.id)
                    .ok_or_else(|| anyhow!("Target parent page not found: {parent}"))?,
            ),
            None => None,
        };

        let last = self
            .last_sibling_position(space_id, parent_uuid.as_deref(), page.id.as_deref())
            .await?;
        let position = generate_jittered_key_between(last.as_deref(), None)?;

        let mut payload = serde_json::json!({ "pageId": page_id, "position": position });
        if let Some(parent_uuid) = &parent_uuid {
            payload["parentPageId"] = Value::String(parent_uuid.clone());
        }
        self.request_discard("/api/pages/move", payload).await?;

        self.get_page(page_id)
            .await?
            .ok_or_else(|| anyhow!("Page {page_id} not found after move"))
    }

    /// The greatest existing `position` among the target parent's children (or the space's
    /// root pages when `parent_page_id` is `None`), ignoring `exclude_id` (the page being
    /// moved). `None` when there are no other siblings.
    async fn last_sibling_position(
        &self,
        space_id: &str,
        parent_page_id: Option<&str>,
        exclude_id: Option<&str>,
    ) -> Result<Option<String>> {
        // sidebar-pages is cursor-paginated ascending by position (default 20, max 100).
        // Request the max page size so `.max()` sees the true last sibling; parents with
        // more than 100 direct children would still under-read (rare, and only affects the
        // ordering of the appended page, never correctness of the move itself).
        let mut payload = serde_json::json!({ "spaceId": space_id, "limit": 100 });
        if let Some(parent_page_id) = parent_page_id {
            payload["pageId"] = Value::String(parent_page_id.to_string());
        }
        let result: CursorListResult<DocmostPageListItem> = self
            .request("/api/pages/sidebar-pages", payload, true)
            .await?;
        Ok(into_page(result)
            .items
            .into_iter()
            .filter(|p| Some(p.id.as_str()) != exclude_id)
            .filter_map(|p| p.position)
            .max())
    }

    /// Create a new space (`name` + URL `slug`, optional `description`). Returns the
    /// created space. Requires workspace "manage spaces" permission.
    pub async fn create_space(
        &self,
        name: &str,
        slug: &str,
        description: Option<&str>,
    ) -> Result<DocmostSpace> {
        let mut payload = serde_json::json!({ "name": name, "slug": slug });
        if let Some(description) = description {
            payload["description"] = Value::String(description.to_string());
        }
        self.request::<DocmostSpace>("/api/spaces/create", payload, true)
            .await
    }

    /// Update a space's `name`, `slug`, and/or `description` (each optional; omitted
    /// fields are left unchanged). Requires space "manage settings" permission.
    pub async fn update_space(
        &self,
        space_id: &str,
        name: Option<&str>,
        slug: Option<&str>,
        description: Option<&str>,
    ) -> Result<DocmostSpace> {
        let mut payload = serde_json::json!({ "spaceId": space_id });
        if let Some(name) = name {
            payload["name"] = Value::String(name.to_string());
        }
        if let Some(slug) = slug {
            payload["slug"] = Value::String(slug.to_string());
        }
        if let Some(description) = description {
            payload["description"] = Value::String(description.to_string());
        }
        self.request::<DocmostSpace>("/api/spaces/update", payload, true)
            .await
    }

    /// Add a page-level comment. Docmost stores the comment body as ProseMirror JSON but
    /// the `content` field is validated as a JSON *string*, so the document is serialized
    /// before sending (the server `JSON.parse`s it back). `type` defaults to `page`.
    pub async fn create_comment(&self, page_id: &str, content: &Value) -> Result<DocmostComment> {
        let payload = serde_json::json!({
            "pageId": page_id,
            "content": serde_json::to_string(content).context("Failed to serialize comment content")?,
        });
        self.request::<DocmostComment>("/api/comments/create", payload, true)
            .await
    }

    /// Replace an existing comment's body. Same stringified-`content` contract as create.
    pub async fn update_comment(
        &self,
        comment_id: &str,
        content: &Value,
    ) -> Result<DocmostComment> {
        let payload = serde_json::json!({
            "commentId": comment_id,
            "content": serde_json::to_string(content).context("Failed to serialize comment content")?,
        });
        self.request::<DocmostComment>("/api/comments/update", payload, true)
            .await
    }
}
