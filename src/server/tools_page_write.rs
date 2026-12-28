//! Page-content write tools: `docmost_create_page` and `docmost_update_page` (Markdown → ProseMirror).
//!
//! In their own `#[tool_router]` impl (a named `page_write_tool_router`, merged into the
//! server's router in `new()`) to keep each tools file within the size limit.

use rmcp::{handler::server::wrapper::Parameters, model::ErrorData, tool, tool_router};

use crate::{
    prosemirror::{WriteContext, markdown_to_prosemirror_in},
    server::{
        DocmostMcpServer,
        render::{format_created_page, format_created_page_not_nested, format_updated_page},
    },
    types::{CreatePageInput, UpdatePageInput},
};

#[tool_router(router = page_write_tool_router, vis = "pub(crate)")]
impl DocmostMcpServer {
    #[tool(
        name = "docmost_create_page",
        description = "Create a new Docmost page in a space from Markdown content, optionally nested under a parent page.",
        annotations(
            title = "Create Docmost Page",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = true
        )
    )]
    async fn create_page(
        &self,
        Parameters(input): Parameters<CreatePageInput>,
    ) -> Result<String, ErrorData> {
        // Markdown body is sent verbatim: the client routes it through Docmost's import
        // endpoint, which converts Markdown -> ProseMirror server-side and persists the
        // body (incl. the Yjs ydoc the editor reads from) on every Docmost version. The
        // import has no parent parameter, so the client moves the page under the parent.
        let created = self
            .run_write(
                input.confirm,
                "create_page",
                &input.space_id,
                self.client.create_page_nested(
                    &input.space_id,
                    &input.title,
                    input.markdown.as_deref(),
                    input.parent_page_id.as_deref(),
                ),
            )
            .await?;

        let (Some(nest_error), Some(parent)) = (&created.nest_error, &input.parent_page_id) else {
            return Ok(format_created_page(&created.page, &input.title));
        };
        // The page exists but is not nested. Report success (an error invites a retry that
        // makes a duplicate), lead with the warning, and log the failed step on its own.
        let page_id = created
            .page
            .id
            .as_deref()
            .or(created.page.slug_id.as_deref())
            .unwrap_or("unknown");
        tracing::warn!(%page_id, %parent, reason = %nest_error.reason, placement = ?nest_error.placement, "Created page could not be nested under its parent");
        if let Err(error) =
            crate::audit::record_mutation("create_page.nest", page_id, "failed").await
        {
            tracing::error!(%page_id, %error, "Failed to append nesting failure to audit log");
        }
        Ok(format_created_page_not_nested(
            &created.page,
            &input.title,
            parent,
            nest_error,
        ))
    }

    #[tool(
        name = "docmost_update_page",
        description = "Update an existing Docmost page's title and/or Markdown content.",
        annotations(
            title = "Update Docmost Page",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        )
    )]
    async fn update_page(
        &self,
        Parameters(input): Parameters<UpdatePageInput>,
    ) -> Result<String, ErrorData> {
        let content = input
            .markdown
            .as_deref()
            .filter(|markdown| !markdown.trim().is_empty())
            .map(|markdown| markdown_to_prosemirror_in(markdown, WriteContext::Page));
        let has_body = content.is_some();
        let page = self
            .run_write(
                input.confirm,
                "update_page",
                &input.page_id,
                self.client
                    .update_page(&input.page_id, input.title.as_deref(), content.as_ref()),
            )
            .await?;

        // When a body was sent, tell the caller honestly whether this server actually
        // applies REST body updates (added in Docmost v0.70.0). On older servers the body
        // lives in the collaborative editor and the REST content is silently ignored.
        let body_note = if has_body {
            self.body_update_note().await
        } else {
            None
        };
        Ok(format_updated_page(&page, body_note.as_deref()))
    }

    /// A caveat string for `docmost_update_page` when a body was sent but this server may not apply
    /// it over REST. `None` when the server supports REST body updates (no caveat needed).
    async fn body_update_note(&self) -> Option<String> {
        if self.client.capabilities().await.rest_page_body_update {
            return None;
        }
        Some(match self.client.server_version().await {
            Some(version) => format!(
                "Note: this Docmost server (v{version}) does not apply page-body edits over \
                 REST — the body was NOT changed (page bodies are edited through the \
                 collaborative editor before v0.70.0). Create a new page with docmost_create_page, \
                 or edit the body in the Docmost app."
            ),
            None => "Note: the Docmost server version could not be determined; if the page \
                     body did not change, this server applies body edits through the \
                     collaborative editor (not REST). Create a new page with docmost_create_page instead."
                .to_string(),
        })
    }
}
