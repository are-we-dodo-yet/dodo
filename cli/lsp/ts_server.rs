// Copyright 2018-2026 the Deno authors. MIT license.

use std::sync::Arc;

use deno_core::error::AnyError;
use tower_lsp_server::ls_types as lsp;

use super::documents::Document;
use super::documents::DocumentModule;
use super::language_server::StateSnapshot;
use super::tsrs::ChangeKind;
use super::tsrs::TsrsServer;
use crate::lsp::completions::CompletionItemData;
use crate::lsp::lsp_custom;

#[derive(Debug)]
pub struct TsServer(TsrsServer);

impl TsServer {
  pub fn new() -> Self {
    Self(TsrsServer::new())
  }

  pub fn project_changed(
    &self,
    documents: &[(Document, ChangeKind)],
    configuration_changed: bool,
    snapshot: Arc<StateSnapshot>,
  ) {
    self
      .0
      .project_changed(documents, configuration_changed, snapshot)
  }

  pub async fn provide_diagnostics(
    &self,
    module: &DocumentModule,
    snapshot: &StateSnapshot,
  ) -> Result<Vec<lsp::Diagnostic>, AnyError> {
    let mut diagnostics = self.0.provide_diagnostics(module).await?;
    let suggestion_actions_enabled = snapshot
      .config
      .language_settings_for_specifier(&module.specifier)
      .is_none_or(|s| s.suggestion_actions.enabled);
    if !suggestion_actions_enabled {
      diagnostics.retain(|d| {
        d.severity != Some(lsp::DiagnosticSeverity::HINT)
          || d.tags.as_ref().is_some_and(|tags| !tags.is_empty())
      });
    }
    Ok(diagnostics)
  }

  pub async fn get_ambient_modules(
    &self,
    module: &DocumentModule,
  ) -> Result<Vec<String>, AnyError> {
    self.0.get_ambient_modules(module).await
  }

  pub async fn provide_references(
    &self,
    module: &DocumentModule,
    position: lsp::Position,
    context: lsp::ReferenceContext,
  ) -> Result<Option<Vec<lsp::Location>>, AnyError> {
    self.0.provide_references(module, position, context).await
  }

  pub async fn provide_document_symbols(
    &self,
    module: &DocumentModule,
  ) -> Result<Option<lsp::DocumentSymbolResponse>, AnyError> {
    self.0.provide_document_symbols(module).await
  }

  pub async fn provide_hover(
    &self,
    module: &DocumentModule,
    position: lsp::Position,
  ) -> Result<Option<lsp::Hover>, AnyError> {
    self.0.provide_hover(module, position).await
  }

  pub async fn provide_code_actions(
    &self,
    module: &DocumentModule,
    range: lsp::Range,
    context: &lsp::CodeActionContext,
    client_provides_organize_imports: bool,
  ) -> Result<Option<lsp::CodeActionResponse>, AnyError> {
    let mut actions = self
      .0
      .provide_code_actions(module, range, context.clone())
      .await?;
    if client_provides_organize_imports && let Some(actions) = &mut actions {
      actions.retain(|action| match action {
        lsp::CodeActionOrCommand::CodeAction(action) => {
          action.kind != Some(lsp::CodeActionKind::SOURCE_ORGANIZE_IMPORTS)
        }
        lsp::CodeActionOrCommand::Command(_) => true,
      });
    }
    Ok(actions)
  }

  pub async fn provide_document_highlights(
    &self,
    module: &DocumentModule,
    position: lsp::Position,
  ) -> Result<Option<Vec<lsp::DocumentHighlight>>, AnyError> {
    self.0.provide_document_highlights(module, position).await
  }

  pub async fn provide_definition(
    &self,
    module: &DocumentModule,
    position: lsp::Position,
  ) -> Result<Option<lsp::GotoDefinitionResponse>, AnyError> {
    self.0.provide_definition(module, position).await
  }

  pub async fn provide_type_definition(
    &self,
    module: &DocumentModule,
    position: lsp::Position,
  ) -> Result<Option<lsp::request::GotoTypeDefinitionResponse>, AnyError> {
    self.0.provide_type_definition(module, position).await
  }

  pub async fn provide_completion(
    &self,
    module: &DocumentModule,
    position: lsp::Position,
    context: Option<&lsp::CompletionContext>,
  ) -> Result<Option<lsp::CompletionResponse>, AnyError> {
    self
      .0
      .provide_completion(module, position, context.cloned())
      .await
  }

  pub async fn resolve_completion_item(
    &self,
    module: &DocumentModule,
    item: lsp::CompletionItem,
    data: CompletionItemData,
  ) -> Result<lsp::CompletionItem, AnyError> {
    let CompletionItemData::Tsrs(data) = data else {
      return Ok(item);
    };
    self
      .0
      .resolve_completion_item(module, item, data.data)
      .await
  }

  pub async fn provide_implementations(
    &self,
    module: &DocumentModule,
    position: lsp::Position,
  ) -> Result<Option<lsp::request::GotoImplementationResponse>, AnyError> {
    self.0.provide_implementations(module, position).await
  }

  pub async fn provide_folding_range(
    &self,
    module: &DocumentModule,
  ) -> Result<Option<Vec<lsp::FoldingRange>>, AnyError> {
    self.0.provide_folding_range(module).await
  }

  pub async fn provide_call_hierarchy_incoming_calls(
    &self,
    module: &DocumentModule,
    item: &lsp::CallHierarchyItem,
  ) -> Result<Option<Vec<lsp::CallHierarchyIncomingCall>>, AnyError> {
    self
      .0
      .provide_call_hierarchy_incoming_calls(module, item.clone())
      .await
  }

  pub async fn provide_call_hierarchy_outgoing_calls(
    &self,
    module: &DocumentModule,
    item: &lsp::CallHierarchyItem,
  ) -> Result<Option<Vec<lsp::CallHierarchyOutgoingCall>>, AnyError> {
    self
      .0
      .provide_call_hierarchy_outgoing_calls(module, item.clone())
      .await
  }

  pub async fn provide_prepare_call_hierarchy(
    &self,
    module: &DocumentModule,
    position: lsp::Position,
  ) -> Result<Option<Vec<lsp::CallHierarchyItem>>, AnyError> {
    self
      .0
      .provide_prepare_call_hierarchy(module, position)
      .await
  }

  pub async fn provide_rename(
    &self,
    module: &DocumentModule,
    position: lsp::Position,
    new_name: &str,
  ) -> Result<Option<lsp::WorkspaceEdit>, AnyError> {
    self
      .0
      .provide_rename(module, position, new_name.to_string())
      .await
  }

  pub async fn provide_selection_ranges(
    &self,
    module: &DocumentModule,
    positions: &[lsp::Position],
  ) -> Result<Option<Vec<lsp::SelectionRange>>, AnyError> {
    self
      .0
      .provide_selection_ranges(module, positions.to_vec())
      .await
  }

  pub async fn provide_signature_help(
    &self,
    module: &DocumentModule,
    position: lsp::Position,
    context: Option<&lsp::SignatureHelpContext>,
  ) -> Result<Option<lsp::SignatureHelp>, AnyError> {
    self
      .0
      .provide_signature_help(module, position, context.cloned())
      .await
  }

  pub async fn provide_inlay_hint(
    &self,
    module: &DocumentModule,
    range: lsp::Range,
  ) -> Result<Option<Vec<lsp::InlayHint>>, AnyError> {
    self.0.provide_inlay_hint(module, range).await
  }

  pub async fn provide_inferred_type(
    &self,
    module: &DocumentModule,
    position: lsp::Position,
  ) -> Result<Option<lsp_custom::InferredTypeResponse>, AnyError> {
    let Some(hover) = self.0.provide_hover(module, position).await? else {
      return Ok(None);
    };
    let (Some(range), lsp::HoverContents::Markup(contents)) =
      (hover.range, hover.contents)
    else {
      return Ok(None);
    };
    let text = match contents.value.split_once("```") {
      Some((_, rest)) => rest
        .split_once('\n')
        .and_then(|(_, code)| code.split_once("```"))
        .map(|(code, _)| code.trim_end().to_string()),
      None => Some(contents.value.clone()),
    };
    Ok(
      text
        .filter(|text| !text.is_empty())
        .map(|text| lsp_custom::InferredTypeResponse { text, range }),
    )
  }

  pub async fn provide_code_lenses(
    &self,
    module: &DocumentModule,
  ) -> Result<Option<Vec<lsp::CodeLens>>, AnyError> {
    self.0.provide_code_lenses(module).await
  }

  pub async fn resolve_code_lens(
    &self,
    code_lens: lsp::CodeLens,
  ) -> Result<lsp::CodeLens, AnyError> {
    self.0.resolve_code_lens(code_lens).await
  }

  pub async fn provide_semantic_tokens_full(
    &self,
    module: &DocumentModule,
  ) -> Result<Option<lsp::SemanticTokensResult>, AnyError> {
    self.0.provide_semantic_tokens_full(module).await
  }

  pub async fn provide_semantic_tokens_range(
    &self,
    module: &DocumentModule,
    range: lsp::Range,
  ) -> Result<Option<lsp::SemanticTokensRangeResult>, AnyError> {
    self.0.provide_semantic_tokens_range(module, range).await
  }

  pub async fn provide_will_rename_files(
    &self,
    file_renames: &[lsp::FileRename],
  ) -> Result<Option<lsp::WorkspaceEdit>, AnyError> {
    self
      .0
      .provide_will_rename_files(file_renames.to_vec())
      .await
  }

  pub async fn provide_workspace_symbol(
    &self,
    query: &str,
  ) -> Result<Option<Vec<lsp::SymbolInformation>>, AnyError> {
    self.0.provide_workspace_symbol(query.to_string()).await
  }
}
