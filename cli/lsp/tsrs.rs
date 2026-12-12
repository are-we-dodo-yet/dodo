// Copyright 2018-2026 the Deno authors. MIT license.

use std::collections::BTreeSet;
use std::collections::HashMap;
use std::collections::hash_map::DefaultHasher;
use std::hash::Hash;
use std::hash::Hasher;
use std::path::Path;
use std::sync::Arc;
use std::sync::OnceLock;
use std::sync::mpsc;
use std::time::SystemTime;

use dashmap::DashMap;
use deno_ast::MediaType;
use deno_core::anyhow::anyhow;
use deno_core::error::AnyError;
use deno_core::parking_lot::RwLock;
use deno_core::serde::de::DeserializeOwned;
use deno_core::serde_json;
use deno_core::url::Url;
use deno_path_util::url_from_file_path;
use deno_path_util::url_to_file_path;
use deno_resolver::deno_json::CompilerOptionsKey;
use tokio::sync::oneshot;
use tower_lsp_server::ls_types as lsp;
use tsrs_core::ModuleKind;
use tsrs_core::P;
use tsrs_core::ResolutionMode;
use tsrs_core::context;
use tsrs_core::context::Context;
use tsrs_core::tspath;
use tsrs_lsproto as lsproto;
use tsrs_lsproto::Json;
use tsrs_module::DiagAndArgs;
use tsrs_module::ResolutionData;
use tsrs_module::ResolvedModule;
use tsrs_module::ResolvedProjectReference;
use tsrs_module::ResolvedTypeReferenceDirective;
use tsrs_module::Resolver;
use tsrs_module::ResolverOptions;
use tsrs_project::ModuleResolverFactory;
use tsrs_project::session::AsyncWork;
use tsrs_project::session::Session;
use tsrs_project::session::SessionInit;
use tsrs_project::session::SessionOptions;
use tsrs_project::session::new_session;
use tsrs_project::workerpool;
use tsrs_vfs::Entries;
use tsrs_vfs::FS;
use tsrs_vfs::FileInfo;

use super::documents::Document;
use super::documents::DocumentModule;
use super::documents::remote_or_asset_uri_to_url;
use super::documents::remote_or_asset_url_to_uri;
use super::language_server::StateSnapshot;
use super::lsp_custom;
use super::urls::uri_to_url;
use crate::tsc::vfs::ASSET_PREFIX;
use crate::tsc::vfs::BUNDLED_LIB_PREFIX;
use crate::tsc::vfs::STACK_SIZE;
use crate::tsc::vfs::STOCK_LIBS_DIR;
use crate::tsc::vfs::STOCK_LIBS_ROOT;
use crate::tsc::vfs::TYPES_FILE;
use crate::tsc::vfs::TYPES_LIB_DIR;
use crate::tsc::vfs::TYPES_ROOT;
use crate::tsc::vfs::VIRTUAL_ROOT;
use crate::tsc::vfs::asset_virtual_path;
use crate::tsc::vfs::deno_lib_reference_path;
use crate::tsc::vfs::is_virtual;
use crate::tsc::vfs::is_virtual_directory;
use crate::tsc::vfs::libs_index_key;
use crate::tsc::vfs::read_only;
use crate::tsc::vfs::read_virtual_types;
use crate::tsc::vfs::remote_virtual_path;
use crate::tsc::vfs::resolved_module;
use crate::tsc::vfs::stock_lib_exists;
use crate::tsc::vfs::types_root_for;
use crate::tsc::vfs::virtual_stat;
use crate::tsc::vfs::virtual_types_entries;

const NEEDS_AUTO_IMPORTS: &str = "completion list needs auto imports";
const TS_SOURCE: &str =
  super::diagnostics::DiagnosticSource::Ts.as_lsp_source();

#[derive(Clone)]
struct Scope {
  scope: Option<Arc<Url>>,
  key: CompilerOptionsKey,
}

struct ScopeConfig {
  scope: Scope,
  compiler_options: serde_json::Map<String, serde_json::Value>,
  roots: BTreeSet<String>,
  workspace_roots: BTreeSet<String>,
  alias_keys: Vec<CompilerOptionsKey>,
  references: Vec<String>,
  notebook: Option<String>,
}

impl ScopeConfig {
  fn has_key(&self, key: &CompilerOptionsKey) -> bool {
    self.notebook.is_none()
      && (&self.scope.key == key || self.alias_keys.contains(key))
  }
}

fn notebook_parent_config_path(
  scopes: &HashMap<String, ScopeConfig>,
  base_path: &str,
) -> String {
  let dir = base_path.rsplit_once('/').map_or("", |(dir, _)| dir);
  let parent_path = format!("{dir}/tsconfig.json");
  if scopes.contains_key(&parent_path) {
    parent_path
  } else {
    base_path.to_string()
  }
}

fn notebook_config_path(base_path: &str, notebook: &str) -> String {
  let dir = base_path.rsplit_once('/').map_or("", |(dir, _)| dir);
  let mut hasher = DefaultHasher::new();
  notebook.hash(&mut hasher);
  format!("{dir}/$deno$notebook${:x}.tsconfig.json", hasher.finish())
}

impl ScopeConfig {
  fn text(&self) -> String {
    serde_json::json!({
      "compilerOptions": self.compiler_options,
      "files": self.roots.union(&self.workspace_roots).collect::<Vec<_>>(),
      "references": self
        .references
        .iter()
        .map(|path| serde_json::json!({ "path": path }))
        .collect::<Vec<_>>(),
    })
    .to_string()
  }
}

#[derive(Default)]
struct Shared {
  snapshot: RwLock<Option<Arc<StateSnapshot>>>,
  remote_specifiers: DashMap<String, (Url, Option<Scope>)>,
  notebook_cell_paths: DashMap<String, ()>,
  remote_paths: DashMap<Url, String>,
  scopes: RwLock<HashMap<String, ScopeConfig>>,
  runtime: OnceLock<tokio::runtime::Handle>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeKind {
  Opened,
  Modified,
  Closed,
}

pub fn tokens_within_range(
  tokens: &lsp::SemanticTokens,
  range: lsp::Range,
) -> lsp::SemanticTokens {
  let mut line = 0;
  let mut character = 0;

  let mut first_token_line = 0;
  let mut first_token_char = 0;
  let mut keep_start_idx = tokens.data.len();
  let mut keep_end_idx = keep_start_idx;
  for (i, token) in tokens.data.iter().enumerate() {
    if token.delta_line != 0 {
      character = 0;
    }
    line += token.delta_line;
    character += token.delta_start;
    let token_start = lsp::Position::new(line, character);
    if i < keep_start_idx && token_start >= range.start {
      keep_start_idx = i;
      first_token_line = line;
      first_token_char = character;
    }
    if token_start > range.end {
      keep_end_idx = i;
      break;
    }
  }
  if keep_end_idx == keep_start_idx {
    return lsp::SemanticTokens {
      result_id: None,
      data: Vec::new(),
    };
  }

  let mut data = tokens.data[keep_start_idx..keep_end_idx].to_vec();
  let first_token = &mut data[0];
  first_token.delta_line = first_token_line;
  first_token.delta_start = first_token_char;

  lsp::SemanticTokens {
    result_id: None,
    data,
  }
}

fn with_upper_drive_letter(path: String) -> String {
  let bytes = path.as_bytes();
  if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_lowercase() {
    let mut path = path;
    path[..1].make_ascii_uppercase();
    return path;
  }
  path
}

fn with_lower_drive_letter(path: String) -> String {
  let bytes = path.as_bytes();
  if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_uppercase() {
    let mut path = path;
    path[..1].make_ascii_lowercase();
    return path;
  }
  path
}

fn path_for_uri(uri: &str) -> Option<String> {
  let uri = lsproto::DocumentUri(uri.to_string());
  uri.check().ok()?;
  Some(with_lower_drive_letter(uri.file_name()))
}

fn path_for_url(url: &Url) -> Option<String> {
  if url.scheme() != "file" {
    return None;
  }
  let mut url = url.clone();
  url.set_query(None);
  url.set_fragment(None);
  path_for_uri(url.as_str())
}

fn uri_for_path(path: &str) -> lsproto::DocumentUri {
  tsrs_ls::lsconv::file_name_to_document_uri(path)
}

fn has_drive_letter(path: &str) -> bool {
  matches!(path.as_bytes(), [drive, b':', b'/', ..] if drive.is_ascii_alphabetic())
}

fn deno_url_for_path(path: &str) -> Option<Url> {
  let path = with_upper_drive_letter(path.to_string());
  if let Ok(url) = url_from_file_path(Path::new(&path)) {
    return Some(url);
  }
  let url_path = match path.as_bytes() {
    [b'/', b'/', ..] => return None,
    [b'/', ..] => path,
    _ if has_drive_letter(&path) => format!("/{path}"),
    _ => return None,
  };
  let mut url = Url::parse("file:///").ok()?;
  url.set_path(&url_path.replace('%', "%25"));
  Some(url)
}

impl Shared {
  fn deno_uri_for_path(&self, path: &str) -> Option<String> {
    let url = if let Some(name) = path.strip_prefix(STOCK_LIBS_DIR) {
      Url::parse(&format!("{ASSET_PREFIX}{name}")).ok()?
    } else if let Some(name) = path.strip_prefix(TYPES_LIB_DIR) {
      if name == "index.d.ts" {
        return None;
      }
      Url::parse(&format!("{ASSET_PREFIX}{name}")).ok()?
    } else {
      let (mut url, scope) = self.remote_specifiers.get(path)?.clone();
      if crate::tsc::load_raw_import_source(&url).is_some() {
        url.set_fragment(None);
      }
      if let Some(module) = self.module_for_specifier(&url, scope.as_ref()) {
        return Some(module.uri.as_str().to_string());
      }
      if url.scheme() == "file" {
        return super::urls::url_to_uri(&url)
          .ok()
          .map(|uri| uri.as_str().to_string());
      }
      url
    };
    Some(remote_or_asset_url_to_uri(&url)?.as_str().to_string())
  }

  fn deno_uri_for_uri(&self, uri: &str) -> Option<String> {
    if let Some(name) = uri.strip_prefix(BUNDLED_LIB_PREFIX) {
      return Url::parse(&format!("{ASSET_PREFIX}{name}"))
        .ok()
        .and_then(|url| remote_or_asset_url_to_uri(&url))
        .map(|uri| uri.as_str().to_string());
    }
    if !uri.starts_with("file://") {
      return None;
    }
    let path = path_for_uri(uri)?;
    if is_virtual(&path) || self.remote_specifiers.contains_key(&path) {
      return self.deno_uri_for_path(&path);
    }
    super::urls::url_to_uri(&deno_url_for_path(&path)?)
      .ok()
      .map(|uri| uri.as_str().to_string())
  }

  fn display_name_for_path(&self, path: &str) -> Option<String> {
    let url = match self.remote_specifiers.get(path) {
      Some(entry) => entry.0.clone(),
      None if is_virtual(path) => return None,
      None => deno_url_for_path(path)?,
    };
    if url.scheme() == "file"
      && let Ok(path) = url_to_file_path(&url)
    {
      return Some(path.to_string_lossy().into_owned());
    }
    Some(url.to_string())
  }

  fn uri_for_deno_uri(&self, uri: &str) -> Option<String> {
    let url = uri_to_url(&uri.parse().ok()?);
    if let Some(path) = self.remote_paths.get(&url) {
      return Some(uri_for_path(&path).0);
    }
    Some(uri_for_path(&path_for_url(&url)?).0)
  }

  fn rewrite_uris(&self, value: &mut serde_json::Value) {
    match value {
      serde_json::Value::String(text) => {
        if let Some(mapped) = self.deno_uri_for_uri(text) {
          *text = mapped;
        }
      }
      serde_json::Value::Array(items) => {
        for item in items {
          self.rewrite_uris(item);
        }
      }
      serde_json::Value::Object(map) => {
        if map.keys().any(|key| key.starts_with("file://")) {
          *map = std::mem::take(map)
            .into_iter()
            .map(|(key, item)| {
              (self.deno_uri_for_uri(&key).unwrap_or(key), item)
            })
            .collect();
        }
        let display_name = match (map.get("uri"), map.get("name")) {
          (
            Some(serde_json::Value::String(uri)),
            Some(serde_json::Value::String(name)),
          ) if path_for_uri(uri).as_ref() == Some(name) => {
            self.display_name_for_path(name)
          }
          _ => None,
        };
        if let Some(display_name) = display_name {
          map.insert("name".to_string(), display_name.into());
        }
        for (uri_key, range_keys) in [
          ("targetUri", &["targetRange", "targetSelectionRange"][..]),
          ("uri", &["range"][..]),
        ] {
          let is_raw_import = map
            .get(uri_key)
            .and_then(|uri| uri.as_str())
            .is_some_and(|uri| uri.contains("denoRawImport"));
          if is_raw_import {
            for range_key in range_keys {
              if let Some(range) = map.get_mut(*range_key) {
                *range = serde_json::json!({
                  "start": { "line": 0, "character": 0 },
                  "end": { "line": 0, "character": 0 },
                });
              }
            }
          }
        }
        for item in map.values_mut() {
          self.rewrite_uris(item);
        }
      }
      _ => {}
    }
  }

  fn tsrs_uri(&self, uri: &str) -> Option<String> {
    let url = match remote_or_asset_uri_to_url(uri) {
      Some(url) => url,
      None => uri_to_url(&uri.parse().ok()?),
    };
    let path = match url.as_str().strip_prefix(ASSET_PREFIX) {
      Some(name) => asset_virtual_path(name),
      None => self.remote_paths.get(&url)?.clone(),
    };
    Some(uri_for_path(&path).0)
  }

  fn rewrite_request_uris(&self, value: &mut serde_json::Value) {
    match value {
      serde_json::Value::String(text) => {
        let mapped = if text.starts_with("deno:/") {
          self.tsrs_uri(text)
        } else if text.starts_with("file://") {
          self.uri_for_deno_uri(text)
        } else {
          None
        };
        if let Some(mapped) = mapped {
          *text = mapped;
        }
      }
      serde_json::Value::Array(items) => {
        for item in items {
          self.rewrite_request_uris(item);
        }
      }
      serde_json::Value::Object(map) => {
        for item in map.values_mut() {
          self.rewrite_request_uris(item);
        }
      }
      _ => {}
    }
  }

  fn params<T: Json>(
    &self,
    mut value: serde_json::Value,
  ) -> Result<T, AnyError> {
    self.rewrite_request_uris(&mut value);
    to_lsproto(&value)
  }

  fn deno_specifier_for(
    &self,
    referrer_path: &str,
    specifier: &str,
  ) -> Option<String> {
    if has_drive_letter(specifier) {
      return deno_url_for_path(specifier).map(|url| url.to_string());
    }
    if !specifier.contains("$deno/remote/") {
      return None;
    }
    let path = tspath::get_normalized_absolute_path(
      specifier,
      &tspath::get_directory_path(referrer_path),
    );
    let stem = [".js", ".jsx", ".mjs", ".cjs"]
      .iter()
      .find_map(|extension| path.strip_suffix(extension));
    for path in std::iter::once(path.as_str()).chain(stem) {
      for extension in [
        "", ".ts", ".tsx", ".d.ts", ".mts", ".d.mts", ".cts", ".d.cts", ".js",
        ".jsx", ".mjs",
      ] {
        if let Some(entry) =
          self.remote_specifiers.get(&format!("{path}{extension}"))
        {
          return Some(entry.0.to_string());
        }
      }
    }
    None
  }

  fn rewrite_virtual_specifiers(
    &self,
    value: &mut serde_json::Value,
    referrer_path: &str,
  ) {
    match value {
      serde_json::Value::Object(map) => {
        for (key, item) in map.iter_mut() {
          match (key.as_str(), &mut *item) {
            ("description", serde_json::Value::String(text)) => {
              if let Some(specifier) =
                self.deno_specifier_for(referrer_path, text)
              {
                *text = specifier;
              }
            }
            (
              "newText" | "detail" | "title",
              serde_json::Value::String(text),
            ) if text.contains("$deno/remote/") || text.contains(":/") => {
              let mut result = String::with_capacity(text.len());
              let mut rest = text.as_str();
              while let Some(start) = rest.find(['"', '\'']) {
                let quote = rest.as_bytes()[start] as char;
                result.push_str(&rest[..=start]);
                rest = &rest[start + 1..];
                let Some(end) = rest.find(quote) else {
                  break;
                };
                let inner = &rest[..end];
                match self.deno_specifier_for(referrer_path, inner) {
                  Some(specifier) => result.push_str(&specifier),
                  None => result.push_str(inner),
                }
                result.push(quote);
                rest = &rest[end + 1..];
              }
              result.push_str(rest);
              *text = result;
            }
            _ => self.rewrite_virtual_specifiers(item, referrer_path),
          }
        }
      }
      serde_json::Value::Array(items) => {
        for item in items {
          self.rewrite_virtual_specifiers(item, referrer_path);
        }
      }
      _ => {}
    }
  }

  fn module_path(&self, module: &DocumentModule) -> Option<String> {
    path_for_url(&module.specifier)
  }

  fn cell_path(
    &self,
    snapshot: &StateSnapshot,
    document: &Document,
  ) -> Option<String> {
    let url = uri_to_url(document.uri());
    if url.scheme() != "file" || url.fragment().is_none() {
      return None;
    }
    if let Some(path) = self.remote_paths.get(&url) {
      return Some(path.clone());
    }
    let module = snapshot.document_modules.primary_module(document)?;
    let scope = Scope {
      scope: module.scope.clone(),
      key: module.compiler_options_key.clone(),
    };
    self.path_for_specifier(&module.specifier, module.media_type, Some(&scope))
  }

  fn document_uri(
    &self,
    module: &DocumentModule,
  ) -> Option<lsproto::DocumentUri> {
    let specifier = &module.specifier;
    if specifier.scheme() == "untitled" {
      return Some(lsproto::DocumentUri(module.uri.as_str().to_string()));
    }
    if specifier.scheme() == "file" && specifier.fragment().is_some() {
      let scope = Scope {
        scope: module.scope.clone(),
        key: module.compiler_options_key.clone(),
      };
      let path =
        self.path_for_specifier(specifier, module.media_type, Some(&scope))?;
      return Some(uri_for_path(&path));
    }
    if specifier.scheme() == "file" {
      return Some(uri_for_path(&path_for_url(specifier)?));
    }
    if let Some(name) = specifier.as_str().strip_prefix(ASSET_PREFIX) {
      return Some(uri_for_path(&asset_virtual_path(name)));
    }
    let path = self.path_for_specifier(
      specifier,
      module.media_type,
      Some(&Scope {
        scope: module.scope.clone(),
        key: module.compiler_options_key.clone(),
      }),
    )?;
    Some(uri_for_path(&path))
  }

  fn is_virtual(&self, path: &str) -> bool {
    is_virtual(path)
      || (path.ends_with(".json") && self.scopes.read().contains_key(path))
      || self.remote_specifiers.contains_key(path)
  }

  fn scope_root_uris(&self) -> Vec<lsproto::DocumentUri> {
    self
      .scopes
      .read()
      .values()
      .filter_map(|config| {
        config.roots.iter().chain(&config.workspace_roots).next()
      })
      .map(|path| uri_for_path(path))
      .collect::<Vec<_>>()
  }

  fn load_scope_projects(&self, session: &Session, ctx: &Context) {
    let uris = self.scope_root_uris();
    if !uris.is_empty() {
      session
        .get_language_services_for_documents_loading_project_tree(ctx, &uris);
    }
  }

  fn scope_for_config(&self, config_path: &str) -> Option<Scope> {
    self
      .scopes
      .read()
      .get(config_path)
      .map(|config| config.scope.clone())
      .filter(|scope| {
        !matches!(scope.key, CompilerOptionsKey::WorkspaceConfig(None))
      })
  }

  fn update_scopes(&self, snapshot: &StateSnapshot) -> Vec<String> {
    let mut scopes = self.scopes.write();
    let mut next = HashMap::new();
    let mut changed = Vec::new();
    let mut entries = snapshot
      .compiler_options_resolver
      .entries()
      .collect::<Vec<_>>();
    entries.sort_by_key(|(key, _)| match key {
      CompilerOptionsKey::TsConfig(_) => 0,
      CompilerOptionsKey::WorkspaceConfig(Some(_)) => 1,
      CompilerOptionsKey::WorkspaceConfig(None) => 2,
    });
    for (key, data) in entries {
      let config_path = match key {
        CompilerOptionsKey::WorkspaceConfig(Some(dir)) => {
          let Some(dir_path) = path_for_url(dir) else {
            continue;
          };
          format!("{}/tsconfig.json", dir_path.trim_end_matches('/'))
        }
        CompilerOptionsKey::TsConfig(_) => {
          let Some(path) = data
            .workspace_dir_or_source_url
            .as_ref()
            .and_then(|url| path_for_url(url))
          else {
            continue;
          };
          path
        }
        CompilerOptionsKey::WorkspaceConfig(None) => {
          let Some(root_url) = snapshot.config.root_url() else {
            continue;
          };
          if url_to_file_path(root_url)
            .is_ok_and(|dir_path| dir_path.join("tsconfig.json").exists())
          {
            continue;
          }
          let Some(dir_path) = path_for_url(root_url) else {
            continue;
          };
          format!("{}/tsconfig.json", dir_path.trim_end_matches('/'))
        }
      };
      if !config_path.ends_with(".json") {
        continue;
      }
      if let Some(existing) = next.get_mut(&config_path) {
        let existing: &mut ScopeConfig = existing;
        existing.alias_keys.push(key.clone());
        continue;
      }
      let mut compiler_options =
        crate::tsc::tsconfig_gen::checker_compiler_options(
          &data.compiler_options.0,
          &types_root_for(&data.compiler_options.0),
        );
      crate::tsc::tsconfig_gen::apply_isolated_declarations(
        &mut compiler_options,
      );
      let scope = data
        .workspace_dir_or_source_url
        .as_ref()
        .and_then(|url| snapshot.config.tree.scope_for_specifier(url))
        .cloned();
      let previous = scopes.remove(&config_path);
      if previous
        .as_ref()
        .is_none_or(|previous| previous.compiler_options != compiler_options)
      {
        changed.push(config_path.clone());
      }
      next.insert(
        config_path,
        ScopeConfig {
          scope: Scope {
            scope,
            key: key.clone(),
          },
          compiler_options,
          roots: previous
            .map(|previous| previous.roots)
            .unwrap_or_default()
            .into_iter()
            .chain(data.ts_config_roots.iter().filter_map(path_for_url))
            .collect(),
          workspace_roots: Default::default(),
          alias_keys: Vec::new(),
          references: Vec::new(),
          notebook: None,
        },
      );
    }
    let paths = next.keys().cloned().collect::<Vec<_>>();
    for path in paths {
      let Some((dir, name)) = path.rsplit_once('/') else {
        continue;
      };
      if name == "tsconfig.json" {
        continue;
      }
      if let Some(root) = next.get_mut(&format!("{dir}/tsconfig.json")) {
        root.references.push(path.clone());
        changed.push(format!("{dir}/tsconfig.json"));
      }
    }
    for (path, mut config) in scopes.drain() {
      changed.push(path.clone());
      if config.notebook.is_none() || config.roots.is_empty() {
        continue;
      }
      let Some((base_path, base)) = next
        .iter()
        .find(|(_, base)| base.has_key(&config.scope.key))
        .map(|(base_path, base)| (base_path.clone(), base))
      else {
        continue;
      };
      config.scope = base.scope.clone();
      config.compiler_options = base.compiler_options.clone();
      let parent_path = notebook_parent_config_path(&next, &base_path);
      if let Some(parent) = next.get_mut(&parent_path) {
        parent.references.push(path.clone());
        changed.push(parent_path);
      }
      next.insert(path, config);
    }
    *scopes = next;
    changed
  }

  fn update_workspace_roots(&self, snapshot: &StateSnapshot) -> Vec<String> {
    let mut roots_by_key: HashMap<CompilerOptionsKey, BTreeSet<String>> =
      HashMap::new();
    for modules in snapshot
      .document_modules
      .workspace_file_modules_by_scope()
      .into_values()
    {
      for module in modules {
        let Some(path) = path_for_url(&module.specifier) else {
          continue;
        };
        roots_by_key
          .entry(module.compiler_options_key.clone())
          .or_default()
          .insert(path);
      }
    }
    for (key, data) in snapshot.compiler_options_resolver.entries() {
      let scope = data
        .workspace_dir_or_source_url
        .as_ref()
        .and_then(|url| snapshot.config.tree.scope_for_specifier(url))
        .cloned();
      let scope = Scope {
        scope,
        key: key.clone(),
      };
      let scoped_resolver = snapshot
        .resolver
        .get_scoped_resolver(scope.scope.as_deref());
      for specifier in scoped_resolver.configured_auto_import_roots() {
        if specifier.scheme() != "jsr"
          && !specifier
            .as_str()
            .starts_with(crate::args::jsr_url().as_str())
        {
          continue;
        }
        let referrer = data
          .workspace_dir_or_source_url
          .as_deref()
          .or(scope.scope.as_deref())
          .unwrap_or(&specifier);
        let Some((specifier, media_type, _)) =
          snapshot.document_modules.resolve_dependency(
            &specifier,
            referrer,
            node_resolver::ResolutionMode::Import,
            scope.scope.as_deref(),
            Some(key),
          )
        else {
          continue;
        };
        if let Some(path) =
          self.path_for_specifier(&specifier, media_type, Some(&scope))
        {
          roots_by_key.entry(key.clone()).or_default().insert(path);
        }
      }
      for (referrer, types) in data.compiler_options_types.iter() {
        for specifier in types {
          let Some(module) = snapshot
            .document_modules
            .resolve(
              &[(false, specifier.clone())],
              referrer,
              scope.scope.as_deref(),
              Some(key),
            )
            .into_iter()
            .next()
            .flatten()
            .and_then(|(specifier, _)| {
              snapshot.document_modules.module_for_specifier(
                &specifier,
                scope.scope.as_deref(),
                Some(key),
              )
            })
          else {
            continue;
          };
          if let Some(path) = self.path_for_specifier(
            &module.specifier,
            module.media_type,
            Some(&scope),
          ) {
            roots_by_key.entry(key.clone()).or_default().insert(path);
          }
        }
      }
    }
    let mut scopes = self.scopes.write();
    let mut changed = Vec::new();
    for (config_path, config) in scopes.iter_mut() {
      if config.notebook.is_some() {
        continue;
      }
      let mut roots =
        roots_by_key.remove(&config.scope.key).unwrap_or_default();
      for key in &config.alias_keys {
        roots.extend(roots_by_key.remove(key).unwrap_or_default());
      }
      if roots != config.workspace_roots {
        config.workspace_roots = roots;
        changed.push(config_path.clone());
      }
    }
    changed
  }

  fn add_root(
    &self,
    key: &CompilerOptionsKey,
    notebook: Option<&str>,
    path: String,
  ) -> Vec<String> {
    let mut scopes = self.scopes.write();
    let Some(base_path) = scopes
      .iter()
      .find(|(_, config)| config.has_key(key))
      .map(|(config_path, _)| config_path.clone())
    else {
      return Vec::new();
    };
    let Some(notebook) = notebook else {
      let inserted = scopes
        .get_mut(&base_path)
        .is_some_and(|config| config.roots.insert(path));
      return inserted.then_some(base_path).into_iter().collect();
    };
    let config_path = notebook_config_path(&base_path, notebook);
    let mut changed = Vec::new();
    if !scopes.contains_key(&config_path) {
      let parent_path = notebook_parent_config_path(&scopes, &base_path);
      let base = &scopes[&base_path];
      let config = ScopeConfig {
        scope: base.scope.clone(),
        compiler_options: base.compiler_options.clone(),
        roots: Default::default(),
        workspace_roots: Default::default(),
        alias_keys: Vec::new(),
        references: Vec::new(),
        notebook: Some(notebook.to_string()),
      };
      scopes.insert(config_path.clone(), config);
      if let Some(parent) = scopes.get_mut(&parent_path) {
        parent.references.push(config_path.clone());
        changed.push(parent_path);
      }
    }
    if scopes
      .get_mut(&config_path)
      .is_some_and(|config| config.roots.insert(path))
    {
      changed.push(config_path);
    }
    changed
  }

  fn remove_root(&self, path: &str) -> Vec<String> {
    let mut scopes = self.scopes.write();
    let mut changed = scopes
      .iter_mut()
      .filter_map(|(config_path, config)| {
        config.roots.remove(path).then(|| config_path.clone())
      })
      .collect::<Vec<_>>();
    let emptied = scopes
      .iter()
      .filter(|(_, config)| {
        config.notebook.is_some() && config.roots.is_empty()
      })
      .map(|(config_path, _)| config_path.clone())
      .collect::<Vec<_>>();
    for config_path in emptied {
      scopes.remove(&config_path);
      for (parent_path, parent) in scopes.iter_mut() {
        let count = parent.references.len();
        parent
          .references
          .retain(|reference| reference != &config_path);
        if parent.references.len() != count {
          changed.push(parent_path.clone());
        }
      }
      changed.push(config_path);
    }
    changed
  }

  fn path_for_specifier(
    &self,
    specifier: &Url,
    media_type: MediaType,
    scope: Option<&Scope>,
  ) -> Option<String> {
    let mut path = if specifier.scheme() == "file" {
      let mut path = path_for_url(specifier)?;
      if specifier.fragment().is_none()
        && media_type != MediaType::Wasm
        && MediaType::from_path(Path::new(&path)) == media_type
      {
        return Some(path);
      }
      if let Some(fragment) = specifier.fragment() {
        let in_memory = Path::new(&path)
          .parent()
          .is_some_and(|parent| parent.parent().is_none());
        let scope_dir = scope
          .and_then(|scope| scope.scope.as_deref())
          .and_then(path_for_url);
        if in_memory
          && let Some(scope_dir) = scope_dir
          && let Some(name) = Path::new(&path).file_name()
        {
          path = format!(
            "{}/$deno$untitled/{}",
            scope_dir.trim_end_matches('/'),
            name.to_string_lossy()
          );
        }
        path.push_str(&format!("${fragment}"));
      }
      path
    } else {
      remote_virtual_path(specifier)
    };
    if media_type == MediaType::Wasm
      || MediaType::from_path(Path::new(&path)) != media_type
    {
      path.push_str(media_type.as_ts_extension());
    }
    self
      .remote_specifiers
      .insert(path.clone(), (specifier.clone(), scope.cloned()));
    self.remote_paths.insert(specifier.clone(), path.clone());
    Some(path)
  }

  fn specifier_for_path(&self, path: &str) -> Option<Url> {
    if let Some(entry) = self.remote_specifiers.get(path) {
      return Some(entry.0.clone());
    }
    if path.starts_with(VIRTUAL_ROOT) {
      return None;
    }
    deno_url_for_path(path)
  }

  fn module_for_specifier(
    &self,
    specifier: &Url,
    scope: Option<&Scope>,
  ) -> Option<Arc<DocumentModule>> {
    let snapshot = self.snapshot.read().clone()?;
    let _runtime = self.runtime.get().map(|handle| handle.enter());
    snapshot.document_modules.module_for_specifier(
      specifier,
      scope.and_then(|scope| scope.scope.as_deref()),
      scope.map(|scope| &scope.key),
    )
  }

  fn read_virtual(&self, path: &str) -> Option<String> {
    if let Some(text) = read_virtual_types(path) {
      return Some(text);
    }
    if !is_virtual(path)
      && let Some(config) = self.scopes.read().get(path)
    {
      return Some(config.text());
    }
    let (specifier, scope) = self.remote_specifiers.get(path)?.clone();
    if let Some(source) = crate::tsc::load_raw_import_source(&specifier) {
      return Some(source.to_string());
    }
    let module = self.module_for_specifier(&specifier, scope.as_ref())?;
    Some(module.text.to_string())
  }

  fn virtual_file_exists(&self, path: &str) -> bool {
    path == TYPES_FILE
      || stock_lib_exists(path)
      || libs_index_key(path).is_some()
      || path.strip_prefix(TYPES_LIB_DIR).is_some_and(|name| {
        crate::tsc::LAZILY_LOADED_STATIC_ASSETS.contains_key(name)
      })
      || self.remote_specifiers.contains_key(path)
      || (!is_virtual(path) && self.scopes.read().contains_key(path))
  }

  fn resolve(
    &self,
    module_name: &str,
    referrer: &Url,
    is_cjs: bool,
    scope: Option<&Scope>,
    type_attribute: Option<&str>,
  ) -> Option<P<ResolvedModule>> {
    let snapshot = self.snapshot.read().clone()?;
    let _runtime = self.runtime.get().map(|handle| handle.enter());
    let scope = match scope {
      Some(scope) => scope.clone(),
      None => {
        let scopes = self
          .scopes
          .read()
          .values()
          .map(|config| config.scope.clone())
          .collect::<Vec<_>>();
        let (prefixed, others): (Vec<_>, Vec<_>) =
          scopes.into_iter().partition(|scope| {
            scope.scope.as_ref().is_some_and(|scope| {
              referrer.as_str().starts_with(scope.as_str())
            })
          });
        let referrer_module = prefixed
          .into_iter()
          .chain(others)
          .find_map(|scope| {
            snapshot.document_modules.module_for_specifier(
              referrer,
              scope.scope.as_deref(),
              Some(&scope.key),
            )
          })
          .or_else(|| {
            snapshot
              .document_modules
              .module_for_specifier(referrer, None, None)
          })?;
        Scope {
          scope: referrer_module.scope.clone(),
          key: referrer_module.compiler_options_key.clone(),
        }
      }
    };
    let (specifier, media_type) = snapshot
      .document_modules
      .resolve(
        &[(is_cjs, module_name.to_string())],
        referrer,
        scope.scope.as_deref(),
        Some(&scope.key),
      )
      .into_iter()
      .next()??;
    let (specifier, media_type) =
      match snapshot.document_modules.module_for_specifier(
        &specifier,
        scope.scope.as_deref(),
        Some(&scope.key),
      ) {
        Some(module) => ((*module.specifier).clone(), module.media_type),
        None => (specifier, media_type),
      };
    let raw_specifier = type_attribute
      .and_then(|type_attribute| {
        crate::tsc::append_raw_import_fragment(
          specifier.as_str(),
          type_attribute,
        )
      })
      .and_then(|specifier| Url::parse(&specifier).ok());
    let (specifier, media_type) = match raw_specifier {
      Some(specifier) => (specifier, MediaType::TypeScript),
      None => (specifier, media_type),
    };
    let media_type = match media_type {
      MediaType::Unknown => return None,
      MediaType::Css => MediaType::JavaScript,
      media_type => media_type,
    };
    let path = self.path_for_specifier(&specifier, media_type, Some(&scope))?;
    Some(resolved_module(&path))
  }
}

struct DenoFs {
  shared: Arc<Shared>,
  inner: Arc<dyn FS>,
}

impl FS for DenoFs {
  fn use_case_sensitive_file_names(&self) -> bool {
    self.inner.use_case_sensitive_file_names()
  }

  fn file_exists(&self, path: &str) -> bool {
    if self.shared.is_virtual(path) {
      return self.shared.virtual_file_exists(path);
    }
    self.inner.file_exists(path)
  }

  fn read_file(&self, path: &str) -> Option<String> {
    if self.shared.is_virtual(path) {
      return self.shared.read_virtual(path);
    }
    self.inner.read_file(path)
  }

  fn write_file(&self, path: &str, data: &str) -> Result<(), String> {
    if self.shared.is_virtual(path) {
      return read_only(path);
    }
    self.inner.write_file(path, data)
  }

  fn append_file(&self, path: &str, data: &str) -> Result<(), String> {
    if self.shared.is_virtual(path) {
      return read_only(path);
    }
    self.inner.append_file(path, data)
  }

  fn remove(&self, path: &str) -> Result<(), String> {
    if self.shared.is_virtual(path) {
      return read_only(path);
    }
    self.inner.remove(path)
  }

  fn chtimes(
    &self,
    path: &str,
    a_time: SystemTime,
    m_time: SystemTime,
  ) -> Result<(), String> {
    if self.shared.is_virtual(path) {
      return read_only(path);
    }
    self.inner.chtimes(path, a_time, m_time)
  }

  fn directory_exists(&self, path: &str) -> bool {
    if self.shared.is_virtual(path) {
      return is_virtual_directory(path);
    }
    self.inner.directory_exists(path)
  }

  fn get_accessible_entries(&self, path: &str) -> Entries {
    if self.shared.is_virtual(path) {
      return virtual_types_entries(path);
    }
    self.inner.get_accessible_entries(path)
  }

  fn stat(&self, path: &str) -> Option<FileInfo> {
    if self.shared.is_virtual(path) {
      return virtual_stat(path, self.file_exists(path));
    }
    self.inner.stat(path)
  }

  fn realpath(&self, path: &str) -> String {
    if self.shared.is_virtual(path) {
      return path.to_string();
    }
    with_lower_drive_letter(self.inner.realpath(path))
  }
}

struct DenoResolver {
  shared: Arc<Shared>,
  scope: Option<Scope>,
  fallback: Box<dyn Resolver>,
}

impl DenoResolver {
  fn resolve_from(
    &self,
    module_name: &str,
    referrer_path: &str,
    resolution_mode: ResolutionMode,
    type_attribute: Option<&str>,
  ) -> Option<P<ResolvedModule>> {
    let referrer = self.shared.specifier_for_path(referrer_path)?;
    self.shared.resolve(
      module_name,
      &referrer,
      resolution_mode == ModuleKind::COMMON_JS,
      self.scope.as_ref(),
      type_attribute,
    )
  }
}

impl Resolver for DenoResolver {
  fn resolve_module_name(
    &self,
    module_name: &str,
    containing_file: &str,
    resolution_mode: ResolutionMode,
    redirected_reference: Option<&dyn ResolvedProjectReference>,
  ) -> Result<(P<ResolvedModule>, Vec<DiagAndArgs>), String> {
    self.resolve_module_name_with_type_attribute(
      module_name,
      None,
      containing_file,
      resolution_mode,
      redirected_reference,
    )
  }

  fn resolve_module_name_with_type_attribute(
    &self,
    module_name: &str,
    type_attribute: Option<&str>,
    containing_file: &str,
    resolution_mode: ResolutionMode,
    redirected_reference: Option<&dyn ResolvedProjectReference>,
  ) -> Result<(P<ResolvedModule>, Vec<DiagAndArgs>), String> {
    if let Some(resolved) = self.resolve_from(
      module_name,
      containing_file,
      resolution_mode,
      type_attribute,
    ) {
      return Ok((resolved, Vec::new()));
    }
    self.fallback.resolve_module_name(
      module_name,
      containing_file,
      resolution_mode,
      redirected_reference,
    )
  }

  fn resolve_module_name_from_directory(
    &self,
    module_name: &str,
    containing_directory: &str,
    resolution_mode: ResolutionMode,
  ) -> Result<(P<ResolvedModule>, Vec<DiagAndArgs>), String> {
    let referrer = format!(
      "{}/$deno$resolve.ts",
      containing_directory.trim_end_matches('/')
    );
    if let Some(resolved) =
      self.resolve_from(module_name, &referrer, resolution_mode, None)
    {
      return Ok((resolved, Vec::new()));
    }
    self.fallback.resolve_module_name_from_directory(
      module_name,
      containing_directory,
      resolution_mode,
    )
  }

  fn resolve_type_reference_directive(
    &self,
    type_reference_directive_name: &str,
    containing_file: &str,
    resolution_mode: ResolutionMode,
    redirected_reference: Option<&dyn ResolvedProjectReference>,
  ) -> (P<ResolvedTypeReferenceDirective>, Vec<DiagAndArgs>) {
    let (resolved, diagnostics) =
      self.fallback.resolve_type_reference_directive(
        type_reference_directive_name,
        containing_file,
        resolution_mode,
        redirected_reference,
      );
    if resolved.is_resolved() {
      return (resolved, diagnostics);
    }
    match self.resolve_from(
      type_reference_directive_name,
      containing_file,
      resolution_mode,
      None,
    ) {
      Some(module) => (
        P::new(ResolvedTypeReferenceDirective {
          resolved_file_name: module.resolved_file_name,
          is_external_library_import: module.is_external_library_import,
          ..Default::default()
        }),
        Vec::new(),
      ),
      None => (resolved, diagnostics),
    }
  }

  fn get_resolution_data(&self) -> P<ResolutionData> {
    self.fallback.get_resolution_data()
  }

  fn get_implied_node_format(&self, file_name: &str) -> Option<ResolutionMode> {
    let _runtime = self.shared.runtime.get().map(|handle| handle.enter());
    let specifier = self.shared.specifier_for_path(file_name)?;
    let module = self
      .shared
      .module_for_specifier(&specifier, self.scope.as_ref())?;
    Some(
      if module.resolution_mode == node_resolver::ResolutionMode::Require {
        ModuleKind::COMMON_JS
      } else {
        ModuleKind::ES_NEXT
      },
    )
  }

  fn resolve_lib_reference(&self, lib_name: &str) -> Option<String> {
    deno_lib_reference_path(lib_name)
  }

  fn is_classic_script(&self, file_name: &str) -> bool {
    self.shared.notebook_cell_paths.contains_key(file_name)
  }
}

struct DenoResolverFactory {
  shared: Arc<Shared>,
}

impl ModuleResolverFactory for DenoResolverFactory {
  fn new_resolver(
    &self,
    _ctx: &Context,
    options: ResolverOptions<'static>,
  ) -> (Box<dyn Resolver>, Box<dyn FnOnce() + Send>) {
    (
      Box::new(DenoResolver {
        shared: self.shared.clone(),
        scope: self
          .shared
          .scope_for_config(&options.compiler_options.config_file_path),
        fallback: Box::new(tsrs_module::new_resolver(options)),
      }),
      Box::new(|| {}),
    )
  }
}

fn to_lsproto<T: Json>(value: &serde_json::Value) -> Result<T, AnyError> {
  let value = tsrs_core::json::unmarshal(&value.to_string())
    .map_err(|e| anyhow!("failed to encode language service request: {e}"))?;
  T::from_json(&value)
    .map_err(|e| anyhow!("failed to encode language service request: {e}"))
}

fn resolve_client_capabilities(
  client_capabilities: &lsp::ClientCapabilities,
) -> Option<lsproto::ResolvedClientCapabilities> {
  let mut value = serde_json::to_value(client_capabilities).ok()?;
  value["textDocument"]["diagnostic"]["relatedInformation"] =
    serde_json::json!(true);
  value["textDocument"]["diagnostic"]["tagSupport"] =
    serde_json::json!({ "valueSet": [1, 2] });
  value["textDocument"]["publishDiagnostics"]["tagSupport"] =
    serde_json::json!({ "valueSet": [1, 2] });
  value["textDocument"]["publishDiagnostics"]["relatedInformation"] =
    serde_json::json!(true);
  let semantic_tokens = &mut value["textDocument"]["semanticTokens"];
  if semantic_tokens.get("tokenTypes").is_none() {
    if !semantic_tokens.is_object() {
      *semantic_tokens = serde_json::json!({
        "requests": { "range": true, "full": true },
        "formats": ["relative"],
      });
    }
    semantic_tokens["tokenTypes"] = serde_json::json!([
      "class",
      "enum",
      "interface",
      "namespace",
      "typeParameter",
      "type",
      "parameter",
      "variable",
      "enumMember",
      "property",
      "function",
      "method",
    ]);
    semantic_tokens["tokenModifiers"] = serde_json::json!([
      "declaration",
      "static",
      "async",
      "readonly",
      "defaultLibrary",
      "local",
    ]);
  }
  Some(
    to_lsproto::<lsproto::ClientCapabilities>(&value)
      .ok()?
      .resolve(),
  )
}

pub fn semantic_tokens_legend(
  client_capabilities: &lsp::ClientCapabilities,
) -> lsp::SemanticTokensLegend {
  let legend = resolve_client_capabilities(client_capabilities)
    .map(|capabilities| {
      tsrs_ls::semantic_tokens_legend(
        &capabilities.text_document.semantic_tokens,
      )
    })
    .and_then(|legend| tsrs_core::json::marshal(&legend.to_json()).ok())
    .and_then(|text| serde_json::from_str(&text).ok());
  legend.unwrap_or_default()
}

fn user_preferences(
  shared: &Shared,
) -> Option<tsrs_ls::lsutil::UserPreferences> {
  let snapshot = shared.snapshot.read().clone()?;
  let settings = match snapshot.config.root_url() {
    Some(root) => snapshot.config.workspace_settings_for_specifier(root),
    None => snapshot.config.workspace_settings(),
  };
  let mut items = serde_json::json!({
    "typescript": settings.typescript,
    "javascript": settings.javascript,
  });
  let single_quote = snapshot.config.root_url().and_then(|root| {
    let data = snapshot.config.tree.data_for_specifier(root)?;
    match data.fmt_config.options.single_quote {
      Some(single_quote) => Some(single_quote),
      None => data.maybe_deno_json().map(|_| false),
    }
  });
  let semi_colons = snapshot.config.root_url().and_then(|root| {
    snapshot
      .config
      .tree
      .fmt_config_for_specifier(root)
      .options
      .semi_colons
  });
  let fmt_options = snapshot.config.root_url().map(|root| {
    snapshot
      .config
      .tree
      .fmt_config_for_specifier(root)
      .options
      .clone()
  });
  items["editor"] = serde_json::json!({
    "tabSize": fmt_options
      .as_ref()
      .and_then(|options| options.indent_width)
      .unwrap_or(2),
    "insertSpaces": !fmt_options
      .as_ref()
      .and_then(|options| options.use_tabs)
      .unwrap_or(false),
  });
  for language in ["typescript", "javascript"] {
    items[language]["preferences"]["importModuleSpecifierEnding"] =
      serde_json::json!("index");
    items[language]["preferences"]["autoImportPreferDeclaringModule"] =
      serde_json::json!(true);
    items[language]["preferences"]["autoImportCompletionDetails"] =
      serde_json::json!(true);
    if let Some(semi_colons) = semi_colons {
      items[language]["format"]["semicolons"] =
        serde_json::json!(if semi_colons { "insert" } else { "remove" });
    }
    if let Some(single_quote) = single_quote {
      items[language]["preferences"]["quoteStyle"] =
        serde_json::json!(if single_quote { "single" } else { "double" });
    }
    if let Some(language) = items[language].as_object_mut() {
      language.insert(
        "referencesCodeLens".to_string(),
        serde_json::json!({
          "enabled": settings.code_lens.references,
          "showOnAllFunctions": settings.code_lens.references_all_functions,
        }),
      );
      language.insert(
        "implementationsCodeLens".to_string(),
        serde_json::json!({
          "enabled": settings.code_lens.implementations,
        }),
      );
    }
  }
  let tsrs_core::json::Value::Object(items) =
    tsrs_core::json::unmarshal(&items.to_string()).ok()?
  else {
    return None;
  };
  Some(tsrs_ls::lsutil::parse_user_preferences(&items))
}

struct Orchestrator {
  session: Arc<Session>,
  default_project: Arc<dyn tsrs_ls::Project>,
  all_projects: Vec<Arc<dyn tsrs_ls::Project>>,
  project_lookup_cache:
    std::sync::Mutex<tsrs_project::session::ProjectLookupCache>,
}

impl tsrs_ls::CrossProjectOrchestrator for Orchestrator {
  fn get_default_project(&self) -> Arc<dyn tsrs_ls::Project> {
    Arc::clone(&self.default_project)
  }

  fn get_all_projects_for_initial_request(
    &self,
  ) -> Vec<Arc<dyn tsrs_ls::Project>> {
    self.all_projects.clone()
  }

  fn get_language_service_for_project_with_file(
    &self,
    ctx: &Context,
    project: &Arc<dyn tsrs_ls::Project>,
    uri: &lsproto::DocumentUri,
  ) -> Option<Arc<tsrs_ls::LanguageService>> {
    let snapshot = self.session.snapshot();
    let project = snapshot
      .project_collection
      .get_project(&tsrs_project::ID(project.id()))?;
    self
      .session
      .get_language_service_for_project_with_file(ctx, &project, uri)
  }

  fn get_projects_for_file(
    &self,
    ctx: &Context,
    uri: &lsproto::DocumentUri,
  ) -> Result<Vec<Arc<dyn tsrs_ls::Project>>, lsproto::Error> {
    Ok(self.session.get_projects_for_file_cached(
      ctx,
      uri,
      &mut self.project_lookup_cache.lock().unwrap(),
    ))
  }

  fn get_projects_loading_project_tree(
    &self,
    ctx: &Context,
    requested_project_trees: &tsrs_core::collections::Set<tspath::Path>,
  ) -> Box<dyn Iterator<Item = Arc<dyn tsrs_ls::Project>> + '_> {
    let mut projects = Vec::new();
    self.session.with_snapshot_loading_project_tree(
      ctx,
      Some(requested_project_trees.clone()),
      |snapshot| {
        projects.extend(
          snapshot
            .project_collection
            .language_service_projects()
            .into_iter()
            .map(|p| Arc::clone(p.arc()) as Arc<dyn tsrs_ls::Project>),
        );
      },
    );
    Box::new(projects.into_iter())
  }

  fn enter_search_thread(&self, ctx: &Context) -> Box<dyn std::any::Any> {
    Box::new(tsrs_project::enter_checker_data_lease(ctx))
  }
}

type Job = Box<dyn FnOnce(&Arc<Session>, &Context) + Send>;

type ReplySender<R> = oneshot::Sender<Result<R, AnyError>>;

struct Reply<R>(Arc<std::sync::Mutex<Option<ReplySender<R>>>>);

impl<R> Clone for Reply<R> {
  fn clone(&self) -> Self {
    Self(self.0.clone())
  }
}

impl<R> Reply<R> {
  fn send(&self, result: Result<R, AnyError>) {
    if let Some(tx) = self.0.lock().unwrap().take() {
      let _ = tx.send(result);
    }
  }
}

#[derive(Default)]
struct Cancellation(std::sync::Mutex<(bool, Option<context::CancelFunc>)>);

impl Cancellation {
  fn attach(&self, cancel: context::CancelFunc) {
    let mut state = self.0.lock().unwrap();
    if state.0 {
      cancel.call();
    } else {
      state.1 = Some(cancel);
    }
  }

  fn cancel(&self) {
    let mut state = self.0.lock().unwrap();
    state.0 = true;
    if let Some(cancel) = state.1.take() {
      cancel.call();
    }
  }
}

struct CancelOnDrop(Arc<Cancellation>);

impl Drop for CancelOnDrop {
  fn drop(&mut self) {
    self.0.cancel();
  }
}

enum Message {
  Job(Job),
  Invalidate,
  ConfigsChanged(Vec<String>),
}

pub struct TsServer {
  shared: Arc<Shared>,
  jobs: mpsc::Sender<Message>,
}

impl std::fmt::Debug for TsServer {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("TsServer").finish_non_exhaustive()
  }
}

fn create_session(shared: &Arc<Shared>) -> (Arc<Session>, Context) {
  let fs: Arc<dyn FS> = Arc::new(DenoFs {
    shared: shared.clone(),
    inner: crate::tsc::vfs::bundled_fs(),
  });
  let cwd = with_lower_drive_letter(tspath::normalize_path(
    &crate::util::env::resolve_cwd_or_fallback(None).to_string_lossy(),
  ));
  let client_capabilities = shared
    .snapshot
    .read()
    .as_ref()
    .and_then(|snapshot| {
      resolve_client_capabilities(&snapshot.config.client_capabilities)
    })
    .unwrap_or_default();
  let ctx = lsproto::with_client_capabilities(
    &Context::background(),
    Arc::new(client_capabilities),
  );
  let session = new_session(&SessionInit {
    background_ctx: ctx.clone(),
    options: Arc::new(SessionOptions {
      current_directory: cwd.clone(),
      default_library_path: STOCK_LIBS_ROOT.to_string(),
      position_encoding: lsproto::PositionEncodingKind::UTF16,
      ..Default::default()
    }),
    fs: fs.clone(),
    client: None,
    logger: None,
    npm_executor: None,
    spawner: None,
    content_mapper_logger: None,
    parse_cache: None,
    content_mapped_parse_cache: None,
    module_resolver_factory: Some(Arc::new(DenoResolverFactory {
      shared: shared.clone(),
    })),
  });

  if let Some(preferences) = user_preferences(shared) {
    session.initialize_with_user_config(preferences);
  }

  let snapshot = shared.snapshot.read().clone();
  let unscoped_options = snapshot.as_ref().and_then(|snapshot| {
    let unscoped = Url::parse("file:///").ok()?;
    let (_, data) = snapshot
      .compiler_options_resolver
      .entry_for_specifier(&unscoped);
    Some(&data.compiler_options.0)
  });
  let compiler_options = crate::tsc::tsconfig_gen::checker_compiler_options(
    unscoped_options.unwrap_or(&serde_json::Value::Null),
    TYPES_ROOT,
  );
  let config_text = serde_json::json!({
    "compilerOptions": compiler_options,
    "files": [],
  })
  .to_string();
  let parsed = crate::tsc::vfs::parse_config(fs, cwd, &config_text);
  let compiler_options = parsed.compiler_options();
  session
    .did_change_compiler_options_for_inferred_projects(&ctx, compiler_options);
  (session, ctx)
}

fn convert<T: DeserializeOwned>(
  shared: &Shared,
  value: &impl Json,
) -> Result<T, AnyError> {
  let text = tsrs_core::json::marshal(&value.to_json())
    .map_err(|e| anyhow!("failed to encode language service response: {e}"))?;
  let mut value = serde_json::from_str::<serde_json::Value>(&text)?;
  shared.rewrite_uris(&mut value);
  Ok(serde_json::from_value(value)?)
}

fn language_kind(uri: &str) -> lsproto::LanguageKind {
  match MediaType::from_str(uri) {
    MediaType::JavaScript | MediaType::Mjs | MediaType::Cjs => {
      lsproto::LanguageKind::JAVA_SCRIPT
    }
    MediaType::Jsx => lsproto::LanguageKind::JAVA_SCRIPT_REACT,
    MediaType::Tsx => lsproto::LanguageKind::TYPE_SCRIPT_REACT,
    _ => lsproto::LanguageKind::TYPE_SCRIPT,
  }
}

impl TsServer {
  pub fn new() -> Self {
    let shared = Arc::new(Shared::default());
    let (jobs, rx) = mpsc::channel::<Message>();
    let worker_shared = shared.clone();
    std::thread::Builder::new()
      .name("tsrs".to_string())
      .stack_size(STACK_SIZE)
      .spawn(move || {
        let mut state = None;
        for message in rx {
          let (session, ctx) =
            state.get_or_insert_with(|| create_session(&worker_shared));
          let job = match message {
            Message::Job(job) => job,
            Message::Invalidate => {
              if let Some(preferences) = user_preferences(&worker_shared) {
                session.configure(&preferences);
              }
              session.did_change_module_resolution(ctx);
              continue;
            }
            Message::ConfigsChanged(paths) => {
              let events = paths
                .iter()
                .map(|path| lsproto::FileEvent {
                  uri: uri_for_path(path),
                  type_: lsproto::FileChangeType::CHANGED,
                })
                .collect::<Vec<_>>();
              session.did_change_watched_files(ctx, &events);
              continue;
            }
          };
          let request_ctx = tsrs_project::with_checker_data_lease(ctx);
          let lease = tsrs_project::enter_checker_data_lease(&request_ctx);
          job(session, &request_ctx);
          drop(lease);
        }
      })
      .unwrap();
    Self { shared, jobs }
  }

  async fn run<R: Send + 'static>(
    &self,
    f: impl FnOnce(&Arc<Session>, &Context) -> R + Send + 'static,
  ) -> Result<R, AnyError> {
    self
      .run_split(true, move |session, ctx, reply| {
        reply.send(Ok(f(session, ctx)));
        Ok(None)
      })
      .await
  }

  async fn run_split<R: Send + 'static>(
    &self,
    inline: bool,
    f: impl FnOnce(
      &Arc<Session>,
      &Context,
      Reply<R>,
    ) -> Result<Option<AsyncWork>, AnyError>
    + Send
    + 'static,
  ) -> Result<R, AnyError> {
    let (tx, rx) = oneshot::channel();
    let reply = Reply(Arc::new(std::sync::Mutex::new(Some(tx))));
    let cancellation = Arc::new(Cancellation::default());
    let _cancel = CancelOnDrop(cancellation.clone());
    self
      .jobs
      .send(Message::Job(Box::new(move |session, ctx| {
        let (ctx, cancel) = ctx.with_cancel();
        cancellation.attach(cancel);
        if ctx.err().is_some() {
          return;
        }
        match f(session, &ctx, reply.clone()) {
          Err(err) => reply.send(Err(err)),
          Ok(None) => {}
          Ok(Some(work)) if inline => {
            if let Err(err) = work() {
              reply.send(Err(ls_error(err)));
            }
          }
          Ok(Some(work)) => workerpool::go(move || {
            let lease = tsrs_project::enter_checker_data_lease(&ctx);
            if let Err(err) = work() {
              reply.send(Err(ls_error(err)));
            }
            drop(lease);
          }),
        }
      })))
      .map_err(|_| anyhow!("the tsrs worker has stopped"))?;
    rx.await
      .map_err(|_| anyhow!("the tsrs worker has stopped"))?
  }

  pub fn project_changed(
    &self,
    documents: &[(Document, ChangeKind)],
    configuration_changed: bool,
    snapshot: Arc<StateSnapshot>,
  ) {
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
      let _ = self.shared.runtime.set(handle);
    }
    let mut changed_configs =
      if configuration_changed || self.shared.snapshot.read().is_none() {
        self.shared.update_scopes(&snapshot)
      } else {
        Vec::new()
      };
    for (document, kind) in documents {
      let path = match self.shared.cell_path(&snapshot, document) {
        Some(path) => path,
        None => {
          let Some(path) = path_for_url(&uri_to_url(document.uri())) else {
            continue;
          };
          path
        }
      };
      match kind {
        ChangeKind::Opened => {
          let module = snapshot.document_modules.primary_module(document);
          if let Some(module) = module {
            if module.notebook_uri.is_some() {
              self.shared.notebook_cell_paths.insert(path.clone(), ());
            }
            changed_configs.extend(self.shared.add_root(
              &module.compiler_options_key,
              module.notebook_uri.as_ref().map(|uri| uri.as_str()),
              path,
            ));
          }
        }
        ChangeKind::Closed => {
          self.shared.notebook_cell_paths.remove(&path);
          changed_configs.extend(self.shared.remove_root(&path));
        }
        ChangeKind::Modified => {
          if let Some(alias) =
            self.shared.remote_paths.get(&uri_to_url(document.uri()))
          {
            changed_configs.push(alias.clone());
          }
          if let Some(module) =
            snapshot.document_modules.primary_module(document)
            && let Some(alias) =
              self.shared.remote_paths.get(&*module.specifier)
          {
            changed_configs.push(alias.clone());
          }
          if document.open().is_none() {
            changed_configs.push(path);
          }
        }
      }
    }
    changed_configs.extend(self.shared.update_workspace_roots(&snapshot));
    changed_configs.sort();
    changed_configs.dedup();
    *self.shared.snapshot.write() = Some(snapshot.clone());
    if !changed_configs.is_empty() {
      let _ = self.jobs.send(Message::ConfigsChanged(changed_configs));
    }
    for (document, kind) in documents {
      let uri = document.uri().as_str();
      let uri = if let Some(path) = self.shared.cell_path(&snapshot, document) {
        uri_for_path(&path)
      } else if uri.starts_with("file:")
        && let Some(path) = path_for_url(&uri_to_url(document.uri()))
      {
        uri_for_path(&path)
      } else if uri.starts_with("untitled:") {
        lsproto::DocumentUri(uri.to_string())
      } else {
        continue;
      };
      let job: Job = match (kind, document.open()) {
        (ChangeKind::Opened, Some(open)) => {
          let (version, text) = (open.version, open.text.to_string());
          Box::new(move |session, ctx| {
            let kind = language_kind(&uri.0);
            session.did_open_file(ctx, uri, version, text, kind);
          })
        }
        (ChangeKind::Modified, Some(open)) => {
          let (version, text) = (open.version, open.text.to_string());
          Box::new(move |session, ctx| {
            session.did_change_file(
              ctx,
              uri,
              version,
              vec![lsproto::TextDocumentContentChangePartialOrWholeDocument {
                whole_document: Some(
                  lsproto::TextDocumentContentChangeWholeDocument { text },
                ),
                ..Default::default()
              }],
            );
          })
        }
        (ChangeKind::Closed, _) => Box::new(move |session, ctx| {
          session.did_close_file(ctx, uri);
        }),
        _ => continue,
      };
      let _ = self.jobs.send(Message::Job(job));
    }
    if configuration_changed || documents.is_empty() {
      let _ = self.jobs.send(Message::Invalidate);
    }
  }

  pub async fn provide_diagnostics(
    &self,
    module: &DocumentModule,
    snapshot: &StateSnapshot,
  ) -> Result<Vec<lsp::Diagnostic>, AnyError> {
    let mut diagnostics = self.checker_diagnostics(module).await?;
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

  async fn checker_diagnostics(
    &self,
    module: &DocumentModule,
  ) -> Result<Vec<lsp::Diagnostic>, AnyError> {
    if module.open_data.is_none() {
      return Ok(Vec::new());
    }
    let uri = module.uri.as_str().to_string();
    let uri = if uri.starts_with("untitled:") {
      lsproto::DocumentUri(uri)
    } else if uri.starts_with("file:") {
      let Some(path) = path_for_url(&uri_to_url(&module.uri)) else {
        return Ok(Vec::new());
      };
      uri_for_path(&path)
    } else if module.specifier.fragment().is_some()
      && let Some(uri) = self.shared.document_uri(module)
    {
      uri
    } else {
      return Ok(Vec::new());
    };
    let shared = self.shared.clone();
    let is_classic_script = module.notebook_uri.is_some();
    self
      .run_split(false, move |session, ctx, reply| {
        let language_service = match session.get_language_service(ctx, &uri) {
          Ok(language_service) => language_service,
          Err(_) if uri.0.starts_with("untitled:") => {
            reply.send(Ok(Vec::new()));
            return Ok(None);
          }
          Err(e) => return Err(ls_error(e)),
        };
        let ctx = context::with_checker_lifetime(
          ctx,
          context::CheckerLifetime::Diagnostics,
        );
        Ok(Some(Box::new(move || {
          let diagnostics = (|| {
            let response = language_service
              .provide_diagnostics(&ctx, &uri)
              .map_err(ls_error)?;
            let Some(report) = response.full_document_diagnostic_report else {
              return Ok(Vec::new());
            };
            report
              .items
              .iter()
              .filter(|item| {
                let code = item
                  .code
                  .as_ref()
                  .and_then(|code| code.integer)
                  .unwrap_or_default();
                code != 6053
                  && !(is_classic_script && matches!(code, 1375 | 1431))
                  && !crate::tsc::IGNORED_DIAGNOSTIC_CODES
                    .contains(&(code.max(0) as u64))
              })
              .map(|item| {
                let mut diagnostic: lsp::Diagnostic = convert(&shared, item)?;
                diagnostic.source = Some(TS_SOURCE.to_string());
                if diagnostic.message == "Cannot find name 'Deno'." {
                  diagnostic.message.push_str(
                    " Do you need to change your target library? Try changing the 'lib' compiler option to include 'deno.ns' or add a triple-slash directive to the top of your entrypoint (main file): /// <reference lib=\"deno.ns\" />",
                  );
                }
                Ok(diagnostic)
              })
              .collect()
          })();
          reply.send(diagnostics);
          Ok(())
        })))
      })
      .await
  }

  async fn call<J, R, F>(
    &self,
    module: &DocumentModule,
    f: F,
  ) -> Result<R, AnyError>
  where
    J: Json + 'static,
    R: DeserializeOwned + Default + Send + 'static,
    F: Fn(
        &Shared,
        &tsrs_ls::LanguageService,
        &Context,
        &lsproto::DocumentUri,
      ) -> Result<J, AnyError>
      + Send
      + 'static,
  {
    self.call_with(false, module, f).await
  }

  async fn call_on_dispatch<J, R, F>(
    &self,
    module: &DocumentModule,
    f: F,
  ) -> Result<R, AnyError>
  where
    J: Json + 'static,
    R: DeserializeOwned + Default + Send + 'static,
    F: Fn(
        &Shared,
        &tsrs_ls::LanguageService,
        &Context,
        &lsproto::DocumentUri,
      ) -> Result<J, AnyError>
      + Send
      + 'static,
  {
    self.call_with(true, module, f).await
  }

  async fn call_with<J, R, F>(
    &self,
    inline: bool,
    module: &DocumentModule,
    f: F,
  ) -> Result<R, AnyError>
  where
    J: Json + 'static,
    R: DeserializeOwned + Default + Send + 'static,
    F: Fn(
        &Shared,
        &tsrs_ls::LanguageService,
        &Context,
        &lsproto::DocumentUri,
      ) -> Result<J, AnyError>
      + Send
      + 'static,
  {
    let Some(uri) = self.shared.document_uri(module) else {
      return Ok(R::default());
    };
    let shared = self.shared.clone();
    self
      .run_split(inline, move |session, ctx, reply| {
        let work_session = session.clone();
        let work_uri = uri.clone();
        session
          .with_language_service_and_snapshot(
            ctx,
            &uri,
            |language_service, snapshot| {
              let ctx = ctx.clone();
              Ok(Some(Box::new(move || {
                let response = (|| {
                  let response =
                    match f(&shared, &language_service, &ctx, &work_uri) {
                      Err(err) if err.to_string() == NEEDS_AUTO_IMPORTS => {
                        let language_service = work_session
                          .get_language_service_with_auto_imports(
                            &ctx, &snapshot, &work_uri,
                          )
                          .map_err(ls_error)?;
                        f(&shared, &language_service, &ctx, &work_uri)?
                      }
                      response => response?,
                    };
                  convert(&shared, &response)
                })();
                reply.send(response);
                Ok(())
              }) as AsyncWork))
            },
          )
          .map_err(ls_error)
      })
      .await
  }

  async fn call_cross<J, R, F>(
    &self,
    module: &DocumentModule,
    f: F,
  ) -> Result<R, AnyError>
  where
    J: Json + 'static,
    R: DeserializeOwned + Default + Send + 'static,
    F: FnOnce(
        &Shared,
        &tsrs_ls::LanguageService,
        &Context,
        &lsproto::DocumentUri,
        &dyn tsrs_ls::CrossProjectOrchestrator,
      ) -> Result<J, AnyError>
      + Send
      + 'static,
  {
    self.call_cross_with(false, module, f).await
  }

  async fn call_cross_on_dispatch<J, R, F>(
    &self,
    module: &DocumentModule,
    f: F,
  ) -> Result<R, AnyError>
  where
    J: Json + 'static,
    R: DeserializeOwned + Default + Send + 'static,
    F: FnOnce(
        &Shared,
        &tsrs_ls::LanguageService,
        &Context,
        &lsproto::DocumentUri,
        &dyn tsrs_ls::CrossProjectOrchestrator,
      ) -> Result<J, AnyError>
      + Send
      + 'static,
  {
    self.call_cross_with(true, module, f).await
  }

  async fn call_cross_with<J, R, F>(
    &self,
    inline: bool,
    module: &DocumentModule,
    f: F,
  ) -> Result<R, AnyError>
  where
    J: Json + 'static,
    R: DeserializeOwned + Default + Send + 'static,
    F: FnOnce(
        &Shared,
        &tsrs_ls::LanguageService,
        &Context,
        &lsproto::DocumentUri,
        &dyn tsrs_ls::CrossProjectOrchestrator,
      ) -> Result<J, AnyError>
      + Send
      + 'static,
  {
    let Some(uri) = self.shared.document_uri(module) else {
      return Ok(R::default());
    };
    let shared = self.shared.clone();
    self
      .run_split(inline, move |session, ctx, reply| {
        shared.load_scope_projects(session, ctx);
        let (default_project, language_service, all_projects) = session
          .get_language_service_and_projects_for_file(ctx, &uri)
          .map_err(ls_error)?;
        let orchestrator = Orchestrator {
          session: session.clone(),
          default_project: Arc::<tsrs_project::Project>::clone(
            default_project.arc(),
          ),
          all_projects,
          project_lookup_cache: Default::default(),
        };
        let ctx = ctx.clone();
        Ok(Some(Box::new(move || {
          let response =
            f(&shared, &language_service, &ctx, &uri, &orchestrator)
              .and_then(|response| convert(&shared, &response));
          reply.send(response);
          Ok(())
        })))
      })
      .await
  }

  pub async fn provide_hover(
    &self,
    module: &DocumentModule,
    position: lsp::Position,
  ) -> Result<Option<lsp::Hover>, AnyError> {
    self
      .call(module, move |shared, ls, ctx, uri| {
        let params = shared.params(serde_json::json!({
          "textDocument": { "uri": uri.0 },
          "position": position,
        }))?;
        ls.provide_hover(ctx, &params).map_err(ls_error)
      })
      .await
  }

  pub async fn provide_completion(
    &self,
    module: &DocumentModule,
    position: lsp::Position,
    context: Option<&lsp::CompletionContext>,
  ) -> Result<Option<lsp::CompletionResponse>, AnyError> {
    let context = context.cloned();
    let mut response: serde_json::Value = self
      .call(module, move |shared, ls, ctx, uri| {
        let context = context
          .as_ref()
          .map(|context| shared.params(serde_json::to_value(context)?))
          .transpose()?;
        ls.provide_completion(ctx, uri, pos(position), context.as_ref())
          .map_err(ls_error)
      })
      .await?;
    if let Some(path) = self.shared.module_path(module) {
      self.shared.rewrite_virtual_specifiers(&mut response, &path);
    }
    let items = match &mut response {
      serde_json::Value::Array(items) => Some(items),
      serde_json::Value::Object(list) => {
        list.get_mut("items").and_then(|items| items.as_array_mut())
      }
      _ => None,
    };
    for item in items.into_iter().flatten() {
      let Some(data) = item.get_mut("data") else {
        continue;
      };
      *data =
        serde_json::to_value(super::completions::CompletionItemData::Tsrs(
          super::completions::TsrsCompletionItemData {
            uri: module.uri.as_ref().clone(),
            data: data.take(),
          },
        ))?;
    }
    Ok(serde_json::from_value(response)?)
  }

  pub async fn resolve_completion_item(
    &self,
    module: &DocumentModule,
    mut item: lsp::CompletionItem,
    data: super::completions::CompletionItemData,
  ) -> Result<lsp::CompletionItem, AnyError> {
    let super::completions::CompletionItemData::Tsrs(data) = data else {
      return Ok(item);
    };
    item.data = Some(data.data);
    let original = item.clone();
    let mut resolved: serde_json::Value = self
      .call_on_dispatch(module, move |shared, ls, ctx, _| {
        let item: lsproto::CompletionItem =
          shared.params(serde_json::to_value(&item)?)?;
        let data = item.data.clone();
        ls.resolve_completion_item(ctx, item, data.as_ref())
          .map_err(ls_error)
      })
      .await?;
    if resolved.is_null() {
      return Ok(original);
    }
    if let Some(path) = self.shared.module_path(module) {
      self.shared.rewrite_virtual_specifiers(&mut resolved, &path);
    }
    if let Some(item) = resolved.as_object_mut() {
      item.remove("data");
    }
    Ok(serde_json::from_value(resolved)?)
  }

  pub async fn get_ambient_modules(
    &self,
    module: &DocumentModule,
  ) -> Result<Vec<String>, AnyError> {
    let Some(uri) = self.shared.document_uri(module) else {
      return Ok(Vec::new());
    };
    self
      .run_split(false, move |session, ctx, reply| {
        let language_service =
          session.get_language_service(ctx, &uri).map_err(ls_error)?;
        let ctx = ctx.clone();
        Ok(Some(Box::new(move || {
          reply.send(Ok(crate::tsc::tsrs::ambient_module_names(
            language_service.get_program(),
            &ctx,
          )));
          Ok(())
        })))
      })
      .await
  }

  pub async fn provide_code_lenses(
    &self,
    module: &DocumentModule,
  ) -> Result<Option<Vec<lsp::CodeLens>>, AnyError> {
    self
      .call(module, move |_, ls, ctx, uri| {
        ls.provide_code_lenses(ctx, uri).map_err(ls_error)
      })
      .await
  }

  pub async fn resolve_code_lens(
    &self,
    code_lens: lsp::CodeLens,
  ) -> Result<lsp::CodeLens, AnyError> {
    let shared = self.shared.clone();
    self
      .run(move |session, ctx| {
        let code_lens: lsproto::CodeLens =
          shared.params(serde_json::to_value(&code_lens)?)?;
        let uri = code_lens
          .data
          .as_ref()
          .map(|data| data.uri.clone())
          .ok_or_else(|| anyhow!("code lens has no data"))?;
        let language_service =
          session.get_language_service(ctx, &uri).map_err(ls_error)?;
        let command = "deno.client.showReferences".to_string();
        let mut resolved = language_service
          .resolve_code_lens(ctx, code_lens, Some(&command), None)
          .map_err(ls_error)?;
        resolved.data = None;
        convert(&shared, &resolved)
      })
      .await?
  }

  pub async fn provide_semantic_tokens_full(
    &self,
    module: &DocumentModule,
  ) -> Result<Option<lsp::SemanticTokensResult>, AnyError> {
    self
      .call(module, move |_, ls, ctx, uri| {
        ls.provide_semantic_tokens(ctx, uri).map_err(ls_error)
      })
      .await
  }

  pub async fn provide_semantic_tokens_range(
    &self,
    module: &DocumentModule,
    range: lsp::Range,
  ) -> Result<Option<lsp::SemanticTokensRangeResult>, AnyError> {
    self
      .call(module, move |_, ls, ctx, uri| {
        ls.provide_semantic_tokens_range(
          ctx,
          uri,
          lsproto::Range {
            start: pos(range.start),
            end: pos(range.end),
          },
        )
        .map_err(ls_error)
      })
      .await
  }

  pub async fn provide_workspace_symbol(
    &self,
    query: &str,
  ) -> Result<Option<Vec<lsp::SymbolInformation>>, AnyError> {
    let query = query.to_string();
    let shared = self.shared.clone();
    let response: Option<lsp::WorkspaceSymbolResponse> = self
      .run(move |session, ctx| {
        let mut result = None;
        shared.load_scope_projects(session, ctx);
        session.with_snapshot_loading_project_tree(ctx, None, |snapshot| {
          let programs = snapshot
            .project_collection
            .language_service_projects()
            .iter()
            .filter_map(|project| project.get_program())
            .collect::<Vec<_>>();
          result = Some(tsrs_ls::provide_workspace_symbols(
            ctx,
            &programs,
            &snapshot.converters(),
            snapshot.user_preferences(),
            &query,
          ));
        });
        let response = result
          .ok_or_else(|| anyhow!("no snapshot"))?
          .map_err(ls_error)?;
        convert(&shared, &response)
      })
      .await??;
    Ok(response.map(|response| {
      match response {
        lsp::WorkspaceSymbolResponse::Flat(symbols) => symbols,
        lsp::WorkspaceSymbolResponse::Nested(symbols) => symbols
          .into_iter()
          .filter_map(|symbol| {
            let lsp::OneOf::Left(location) = symbol.location else {
              return None;
            };
            #[allow(deprecated, reason = "required field of SymbolInformation")]
            Some(lsp::SymbolInformation {
              name: symbol.name,
              kind: symbol.kind,
              tags: symbol.tags,
              deprecated: None,
              location,
              container_name: symbol.container_name,
            })
          })
          .collect(),
      }
    }))
  }

  pub async fn provide_will_rename_files(
    &self,
    file_renames: &[lsp::FileRename],
  ) -> Result<Option<lsp::WorkspaceEdit>, AnyError> {
    let file_renames = file_renames.to_vec();
    let shared = self.shared.clone();
    self
      .run(move |session, ctx| {
        let renames = file_renames
          .iter()
          .map(|rename| {
            let tsrs_uri = |uri: &String| {
              lsproto::DocumentUri(
                shared.uri_for_deno_uri(uri).unwrap_or(uri.clone()),
              )
            };
            (tsrs_uri(&rename.old_uri), tsrs_uri(&rename.new_uri))
          })
          .collect::<Vec<_>>();
        let mut uris = renames
          .iter()
          .map(|(old_uri, _)| old_uri.clone())
          .collect::<Vec<_>>();
        uris.extend(shared.scope_root_uris());
        let services = session
          .get_language_services_for_documents_loading_project_tree(ctx, &uris);
        let mut seen = std::collections::HashSet::new();
        let mut document_changes = Vec::new();
        for language_service in &services {
          for change in
            language_service.get_edits_for_file_renames(ctx, &renames)
          {
            if change.rename_file.is_some() {
              continue;
            }
            if change.text_document_edit.as_ref().is_some_and(|edit| {
              path_for_uri(&edit.text_document.uri.0)
                .is_some_and(|path| shared.is_virtual(&path))
            }) {
              continue;
            }
            let mut value: serde_json::Value = convert(&shared, &change)?;
            if let Some(edits) = value
              .get_mut("edits")
              .and_then(|edits| edits.as_array_mut())
            {
              edits.retain(|edit| {
                !edit
                  .get("newText")
                  .and_then(|text| text.as_str())
                  .is_some_and(|text| text.contains("$denoRawImport="))
              });
              if edits.is_empty() {
                continue;
              }
            }
            if seen.insert(value.to_string()) {
              document_changes.push(value);
            }
          }
        }
        if document_changes.is_empty() {
          return Ok(None);
        }
        Ok(Some(serde_json::from_value(serde_json::json!({
          "documentChanges": document_changes,
        }))?))
      })
      .await?
  }

  pub async fn provide_code_actions(
    &self,
    module: &DocumentModule,
    range: lsp::Range,
    context: &lsp::CodeActionContext,
    client_provides_organize_imports: bool,
  ) -> Result<Option<lsp::CodeActionResponse>, AnyError> {
    let mut context = context.clone();
    context
      .diagnostics
      .retain(|d| d.source.as_deref() == Some(TS_SOURCE));
    for diagnostic in &mut context.diagnostics {
      diagnostic.source = Some("ts".to_string());
    }
    let mut response: serde_json::Value = self
      .call(module, move |shared, ls, ctx, uri| {
        let params = shared.params(serde_json::json!({
          "textDocument": { "uri": uri.0 },
          "range": range,
          "context": context,
        }))?;
        ls.provide_code_actions(ctx, &params).map_err(ls_error)
      })
      .await?;
    if let Some(path) = self.shared.module_path(module) {
      self.shared.rewrite_virtual_specifiers(&mut response, &path);
    }
    for action in response.as_array_mut().into_iter().flatten() {
      if let Some(document_changes) = action
        .pointer_mut("/edit/documentChanges")
        .and_then(|changes| changes.as_array_mut())
      {
        document_changes.retain(|change| {
          !change
            .pointer("/textDocument/uri")
            .and_then(|uri| uri.as_str())
            .and_then(|uri| Url::parse(uri).ok())
            .and_then(|url| path_for_url(&url))
            .is_some_and(|path| {
              path.ends_with(".json")
                && self.shared.scopes.read().contains_key(&path)
            })
        });
      }
      if action.get("kind").and_then(|kind| kind.as_str())
        == Some("source.organizeImports.ts")
      {
        action["kind"] = serde_json::json!("source.organizeImports");
      }
      let diagnostics = action
        .get_mut("diagnostics")
        .and_then(|diagnostics| diagnostics.as_array_mut());
      for diagnostic in diagnostics.into_iter().flatten() {
        if diagnostic.get("source").and_then(|s| s.as_str()) == Some("ts") {
          diagnostic["source"] = serde_json::json!(TS_SOURCE);
        }
      }
    }
    let mut actions: Option<lsp::CodeActionResponse> =
      serde_json::from_value(response)?;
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

  pub async fn provide_inferred_type(
    &self,
    module: &DocumentModule,
    position: lsp::Position,
  ) -> Result<Option<lsp_custom::InferredTypeResponse>, AnyError> {
    let Some(hover) = self.provide_hover(module, position).await? else {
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

  pub async fn provide_definition(
    &self,
    module: &DocumentModule,
    position: lsp::Position,
  ) -> Result<Option<lsp::GotoDefinitionResponse>, AnyError> {
    self
      .call(module, move |_, ls, ctx, uri| {
        ls.provide_definition(ctx, uri, pos(position))
          .map_err(ls_error)
      })
      .await
  }

  pub async fn provide_type_definition(
    &self,
    module: &DocumentModule,
    position: lsp::Position,
  ) -> Result<Option<lsp::request::GotoTypeDefinitionResponse>, AnyError> {
    self
      .call(module, move |_, ls, ctx, uri| {
        ls.provide_type_definition(ctx, uri, pos(position))
          .map_err(ls_error)
      })
      .await
  }

  pub async fn provide_implementations(
    &self,
    module: &DocumentModule,
    position: lsp::Position,
  ) -> Result<Option<lsp::request::GotoImplementationResponse>, AnyError> {
    self
      .call_cross(module, move |shared, ls, ctx, uri, orchestrator| {
        let params = shared.params(serde_json::json!({
          "textDocument": { "uri": uri.0 },
          "position": position,
        }))?;
        ls.provide_implementations(ctx, &params, Some(orchestrator))
          .map_err(ls_error)
      })
      .await
  }

  pub async fn provide_references(
    &self,
    module: &DocumentModule,
    position: lsp::Position,
    context: lsp::ReferenceContext,
  ) -> Result<Option<Vec<lsp::Location>>, AnyError> {
    self
      .call_cross(module, move |shared, ls, ctx, uri, orchestrator| {
        let params = shared.params(serde_json::json!({
          "textDocument": { "uri": uri.0 },
          "position": position,
          "context": context,
        }))?;
        ls.provide_references(ctx, &params, Some(orchestrator))
          .map_err(ls_error)
      })
      .await
  }

  pub async fn provide_document_symbols(
    &self,
    module: &DocumentModule,
  ) -> Result<Option<lsp::DocumentSymbolResponse>, AnyError> {
    self
      .call(module, move |_, ls, ctx, uri| {
        ls.provide_document_symbols(ctx, uri).map_err(ls_error)
      })
      .await
  }

  pub async fn provide_document_highlights(
    &self,
    module: &DocumentModule,
    position: lsp::Position,
  ) -> Result<Option<Vec<lsp::DocumentHighlight>>, AnyError> {
    self
      .call(module, move |_, ls, ctx, uri| {
        ls.provide_document_highlights(ctx, uri, pos(position))
          .map_err(ls_error)
      })
      .await
  }

  pub async fn provide_folding_range(
    &self,
    module: &DocumentModule,
  ) -> Result<Option<Vec<lsp::FoldingRange>>, AnyError> {
    self
      .call(module, move |_, ls, ctx, uri| {
        ls.provide_folding_range(ctx, uri).map_err(ls_error)
      })
      .await
  }

  pub async fn provide_selection_ranges(
    &self,
    module: &DocumentModule,
    positions: &[lsp::Position],
  ) -> Result<Option<Vec<lsp::SelectionRange>>, AnyError> {
    let positions = positions.to_vec();
    self
      .call(module, move |shared, ls, ctx, uri| {
        let params = shared.params(serde_json::json!({
          "textDocument": { "uri": uri.0 },
          "positions": positions,
        }))?;
        ls.provide_selection_ranges(ctx, &params).map_err(ls_error)
      })
      .await
  }

  pub async fn provide_signature_help(
    &self,
    module: &DocumentModule,
    position: lsp::Position,
    context: Option<&lsp::SignatureHelpContext>,
  ) -> Result<Option<lsp::SignatureHelp>, AnyError> {
    let context = context.cloned();
    self
      .call(module, move |shared, ls, ctx, uri| {
        let context = context
          .as_ref()
          .map(|context| shared.params(serde_json::to_value(context)?))
          .transpose()?;
        ls.provide_signature_help(ctx, uri, pos(position), context.as_ref())
          .map_err(ls_error)
      })
      .await
  }

  pub async fn provide_inlay_hint(
    &self,
    module: &DocumentModule,
    range: lsp::Range,
  ) -> Result<Option<Vec<lsp::InlayHint>>, AnyError> {
    self
      .call(module, move |shared, ls, ctx, uri| {
        let params = shared.params(serde_json::json!({
          "textDocument": { "uri": uri.0 },
          "range": range,
        }))?;
        ls.provide_inlay_hint(ctx, &params).map_err(ls_error)
      })
      .await
  }

  pub async fn provide_rename(
    &self,
    module: &DocumentModule,
    position: lsp::Position,
    new_name: &str,
  ) -> Result<Option<lsp::WorkspaceEdit>, AnyError> {
    let new_name = new_name.to_string();
    self
      .call_cross(module, move |shared, ls, ctx, uri, orchestrator| {
        let params = shared.params(serde_json::json!({
          "textDocument": { "uri": uri.0 },
          "position": position,
          "newName": new_name,
        }))?;
        ls.provide_rename(ctx, &params, Some(orchestrator))
          .map_err(ls_error)
      })
      .await
  }

  pub async fn provide_prepare_call_hierarchy(
    &self,
    module: &DocumentModule,
    position: lsp::Position,
  ) -> Result<Option<Vec<lsp::CallHierarchyItem>>, AnyError> {
    self
      .call(module, move |_, ls, ctx, uri| {
        ls.provide_prepare_call_hierarchy(ctx, uri, pos(position))
          .map_err(ls_error)
      })
      .await
  }

  pub async fn provide_call_hierarchy_incoming_calls(
    &self,
    module: &DocumentModule,
    item: &lsp::CallHierarchyItem,
  ) -> Result<Option<Vec<lsp::CallHierarchyIncomingCall>>, AnyError> {
    let item = item.clone();
    self
      .call_cross_on_dispatch(
        module,
        move |shared, ls, ctx, _, orchestrator| {
          let item = shared.params(serde_json::to_value(&item)?)?;
          ls.provide_call_hierarchy_incoming_calls(
            ctx,
            &item,
            Some(orchestrator),
          )
          .map_err(ls_error)
        },
      )
      .await
  }

  pub async fn provide_call_hierarchy_outgoing_calls(
    &self,
    module: &DocumentModule,
    item: &lsp::CallHierarchyItem,
  ) -> Result<Option<Vec<lsp::CallHierarchyOutgoingCall>>, AnyError> {
    let item = item.clone();
    self
      .call_on_dispatch(module, move |shared, ls, ctx, _| {
        let item = shared.params(serde_json::to_value(&item)?)?;
        ls.provide_call_hierarchy_outgoing_calls(ctx, &item)
          .map_err(ls_error)
      })
      .await
  }
}

fn ls_error(error: lsproto::Error) -> AnyError {
  anyhow!("{}", error.message)
}

fn pos(position: lsp::Position) -> lsproto::Position {
  lsproto::Position {
    line: position.line,
    character: position.character,
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn paths_and_uris_round_trip() {
    for (uri, path) in [
      ("file:///C:/Users/x/f.ts", "c:/Users/x/f.ts"),
      ("file:///c%3A/Users/x/f.ts", "c:/Users/x/f.ts"),
      ("file:///a/file.ts", "/a/file.ts"),
    ] {
      assert_eq!(path_for_uri(uri).as_deref(), Some(path), "{uri}");
      assert_eq!(path_for_uri(&uri_for_path(path).0).as_deref(), Some(path));
    }
    assert_eq!(
      uri_for_path("c:/Users/x/f.ts").0,
      "file:///c%3A/Users/x/f.ts"
    );
    for path in [
      "/$deno/stdlib/lib.es5.d.ts",
      "/$deno/types/deno/lib.deno.ns.d.ts",
      "/$deno/remote/http/localhost_4545/subdir/mod1.ts",
    ] {
      assert_eq!(path_for_uri(&uri_for_path(path).0).as_deref(), Some(path));
    }
    let url = Url::parse("file:///C:/Users/x/f.ipynb#cell").unwrap();
    assert_eq!(path_for_url(&url).as_deref(), Some("c:/Users/x/f.ipynb"));
    assert_eq!(
      path_for_url(&Url::parse("http://localhost:4545/mod.ts").unwrap()),
      None
    );
  }

  #[test]
  fn dropping_request_cancels_attached_context() {
    let cancellation = Arc::new(Cancellation::default());
    let (ctx, cancel) = Context::background().with_cancel();
    cancellation.attach(cancel);
    assert!(ctx.err().is_none());
    drop(CancelOnDrop(cancellation));
    assert!(ctx.err().is_some());
  }

  #[test]
  fn dropped_request_cancels_context_attached_later() {
    let cancellation = Arc::new(Cancellation::default());
    drop(CancelOnDrop(cancellation.clone()));
    let (ctx, cancel) = Context::background().with_cancel();
    cancellation.attach(cancel);
    assert!(ctx.err().is_some());
  }

  #[test]
  fn deno_urls_for_paths() {
    assert_eq!(
      deno_url_for_path("c:/Users/x/f.ts").unwrap().as_str(),
      "file:///C:/Users/x/f.ts"
    );
    assert_eq!(
      deno_url_for_path("/a/file.ts").unwrap().as_str(),
      "file:///a/file.ts"
    );
    assert_eq!(deno_url_for_path("a/file.ts"), None);
  }

  #[test]
  fn remote_specifiers_for_virtual_paths() {
    let shared = Shared::default();
    let remote =
      Url::parse("http://localhost:4545/subdir/print_hello.ts").unwrap();
    shared.remote_specifiers.insert(
      "/$deno/remote/http/localhost_4545/subdir/print_hello.ts".to_string(),
      (remote.clone(), None),
    );
    for (referrer, specifier) in [
      (
        "c:/Users/x/f.ts",
        "/$deno/remote/http/localhost_4545/subdir/print_hello.js",
      ),
      (
        "/tmp/deno-cli-test/f.ts",
        "../../$deno/remote/http/localhost_4545/subdir/print_hello.js",
      ),
      (
        "/var/folders/20/x/T/deno-cli-test/f.ts",
        "../../../../../../$deno/remote/http/localhost_4545/subdir/print_hello",
      ),
    ] {
      assert_eq!(
        shared.deno_specifier_for(referrer, specifier),
        Some(remote.to_string()),
        "{referrer} {specifier}"
      );
    }
    let mut value = serde_json::json!({
      "title": "Add import from \"/$deno/remote/http/localhost_4545/subdir/print_hello.js\"",
      "newText": "import { a } from \"./a.ts\";\n",
    });
    shared.rewrite_virtual_specifiers(&mut value, "c:/Users/x/f.ts");
    assert_eq!(
      value,
      serde_json::json!({
        "title": format!("Add import from \"{remote}\""),
        "newText": "import { a } from \"./a.ts\";\n",
      })
    );
  }

  #[test]
  fn drive_path_specifiers_become_file_urls() {
    let shared = Shared::default();
    let referrer = "c:/Users/y/f.ts";
    let path = "c:/Users/x/npm/localhost_4260/pkg/1.0.0/client.js";
    let url = "file:///C:/Users/x/npm/localhost_4260/pkg/1.0.0/client.js";
    assert_eq!(
      shared.deno_specifier_for(referrer, path).as_deref(),
      Some(url)
    );
    assert_eq!(shared.deno_specifier_for("/tmp/f.ts", "/tmp/a.js"), None);
    let mut value = serde_json::json!({
      "labelDetails": { "description": path },
      "detail": format!("Add import from \"{path}\""),
      "additionalTextEdits": [
        { "newText": format!("import {{ a }} from \"{path}\";\n") },
      ],
    });
    shared.rewrite_virtual_specifiers(&mut value, referrer);
    assert_eq!(
      value,
      serde_json::json!({
        "labelDetails": { "description": url },
        "detail": format!("Add import from \"{url}\""),
        "additionalTextEdits": [
          { "newText": format!("import {{ a }} from \"{url}\";\n") },
        ],
      })
    );
  }

  #[test]
  fn rewrites_response_uris() {
    let shared = Shared::default();
    let remote = Url::parse("http://localhost:4545/mod.ts").unwrap();
    let remote_path = "/$deno/remote/http/localhost_4545/mod.ts";
    shared
      .remote_specifiers
      .insert(remote_path.to_string(), (remote.clone(), None));
    let remote_uri = remote_or_asset_url_to_uri(&remote).unwrap();
    let local_uri = uri_for_path("/tmp/x/f.ts").0;
    let mut value = serde_json::json!({
      "changes": { local_uri: [] },
      "from": {
        "name": remote_path,
        "uri": uri_for_path(remote_path).0,
      },
    });
    shared.rewrite_uris(&mut value);
    assert_eq!(
      value,
      serde_json::json!({
        "changes": { "file:///tmp/x/f.ts": [] },
        "from": { "name": remote.as_str(), "uri": remote_uri.as_str() },
      })
    );
  }
}
