// Copyright 2018-2026 the Deno authors. MIT license.

use std::collections::hash_map::DefaultHasher;
use std::hash::Hash;
use std::hash::Hasher;
use std::sync::Arc;
use std::sync::LazyLock;

use deno_core::serde_json;
use deno_core::url::Url;
use tsrs_core::P;
use tsrs_core::alloc_str;
use tsrs_core::tspath;
use tsrs_module::ResolvedModule;
use tsrs_tsoptions::ParseConfigHost;
use tsrs_tsoptions::ParsedCommandLine;
use tsrs_vfs::Entries;
use tsrs_vfs::FS;
use tsrs_vfs::FileInfo;
use tsrs_vfs::FileMode;

pub const VIRTUAL_ROOT: &str = "/$deno";
pub const REMOTE_ROOT: &str = "/$deno/remote/";
pub const TYPES_ROOT: &str = "/$deno/types";
const TYPES_PACKAGE_DIR: &str = "/$deno/types/deno";
pub const TYPES_FILE: &str = "/$deno/types/deno/index.d.ts";
const TYPES_LIB_PREFIX: &str = "/$deno/types/deno/lib.";
pub const BUNDLED_LIB_PREFIX: &str = "bundled:///libs/";
pub const ASSET_PREFIX: &str = "asset:///";
pub const LIBS_ROOT: &str = "/$deno/libs/";
pub const CONFIG_FILE: &str = "/$deno/tsconfig.json";
pub const STACK_SIZE: usize = 512 << 20;
pub const STOCK_LIBS_ROOT: &str = "/$deno/stdlib";
pub const STOCK_LIBS_DIR: &str = "/$deno/stdlib/";
pub const TYPES_LIB_DIR: &str = "/$deno/types/deno/";

fn is_deno_stock_lib(name: &str) -> bool {
  (name.starts_with("lib.dom.") || name.starts_with("lib.webworker."))
    && crate::tsc::LAZILY_LOADED_STATIC_ASSETS.contains_key(name)
}

pub fn asset_virtual_path(name: &str) -> String {
  if name.starts_with("lib.deno.") {
    format!("{TYPES_LIB_DIR}{name}")
  } else {
    format!("{STOCK_LIBS_DIR}{name}")
  }
}

pub fn virtual_stat(path: &str, file_exists: bool) -> Option<FileInfo> {
  let name = path.rsplit('/').next().unwrap_or_default().to_string();
  if file_exists {
    return Some(FileInfo {
      name,
      size: 0,
      mode: FileMode::None,
      mod_time: None,
    });
  }
  if is_virtual_directory(path) {
    return Some(FileInfo {
      name,
      size: 0,
      mode: FileMode::Dir,
      mod_time: None,
    });
  }
  None
}

pub fn read_only(path: &str) -> Result<(), String> {
  Err(format!("{path} is read-only"))
}

pub fn resolved_module(path: &str) -> P<ResolvedModule> {
  P::new(ResolvedModule {
    extension: tspath::try_get_extension_from_path(path),
    is_external_library_import: path.contains("/node_modules/"),
    resolved_file_name: alloc_str(path),
    is_custom_resolution: true,
    ..Default::default()
  })
}

pub fn remote_virtual_path(url: &Url) -> String {
  let mut path = format!("{REMOTE_ROOT}{}/", url.scheme());
  if let Some(host) = url.host_str() {
    path.push_str(host);
    if let Some(port) = url.port() {
      path.push_str(&format!("_{port}"));
    }
  }
  path.push_str(url.path());
  if let Some(query) = url.query() {
    let mut hasher = DefaultHasher::new();
    query.hash(&mut hasher);
    path.push_str(&format!("_{:x}", hasher.finish()));
  }
  if let Some(fragment) = url.fragment() {
    path.push_str(&format!("${fragment}"));
  }
  path
}

pub fn bundled_fs() -> Arc<dyn FS> {
  static FS: LazyLock<Arc<dyn FS>> = LazyLock::new(|| {
    Arc::new(tsrs_vfs::bundled::wrap_fs(tsrs_vfs::osvfs::fs()))
  });
  FS.clone()
}

fn bundled_lib_path(name: &str) -> String {
  format!("{BUNDLED_LIB_PREFIX}{name}")
}

pub fn stock_lib_exists(path: &str) -> bool {
  let Some(name) = path.strip_prefix(STOCK_LIBS_DIR) else {
    return false;
  };
  is_deno_stock_lib(name) || bundled_fs().file_exists(&bundled_lib_path(name))
}

pub fn stock_lib_text(path: &str) -> Option<String> {
  let name = path.strip_prefix(STOCK_LIBS_DIR)?;
  if is_deno_stock_lib(name) {
    let asset = crate::tsc::LAZILY_LOADED_STATIC_ASSETS.get(name)?;
    return Some(asset.source.as_str().to_string());
  }
  bundled_fs().read_file(&bundled_lib_path(name))
}

pub fn bundled_lib_text(name: &str) -> Option<&'static str> {
  if name.starts_with("lib.deno.") || is_deno_stock_lib(name) {
    return None;
  }
  let text = bundled_fs().read_file(&bundled_lib_path(name))?;
  Some(Box::leak(text.into_boxed_str()))
}

pub fn types_root_for(compiler_options: &serde_json::Value) -> String {
  let libs = match compiler_options.get("lib").and_then(|lib| lib.as_array()) {
    Some(libs) => libs
      .iter()
      .filter_map(|lib| lib.as_str())
      .map(|lib| lib.to_ascii_lowercase())
      .filter(|lib| lib.starts_with("deno."))
      .collect::<Vec<_>>(),
    None => vec!["deno.window".to_string(), "deno.unstable".to_string()],
  };
  if libs.is_empty() {
    return format!("{LIBS_ROOT}none");
  }
  format!("{LIBS_ROOT}{}", libs.join("+"))
}

pub fn deno_lib_reference_path(lib_name: &str) -> Option<String> {
  let lib = lib_name.to_ascii_lowercase();
  if !lib.starts_with("deno.") {
    return None;
  }
  crate::tsc::LAZILY_LOADED_STATIC_ASSETS
    .contains_key(format!("lib.{lib}.d.ts").as_str())
    .then(|| format!("{TYPES_LIB_PREFIX}{lib}.d.ts"))
}

pub fn libs_index_key(path: &str) -> Option<&str> {
  path
    .strip_prefix(LIBS_ROOT)?
    .strip_suffix("/deno/index.d.ts")
}

pub fn read_virtual_types(path: &str) -> Option<String> {
  if path == TYPES_FILE {
    return Some(types_index_text(&["deno.window", "deno.unstable"]));
  }
  if let Some(key) = libs_index_key(path) {
    let libs = key
      .split('+')
      .filter(|lib| *lib != "none")
      .collect::<Vec<_>>();
    return Some(types_index_text(&libs));
  }
  if let Some(text) = stock_lib_text(path) {
    return Some(text);
  }
  types_lib_text(path)
}

pub fn virtual_types_entries(path: &str) -> Entries {
  let path = path.trim_end_matches('/');
  let libs_depth = path
    .strip_prefix(LIBS_ROOT)
    .map(|rest| rest.split('/').count());
  if path == TYPES_ROOT || libs_depth == Some(1) {
    return Entries {
      directories: vec!["deno".to_string()],
      ..Default::default()
    };
  }
  if path == TYPES_PACKAGE_DIR
    || (libs_depth == Some(2) && path.ends_with("/deno"))
  {
    return Entries {
      files: vec!["index.d.ts".to_string()],
      ..Default::default()
    };
  }
  Entries::default()
}

fn types_index_text(libs: &[&str]) -> String {
  let mut text = String::new();
  for lib in libs {
    text.push_str(&format!(
      "/// <reference path=\"{TYPES_LIB_PREFIX}{lib}.d.ts\" />\n"
    ));
  }
  text.push_str(
    "declare module \"*.css\" {\n  const stylesheet: CSSStyleSheet;\n  export default stylesheet;\n}\n",
  );
  text
}

fn types_lib_text(path: &str) -> Option<String> {
  let name = path.strip_prefix(TYPES_LIB_DIR)?;
  let asset = crate::tsc::LAZILY_LOADED_STATIC_ASSETS.get(name)?;
  Some(
    asset
      .source
      .as_str()
      .split('\n')
      .map(|line| {
        let trimmed = line.trim_start();
        if trimmed.starts_with("/// <reference no-default-lib") {
          return String::new();
        }
        if let Some(rest) = trimmed.strip_prefix("/// <reference lib=\"") {
          let lib = rest.split('"').next().unwrap_or_default();
          if lib.starts_with("deno.") || lib == "node" {
            return format!(
              "/// <reference path=\"{TYPES_LIB_PREFIX}{lib}.d.ts\" />"
            );
          }
          return String::new();
        }
        line.to_string()
      })
      .collect::<Vec<_>>()
      .join("\n"),
  )
}

pub fn is_virtual(path: &str) -> bool {
  path == VIRTUAL_ROOT
    || path
      .strip_prefix(VIRTUAL_ROOT)
      .is_some_and(|rest| rest.starts_with('/'))
}

pub fn is_virtual_directory(path: &str) -> bool {
  let path = path.trim_end_matches('/');
  path == VIRTUAL_ROOT
    || path == STOCK_LIBS_ROOT
    || path == TYPES_ROOT
    || path == TYPES_PACKAGE_DIR
    || path.strip_prefix(LIBS_ROOT).is_some_and(|rest| {
      let parts = rest.split('/').collect::<Vec<_>>();
      parts.len() == 1 || (parts.len() == 2 && parts[1] == "deno")
    })
    || path.strip_prefix(TYPES_LIB_DIR).is_some_and(|name| {
      !name
        .rsplit('/')
        .next()
        .is_some_and(|name| name.contains('.'))
    })
    || (format!("{path}/").starts_with(REMOTE_ROOT)
      && !path
        .rsplit('/')
        .next()
        .is_some_and(|name| name.contains('.')))
}

pub fn parse_config(
  fs: Arc<dyn FS>,
  cwd: String,
  config_text: &str,
) -> ParsedCommandLine {
  let (config, _) = tsrs_tsoptions::parse_config_file_text_to_json(
    CONFIG_FILE,
    tspath::Path::from(CONFIG_FILE),
    config_text,
  );
  tsrs_tsoptions::parse_json_config_file_content(
    config,
    &ConfigHost { fs, cwd },
    VIRTUAL_ROOT,
    None,
    CONFIG_FILE,
    &[],
    None,
  )
}

struct ConfigHost {
  fs: Arc<dyn FS>,
  cwd: String,
}

impl ParseConfigHost for ConfigHost {
  fn fs(&self) -> &dyn FS {
    &*self.fs
  }

  fn get_current_directory(&self) -> &str {
    &self.cwd
  }
}
