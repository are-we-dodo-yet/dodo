// Copyright 2018-2026 the Deno authors. MIT license.

use std::collections::HashMap;
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Duration;
use std::time::Instant;

use deno_core::anyhow;
use deno_core::error::AnyError;
use deno_core::serde_json::Value;
use tsrs_core::P;
use tsrs_core::tspath;
use tsrs_execute::tsc::ExitStatus;
use tsrs_execute::tsc::System;
use tsrs_vfs::FS;

use crate::tsc::Diagnostic;
use crate::tsc::DiagnosticCategory;
use crate::tsc::Position;

const CHECK_THREAD_STACK_SIZE: usize = 512 << 20;

pub fn typescript_version() -> &'static str {
  tsrs_core::version()
}

pub struct NativeCheckOutput {
  pub diagnostics: Vec<Diagnostic>,
  pub internal_failure: bool,
  pub output: String,
}

type DiagnosticSink = Box<dyn Fn(P<tsrs_ast::Diagnostic>) + Send + Sync>;

struct CheckSys {
  fs: Arc<dyn FS>,
  default_library_path: String,
  cwd: String,
  start: Instant,
  output: Mutex<String>,
  sink: DiagnosticSink,
}

impl System for CheckSys {
  fn fs(&self) -> Arc<dyn FS> {
    Arc::clone(&self.fs)
  }

  fn default_library_path(&self) -> &str {
    &self.default_library_path
  }

  fn get_current_directory(&self) -> &str {
    &self.cwd
  }

  fn write(&self, text: &str) {
    self.output.lock().unwrap().push_str(text);
  }

  fn flush(&self) {}

  fn write_output_is_tty(&self) -> bool {
    false
  }

  fn get_environment_variable(&self, name: &str) -> Option<String> {
    std::env::var(name).ok()
  }

  fn spawn(
    &self,
    command: &[String],
    dir: &str,
    stderr: Option<Box<dyn Write + Send>>,
  ) -> Result<tsrs_execute::tsc::ReadWriteCloser, String> {
    tsrs_contentmapper::spawn_process(command, dir, stderr)
  }

  fn write_error(&self, text: &str) {
    self.output.lock().unwrap().push_str(text);
  }

  fn now(&self) -> Instant {
    Instant::now()
  }

  fn since_start(&self) -> Duration {
    self.start.elapsed()
  }

  fn diagnostic_sink(
    &self,
  ) -> Option<&(dyn Fn(P<tsrs_ast::Diagnostic>) + Sync)> {
    Some(&*self.sink)
  }
}

/// Type-check the project described by `tsconfig_path` with the embedded
/// TypeScript compiler and return its diagnostics, remapped onto the
/// specifiers the user wrote.
pub async fn run_native_tsc(
  tsconfig_path: &Path,
  project_root: &Path,
) -> Result<NativeCheckOutput, AnyError> {
  let tsconfig_path = tsconfig_path.to_path_buf();
  let project_root = project_root.to_path_buf();
  let (tx, rx) = tokio::sync::oneshot::channel();
  std::thread::Builder::new()
    .name("tsc".to_string())
    .stack_size(CHECK_THREAD_STACK_SIZE)
    .spawn(move || {
      let _ = tx.send(run_native_tsc_sync(&tsconfig_path, &project_root));
    })
    .map_err(|e| anyhow::anyhow!("failed to start the type checker: {e}"))?;
  rx.await
    .map_err(|_| anyhow::anyhow!("the type checker exited unexpectedly"))
}

fn run_native_tsc_sync(
  tsconfig_path: &Path,
  project_root: &Path,
) -> NativeCheckOutput {
  // Reverse map (mirror path -> original URL) so remote diagnostics render the
  // specifier the user wrote, with the correct scheme and port.
  let remote_map = build_remote_url_map(project_root);
  let diagnostics: Arc<Mutex<Vec<Diagnostic>>> = Default::default();
  let sink: DiagnosticSink = {
    let diagnostics = diagnostics.clone();
    let project_root = project_root.to_path_buf();
    Box::new(move |d| {
      diagnostics
        .lock()
        .unwrap()
        .push(convert_diagnostic(&d, &|path| {
          remap_path(path, &project_root, &remote_map)
        }));
    })
  };
  let sys: &'static CheckSys = Box::leak(Box::new(CheckSys {
    fs: Arc::new(tsrs_vfs::bundled::wrap_fs(tsrs_vfs::osvfs::fs())),
    default_library_path: tsrs_vfs::bundled::default_lib_path(),
    cwd: tspath::normalize_path(&project_root.to_string_lossy()),
    start: Instant::now(),
    output: Default::default(),
    sink,
  }));
  let result = tsrs_execute::execute::command_line(
    sys,
    vec![
      "--project".to_string(),
      tsconfig_path.to_string_lossy().replace('\\', "/"),
      "--noEmit".to_string(),
    ],
  );
  let mut diagnostics = std::mem::take(&mut *diagnostics.lock().unwrap());

  // `--all` type-checks remote modules for genuine type errors, but Deno doesn't
  // apply the `noImplicitOverride` style rule to code that isn't the user's, so
  // drop override-modifier diagnostics (the TS411x family) reported in a
  // non-local (remote/jsr/npm) module. Local `file://` modules keep them.
  let reported = diagnostics.len();
  diagnostics.retain(|d| {
    // TS4114..=4116 are the `noImplicitOverride` family (a Deno default we don't
    // apply to code that isn't the user's). TS4113 ("member cannot have an
    // 'override' modifier because it is not declared in the base class") is an
    // unconditional error and must never be dropped.
    !matches!(d.code, 4114..=4116)
      || d
        .file_name
        .as_deref()
        .is_none_or(|f| f.starts_with("file:"))
  });

  NativeCheckOutput {
    internal_failure: result.status != ExitStatus::Success && reported == 0,
    diagnostics,
    output: std::mem::take(&mut *sys.output.lock().unwrap()),
  }
}

fn flatten_message(d: &tsrs_ast::Diagnostic, level: usize, out: &mut String) {
  if level > 0 {
    out.push('\n');
    out.push_str(&"  ".repeat(level));
  }
  out.push_str(&d.localize());
  for next in d.message_chain() {
    flatten_message(next, level + 1, out);
  }
}

pub fn convert_diagnostic(
  d: &tsrs_ast::Diagnostic,
  file_name_for_path: &dyn Fn(&str) -> String,
) -> Diagnostic {
  let mut message_text = String::new();
  flatten_message(d, 0, &mut message_text);
  let mut file_name = None;
  let mut start = None;
  let mut end = None;
  let mut source_line = None;
  if let Some(file) = d.file() {
    let text = file.text();
    let len = text.len() as u32;
    let pos = d.pos().unwrap_or(0).min(len);
    let end_pos = d.end().unwrap_or(pos).min(len).max(pos);
    let (start_line, start_char) =
      tsrs_scanner::get_ecma_line_and_utf16_character_of_position(&*file, pos);
    let (end_line, end_char) =
      tsrs_scanner::get_ecma_line_and_utf16_character_of_position(
        &*file, end_pos,
      );
    let line_map = file.ecma_line_map();
    if let Some(&line_start) = line_map.get(start_line) {
      let line_end = line_map
        .get(start_line + 1)
        .map_or(text.len(), |&next| next as usize);
      source_line = Some(
        text[line_start as usize..line_end]
          .trim_end_matches(['\n', '\r'])
          .to_string(),
      );
    }
    file_name = Some(file_name_for_path(file.file_name()));
    start = Some(Position {
      line: start_line as u64,
      character: start_char as u64,
    });
    end = Some(Position {
      line: end_line as u64,
      character: end_char as u64,
    });
  }
  Diagnostic {
    category: match d.category() {
      tsrs_diagnostics::Category::Warning => DiagnosticCategory::Warning,
      tsrs_diagnostics::Category::Error => DiagnosticCategory::Error,
      tsrs_diagnostics::Category::Suggestion => DiagnosticCategory::Suggestion,
      tsrs_diagnostics::Category::Message => DiagnosticCategory::Message,
    },
    code: d.code().max(0) as u64,
    start,
    end,
    original_source_start: None,
    message_text: Some(message_text),
    message_chain: None,
    source: None,
    source_line,
    file_name,
    related_information: None,
    reports_deprecated: None,
    reports_unnecessary: None,
    other: Default::default(),
    missing_specifier: None,
  }
}

/// Build a reverse map from a mirror-relative path (the part after
/// `.deno/remote/`, i.e. `<host>__<port>/<path>`) to the original `http(s):`
/// URL, read from the generated tsconfig's `paths`. The mirror layout doesn't
/// encode the URL scheme, so this recovers the exact specifier (scheme + port)
/// for diagnostic display. Returns an empty map if the config can't be read.
fn build_remote_url_map(project_root: &Path) -> HashMap<String, String> {
  let config = project_root.join(".deno").join("tsconfig.json");
  let Ok(text) = std::fs::read_to_string(&config) else {
    return HashMap::new();
  };
  let Ok(value) = deno_core::serde_json::from_str::<Value>(&text) else {
    return HashMap::new();
  };
  build_remote_url_map_from_config(&value)
}

/// The pure mapping used by [`build_remote_url_map`]: given a parsed generated
/// tsconfig, extract the `http(s):` `paths` entries as `<mirror-rel> -> <url>`.
/// Split out so it can be unit-tested without touching the filesystem.
fn build_remote_url_map_from_config(config: &Value) -> HashMap<String, String> {
  let mut map = HashMap::new();
  let Some(paths) = config
    .get("compilerOptions")
    .and_then(|c| c.get("paths"))
    .and_then(|p| p.as_object())
  else {
    return map;
  };
  for (url, targets) in paths {
    if !(url.starts_with("http://") || url.starts_with("https://")) {
      continue;
    }
    if let Some(rel) = targets
      .as_array()
      .and_then(|a| a.first())
      .and_then(|v| v.as_str())
      .and_then(|t| t.strip_prefix("./remote/"))
    {
      map.insert(rel.to_string(), url.clone());
    }
  }
  map
}

/// Best-effort remap of a path reported by the native compiler back onto the
/// original module specifier. `deno check` runs tsc against a generated
/// tsconfig whose `paths` point jsr:/http(s): dependencies into mirror
/// directories, so the compiler reports those mirror paths rather than the
/// specifiers the user wrote.
fn remap_path(
  raw: &str,
  project_root: &Path,
  remote_map: &HashMap<String, String>,
) -> String {
  let normalized = raw.replace('\\', "/");

  // http(s): dependencies mirrored under `.deno/remote/<host>/<path>`. The
  // mirror layout drops the URL scheme (and encodes `:port` as `__port`), so
  // recover the exact original URL from the generated tsconfig's `paths`; fall
  // back to a best-effort `https://` reconstruction when it isn't found.
  if let Some(rest) = normalized.split(".deno/remote/").nth(1) {
    if let Some(url) = remote_map.get(rest) {
      return url.clone();
    }
    return format!("https://{rest}");
  }

  // jsr: dependencies installed under `node_modules/@jsr/<scope>__<name>/...`.
  if let Some(rest) = normalized.split("node_modules/@jsr/").nth(1)
    && let Some((pkg, sub)) = rest.split_once('/')
    && let Some((scope, name)) = pkg.split_once("__")
  {
    return format!("jsr:@{scope}/{name}/{sub}");
  }

  // Other npm dependencies under `node_modules/<pkg>/...`.
  if let Some(rest) = normalized.split("node_modules/").nth(1) {
    return format!("npm:{rest}");
  }

  // A file in the project itself. tsc reports it relative to the project root
  // (the process cwd); render it as an absolute `file://` URL like the rest of
  // Deno's diagnostics.
  let path = Path::new(raw);
  let absolute = if path.is_absolute() {
    path.to_path_buf()
  } else {
    project_root.join(path)
  };
  match deno_path_util::url_from_file_path(&absolute) {
    Ok(url) => url.to_string(),
    Err(_) => raw.to_string(),
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn remap_path_variants() {
    // Absolute temp dir so the local-file case yields a valid `file://` URL on
    // Windows (the mirror cases below are pure string transforms).
    let root = std::env::temp_dir();
    let root = root.as_path();
    let empty = HashMap::new();
    assert_eq!(
      remap_path(
        ".deno/remote/html.spec.whatwg.org/entities.json",
        root,
        &empty
      ),
      "https://html.spec.whatwg.org/entities.json"
    );
    // With a reverse map, the exact URL (scheme + port) is recovered.
    let mut remote_map = HashMap::new();
    remote_map.insert(
      "localhost__4545/subdir/type_error.ts".to_string(),
      "http://localhost:4545/subdir/type_error.ts".to_string(),
    );
    assert_eq!(
      remap_path(
        ".deno/remote/localhost__4545/subdir/type_error.ts",
        root,
        &remote_map
      ),
      "http://localhost:4545/subdir/type_error.ts"
    );
    assert_eq!(
      remap_path("node_modules/@jsr/std__assert/mod.ts", root, &empty),
      "jsr:@std/assert/mod.ts"
    );
    assert_eq!(
      remap_path("node_modules/chalk/index.d.ts", root, &empty),
      "npm:chalk/index.d.ts"
    );
    // A backslash-separated jsr mirror path (Windows form) still remaps.
    assert_eq!(
      remap_path("node_modules\\@jsr\\std__fmt/colors.ts", root, &empty),
      "jsr:@std/fmt/colors.ts"
    );
    // A project-local file becomes an absolute file URL.
    let mapped = remap_path("src/mod.ts", root, &empty);
    assert!(mapped.starts_with("file://"), "{mapped}");
    assert!(mapped.ends_with("/src/mod.ts"), "{mapped}");
  }

  #[test]
  fn build_remote_url_map_reads_http_paths() {
    // Only `http(s):` keys whose target lives under `./remote/` are extracted,
    // keyed by the mirror-relative path; other `paths` entries are ignored.
    let config = deno_core::serde_json::json!({
      "compilerOptions": {
        "paths": {
          "https://deno.land/std/fmt/colors.ts": [
            "./remote/deno.land/std/fmt/colors.ts"
          ],
          "http://localhost:4545/mod.ts": ["./remote/localhost__4545/mod.ts"],
          "npm:chalk": ["./npm/chalk"],
        }
      }
    });
    let map = build_remote_url_map_from_config(&config);
    assert_eq!(map.len(), 2);
    assert_eq!(
      map.get("deno.land/std/fmt/colors.ts").map(String::as_str),
      Some("https://deno.land/std/fmt/colors.ts")
    );
    assert_eq!(
      map.get("localhost__4545/mod.ts").map(String::as_str),
      Some("http://localhost:4545/mod.ts")
    );
  }

  #[test]
  fn build_remote_url_map_no_paths() {
    let config = deno_core::serde_json::json!({ "compilerOptions": {} });
    assert!(build_remote_url_map_from_config(&config).is_empty());
  }
}
