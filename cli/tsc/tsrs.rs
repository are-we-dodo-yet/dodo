// Copyright 2018-2026 the Deno authors. MIT license.

use std::collections::BTreeMap;
use std::collections::HashMap;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::SystemTime;

use deno_core::ModuleSpecifier;
use deno_core::serde_json;
use deno_graph::ModuleGraph;
use deno_path_util::url_to_file_path;
use node_resolver::ResolutionMode;
use tsrs_compiler::CompilerHost;
use tsrs_compiler::ProgramLike;
use tsrs_compiler::ProgramOptions;
use tsrs_core::ModuleKind;
use tsrs_core::P;
use tsrs_core::context::Context;
use tsrs_core::tspath;
use tsrs_module::DiagAndArgs;
use tsrs_module::ResolutionData;
use tsrs_module::ResolvedModule;
use tsrs_module::ResolvedProjectReference;
use tsrs_module::ResolvedTypeReferenceDirective;
use tsrs_module::Resolver;
use tsrs_vfs::Entries;
use tsrs_vfs::FS;
use tsrs_vfs::FileInfo;

use super::Diagnostics;
use super::ExecError;
use super::Request;
use super::RequestNpmState;
use super::Response;
use super::Stats;
use super::vfs::CONFIG_FILE;
use super::vfs::LIBS_ROOT;
use super::vfs::REMOTE_ROOT;
use super::vfs::STACK_SIZE;
use super::vfs::STOCK_LIBS_ROOT;
use super::vfs::TYPES_LIB_DIR;
use super::vfs::deno_lib_reference_path;
use super::vfs::is_virtual;
use super::vfs::is_virtual_directory;
use super::vfs::parse_config;
use super::vfs::read_only;
use super::vfs::read_virtual_types;
use super::vfs::remote_virtual_path;
use super::vfs::resolved_module;
use super::vfs::types_root_for;
use super::vfs::virtual_stat;
use super::vfs::virtual_types_entries;
use crate::args::TypeCheckMode;

const BUILD_INFO_FILE: &str = "/$deno/tsconfig.tsbuildinfo";

struct State {
  graph: Arc<ModuleGraph>,
  maybe_npm: Option<RequestNpmState>,
  current_dir: PathBuf,
  remapped: Mutex<HashMap<String, ModuleSpecifier>>,
  specifiers_by_path: Mutex<HashMap<String, String>>,
  loaded: Mutex<HashMap<String, LoadedFile>>,
}

struct LoadedFile {
  is_cjs: bool,
  text: Option<String>,
}

impl State {
  fn path_for_specifier(
    &self,
    specifier: &str,
    extension: Option<&str>,
  ) -> String {
    let mut path = match ModuleSpecifier::parse(specifier) {
      Ok(url) if url.scheme() == "file" => match url_to_file_path(&url) {
        Ok(path) => {
          let mut path = path.to_string_lossy().replace('\\', "/");
          if let Some(fragment) = url.fragment() {
            path.push_str(&format!("${fragment}"));
          }
          path
        }
        Err(_) => format!("{REMOTE_ROOT}file{}", url.path()),
      },
      Ok(url) => remote_virtual_path(&url),
      Err(_) => format!("{REMOTE_ROOT}other/{specifier}"),
    };
    if let Some(extension) = extension
      && !path.ends_with(extension)
    {
      path.push_str(extension);
    }
    self
      .specifiers_by_path
      .lock()
      .unwrap()
      .insert(path.clone(), specifier.to_string());
    path
  }

  fn specifier_for_path(&self, path: &str) -> Option<String> {
    if let Some(name) = path.strip_prefix(TYPES_LIB_DIR)
      && name != "index.d.ts"
    {
      return Some(format!("asset:///{name}"));
    }
    self.specifiers_by_path.lock().unwrap().get(path).cloned()
  }

  fn load_response(&self, path: &str) -> Option<super::LoadResponse> {
    let specifier = self.specifier_for_path(path)?;
    let remapped = self.remapped.lock().unwrap();
    super::load_for_tsc(
      &specifier,
      self.maybe_npm.as_ref(),
      &self.current_dir,
      &self.graph,
      &remapped,
    )
    .ok()
    .flatten()
  }

  fn load(&self, path: &str) -> Option<String> {
    let cached = self
      .loaded
      .lock()
      .unwrap()
      .get_mut(path)
      .and_then(|file| file.text.take());
    if cached.is_some() {
      return cached;
    }
    let response = self.load_response(path)?;
    self.loaded.lock().unwrap().insert(
      path.to_string(),
      LoadedFile {
        is_cjs: response.is_cjs,
        text: None,
      },
    );
    Some(response.data)
  }

  fn is_cjs(&self, path: &str) -> Option<bool> {
    if let Some(file) = self.loaded.lock().unwrap().get(path) {
      return Some(file.is_cjs);
    }
    let response = self.load_response(path)?;
    self.loaded.lock().unwrap().insert(
      path.to_string(),
      LoadedFile {
        is_cjs: response.is_cjs,
        text: (!is_virtual(path)).then_some(response.data),
      },
    );
    Some(response.is_cjs)
  }

  fn resolve(
    &self,
    module_name: &str,
    containing_file: &str,
    is_cjs: bool,
    type_attribute: Option<&str>,
  ) -> Option<P<ResolvedModule>> {
    let referrer_specifier = self.specifier_for_path(containing_file)?;
    let mut remapped = self.remapped.lock().unwrap();
    let referrer = remapped
      .get(&referrer_specifier)
      .cloned()
      .or_else(|| ModuleSpecifier::parse(&referrer_specifier).ok())?;
    let referrer_module = self.graph.get(&referrer);
    let (specifier, extension) = super::resolve_specifier_for_tsc(
      module_name.to_string(),
      &referrer,
      &self.graph,
      if is_cjs {
        ResolutionMode::Require
      } else {
        ResolutionMode::Import
      },
      self.maybe_npm.as_ref(),
      referrer_module,
      &mut remapped,
    )
    .ok()?;
    drop(remapped);
    if specifier == super::MISSING_DEPENDENCY_SPECIFIER {
      return None;
    }
    let (specifier, extension) =
      match type_attribute.and_then(|type_attribute| {
        super::append_raw_import_fragment(&specifier, type_attribute)
      }) {
        Some(specifier) => (specifier, Some(".ts")),
        None => (specifier, extension),
      };
    let extension = extension?;
    let path = self.path_for_specifier(&specifier, Some(extension));
    let path = if path.contains("/node_modules/") {
      sibling_declaration_path(&path).unwrap_or(path)
    } else {
      path
    };
    Some(resolved_module(&path))
  }
}

fn sibling_declaration_path(path: &str) -> Option<String> {
  let (stem, extension) =
    [(".mjs", ".d.mts"), (".cjs", ".d.cts"), (".js", ".d.ts")]
      .iter()
      .find_map(|(js, declaration)| {
        path.strip_suffix(js).map(|stem| (stem, *declaration))
      })?;
  let candidate = format!("{stem}{extension}");
  std::path::Path::new(&candidate)
    .exists()
    .then_some(candidate)
}

struct GraphFs {
  state: Arc<State>,
  config_text: String,
  build_info: Option<String>,
  inner: Arc<dyn FS>,
}

impl GraphFs {
  fn is_known(&self, path: &str) -> bool {
    self.state.specifier_for_path(path).is_some()
  }

  fn read_virtual(&self, path: &str) -> Option<String> {
    if path == CONFIG_FILE {
      return Some(self.config_text.clone());
    }
    if path == BUILD_INFO_FILE {
      return self.build_info.clone();
    }
    if path.ends_with("/lib.node.d.ts")
      && let Some(text) = self.state.load(path)
      && let Some(start) = text.find("<reference path=\"file://")
    {
      let url = text[start + "<reference path=\"".len()..]
        .split('"')
        .next()
        .and_then(|url| ModuleSpecifier::parse(url).ok())
        .and_then(|url| url_to_file_path(&url).ok())?;
      return Some(format!(
        "/// <reference path=\"{}\" />\n",
        url.to_string_lossy().replace('\\', "/")
      ));
    }
    read_virtual_types(path).or_else(|| self.state.load(path))
  }
}

impl FS for GraphFs {
  fn use_case_sensitive_file_names(&self) -> bool {
    self.inner.use_case_sensitive_file_names()
  }

  fn file_exists(&self, path: &str) -> bool {
    if is_virtual(path) {
      return self.read_virtual(path).is_some();
    }
    self.is_known(path) || self.inner.file_exists(path)
  }

  fn read_file(&self, path: &str) -> Option<String> {
    if is_virtual(path) {
      return self.read_virtual(path);
    }
    if self.is_known(path)
      && let Some(text) = self.state.load(path)
    {
      return Some(text);
    }
    self.inner.read_file(path)
  }

  fn write_file(&self, path: &str, _data: &str) -> Result<(), String> {
    read_only(path)
  }

  fn append_file(&self, path: &str, _data: &str) -> Result<(), String> {
    read_only(path)
  }

  fn remove(&self, path: &str) -> Result<(), String> {
    read_only(path)
  }

  fn chtimes(
    &self,
    path: &str,
    _a_time: SystemTime,
    _m_time: SystemTime,
  ) -> Result<(), String> {
    read_only(path)
  }

  fn directory_exists(&self, path: &str) -> bool {
    if is_virtual(path) {
      return is_virtual_directory(path);
    }
    self.inner.directory_exists(path)
  }

  fn get_accessible_entries(&self, path: &str) -> Entries {
    if is_virtual(path) {
      return virtual_types_entries(path);
    }
    self.inner.get_accessible_entries(path)
  }

  fn stat(&self, path: &str) -> Option<FileInfo> {
    if is_virtual(path) || self.is_known(path) {
      return virtual_stat(path, self.file_exists(path));
    }
    self.inner.stat(path)
  }

  fn realpath(&self, path: &str) -> String {
    if is_virtual(path) || self.is_known(path) {
      return path.to_string();
    }
    self.inner.realpath(path)
  }
}

struct GraphResolver {
  state: Arc<State>,
  fallback: Box<dyn Resolver>,
}

impl Resolver for GraphResolver {
  fn resolve_module_name(
    &self,
    module_name: &str,
    containing_file: &str,
    resolution_mode: tsrs_core::ResolutionMode,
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
    resolution_mode: tsrs_core::ResolutionMode,
    redirected_reference: Option<&dyn ResolvedProjectReference>,
  ) -> Result<(P<ResolvedModule>, Vec<DiagAndArgs>), String> {
    if let Some(resolved) = self.state.resolve(
      module_name,
      containing_file,
      resolution_mode == ModuleKind::COMMON_JS,
      type_attribute,
    ) {
      return Ok((resolved, Vec::new()));
    }
    if self.state.specifier_for_path(containing_file).is_some()
      && !containing_file.contains("/node_modules/")
    {
      return Ok((P::new(ResolvedModule::default()), Vec::new()));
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
    resolution_mode: tsrs_core::ResolutionMode,
  ) -> Result<(P<ResolvedModule>, Vec<DiagAndArgs>), String> {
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
    resolution_mode: tsrs_core::ResolutionMode,
    redirected_reference: Option<&dyn ResolvedProjectReference>,
  ) -> (P<ResolvedTypeReferenceDirective>, Vec<DiagAndArgs>) {
    self.fallback.resolve_type_reference_directive(
      type_reference_directive_name,
      containing_file,
      resolution_mode,
      redirected_reference,
    )
  }

  fn get_resolution_data(&self) -> P<ResolutionData> {
    self.fallback.get_resolution_data()
  }

  fn resolve_lib_reference(&self, lib_name: &str) -> Option<String> {
    deno_lib_reference_path(lib_name)
  }

  fn get_implied_node_format(
    &self,
    file_name: &str,
  ) -> Option<tsrs_core::ResolutionMode> {
    self.state.is_cjs(file_name).map(|is_cjs| {
      if is_cjs {
        ModuleKind::COMMON_JS
      } else {
        ModuleKind::ES_NEXT
      }
    })
  }
}

pub fn ambient_module_names(
  program: &tsrs_compiler::Program,
  ctx: &Context,
) -> Vec<String> {
  program
    .get_type_checker(ctx)
    .get_ambient_modules()
    .iter()
    .map(|symbol| symbol.name().trim_matches('"').to_string())
    .collect()
}

pub fn exec(
  request: Request,
  root_names: Vec<String>,
  remapped_specifiers: HashMap<String, ModuleSpecifier>,
) -> Result<Response, ExecError> {
  std::thread::Builder::new()
    .name("tsc".to_string())
    .stack_size(STACK_SIZE)
    .spawn(move || exec_inner(request, root_names, remapped_specifiers))
    .map_err(|_| ExecError::ThreadFailed)?
    .join()
    .map_err(|_| ExecError::ThreadFailed)
}

fn exec_inner(
  request: Request,
  root_names: Vec<String>,
  remapped_specifiers: HashMap<String, ModuleSpecifier>,
) -> Response {
  let cwd = tspath::normalize_path(&request.initial_cwd.to_string_lossy());
  let state = Arc::new(State {
    graph: request.graph.clone(),
    maybe_npm: request.maybe_npm,
    current_dir: request.initial_cwd.clone(),
    remapped: Mutex::new(remapped_specifiers),
    specifiers_by_path: Default::default(),
    loaded: Default::default(),
  });

  let root_paths = root_names
    .iter()
    .zip(&request.root_names)
    .map(|(name, (_, media_type))| {
      state.path_for_specifier(name, Some(media_type.as_ts_extension()))
    })
    .collect::<Vec<_>>();

  let mut compiler_options = super::tsconfig_gen::checker_compiler_options(
    &request.config.0,
    &types_root_for(&request.config.0),
  );
  super::tsconfig_gen::apply_isolated_declarations(&mut compiler_options);
  if request.capture_emitted_files {
    compiler_options.insert("noEmit".to_string(), serde_json::json!(false));
    compiler_options.insert("declaration".to_string(), serde_json::json!(true));
    compiler_options
      .insert("emitDeclarationOnly".to_string(), serde_json::json!(true));
    compiler_options.remove("allowImportingTsExtensions");
  } else {
    compiler_options.insert("incremental".to_string(), serde_json::json!(true));
    compiler_options.insert(
      "tsBuildInfoFile".to_string(),
      serde_json::json!(BUILD_INFO_FILE),
    );
  }
  let isolated_declarations = compiler_options
    .get("isolatedDeclarations")
    .and_then(|v| v.as_bool())
    .unwrap_or(false);
  let config_text = serde_json::json!({
    "compilerOptions": compiler_options,
    "files": root_paths,
  })
  .to_string();

  let emitted_build_info: Mutex<Option<String>> = Default::default();
  let fs: Arc<dyn FS> = Arc::new(GraphFs {
    state: state.clone(),
    config_text: config_text.clone(),
    build_info: request.maybe_tsbuildinfo,
    inner: super::vfs::bundled_fs(),
  });
  let parsed = parse_config(fs.clone(), cwd.clone(), &config_text);
  let config_diagnostics = parsed.errors.clone();
  let host: Arc<dyn CompilerHost> = tsrs_compiler::new_compiler_host(
    &cwd,
    fs,
    STOCK_LIBS_ROOT,
    None,
    None,
    None,
  );
  let parsed = P::new(parsed);
  let old_program = (!request.capture_emitted_files)
    .then(|| {
      tsrs_incremental::read_build_info_program(
        parsed,
        &*tsrs_incremental::new_build_info_reader_with_canonical_diagnostics(
          host.clone(),
          false,
        ),
        &*host,
      )
    })
    .flatten();
  let mut options = ProgramOptions::new(parsed, host.clone());
  options.canonical_diagnostics = false;
  let resolver_state = state.clone();
  options.create_module_resolver = Some(Arc::new(move |options| {
    Box::new(GraphResolver {
      state: resolver_state.clone(),
      fallback: Box::new(tsrs_module::new_resolver(options)),
    })
  }));
  let parse_start = std::time::Instant::now();
  let program = tsrs_compiler::new_program(options);
  let parse_time = parse_start.elapsed();
  let bind_start = std::time::Instant::now();
  program.bind_source_files();
  let bind_time = bind_start.elapsed();
  let ctx = Context::background();
  let incremental_program = (!request.capture_emitted_files).then(|| {
    tsrs_incremental::new_program(
      program,
      old_program,
      tsrs_incremental::create_host(host.clone()),
      None,
      false,
    )
  });
  let program_like: Box<dyn ProgramLike> = match &incremental_program {
    Some(incremental_program) => {
      let incremental_program: &'static tsrs_incremental::Program =
        incremental_program.get();
      Box::new(incremental_program)
    }
    None => Box::new(program),
  };

  let local_only = request.check_mode == TypeCheckMode::Local;
  let check_files = local_only.then(|| {
    root_names
      .iter()
      .zip(&root_paths)
      .filter(|(name, _)| !name.starts_with("http"))
      .filter_map(|(_, path)| program.get_source_file(path))
      .collect::<Vec<_>>()
  });

  let check_start = std::time::Instant::now();
  let mut diagnostics = config_diagnostics;
  match &check_files {
    Some(files) => {
      for file in files {
        diagnostics
          .extend(program_like.get_syntactic_diagnostics(&ctx, Some(*file)));
      }
    }
    None => {
      diagnostics.extend(program_like.get_syntactic_diagnostics(&ctx, None))
    }
  }
  diagnostics.extend(program_like.get_program_diagnostics());
  diagnostics.extend(program_like.get_global_diagnostics(&ctx));
  match &check_files {
    Some(files) => {
      for file in files {
        diagnostics
          .extend(program_like.get_semantic_diagnostics(&ctx, Some(*file)));
      }
    }
    None => {
      diagnostics.extend(program_like.get_semantic_diagnostics(&ctx, None))
    }
  }
  if isolated_declarations {
    diagnostics.extend(program_like.get_declaration_diagnostics(&ctx, None));
  }
  let check_time = check_start.elapsed();

  let emit_start = std::time::Instant::now();
  let emitted_files: Mutex<BTreeMap<String, String>> = Default::default();
  if request.capture_emitted_files {
    let write_file = |path: &str,
                      text: &str,
                      _: &mut tsrs_compiler::WriteFileData|
     -> Result<(), String> {
      let name = state.specifier_for_path(path).unwrap_or_else(|| {
        match deno_path_util::url_from_file_path(Path::new(path)) {
          Ok(url) => url.to_string(),
          Err(_) => path.to_string(),
        }
      });
      emitted_files.lock().unwrap().insert(name, text.to_string());
      Ok(())
    };
    program.emit(
      &ctx,
      &tsrs_compiler::EmitOptions {
        write_file: Some(&write_file),
        ..Default::default()
      },
    );
  } else {
    let write_file = |path: &str,
                      text: &str,
                      _: &mut tsrs_compiler::WriteFileData|
     -> Result<(), String> {
      if path == BUILD_INFO_FILE {
        *emitted_build_info.lock().unwrap() = Some(text.to_string());
      }
      Ok(())
    };
    program_like.emit(
      &ctx,
      tsrs_compiler::EmitOptions {
        write_file: Some(&write_file),
        ..Default::default()
      },
    );
  }
  let emit_time = emit_start.elapsed();

  let remapped = state.remapped.lock().unwrap();
  let file_name_for_path = |path: &str| -> String {
    let specifier = state.specifier_for_path(path).unwrap_or_else(|| {
      match deno_path_util::url_from_file_path(Path::new(path)) {
        Ok(url) => url.to_string(),
        Err(_) => path.to_string(),
      }
    });
    match remapped.get(&specifier) {
      Some(original) => original.to_string(),
      None => specifier,
    }
  };
  diagnostics.sort_by_cached_key(|d| match d.file() {
    Some(file) => {
      let root_index = root_paths
        .iter()
        .position(|path| path == file.file_name())
        .unwrap_or(usize::MAX);
      (
        1,
        root_index,
        file.file_name().to_string(),
        d.pos().unwrap_or(0),
      )
    }
    None => (0, 0, String::new(), 0),
  });
  let diagnostics = diagnostics
    .iter()
    .filter(|d| {
      if d.file().is_some_and(|file| {
        file.file_name().starts_with(TYPES_LIB_DIR)
          || file.file_name().starts_with(LIBS_ROOT)
      }) {
        return false;
      }
      let code = d.code().max(0) as u64;
      !super::IGNORED_DIAGNOSTIC_CODES.contains(&code)
        && (code != 6053
          || d
            .file()
            .is_some_and(|file| file.file_name().contains("/node_modules/")))
    })
    .map(|d| super::native::convert_diagnostic(d, &file_name_for_path))
    .collect::<Vec<_>>();

  let ambient_modules = ambient_module_names(program, &ctx);

  Response {
    diagnostics: Diagnostics::from(diagnostics),
    ambient_modules,
    stats: Stats(vec![
      ("Files".to_string(), program.source_files().len() as u32),
      ("Lines".to_string(), program.line_count() as u32),
      ("Identifiers".to_string(), program.identifier_count() as u32),
      ("Symbols".to_string(), program.symbol_count() as u32),
      ("Types".to_string(), program.type_count() as u32),
      (
        "Instantiations".to_string(),
        program.instantiation_count() as u32,
      ),
      ("Parse time".to_string(), parse_time.as_millis() as u32),
      ("Bind time".to_string(), bind_time.as_millis() as u32),
      ("Check time".to_string(), check_time.as_millis() as u32),
      ("Emit time".to_string(), emit_time.as_millis() as u32),
      (
        "Total TS time".to_string(),
        (parse_time + bind_time + check_time + emit_time).as_millis() as u32,
      ),
    ]),
    emitted_files: emitted_files.into_inner().unwrap(),
    maybe_tsbuildinfo: emitted_build_info.lock().unwrap().take(),
  }
}
