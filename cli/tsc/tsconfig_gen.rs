// Copyright 2018-2026 the Deno authors. MIT license.

use deno_core::serde_json::Map;
use deno_core::serde_json::Value;
use deno_core::serde_json::json;

pub(crate) fn checker_compiler_options(
  user_opts: &Value,
  types_root: &str,
) -> Map<String, Value> {
  let mut options = base_compiler_options();
  merge_deno_options(&mut options, user_opts);
  options.insert("module".to_string(), json!("nodenext"));
  options.insert("moduleResolution".to_string(), json!("nodenext"));
  options.insert("typeRoots".to_string(), json!([types_root]));
  options
}

pub(crate) fn apply_isolated_declarations(options: &mut Map<String, Value>) {
  if options
    .get("isolatedDeclarations")
    .and_then(|v| v.as_bool())
    == Some(true)
  {
    options.insert("declaration".to_string(), json!(true));
    options.remove("allowJs");
  }
}

fn base_compiler_options() -> Map<String, Value> {
  let obj = json!({
    // Deno defaults
    "strict": true,
    "noImplicitOverride": true,
    "allowJs": true,
    "checkJs": false,
    "resolveJsonModule": true,
    "isolatedModules": true,
    "noEmit": true,

    "target": "esnext",
    "moduleDetection": "force",

    // Allow .ts extensions in imports (TS 5.0+)
    "allowImportingTsExtensions": true,

    "lib": ["esnext"],

    "types": ["deno"],

    "skipLibCheck": true,
  });

  match obj {
    Value::Object(map) => map,
    _ => unreachable!(),
  }
}

fn merge_deno_options(base: &mut Map<String, Value>, user_opts: &Value) {
  let Some(user_map) = user_opts.as_object() else {
    return;
  };

  // Options from deno.json that map directly to tsconfig.json
  const PASSTHROUGH_OPTIONS: &[&str] = &[
    "allowUnreachableCode",
    "allowUnusedLabels",
    "checkJs",
    "emitDecoratorMetadata",
    "erasableSyntaxOnly",
    "exactOptionalPropertyTypes",
    "experimentalDecorators",
    "isolatedDeclarations",
    "jsx",
    "jsxFactory",
    "jsxFragmentFactory",
    "jsxImportSource",
    "noErrorTruncation",
    "noFallthroughCasesInSwitch",
    "noImplicitAny",
    "noImplicitOverride",
    "noImplicitReturns",
    "noImplicitThis",
    "noPropertyAccessFromIndexSignature",
    "noUncheckedIndexedAccess",
    "noUnusedLocals",
    "noUnusedParameters",
    "skipLibCheck",
    "strict",
    "strictBindCallApply",
    "strictBuiltinIteratorReturn",
    "strictFunctionTypes",
    "strictNullChecks",
    "strictPropertyInitialization",
    "useUnknownInCatchVariables",
    "verbatimModuleSyntax",
  ];

  for &key in PASSTHROUGH_OPTIONS {
    if let Some(value) = user_map.get(key) {
      base.insert(key.to_string(), value.clone());
    }
  }

  if let Some(jsx) = user_map.get("jsx").and_then(|v| v.as_str())
    && jsx == "precompile"
  {
    base.insert("jsx".to_string(), json!("react-jsx"));
  }

  // Handle lib: merge with our base lib
  if let Some(user_lib) = user_map.get("lib").and_then(|v| v.as_array()) {
    base.insert("lib".to_string(), filter_stock_libs(user_lib));
  }
}

fn filter_stock_libs(libs: &[Value]) -> Value {
  let mut out: Vec<Value> = vec![json!("esnext")];
  for lib in libs {
    if let Some(s) = lib.as_str()
      && !s.starts_with("deno.")
      && s != "esnext"
      && s != "node"
    {
      out.push(lib.clone());
    }
  }
  Value::Array(out)
}
