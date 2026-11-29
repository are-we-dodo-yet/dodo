// Copyright 2018-2026 the Deno authors. MIT license.

use deno_core::serde_json::Map;
use deno_core::serde_json::Value;
use deno_core::serde_json::json;

/// Base compiler options for stock tsc that approximate Deno's defaults.
pub(crate) fn base_compiler_options() -> Map<String, Value> {
  let obj = json!({
    // Deno defaults
    "strict": true,
    "noImplicitOverride": true,
    "allowJs": true,
    "checkJs": false,
    "resolveJsonModule": true,
    "isolatedModules": true,
    "noEmit": true,

    // Module settings for stock tsc
    "target": "esnext",
    "module": "esnext",
    "moduleResolution": "bundler",
    "moduleDetection": "force",

    // Allow .ts extensions in imports (TS 5.0+)
    "allowImportingTsExtensions": true,

    // Standard libs (Deno-specific libs like deno.window are replaced by
    // the @types/deno package under .deno/types/)
    "lib": ["esnext"],

    // typeRoots points at our private .deno/types/ dir; "types: [deno]"
    // tells tsc to load exactly that and nothing else. Without this, tsc
    // would auto-include every @types/* in node_modules, which would
    // collide with Deno's runtime types when this file is read by Deno's
    // own checker.
    "typeRoots": ["./types"],
    "types": ["deno"],

    // Skip checking node_modules types for speed. TypeScript's own default is
    // false, but turning it off currently surfaces a raft of duplicate-identifier
    // conflicts between Deno's bundled libs and the stock dom/node/esnext libs
    // (Buffer/Uint8Array, FormData/DomIterable, NodeJS namespace, ...). Once
    // Deno's core libs are stock-tsgo-clean this should flip to false to match
    // TypeScript and check `.d.ts` entrypoints.
    "skipLibCheck": true,
  });

  match obj {
    Value::Object(map) => map,
    _ => unreachable!(),
  }
}

/// Merge user's deno.json compilerOptions into the base, filtering to only
/// options that stock tsc understands.
pub(crate) fn merge_deno_options(
  base: &mut Map<String, Value>,
  user_opts: &Value,
) {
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
    // NOTE: `paths`, `baseUrl`, `rootDirs` are deliberately NOT passed through
    // here - they hold project-root-relative paths that must be rebased onto
    // `.deno/` (the generated tsconfig lives one level down). They're handled in
    // `build_tsconfig`.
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

  // Handle jsx: "precompile" -> "react-jsx" (stock tsc doesn't know precompile)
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

/// Keep only libs stock tsc recognizes, always including `esnext`. Deno-specific
/// libs (`deno.*`) and the `node` pseudo-lib (provided instead via `@types/node`)
/// would make stock tsc error (TS6046), so they're dropped.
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
