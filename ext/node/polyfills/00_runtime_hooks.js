// Copyright 2018-2026 the Deno authors. MIT license.

import { core, internals } from "ext:core/mod.js";
import { op_node_has_child_ipc_pipe } from "ext:core/ops";

// Eagerly register node host-object structured-clone deserializers (crypto
// keys, histograms) so workers can resurrect them before the (deferred) node
// modules load. The deserialization impls stay lazy. See the module comment.
core.loadExtScript("ext:deno_node/02_register_cloneable.js");

// node:process is loaded lazily so its closure isn't pulled into the snapshot
// build; the `process` global is installed via `propWritableLazyLoaded` below.
const lazyProcessMod = core.createLazyLoader("node:process");
// node:buffer and node:timers are loaded lazily so their closures (the node
// internal foundation: internal/errors, internal/buffer, primordials,
// internal_binding/*, internal/util/*, async_hooks, ~22 modules / ~700 SFIs)
// are NOT pulled into the eager startup snapshot. The Buffer and node-timer
// globals below are installed via propWritableLazyLoaded, so a plain `deno run`
// that never touches them skips the deserialization entirely.
const lazyBufferMod = core.createLazyLoader("node:buffer");
const lazyTimersMod = core.createLazyLoader("node:timers");

const globals = {
  process: core.propWritableLazyLoaded((m) => m.default, lazyProcessMod),
  setImmediate: core.propWritableLazyLoaded(
    (m) => m.setImmediate,
    lazyTimersMod,
  ),
  clearImmediate: core.propWritableLazyLoaded(
    (m) => m.clearImmediate,
    lazyTimersMod,
  ),
  Buffer: core.propWritableLazyLoaded((m) => m.Buffer, lazyBufferMod),
  global: core.propWritable(globalThis),
};

const timerGlobals = {
  clearInterval: core.propWritableLazyLoaded(
    (m) => m.clearInterval,
    lazyTimersMod,
  ),
  clearTimeout: core.propWritableLazyLoaded(
    (m) => m.clearTimeout,
    lazyTimersMod,
  ),
  setInterval: core.propWritableLazyLoaded((m) => m.setInterval, lazyTimersMod),
  setTimeout: core.propWritableLazyLoaded((m) => m.setTimeout, lazyTimersMod),
};

const nodeBootstrap = globalThis.nodeBootstrap;
delete globalThis.nodeBootstrap;

function eagerBootstrap(args) {
  core.createLazyLoader("node:process")();
  core.createLazyLoader("node:module")();
  globalThis.nodeBootstrap(args);
}

function bootstrapMain(args) {
  if (nodeBootstrap) {
    nodeBootstrap(args);
  } else if (op_node_has_child_ipc_pipe()) {
    // node-defer: this main process is a forked child with an IPC pipe. It
    // needs the IPC channel (set up in the full `initialize`) ready
    // synchronously before its main module calls process.send /
    // process.on("message"). Run the full node bootstrap EAGERLY (like
    // workers) -- a forked IPC child is a node process, so the deser win
    // doesn't apply. node:process first (fully evaluates), then node:module
    // (its closure captures a finished node:process, so no cold-bootstrap
    // TDZ), then `initialize`.
    eagerBootstrap(args);
  } else {
    // node-defer: node:module (01_require.js) is `lazy_loaded_esm`, so its
    // top-level `globalThis.nodeBootstrap = initialize` hasn't run yet and
    // `nodeBootstrap` is undefined here. Stash the args so node:process and
    // 01_require.js self-bootstrap from them when first lazily loaded (on
    // the first node:* use), so non-node programs never pay node bootstrap.
    internals.__nodeBootstrapArgs = args;
  }
}

function bootstrapWorker(args, isNodeWorker) {
  if (nodeBootstrap) {
    nodeBootstrap(args);
  } else if (isNodeWorker) {
    // node-defer: node worker_threads need the FULL node bootstrap eagerly:
    // require, workerData, SharedArrayBuffer, etc. must be ready before the
    // worker's first line runs. Web workers stay lazy like the main thread
    // so non-node workers never pay node bootstrap.
    // Load node:process FIRST (fully evaluates + runs the process bootstrap),
    // THEN node:module (its closure now captures a fully-evaluated
    // node:process, avoiding the cold-bootstrap TDZ), then run `initialize`.
    eagerBootstrap(args);
  } else {
    internals.__nodeBootstrapArgs = args;
  }
}

internals.nodeCompat = {
  globals,
  timerGlobals,
  bootstrapMain,
  bootstrapWorker,
};
