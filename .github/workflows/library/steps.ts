// Copyright 2018-2026 the Deno authors. MIT license.

export type StepOptions = {
  with?: Record<string, unknown>;
  env?: Record<string, string>;
  shell?: string;
  dependencies?: string[];
  timeoutMinutes?: number;
  continueOnError?: boolean;
};

export type StepEntry = {
  name: string;
  id?: string;
  uses?: string;
  run?: string;
  with?: Record<string, unknown>;
  env?: Record<string, string>;
  shell?: string;
  if?: string;
  "timeout-minutes"?: number;
  "continue-on-error"?: boolean;
  "needs"?: string[];
};

let stepCounter = 0;

export class Steps {
  #steps: StepEntry[] = [];
  #prefix: string;

  constructor(prefix = "") {
    this.#prefix = prefix;
  }

  add(
    name: string,
    commandOrUses: string,
    options?: StepOptions,
  ): string {
    const id = `step_${stepCounter++}`;
    const entry: StepEntry = {
      name: this.#prefix ? `${this.#prefix}: ${name}` : name,
      id,
    };

    if (commandOrUses.startsWith("./") || commandOrUses.startsWith("/")) {
      entry.run = commandOrUses;
    } else {
      entry.uses = commandOrUses;
    }

    if (options) {
      if (options.with) entry.with = options.with;
      if (options.env) entry.env = options.env;
      if (options.shell) entry.shell = options.shell;
      if (options.timeoutMinutes) entry["timeout-minutes"] = options.timeoutMinutes;
      if (options.continueOnError) entry["continue-on-error"] = options.continueOnError;
      if (options.dependencies?.length) entry.needs = options.dependencies;
    }

    this.#steps.push(entry);
    return id;
  }

  toYaml(): StepEntry[] {
    return this.#steps;
  }

  get length(): number {
    return this.#steps.length;
  }
}
