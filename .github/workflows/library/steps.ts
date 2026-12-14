// Copyright 2018-2026 the Deno authors. MIT license.

import { step } from "jsr:@david/gagen@0.3.1";

export type StepOptions = {
  with?: Record<string, unknown>;
  env?: Record<string, string>;
  shell?: "bash" | "pwsh";
  needs?: string[];
  timeoutMinutes?: number;
};

export type StepEntry = StepOptions & {
  name: string;
  id?: string;
  uses?: string;
  run?: string;
};

let stepCounter = 0;

export class Steps {
  #steps: StepEntry[] = [];
  #baseDir: string = new URL(".", import.meta.url).pathname;

  add(
    name: string,
    actionOrScript: string,
    options: StepOptions = {},
  ): string {
    const id = `step_${stepCounter++}`,
      entry: StepEntry = {
        name,
        id,
        ...options,
      };

    if (/^[a-zA-Z][^@]*\/[^@]*@/.test(actionOrScript)) {
      entry.uses = actionOrScript;
    } else {
      entry.run = actionOrScript.startsWith("./")
        ? Deno.readTextFileSync(
          new URL(actionOrScript, `file://${this.#baseDir}`).pathname,
        )
        : actionOrScript;
    }

    this.#steps.push(entry);
    return id;
  }

  getAll() {
    return this.#steps.map(step);
  }
}
