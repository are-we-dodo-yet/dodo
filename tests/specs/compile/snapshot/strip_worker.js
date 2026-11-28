import { shared } from "./strip_shared.ts";

self.postMessage(shared("worker"));
