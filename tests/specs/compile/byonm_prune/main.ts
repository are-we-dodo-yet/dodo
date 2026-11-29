import { used } from "@denotest/used";
import { cjs } from "@denotest/cjs";
import { a } from "@denotest/local-a";
import { root } from "./root.cjs";

console.log(used, cjs, a, root);
