const binary = await Deno.readFile("app");
const marker = new TextEncoder().encode("STRIP_MARKER_SOURCE_TEXT");
const contains = (hay: Uint8Array, needle: Uint8Array) => {
  outer: for (let i = 0; i <= hay.length - needle.length; i++) {
    for (let j = 0; j < needle.length; j++) {
      if (hay[i + j] !== needle[j]) continue outer;
    }
    return true;
  }
  return false;
};
console.log("marker in binary:", contains(binary, marker));
const files = [...Deno.readDirSync("app.sourcemaps")].map((e) => e.name).sort();
console.log("artifacts:", files.join(" "));

const map = JSON.parse(
  Deno.readTextFileSync("app.sourcemaps/strip_util.ts.map"),
);
const out = new TextDecoder().decode(
  (await new Deno.Command("./app").output()).stdout,
);
const frame = out.split("\n").find((l) => l.startsWith("at fail"))!;
const [, line, column] = frame.match(/:(\d+):(\d+)\)$/)!.map(Number);

const chars =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
function decodeSegment(segment: string) {
  const values = [];
  let value = 0;
  let shift = 0;
  for (const ch of segment) {
    const digit = chars.indexOf(ch);
    value += (digit & 31) << shift;
    if (digit & 32) {
      shift += 5;
    } else {
      values.push(value & 1 ? -(value >> 1) : value >> 1);
      value = 0;
      shift = 0;
    }
  }
  return values;
}
let originalLine = 0;
let found = -1;
const lines = map.mappings.split(";");
for (let l = 0; l < lines.length; l++) {
  let generatedColumn = 0;
  for (const segment of lines[l].split(",").filter(Boolean)) {
    const [col, , srcLine] = decodeSegment(segment);
    generatedColumn += col;
    originalLine += srcLine ?? 0;
    if (l === line - 1 && generatedColumn <= column - 1) {
      found = originalLine;
    }
  }
}
console.log(
  "original:",
  `${map.sources[0]}:${found + 1}`,
  map.sourcesContent[0].split("\n")[found].trim(),
);
