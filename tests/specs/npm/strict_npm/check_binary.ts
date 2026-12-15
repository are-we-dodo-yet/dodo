const binary = await Deno.readFile(Deno.args[0]);
const marker = new TextEncoder().encode("STRICT_NPM_SOURCE_MARKER");
let found = false;
outer: for (let i = 0; i <= binary.length - marker.length; i++) {
  for (let j = 0; j < marker.length; j++) {
    if (binary[i + j] !== marker[j]) continue outer;
  }
  found = true;
  break;
}
console.log("marker in binary:", found);
