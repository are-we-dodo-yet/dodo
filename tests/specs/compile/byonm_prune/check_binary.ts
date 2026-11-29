const binary = await Deno.readFile(Deno.args[0]);
const contains = (text: string) => {
  const needle = new TextEncoder().encode(text);
  outer: for (let i = 0; i <= binary.length - needle.length; i++) {
    for (let j = 0; j < needle.length; j++) {
      if (binary[i + j] !== needle[j]) continue outer;
    }
    return true;
  }
  return false;
};
console.log("unused embedded:", contains("UNUSED_PACKAGE_MARKER"));
console.log("dependency embedded:", contains('export const dep = "dep"'));
console.log("declared embedded:", contains("DECLARED_ONLY_MARKER"));
console.log("cjs dependency embedded:", contains("CJS_DEP_MARKER"));
console.log("unimported file embedded:", contains("UNIMPORTED_FILE_MARKER"));
console.log("declarations embedded:", contains("DECLARATION_MARKER"));
