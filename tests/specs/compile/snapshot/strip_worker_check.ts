const files = [...Deno.readDirSync("app.sourcemaps")].map((e) => e.name).sort();
console.log("artifacts:", files.join(" "));
