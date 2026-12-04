for (const specifier of ["node:fs", "fs"]) {
  try {
    await import(specifier);
    console.log(specifier, "loaded");
  } catch (err) {
    console.log(specifier, (err as Error).message);
  }
}
