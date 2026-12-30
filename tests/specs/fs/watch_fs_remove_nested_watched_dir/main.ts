async function waitForRemove(watcher: Deno.FsWatcher): Promise<string> {
  for await (const event of watcher) {
    if (
      event.kind === "remove" && event.paths.some((p) => p.endsWith("child"))
    ) {
      return "remove";
    }
  }
  return "closed";
}

const results = new Set<string>();
for (let i = 0; i < 5; i++) {
  const root = Deno.makeTempDirSync();
  const child = `${root}/child`;
  Deno.mkdirSync(child);
  const parentWatcher = Deno.watchFs(root);
  const childWatcher = Deno.watchFs(child);
  const timeout = new Promise<string[]>((resolve) =>
    setTimeout(() => resolve(["timeout", "timeout"]), 10_000)
  );
  Deno.removeSync(child);
  const [parent, nested] = await Promise.race([
    Promise.all([waitForRemove(parentWatcher), waitForRemove(childWatcher)]),
    timeout,
  ]);
  await new Promise((resolve) => setTimeout(resolve, 200));
  parentWatcher.close();
  childWatcher.close();
  Deno.removeSync(root, { recursive: true });
  results.add(`parent: ${parent}\nchild: ${nested}`);
}
console.log([...results].join("\n"));
Deno.exit(0);
