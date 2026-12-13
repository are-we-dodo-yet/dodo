const worker = new Worker(new URL("./worker_child.ts", import.meta.url), {
  type: "module",
});
worker.onmessage = (e) => {
  console.log(e.data);
  worker.terminate();
};
