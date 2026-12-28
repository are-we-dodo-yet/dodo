import v8 from "node:v8";

const events: string[] = [];
console.log(
  "building",
  import.meta.snapshot?.snapshotting,
  v8.startupSnapshot.isBuildingSnapshot(),
);
import.meta.snapshot!.onSerialize(async () => {
  await new Promise((resolve) => setTimeout(resolve, 1));
  events.push("serialized");
});
import.meta.snapshot!.onDeserialize(async () => {
  await new Promise((resolve) => setTimeout(resolve, 1));
  events.push("deserialized");
});
v8.startupSnapshot.addDeserializeCallback((data) => {
  events.push(`node ${data}`);
}, 1);

export function main() {
  console.log(
    JSON.stringify(events),
    import.meta.snapshot?.snapshotting,
    v8.startupSnapshot.isBuildingSnapshot(),
  );
}
