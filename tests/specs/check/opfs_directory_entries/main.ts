// The entries of an OPFS directory are typed as the DOM library types them,
// whether or not the program also loads the DOM library.
type Entry = FileSystemDirectoryHandle | FileSystemFileHandle;

export async function readEntries(
  dir: FileSystemDirectoryHandle,
): Promise<{ name: string; handle: Entry }[]> {
  const out: { name: string; handle: Entry }[] = [];
  for await (const [name, handle] of dir.entries()) out.push({ name, handle });
  for await (const [name, handle] of dir) out.push({ name, handle });
  for await (const handle of dir.values()) {
    out.push({ name: handle.name, handle });
  }
  return out;
}
