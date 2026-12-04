const subtle = crypto.subtle;
const digest = crypto.subtle.digest.bind(crypto.subtle);
const fill = crypto.getRandomValues.bind(crypto);

export async function main() {
  const hash = new Uint8Array(
    await digest("SHA-256", new TextEncoder().encode("x")),
  );
  console.log(
    hash[0],
    fill(new Uint8Array(4)).length,
    typeof crypto.randomUUID(),
    subtle instanceof SubtleCrypto,
  );
}
