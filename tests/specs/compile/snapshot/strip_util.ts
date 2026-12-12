interface Point {
  x: number;
  y: number;
}

export function describePoint(p: Point): string {
  // STRIP_MARKER_SOURCE_TEXT only exists in the source text
  const label = "point_" + p.x;
  return `${label}:${p.y}`;
}

export function fail(reason: string): never {
  throw new Error(`failed: ${reason}`);
}
