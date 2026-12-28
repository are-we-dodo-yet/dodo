let value = 0;

export function log(x) {
  value = x;
}

export function started() {
  return value;
}
