const timer = setTimeout(() => {}, 0);
console.log(typeof timer);
clearTimeout(timer);
console.log(
  typeof process,
  typeof Buffer,
  typeof setImmediate,
  typeof clearImmediate,
  typeof global,
);
