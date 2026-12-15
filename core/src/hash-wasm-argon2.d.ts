// Types for hash-wasm's argon2-only UMD entry (the package ships them only
// for its index).
declare module "hash-wasm/dist/argon2.umd.min.js" {
  const argon2: typeof import("hash-wasm/dist/lib/argon2");
  export default argon2;
}
