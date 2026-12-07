declare module "*.wasm" {
  const wasm: WebAssembly.Module
  export default wasm
}
declare module "*.txt" {
  const content: string
  export default content
}
