// Browser-only stand-in for Tauri events (see mock-core.ts).
export async function listen(): Promise<() => void> {
  return () => {};
}
