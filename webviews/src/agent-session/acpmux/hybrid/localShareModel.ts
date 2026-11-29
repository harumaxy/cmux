// This Mac's share, 1 to 99 (Leo, 2026-11-29: "say like minimum 1%, maximum 99%"). Rust holds and
// clamps the number (`autocloud.localShare`); this only keeps what the page draws in range.
export const LOCAL_SHARE_MIN = 1;
export const LOCAL_SHARE_MAX = 99;

/// A whole number inside the slider's ends: what the page draws while Rust's answer is in flight.
export function localShareShown(value: number): number {
  if (!Number.isFinite(value)) return LOCAL_SHARE_MIN;
  return Math.min(LOCAL_SHARE_MAX, Math.max(LOCAL_SHARE_MIN, Math.round(value)));
}
