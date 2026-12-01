import { create } from "zustand";

export interface TaLink { addr: string; name: string; connected: boolean; error: string | null }
export interface UiState {
  phase: "waiting" | "pending" | "running" | "paused" | "ended";
  exam_name: string;
  tas: TaLink[];
  accepted: boolean;
  reject_reason: string | null;
  violations: number;
  overlay: string | null;
  last_violation: string | null;
  offline_secs: number;
  finished: boolean;
  allowlist: string[];
  firewall: "off" | "on" | "error" | "";
  firewall_error: string | null;
  is_admin: boolean;
  vm: string[];
  offline_requested: boolean;
  offline_allowed: boolean;
  offline_active: boolean;
  offline_checks: string[];
  offline_log_path: string | null;
  selftest: "" | "running" | "ok" | "failed";
  selftest_detail: string | null;
  vpn: string[];
  ai: string[];
}

interface Store {
  started: boolean;
  state: UiState | null;
  setStarted: (v: boolean) => void;
  setState: (s: UiState) => void;
}
export const useStore = create<Store>((set) => ({
  started: false,
  state: null,
  setStarted: (started) => set({ started }),
  setState: (state) => set({ state }),
}));
