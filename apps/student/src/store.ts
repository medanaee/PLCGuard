import { create } from "zustand";

export interface TaLink { addr: string; name: string; connected: boolean; error: string | null }
export interface SharedFileMeta { id: string; name: string; size: number; sha256: string }
export interface UploadedFileMeta { id: string; student_id: string; name: string; size: number; ts_ms: number; sha256: string }
export interface TransferStatus { name: string; phase: string; queue_pos: number; pct: number; detail: string }
export interface NotifyItem { id: string; ts_ms: number; text: string; image: string | null }
export interface UiState {
  student_id: string;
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
  devices: string[];
  exemptions: [string, string][];
  reported_items: [string, string][];
  rejected_items?: [string, string, number][];
  files_visible: boolean;
  uploads_open: boolean;
  max_upload_mb: number;
  shared_files: SharedFileMeta[];
  my_uploads: UploadedFileMeta[];
  dl_status: TransferStatus | null;
  ul_status: TransferStatus | null;
  blue_border: boolean;
  sound: boolean;
  last_notify_id: string;
  last_notify: string | null;
  last_notify_image: string | null;
  notifications: NotifyItem[];
}

interface Store {
  started: boolean;
  state: UiState | null;
  loginError: string | null;
  setStarted: (v: boolean) => void;
  setState: (s: UiState | null) => void;
  setLoginError: (e: string | null) => void;
}
export const useStore = create<Store>((set) => ({
  started: false,
  state: null,
  loginError: null,
  setStarted: (started) => set({ started }),
  setState: (state) => set({ state }),
  setLoginError: (loginError) => set({ loginError }),
}));
