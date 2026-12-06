import { create } from "zustand";

export interface StudentRow {
  id: string; name: string; status: string; host: string; last_seen_ms: number; violations: number;
  last_violation: string; gaps_long: number; gaps_short: number; duplicate: boolean; restarts: number; in_roster: boolean;
  firewall: "on" | "off" | "unknown"; selftest: "ok" | "failed" | "unknown"; present_pct: number;
  offline: boolean; offline_requested: boolean; has_offline_log: boolean;
  blue_border: boolean; sound: boolean;
}
export interface Alert { id: number; ts_ms: number; student_id: string; kind: string; text: string; level: "danger" | "warn" | "info"; domain: string }
export interface SharedFileMeta { id: string; name: string; size: number; sha256: string }
export interface UploadedFileMeta { id: string; student_id: string; name: string; size: number; ts_ms: number; sha256: string }
export interface FalsePositiveRow { id: string; student_id: string; student_name: string; category: string; item: string; note: string; ts_ms: number }
export interface ExemptionItem { student_id: string; student_name: string; category: string; item: string; ts_ms: number }
export interface Snapshot {
  configured: boolean; is_central: boolean; ta_id: string; ta_name: string; room_code: string; exam_name: string;
  phase: "pending" | "running" | "paused" | "ended" | ""; start_ms: number | null; end_ms: number | null; listen_port: number; local_addrs: string[];
  allowlist: string[]; grace_s: number; presence_tolerance_s: number; silence_warn_s: number; heartbeat_s: number;
  required_ssid: string | null; required_bssid: string | null;
  roster_count: number; students: StudentRow[]; alerts: Alert[];
  peers: { ta_id: string; name: string; addr: string }[]; pending: { ta_id: string; name: string }[];
  fp_reports: FalsePositiveRow[]; exemptions: ExemptionItem[];
  files_visible: boolean; uploads_open: boolean; max_upload_mb: number;
  shared_files: SharedFileMeta[]; uploaded_files: UploadedFileMeta[];
  dl_queued: number; ul_queued: number;
  now_ms: number;
}

export interface EventView { ts_ms: number; kind: string; process: string; detail: string; ms: number; ok: boolean | null }
export interface StudentDetail {
  id: string; name: string; from_ms: number; to_ms: number; running: boolean;
  present: [number, number][]; paused: [number, number][]; present_pct: number; tolerance_s: number; events: EventView[];
  offline_granted: boolean; offline_requested: boolean; has_offline_log: boolean; blue_border: boolean; sound: boolean; firewall: "on" | "off" | "unknown"; selftest: "ok" | "failed" | "unknown";
}

interface Store {
  snap: Snapshot | null;
  setSnap: (s: Snapshot) => void;
}
export const useStore = create<Store>((set) => ({ snap: null, setSnap: (snap) => set({ snap }) }));
