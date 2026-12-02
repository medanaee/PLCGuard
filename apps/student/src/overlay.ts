import "@fontsource/vazirmatn/arabic-400.css";
import "@fontsource/vazirmatn/arabic-600.css";
import "@fontsource/vazirmatn/latin-400.css";
import { invoke } from "@tauri-apps/api/core";

const w = window as unknown as {
  __setOverlayClickable?: (v: boolean) => void;
  __focusMainWindow?: () => void;
};

w.__setOverlayClickable = (clickable: boolean) => {
  invoke("overlay_set_clickable", { clickable }).catch(() => {});
};

w.__focusMainWindow = () => {
  invoke("focus_main_window").catch(() => {});
};
