// 화면 밝기: 시스템 / 라이트 / 다크. 고른 값은 브라우저에 저장 (docs/DASHBOARD.md 2절)
// 첫 화면이 번쩍이지 않게 index.html 의 짧은 스크립트가 먼저 data-theme 을 정하고, 여기서 이어받음
import { useEffect, useState } from "react";

export type ThemePref = "system" | "light" | "dark";
export const THEME_KEY = "xetra-theme";
const PREFS: ThemePref[] = ["system", "light", "dark"];

function readPref(): ThemePref {
  try {
    const v = localStorage.getItem(THEME_KEY);
    return PREFS.includes(v as ThemePref) ? (v as ThemePref) : "system";
  } catch {
    return "system";   // 사생활 보호 모드 등에서 저장소를 못 쓸 때
  }
}

export function useTheme(): [ThemePref, (p: ThemePref) => void] {
  const [pref, setPref] = useState<ThemePref>(readPref);

  useEffect(() => {
    const mq = matchMedia("(prefers-color-scheme: dark)");
    const apply = () => {
      document.documentElement.dataset.theme = pref === "system" ? (mq.matches ? "dark" : "light") : pref;
    };
    apply();
    try { localStorage.setItem(THEME_KEY, pref); } catch { /* 저장 못 해도 화면은 바뀜 */ }
    if (pref !== "system") return;
    mq.addEventListener("change", apply);   // 시스템 설정이 바뀌면 바로 따라감
    return () => mq.removeEventListener("change", apply);
  }, [pref]);

  return [pref, setPref];
}
