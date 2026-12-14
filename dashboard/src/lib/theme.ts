import { useEffect, useState } from "react";

export type Mode = "light" | "dark";
export type Accent = "purple" | "green";

const KEY = "triagex-theme";

function initial(): { mode: Mode; accent: Accent } {
  const prefersDark = window.matchMedia("(prefers-color-scheme: dark)").matches;
  const fallback = { mode: (prefersDark ? "dark" : "light") as Mode, accent: "purple" as Accent };
  try {
    const saved = JSON.parse(localStorage.getItem(KEY) ?? "null") as Partial<typeof fallback> | null;
    return {
      mode: saved?.mode === "light" || saved?.mode === "dark" ? saved.mode : fallback.mode,
      accent: saved?.accent === "green" || saved?.accent === "purple" ? saved.accent : fallback.accent,
    };
  } catch {
    return fallback;
  }
}

export function useTheme() {
  const [theme, setTheme] = useState(initial);
  useEffect(() => {
    document.documentElement.dataset.mode = theme.mode;
    document.documentElement.dataset.accent = theme.accent;
    try {
      localStorage.setItem(KEY, JSON.stringify(theme));
    } catch {
      // storage can be unavailable; the theme just won't persist
    }
  }, [theme]);
  return {
    ...theme,
    toggleMode: () => setTheme((t) => ({ ...t, mode: t.mode === "dark" ? "light" : "dark" })),
    toggleAccent: () => setTheme((t) => ({ ...t, accent: t.accent === "purple" ? "green" : "purple" })),
  };
}
