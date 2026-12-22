import { makeAutoObservable } from "mobx";

export type ThemeMode = "system" | "light" | "dark";
const KEY = "sealant.theme";

export class ThemeStore {
  mode: ThemeMode = "system";
  private systemDark = false;

  constructor() {
    makeAutoObservable(this);
    try {
      const saved = localStorage.getItem(KEY);
      if (saved === "light" || saved === "dark" || saved === "system") this.mode = saved;
    } catch {
      // Storage blocked: keep the default.
    }
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    this.systemDark = mq.matches;
    mq.addEventListener("change", (e) => {
      this.setSystemDark(e.matches);
    });
    this.apply();
  }

  get resolved(): "light" | "dark" {
    if (this.mode === "system") return this.systemDark ? "dark" : "light";
    return this.mode;
  }

  setMode(mode: ThemeMode): void {
    this.mode = mode;
    try {
      localStorage.setItem(KEY, mode);
    } catch {
      // Storage blocked: the choice lasts for this page only.
    }
    this.apply();
  }

  private setSystemDark(dark: boolean): void {
    this.systemDark = dark;
    this.apply();
  }

  private apply(): void {
    document.documentElement.dataset.theme = this.resolved;
  }
}
