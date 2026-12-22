import { action, makeObservable, observable, runInAction } from "mobx";
import { api, ApiError, setCsrfToken, type Me, type Workspace } from "../lib/api";

const CURRENT_KEY = "sealant.workspace";

/** Who is signed in, their workspaces and the one being viewed. */
export class SessionStore {
  me: Me | null = null;
  loaded = false;
  currentId: string | null = null;

  constructor() {
    makeObservable(this, { me: observable.ref, loaded: observable, currentId: observable, select: action });
  }

  get signedIn(): boolean {
    return Boolean(this.me?.user);
  }

  get workspaces(): Workspace[] {
    return this.me?.workspaces ?? [];
  }

  get current(): Workspace | null {
    return this.workspaces.find((w) => w.workspace_id === this.currentId) ?? this.workspaces[0] ?? null;
  }

  async load(signal?: AbortSignal): Promise<void> {
    try {
      const me = await api.me(signal);
      setCsrfToken(me.csrf_token);
      let saved: string | null = null;
      try {
        saved = localStorage.getItem(CURRENT_KEY);
      } catch {
        // Storage can be unavailable; fall back to the first workspace.
      }
      runInAction(() => {
        this.me = me;
        this.currentId = me.workspaces?.some((w) => w.workspace_id === saved) ? saved : (me.workspaces?.[0]?.workspace_id ?? null);
        this.loaded = true;
      });
    } catch (e) {
      if (signal?.aborted) return;
      setCsrfToken(null);
      runInAction(() => {
        this.me = null;
        this.loaded = true;
      });
      if (!(e instanceof ApiError) || e.status !== 401) throw e;
    }
  }

  select(id: string): void {
    this.currentId = id;
    try {
      localStorage.setItem(CURRENT_KEY, id);
    } catch {
      // Not essential.
    }
  }

  async logout(): Promise<void> {
    await api.logout().catch(() => undefined);
    setCsrfToken(null);
    runInAction(() => {
      this.me = null;
    });
  }
}
