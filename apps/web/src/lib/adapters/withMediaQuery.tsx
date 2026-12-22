import { useSyncExternalStore, type ComponentType } from "react";

/** Passes `matches` for a CSS media query to a class component. */
export function withMediaQuery<P extends { matches: boolean }>(query: string, Inner: ComponentType<P>): ComponentType<Omit<P, "matches">> {
  const subscribe = (cb: () => void) => {
    const m = window.matchMedia(query);
    m.addEventListener("change", cb);
    return () => {
      m.removeEventListener("change", cb);
    };
  };
  const snapshot = () => window.matchMedia(query).matches;
  function WithMediaQuery(props: Omit<P, "matches">) {
    const matches = useSyncExternalStore(subscribe, snapshot, () => false);
    return <Inner {...(props as P)} matches={matches} />;
  }
  WithMediaQuery.displayName = `withMediaQuery(${Inner.displayName ?? Inner.name})`;
  return WithMediaQuery;
}
