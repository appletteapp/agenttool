import type { ComponentType } from "react";
import { useLocation, useNavigate, useParams, type Location, type NavigateFunction, type Params } from "react-router";

// React Router 6+ removed withRouter; this is the one place its hooks are called.
export interface RouterProps {
  location: Location;
  navigate: NavigateFunction;
  params: Readonly<Params>;
}

export function withRouter<P extends RouterProps>(Inner: ComponentType<P>): ComponentType<Omit<P, keyof RouterProps>> {
  function WithRouter(props: Omit<P, keyof RouterProps>) {
    const router: RouterProps = { location: useLocation(), navigate: useNavigate(), params: useParams() };
    return <Inner {...(props as P)} {...router} />;
  }
  WithRouter.displayName = `withRouter(${Inner.displayName ?? Inner.name})`;
  return WithRouter;
}
