import { Component, type ReactNode } from "react";
import { Route, Routes } from "react-router";
import { ErrorBoundary } from "./components/ErrorBoundary";
import { withRouter, type RouterProps } from "./lib/adapters/withRouter";
import { DesignSystem } from "./routes/DesignSystem";
import { Landing } from "./routes/Landing";
import { ScanPage } from "./routes/ScanPage";
import { AuthLink, Invite, SignIn, SignUp, TwoFactor } from "./routes/Auth";
import { AppShell } from "./routes/app/AppShell";
import { Overview, ScansPage } from "./routes/app/Scans";
import { SettingsPage } from "./routes/app/Settings";
import { SitesPage } from "./routes/app/Sites";
import type { SessionStore } from "./stores/SessionStore";
import type { ThemeStore } from "./stores/ThemeStore";

class RouteBoundaryInner extends Component<RouterProps & { children: ReactNode }> {
  override render() {
    return <ErrorBoundary resetKey={this.props.location.pathname}>{this.props.children}</ErrorBoundary>;
  }
}
const RouteBoundary = withRouter(RouteBoundaryInner);

interface Props {
  theme: ThemeStore;
  session: SessionStore;
}

export class App extends Component<Props> {
  private page(node: ReactNode) {
    return <RouteBoundary>{node}</RouteBoundary>;
  }

  override render() {
    const { session } = this.props;
    return (
      <Routes>
        <Route path="/signin" element={this.page(<SignIn session={session} />)} />
        <Route path="/signup" element={this.page(<SignUp />)} />
        <Route path="/auth/link" element={this.page(<AuthLink session={session} />)} />
        <Route path="/auth/2fa" element={this.page(<TwoFactor session={session} />)} />
        <Route path="/invite" element={this.page(<Invite session={session} />)} />
        <Route path="/app" element={this.page(<AppShell session={session}>{(ws) => <Overview ws={ws} />}</AppShell>)} />
        <Route path="/app/scans" element={this.page(<AppShell session={session}>{(ws) => <ScansPage ws={ws} />}</AppShell>)} />
        <Route path="/app/scans/:id" element={this.page(<AppShell session={session}>{() => <ScanPage />}</AppShell>)} />
        <Route path="/app/sites" element={this.page(<AppShell session={session}>{(ws) => <SitesPage ws={ws} />}</AppShell>)} />
        <Route
          path="/app/settings"
          element={this.page(<AppShell session={session}>{(ws) => <SettingsPage ws={ws} session={session} />}</AppShell>)}
        />
        <Route
          path="/"
          element={
            <RouteBoundary>
              <Landing />
            </RouteBoundary>
          }
        />
        <Route
          path="/scans/:id"
          element={
            <RouteBoundary>
              <ScanPage />
            </RouteBoundary>
          }
        />
        <Route
          path="/design-system"
          element={
            <RouteBoundary>
              <DesignSystem theme={this.props.theme} />
            </RouteBoundary>
          }
        />
      </Routes>
    );
  }
}
