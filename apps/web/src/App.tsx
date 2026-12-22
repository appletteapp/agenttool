import { Component, type ReactNode } from "react";
import { Route, Routes } from "react-router";
import { ErrorBoundary } from "./components/ErrorBoundary";
import { withRouter, type RouterProps } from "./lib/adapters/withRouter";
import { DesignSystem } from "./routes/DesignSystem";
import { Landing } from "./routes/Landing";
import { ScanPage } from "./routes/ScanPage";
import type { ThemeStore } from "./stores/ThemeStore";

class RouteBoundaryInner extends Component<RouterProps & { children: ReactNode }> {
  override render() {
    return <ErrorBoundary resetKey={this.props.location.pathname}>{this.props.children}</ErrorBoundary>;
  }
}
const RouteBoundary = withRouter(RouteBoundaryInner);

interface Props {
  theme: ThemeStore;
}

export class App extends Component<Props> {
  override render() {
    return (
      <Routes>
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
