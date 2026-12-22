import { Component, type ErrorInfo, type ReactNode } from "react";

interface Props {
  /** Changing this key (e.g. the route path) clears a caught error. */
  resetKey: string;
  children: ReactNode;
}

interface State {
  error: Error | null;
  resetKey: string;
}

export class ErrorBoundary extends Component<Props, State> {
  override state: State = { error: null, resetKey: this.props.resetKey };

  static getDerivedStateFromError(error: Error): Partial<State> {
    return { error };
  }

  static getDerivedStateFromProps(props: Props, state: State): Partial<State> | null {
    return props.resetKey !== state.resetKey ? { error: null, resetKey: props.resetKey } : null;
  }

  override componentDidCatch(error: Error, info: ErrorInfo): void {
    // Only the message and stack of our own code; never scan data.
    console.error("Route crashed:", error.message, info.componentStack);
  }

  override render() {
    if (!this.state.error) return this.props.children;
    return (
      <div role="alert" className="mx-auto max-w-xl p-8">
        <h1 className="text-2xl font-semibold">This page hit a problem</h1>
        <p className="mt-2 text-muted">
          Nothing was lost. Reload the page, or go back to the start and try again.
        </p>
        <a href="/" className="mt-4 inline-block font-medium text-accent underline">
          Go to the start
        </a>
      </div>
    );
  }
}
