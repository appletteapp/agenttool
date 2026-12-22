import { Component, type ReactNode } from "react";

interface Props {
  title?: string;
  children: ReactNode;
  className?: string;
}

export class Panel extends Component<Props> {
  override render() {
    const { title, children, className = "" } = this.props;
    return (
      <section className={`rounded-panel border border-rule bg-surface p-4 ${className}`}>
        {title ? <h2 className="mb-3 text-lg font-semibold">{title}</h2> : null}
        {children}
      </section>
    );
  }
}
