import { Component, type ButtonHTMLAttributes, type ReactNode } from "react";

type Variant = "primary" | "secondary" | "ghost";

interface Props extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: Variant;
  children: ReactNode;
}

const variants: Record<Variant, string> = {
  primary: "bg-accent text-on-accent hover:brightness-110",
  secondary: "border border-rule bg-surface text-fg hover:border-muted",
  ghost: "text-fg hover:bg-surface",
};

export class Button extends Component<Props> {
  override render() {
    const { variant = "primary", className = "", type = "button", children, ...rest } = this.props;
    return (
      <button
        type={type}
        className={`inline-flex min-h-10 items-center gap-2 rounded-input px-4 font-medium transition disabled:cursor-not-allowed disabled:opacity-50 ${variants[variant]} ${className}`}
        {...rest}
      >
        {children}
      </button>
    );
  }
}
