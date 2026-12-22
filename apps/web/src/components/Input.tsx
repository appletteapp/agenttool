import { Component, type InputHTMLAttributes } from "react";

interface Props extends Omit<InputHTMLAttributes<HTMLInputElement>, "id"> {
  id: string;
  label: string;
  hint?: string;
  error?: string;
  mono?: boolean;
}

export class Input extends Component<Props> {
  override render() {
    const { id, label, hint, error, mono = false, className = "", ...rest } = this.props;
    const describedBy = [hint ? `${id}-hint` : "", error ? `${id}-error` : ""].filter(Boolean).join(" ") || undefined;
    return (
      <div className={`flex flex-col gap-1 ${className}`}>
        <label htmlFor={id} className="text-sm font-medium">
          {label}
        </label>
        <input
          id={id}
          aria-invalid={error ? true : undefined}
          aria-describedby={describedBy}
          className={`min-h-10 rounded-input border bg-surface px-3 text-fg placeholder:text-muted ${error ? "border-danger" : "border-rule"} ${mono ? "font-mono text-sm" : ""}`}
          {...rest}
        />
        {hint && !error ? (
          <p id={`${id}-hint`} className="text-sm text-muted">
            {hint}
          </p>
        ) : null}
        {error ? (
          <p id={`${id}-error`} className="text-sm text-danger">
            {error}
          </p>
        ) : null}
      </div>
    );
  }
}
