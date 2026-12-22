import { Component, type ComponentType } from "react";
import { CheckCircleIcon, InfoIcon, WarningIcon, WarningCircleIcon, WarningOctagonIcon, type IconProps } from "@phosphor-icons/react";

export type TagKind = "critical" | "high" | "medium" | "low" | "info" | "fixed";
type Shape = "filled" | "outlined" | "hatched";

// Severity is never colour alone: each tag has its word, an icon and a shape.
const KINDS: Record<TagKind, { word: string; shape: Shape; className: string; Icon: ComponentType<IconProps> }> = {
  critical: { word: "Critical", shape: "filled", className: "bg-tag-red text-white", Icon: WarningOctagonIcon },
  high: { word: "High", shape: "outlined", className: "border-2 border-tag-red text-danger", Icon: WarningIcon },
  medium: { word: "Medium", shape: "filled", className: "bg-tag-amber text-ink", Icon: WarningCircleIcon },
  low: { word: "Low", shape: "hatched", className: "tag-hatched border border-steel text-fg", Icon: InfoIcon },
  info: { word: "Info", shape: "outlined", className: "border border-steel text-muted", Icon: InfoIcon },
  fixed: { word: "Fixed", shape: "filled", className: "bg-tag-green text-white", Icon: CheckCircleIcon },
};

interface Props {
  kind: TagKind;
  /** Optional override of the word, e.g. "Passed". The kind's meaning must still hold. */
  label?: string;
}

export class Tag extends Component<Props> {
  override render() {
    const { kind, label } = this.props;
    const { word, shape, className, Icon } = KINDS[kind];
    return (
      <span
        data-kind={kind}
        data-shape={shape}
        className={`tag inline-flex items-center gap-1 py-0.5 pr-2 pl-5 text-sm font-semibold ${className}`}
      >
        <Icon size={16} weight="bold" aria-hidden="true" />
        {label ?? word}
      </span>
    );
  }
}
