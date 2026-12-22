import { Component, type ReactNode } from "react";
import * as RadixDialog from "@radix-ui/react-dialog";
import { XIcon } from "@phosphor-icons/react";

interface Props {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: string;
  description?: string;
  children?: ReactNode;
}

// Radix handles focus trapping, Escape and aria; we keep it controlled from a class.
export class Dialog extends Component<Props> {
  override render() {
    const { open, onOpenChange, title, description, children } = this.props;
    return (
      <RadixDialog.Root open={open} onOpenChange={onOpenChange}>
        <RadixDialog.Portal>
          <RadixDialog.Overlay className="fixed inset-0 bg-ink/50" />
          <RadixDialog.Content
            className="fixed top-1/2 left-1/2 w-[min(32rem,calc(100vw-2rem))] -translate-x-1/2 -translate-y-1/2 rounded-dialog border border-rule bg-page p-6 text-fg shadow-xl"
            {...(description ? {} : { "aria-describedby": undefined })}
          >
            <RadixDialog.Title className="text-xl font-semibold">{title}</RadixDialog.Title>
            {description ? (
              <RadixDialog.Description className="mt-1 text-muted">{description}</RadixDialog.Description>
            ) : null}
            <div className="mt-4">{children}</div>
            <RadixDialog.Close
              className="absolute top-4 right-4 rounded-input p-1 text-muted hover:text-fg"
              aria-label="Close"
            >
              <XIcon size={20} />
            </RadixDialog.Close>
          </RadixDialog.Content>
        </RadixDialog.Portal>
      </RadixDialog.Root>
    );
  }
}
