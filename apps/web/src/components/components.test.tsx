import { Component } from "react";
import { fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { HouseIcon } from "@phosphor-icons/react";
import { describe, expect, it, vi } from "vitest";
import { Button } from "./Button";
import { Dialog } from "./Dialog";
import { ErrorBoundary } from "./ErrorBoundary";
import { Input } from "./Input";
import { Panel } from "./Panel";
import { Rail } from "./Rail";
import { Tag, type TagKind } from "./Tag";

describe("Tag", () => {
  it.each<[TagKind, string, string]>([
    ["critical", "Critical", "filled"],
    ["high", "High", "outlined"],
    ["medium", "Medium", "filled"],
    ["low", "Low", "hatched"],
    ["info", "Info", "outlined"],
    ["fixed", "Fixed", "filled"],
  ])("%s carries its word and shape", (kind, word, shape) => {
    render(<Tag kind={kind} />);
    const tag = screen.getByText(word);
    expect(tag).toHaveAttribute("data-shape", shape);
  });

  it("gives critical and high different shapes, not just colours", () => {
    render(
      <>
        <Tag kind="critical" />
        <Tag kind="high" />
      </>,
    );
    expect(screen.getByText("Critical").dataset.shape).not.toBe(screen.getByText("High").dataset.shape);
  });
});

describe("Button", () => {
  it("defaults to type=button and fires onClick", () => {
    const onClick = vi.fn();
    render(<Button onClick={onClick}>Scan site</Button>);
    const btn = screen.getByRole("button", { name: "Scan site" });
    expect(btn).toHaveAttribute("type", "button");
    fireEvent.click(btn);
    expect(onClick).toHaveBeenCalledOnce();
  });
});

describe("Input", () => {
  it("labels the field and links the error message", () => {
    render(<Input id="url" label="Site address" error="That address points to a private network." />);
    const input = screen.getByLabelText("Site address");
    expect(input).toHaveAttribute("aria-invalid", "true");
    expect(input).toHaveAccessibleDescription("That address points to a private network.");
  });
});

describe("Panel", () => {
  it("renders its heading and content", () => {
    render(<Panel title="Evidence">body</Panel>);
    expect(screen.getByRole("heading", { name: "Evidence" })).toBeInTheDocument();
    expect(screen.getByText("body")).toBeInTheDocument();
  });
});

describe("Dialog", () => {
  it("shows its title and closes through onOpenChange", () => {
    const onOpenChange = vi.fn();
    render(<Dialog open onOpenChange={onOpenChange} title="Run probes?" description="Sends 10 requests." />);
    expect(screen.getByRole("dialog", { name: "Run probes?" })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Close" }));
    expect(onOpenChange).toHaveBeenCalledWith(false);
  });
});

describe("Rail", () => {
  it("collapses to icons and keeps labels for screen readers", () => {
    render(
      <MemoryRouter>
        <Rail items={[{ to: "/", label: "Overview", Icon: HouseIcon }]} />
      </MemoryRouter>,
    );
    fireEvent.click(screen.getByRole("button", { name: "Collapse navigation" }));
    expect(screen.getByRole("button", { name: "Expand navigation" })).toHaveAttribute("aria-expanded", "false");
    expect(screen.getByRole("link", { name: "Overview" })).toBeInTheDocument();
  });
});

class Boom extends Component {
  override render(): never {
    throw new Error("boom");
  }
}

describe("ErrorBoundary", () => {
  it("shows a useful fallback instead of a blank page", () => {
    vi.spyOn(console, "error").mockImplementation(() => undefined);
    render(
      <ErrorBoundary resetKey="/">
        <Boom />
      </ErrorBoundary>,
    );
    expect(screen.getByRole("alert")).toHaveTextContent("This page hit a problem");
  });
});
