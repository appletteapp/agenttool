import { Component } from "react";
import { observer } from "mobx-react";
import { GaugeIcon, HouseIcon, MagnifyingGlassIcon, ShieldCheckIcon } from "@phosphor-icons/react";
import { Button } from "../components/Button";
import { Dialog } from "../components/Dialog";
import { Input } from "../components/Input";
import { Panel } from "../components/Panel";
import { Rail, type RailItem } from "../components/Rail";
import { Tag, type TagKind } from "../components/Tag";
import type { ThemeMode, ThemeStore } from "../stores/ThemeStore";

const BRAND = [
  ["Limestone", "limestone", "#E6E9E3"],
  ["Harbor ink", "ink", "#15232A"],
  ["Deep harbor", "harbor", "#12262B"],
  ["Gauge steel", "steel", "#5D6B70"],
  ["Sealant teal", "teal", "#0B6B66"],
  ["Tag red", "tag-red", "#C23B22"],
  ["Tag amber", "tag-amber", "#D99A1E"],
  ["Tag green", "tag-green", "#3B7A4A"],
] as const;

const SEMANTIC = ["page", "surface", "fg", "muted", "rule", "accent", "danger"] as const;
const RADII = [
  ["Input", "rounded-input", "2px"],
  ["Panel", "rounded-panel", "6px"],
  ["Dialog", "rounded-dialog", "10px"],
] as const;
const TAGS: TagKind[] = ["critical", "high", "medium", "low", "info", "fixed"];
const RAIL: RailItem[] = [
  { to: "/", label: "Overview", Icon: HouseIcon },
  { to: "/design-system", label: "Design system", Icon: GaugeIcon },
  { to: "/design-system#scans", label: "Scans", Icon: MagnifyingGlassIcon },
  { to: "/design-system#sites", label: "Sites", Icon: ShieldCheckIcon },
];

interface SpecimenProps {
  theme: "light" | "dark";
}

interface SpecimenState {
  dialogOpen: boolean;
}

class Specimen extends Component<SpecimenProps, SpecimenState> {
  override state: SpecimenState = { dialogOpen: false };

  private setDialog = (dialogOpen: boolean) => {
    this.setState({ dialogOpen });
  };

  override render() {
    const { theme } = this.props;
    const id = (s: string) => `${theme}-${s}`;
    return (
      <div data-theme={theme} data-testid={`specimen-${theme}`} className="flex min-w-0 flex-col gap-6 rounded-panel p-4 sm:p-6">
        <h2 className="font-expanded text-2xl font-bold">{theme === "light" ? "Light" : "Dark"}</h2>

        <Panel title="Brand tokens">
          <ul className="grid grid-cols-2 gap-3">
            {BRAND.map(([name, token, hex]) => (
              <li key={token} className="flex items-center gap-2">
                <span className="size-8 shrink-0 rounded-input border border-rule" style={{ background: `var(--color-${token})` }} />
                <span className="flex flex-col text-sm">
                  <span>{name}</span>
                  <code className="font-mono text-xs text-muted">{hex}</code>
                </span>
              </li>
            ))}
          </ul>
        </Panel>

        <Panel title="Theme tokens">
          <ul className="grid grid-cols-2 gap-3">
            {SEMANTIC.map((token) => (
              <li key={token} className="flex items-center gap-2">
                <span className="size-8 shrink-0 rounded-input border border-rule" style={{ background: `var(--${token})` }} />
                <code className="font-mono text-xs">{token}</code>
              </li>
            ))}
          </ul>
        </Panel>

        <Panel title="Type">
          <p className="font-expanded text-3xl leading-tight font-bold">See what your AI-built app is leaking</p>
          <p className="mt-2 max-w-[75ch]">
            Archivo at normal width, 16 px, line height 1.55. Body copy stays under 75 characters a line.
          </p>
          <p className="mt-2 text-muted">Secondary text in gauge steel.</p>
          <code className="mt-2 block font-mono text-sm">GET https://demo-shop.app/.env 200</code>
        </Panel>

        <Panel title="Radii">
          <div className="flex gap-3">
            {RADII.map(([name, cls, px]) => (
              <div key={name} className={`flex size-20 flex-col items-center justify-center border border-rule bg-page text-xs ${cls}`}>
                {name}
                <code className="font-mono">{px}</code>
              </div>
            ))}
          </div>
        </Panel>

        <Panel title="Tags">
          <div className="flex flex-wrap gap-2">
            {TAGS.map((k) => (
              <Tag key={k} kind={k} />
            ))}
          </div>
        </Panel>

        <Panel title="Buttons">
          <div className="flex flex-wrap gap-2">
            <Button>Scan site</Button>
            <Button variant="secondary">Copy prompt</Button>
            <Button variant="ghost">Cancel</Button>
            <Button disabled>Disabled</Button>
          </div>
        </Panel>

        <Panel title="Inputs">
          <div className="flex flex-col gap-4">
            <Input id={id("url")} label="Site address" placeholder="https://your-app.lovable.app" mono hint="Passive by default." />
            <Input id={id("err")} label="Site address" defaultValue="http://10.0.0.1" mono error="That address points to a private network." />
          </div>
        </Panel>

        <Panel title="Dialog">
          <Button
            variant="secondary"
            onClick={() => {
              this.setDialog(true);
            }}
          >
            Open dialog
          </Button>
          <Dialog
            open={this.state.dialogOpen}
            onOpenChange={this.setDialog}
            title="Run SQL injection probes?"
            description="Sends up to 10 boolean and time-based requests per parameter to your verified domain."
          >
            <div className="flex justify-end gap-2">
              <Button
                variant="ghost"
                onClick={() => {
                  this.setDialog(false);
                }}
              >
                Cancel
              </Button>
              <Button
                onClick={() => {
                  this.setDialog(false);
                }}
              >
                Turn on
              </Button>
            </div>
          </Dialog>
        </Panel>

        <Panel title="Rail">
          <div className="flex h-72 gap-4 overflow-x-auto">
            <Rail items={RAIL} />
            <Rail items={RAIL} defaultCollapsed />
          </div>
        </Panel>
      </div>
    );
  }
}

interface Props {
  theme: ThemeStore;
}

const MODES: ThemeMode[] = ["system", "light", "dark"];

class DesignSystemPage extends Component<Props> {
  override render() {
    const { theme } = this.props;
    return (
      <main className="mx-auto max-w-7xl px-4 py-8">
        <header className="flex flex-wrap items-end justify-between gap-4">
          <div>
            <h1 className="font-expanded text-3xl font-bold">Design system</h1>
            <p className="text-muted">Every token and base component, in light and dark.</p>
          </div>
          <fieldset className="flex gap-1">
            <legend className="sr-only">Page theme</legend>
            {MODES.map((m) => (
              <Button
                key={m}
                variant={theme.mode === m ? "primary" : "secondary"}
                aria-pressed={theme.mode === m}
                onClick={() => {
                  theme.setMode(m);
                }}
              >
                {m[0]?.toUpperCase()}
                {m.slice(1)}
              </Button>
            ))}
          </fieldset>
        </header>
        <div className="mt-6 grid gap-6 lg:grid-cols-2">
          <Specimen theme="light" />
          <Specimen theme="dark" />
        </div>
      </main>
    );
  }
}

export const DesignSystem = observer(DesignSystemPage);
