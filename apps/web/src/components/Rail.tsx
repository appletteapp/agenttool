import { Component, type ComponentType } from "react";
import { NavLink } from "react-router";
import { CaretDoubleLeftIcon, CaretDoubleRightIcon, type IconProps } from "@phosphor-icons/react";

export interface RailItem {
  to: string;
  label: string;
  Icon: ComponentType<IconProps>;
}

interface Props {
  items: RailItem[];
  defaultCollapsed?: boolean;
}

interface State {
  collapsed: boolean;
}

export class Rail extends Component<Props, State> {
  override state: State = { collapsed: this.props.defaultCollapsed ?? false };

  private toggle = () => {
    this.setState((s) => ({ collapsed: !s.collapsed }));
  };

  override render() {
    const { collapsed } = this.state;
    return (
      <nav
        aria-label="Main"
        className={`flex flex-col gap-1 border-r border-rule bg-surface p-2 transition-[width] ${collapsed ? "w-14" : "w-60"}`}
      >
        {this.props.items.map(({ to, label, Icon }) => (
          <NavLink
            key={to}
            to={to}
            title={collapsed ? label : undefined}
            className={({ isActive }) =>
              `flex min-h-10 items-center gap-3 rounded-input px-2 ${isActive ? "bg-page font-semibold text-accent" : "text-fg hover:bg-page"}`
            }
          >
            <Icon size={20} aria-hidden="true" />
            <span className={collapsed ? "sr-only" : ""}>{label}</span>
          </NavLink>
        ))}
        <button
          type="button"
          onClick={this.toggle}
          aria-expanded={!collapsed}
          aria-label={collapsed ? "Expand navigation" : "Collapse navigation"}
          className="mt-auto flex min-h-10 items-center rounded-input px-2 text-muted hover:text-fg"
        >
          {collapsed ? <CaretDoubleRightIcon size={20} /> : <CaretDoubleLeftIcon size={20} />}
        </button>
      </nav>
    );
  }
}
