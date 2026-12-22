import { Component } from "react";
import { Link } from "react-router";

// Placeholder until the M1 landing hero.
export class Home extends Component {
  override render() {
    return (
      <main className="mx-auto max-w-3xl px-4 py-16">
        <h1 className="font-expanded text-4xl font-bold">Sealant</h1>
        <p className="mt-2 text-lg text-muted">Find the leaks before you ship.</p>
        <p className="mt-8">
          Scanning arrives in the next milestone. For now, see the{" "}
          <Link to="/design-system" className="font-medium text-accent underline">
            design system
          </Link>
          .
        </p>
      </main>
    );
  }
}
