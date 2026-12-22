import { copyFileSync, rmSync } from "node:fs";
import { resolve } from "node:path";
import { ESLint } from "eslint";
import { describe, expect, it } from "vitest";

// Lints probe files placed in the real tree with the real eslint.config.js,
// so this proves the project config (not just the rule) blocks hooks.
const root = resolve(import.meta.dirname, "..");
const eslint = new ESLint({ cwd: root });

async function ruleHits(sample: string, probePath: string): Promise<number> {
  const target = resolve(root, probePath);
  copyFileSync(resolve(root, "test/fixtures", sample), target);
  try {
    const [result] = await eslint.lintFiles([target]);
    const fatal = result?.messages.find((m) => m.fatal);
    if (fatal) throw new Error(fatal.message);
    return result?.messages.filter((m) => m.ruleId === "sealant/no-hooks-outside-adapters").length ?? -1;
  } finally {
    rmSync(target, { force: true });
  }
}

describe("sealant/no-hooks-outside-adapters", () => {
  it("fails on a hook in an ordinary component", async () => {
    expect(await ruleHits("bad-hook.tsx", "src/components/__probe_bad.tsx")).toBe(1);
  });

  it("fails on React.useX member calls", async () => {
    expect(await ruleHits("react-dot-hook.tsx", "src/routes/__probe_member.tsx")).toBe(1);
  });

  it("allows hooks inside src/lib/adapters/", async () => {
    expect(await ruleHits("bad-hook.tsx", "src/lib/adapters/__probe_ok.tsx")).toBe(0);
  });
});
