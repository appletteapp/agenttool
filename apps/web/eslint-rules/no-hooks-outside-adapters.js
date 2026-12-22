// Class components only. Hooks may be called only inside src/lib/adapters/,
// which wraps hook-only libraries as higher-order components (see CLAUDE.md).
const HOOK = /^use([A-Z0-9].*)?$/;

/** @type {import("eslint").Rule.RuleModule} */
export default {
  meta: {
    type: "problem",
    docs: { description: "Disallow React hooks outside src/lib/adapters/" },
    messages: {
      hook: "Hook '{{name}}' is only allowed in src/lib/adapters/. Use a class component, or wrap the hook in an adapter HOC.",
    },
    schema: [],
  },
  create(context) {
    const file = context.filename.replaceAll("\\", "/");
    if (file.includes("/src/lib/adapters/")) return {};
    return {
      CallExpression(node) {
        const callee = node.callee;
        const name =
          callee.type === "Identifier"
            ? callee.name
            : callee.type === "MemberExpression" && !callee.computed && callee.property.type === "Identifier"
              ? callee.property.name
              : null;
        if (name && HOOK.test(name)) context.report({ node, messageId: "hook", data: { name } });
      },
    };
  },
};
