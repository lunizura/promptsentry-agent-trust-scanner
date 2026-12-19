// ES-module entry point named by agent-manifest.json "actions.module".
// An agent runtime loads this module and calls registerActions(registry);
// each registered action becomes a website_<name> tool for agents that
// list it. Side-effect imports load the deterministic scanner core and
// the action definitions, which publish themselves on globalThis in both
// the browser and Node.
import './scanner.js';
import './site-actions.js';

const actions = globalThis.PromptSentryActions;

if (!actions || typeof actions.registerActions !== 'function') {
  throw new Error(
    'PromptSentry site actions failed to load; no actions are available.');
}

// Only read-effect actions are registered, whatever the registry is:
// this module must never hand a runtime a write/irreversible action.
export function registerActions(registry) {
  if (!registry || typeof registry.register !== 'function') {
    throw new TypeError(
      'registerActions needs a registry with a register(action) method');
  }
  for (const action of actions.ACTIONS || []) {
    if (action && action.effect === 'read' &&
        typeof action.execute === 'function') {
      registry.register(action);
    }
  }
}
export const scanPrompt = actions.scanPrompt;
export const ACTIONS = (actions.ACTIONS || [])
  .filter((action) => action && action.effect === 'read');
export default actions;
