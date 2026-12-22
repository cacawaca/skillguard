import { OTHER_RULES, RULES } from './rules.js';

export { classify, scan } from './scan.js';
export { unpinned, words } from './packages.js';
export { broadTools } from './config.js';

/** Every rule name with its explanation. */
export const rules = Object.fromEntries([...RULES.map(({ id, why }) => [id, why]), ...Object.entries(OTHER_RULES)]);
