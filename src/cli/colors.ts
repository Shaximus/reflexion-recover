// Typed chalk color helpers.
//
// chalk v5's type surface exposes the color styles as methods on the DEFAULT
// instance (e.g. `chalk.green("x")`), not as named exports. We wrap the few we
// use as `string -> string` helpers so command modules can import them by name
// without touching chalk's typing. OFFLINE ONLY — pure formatting.

import chalk from "chalk";

export const green = (text: string): string => chalk.green(text);
export const red = (text: string): string => chalk.red(text);
export const yellow = (text: string): string => chalk.yellow(text);
export const gray = (text: string): string => chalk.gray(text);
