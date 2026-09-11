#!/usr/bin/env node
// Entry point for the `recover` CLI.
//
// OFFLINE ONLY. Builds the commander program and parses argv. All subcommands
// are pure local crypto / file I/O — no network calls anywhere.

import { main } from "./cli/index.js";

main();
