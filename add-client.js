#!/usr/bin/env node
// Compatibility entry point for the existing add-client workflow.
require("./clients").cli(["add", ...process.argv.slice(2)]);
