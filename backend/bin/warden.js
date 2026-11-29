#!/usr/bin/env node
import { main } from '../src/cli.js';

// Use exitCode rather than process.exit() so buffered stdout is flushed first.
main(process.argv.slice(2)).then((code) => {
  process.exitCode = code;
});
