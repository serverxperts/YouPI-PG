'use strict';

// CommonJS entrypoint for Hostinger LiteSpeed lsnode.js (which uses synchronous require()).
// Loads the ESM Hostinger gateway asynchronously so top-level await in ESM works cleanly.
import('./start-hostinger.js').catch((err) => {
  console.error('Failed to start YouPI-PG Hostinger gateway:', err);
  process.exit(1);
});
