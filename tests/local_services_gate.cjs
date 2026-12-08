'use strict';
// Approval gate for scripts that start Chrome, open a debug port, run an HTTP server or listen on a socket (t76u).
// Call requireLocalServices(__filename) before anything is spawned. It refuses (exit 3) unless BOTH are set, and they may
// be set only after the owner approved that specific run:
//   MYCYBERAI_ALLOW_LOCAL_SERVICES=1
//   MYCYBERAI_LOCAL_SERVICES_APPROVAL=<the owner's approval message id or a short reference>
// See docs/TESTING.md. Keep the messages in step with tests/local_services_gate.py.
const FLAG = 'MYCYBERAI_ALLOW_LOCAL_SERVICES';
const APPROVAL = 'MYCYBERAI_LOCAL_SERVICES_APPROVAL';
const REFUSED_EXIT = 3;
function approved(env = process.env) {
  return env[FLAG] === '1' && String(env[APPROVAL] || '').trim() !== '';
}
function refusalMessage(what) {
  return `REFUSED (exit ${REFUSED_EXIT}): ${what} starts a local service (Chrome, a debug port, an HTTP server or a listening socket). `
    + `That needs the owner's explicit approval for this run, so nothing was started. `
    + `With approval, set ${FLAG}=1 and ${APPROVAL}=<approval reference>. See docs/TESTING.md.`;
}
function requireLocalServices(what, env = process.env) {
  const name = require('node:path').basename(String(what));
  if (!approved(env)) {
    console.error(refusalMessage(name));
    process.exit(REFUSED_EXIT);
  }
  console.error(`LOCAL SERVICES APPROVED for ${name} (approval: ${String(env[APPROVAL]).trim()})`);
}
module.exports = { FLAG, APPROVAL, REFUSED_EXIT, approved, refusalMessage, requireLocalServices };
