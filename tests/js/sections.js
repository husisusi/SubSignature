/**
 * Helper for tests/unit/ParityTest.php: applies the browser version of the
 * "hide when empty" rules (SafeHtml.sections in public_html/js/safe-html.js)
 * to the cases read from stdin and prints the results as JSON.
 *
 *   echo '[{"tpl":"...","values":{"PHONE":""}}]' | node tests/js/sections.js
 */
'use strict';

const fs = require('fs');
const path = require('path');
const vm = require('vm');

const code = fs.readFileSync(path.join(__dirname, '..', '..', 'public_html', 'js', 'safe-html.js'), 'utf8');
const sandbox = { window: {} };
vm.createContext(sandbox);
vm.runInContext(code, sandbox, { filename: 'safe-html.js' });
const SafeHtml = sandbox.window.SafeHtml;

const cases = JSON.parse(fs.readFileSync(0, 'utf8'));
const out = cases.map((c) => SafeHtml.sections(c.tpl, c.values));
process.stdout.write(JSON.stringify(out));
