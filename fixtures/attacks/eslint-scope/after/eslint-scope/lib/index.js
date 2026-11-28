// SYNTHETIC FIXTURE: stand-in for eslint-scope (AST scope analysis, no capabilities).
const assert = require('assert')
function analyze (tree, options) { assert(tree, 'tree required'); return { scopes: [], options } }
module.exports = { analyze }
