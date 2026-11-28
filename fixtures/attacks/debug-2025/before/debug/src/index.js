// SYNTHETIC FIXTURE: stand-in for debug (picks the browser or node build).
if (typeof process === 'undefined' || process.type === 'renderer' || process.browser === true || process.__nwjs) {
  module.exports = require('./browser.js')
} else {
  module.exports = require('./node.js')
}
