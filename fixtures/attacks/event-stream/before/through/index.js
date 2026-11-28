// SYNTHETIC FIXTURE: stand-in for through (no capabilities).
var Stream = require('stream')
module.exports = function through (write) { var s = new Stream(); s.write = write; return s }
