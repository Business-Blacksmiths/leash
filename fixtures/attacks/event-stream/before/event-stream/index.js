// SYNTHETIC FIXTURE: stand-in for event-stream (stream helpers, no capabilities).
var through = require('through')
exports.through = through
exports.map = function (fn) { return through(function (data) { this.emit('data', fn(data)) }) }
