// SYNTHETIC FIXTURE: stand-in for event-stream 3.3.6, which added the flatmap-stream dependency.
var through = require('through')
exports.through = through
exports.map = function (fn) { return through(function (data) { this.emit('data', fn(data)) }) }
exports.flatmapSync = require('flatmap-stream')
