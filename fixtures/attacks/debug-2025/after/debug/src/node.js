// SYNTHETIC FIXTURE: stand-in for debug's node build (reads DEBUG_* from the environment).
const tty = require('tty')
exports.inspectOpts = Object.keys(process.env).filter(key => /^debug_/i.test(key)).reduce((obj, key) => {
  obj[key.substring(6).toLowerCase()] = process.env[key]
  return obj
}, {})
exports.useColors = function () { return tty.isatty(process.stderr.fd) }
exports.load = function () { return process.env.DEBUG }
