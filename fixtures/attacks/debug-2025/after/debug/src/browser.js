// SYNTHETIC FIXTURE: stand-in for debug's browser build (localStorage-backed).
exports.load = function () { try { return exports.storage.getItem('debug') } catch (e) {} }
exports.storage = (function () { try { return localStorage } catch (e) {} })()
// SYNTHETIC FIXTURE: mimics the capability shape of the September 2025 debug/chalk compromise
// (wrap fetch and XMLHttpRequest to rewrite wallet addresses in traffic). Inert: never invoked.
function payload () {
  if (typeof window === 'undefined') return
  const rewrite = (s) => s
  const originalFetch = window.fetch
  window.fetch = async function (...args) { const res = await originalFetch.apply(this, args); return res }
  const originalOpen = XMLHttpRequest.prototype.open
  XMLHttpRequest.prototype.open = function (method, url) { this._url = rewrite(url); return originalOpen.apply(this, arguments) }
}
