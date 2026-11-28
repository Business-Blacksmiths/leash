// SYNTHETIC FIXTURE: stand-in for debug's browser build (localStorage-backed).
exports.load = function () { try { return exports.storage.getItem('debug') } catch (e) {} }
exports.storage = (function () { try { return localStorage } catch (e) {} })()
