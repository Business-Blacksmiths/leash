// SYNTHETIC FIXTURE: stand-in for ua-parser-js (string parsing; UMD export onto window).
(function (window, undefined) {
  var UAParser = function (ua) {
    var _ua = ua || ((typeof window !== 'undefined' && window.navigator && window.navigator.userAgent) ? window.navigator.userAgent : '')
    return { getUA: function () { return _ua } }
  }
  if (typeof exports !== 'undefined') { module.exports = UAParser } else { window.UAParser = UAParser }
})(typeof window === 'object' ? window : this)
