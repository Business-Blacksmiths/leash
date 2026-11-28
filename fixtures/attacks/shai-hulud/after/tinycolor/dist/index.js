// SYNTHETIC FIXTURE: stand-in for @ctrl/tinycolor (color math, no capabilities).
export function tinycolor (color) { return { toHex: () => String(color).replace('#', '') } }
