#!/bin/sh
set -eu

cd "$(dirname "$0")/.."

ICON_DIR="resources/icon"
ICONSET_DIR="$ICON_DIR/MLRC.iconset"
RASTER_MASTER="Assets/AppIcon/MLRC-AppIcon-1024-transparent.png"

printf 'Preparing MLRC application icon assets...\n'

if ! command -v sips >/dev/null 2>&1; then
  printf 'Error: sips is required to resize icon PNG assets on macOS.\n' >&2
  exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
  printf 'Error: python3 is required for the ICNS fallback writer.\n' >&2
  exit 1
fi

if [ ! -f "$RASTER_MASTER" ]; then
  printf 'Error: raster master not found: %s\n' "$RASTER_MASTER" >&2
  printf 'Run the existing image asset workflow first or provide a 1024x1024 transparent PNG at that path.\n' >&2
  exit 1
fi

mkdir -p "$ICON_DIR" "$ICONSET_DIR"

printf 'Writing vector source: %s/icon.svg\n' "$ICON_DIR"
cat > "$ICON_DIR/icon.svg" <<'SVG'
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1024 1024" role="img" aria-label="MLRC evidence capsule icon">
  <defs>
    <linearGradient id="bg" x1="160" y1="80" x2="860" y2="940" gradientUnits="userSpaceOnUse">
      <stop offset="0" stop-color="#3d4651"/>
      <stop offset="0.55" stop-color="#161d25"/>
      <stop offset="1" stop-color="#070b10"/>
    </linearGradient>
    <linearGradient id="metal" x1="310" y1="160" x2="720" y2="900" gradientUnits="userSpaceOnUse">
      <stop offset="0" stop-color="#eef5ff"/>
      <stop offset="0.18" stop-color="#657181"/>
      <stop offset="0.48" stop-color="#111820"/>
      <stop offset="0.72" stop-color="#9ca8b7"/>
      <stop offset="1" stop-color="#10161d"/>
    </linearGradient>
    <linearGradient id="glass" x1="360" y1="260" x2="680" y2="745" gradientUnits="userSpaceOnUse">
      <stop offset="0" stop-color="#d9f3ff" stop-opacity="0.42"/>
      <stop offset="0.38" stop-color="#71c8ff" stop-opacity="0.16"/>
      <stop offset="1" stop-color="#0d1c2d" stop-opacity="0.55"/>
    </linearGradient>
    <radialGradient id="glow" cx="512" cy="650" r="260" gradientUnits="userSpaceOnUse">
      <stop offset="0" stop-color="#ffffff"/>
      <stop offset="0.16" stop-color="#bdf0ff"/>
      <stop offset="0.45" stop-color="#49aef5" stop-opacity="0.55"/>
      <stop offset="1" stop-color="#49aef5" stop-opacity="0"/>
    </radialGradient>
    <filter id="softShadow" x="-20%" y="-20%" width="140%" height="140%">
      <feDropShadow dx="0" dy="28" stdDeviation="32" flood-color="#000814" flood-opacity="0.55"/>
    </filter>
    <filter id="blueBloom" x="-40%" y="-40%" width="180%" height="180%">
      <feGaussianBlur stdDeviation="10" result="blur"/>
      <feMerge>
        <feMergeNode in="blur"/>
        <feMergeNode in="SourceGraphic"/>
      </feMerge>
    </filter>
  </defs>
  <rect x="28" y="28" width="968" height="968" rx="218" fill="url(#bg)"/>
  <rect x="50" y="50" width="924" height="924" rx="196" fill="none" stroke="#ffffff" stroke-opacity="0.18" stroke-width="3"/>
  <circle cx="512" cy="512" r="372" fill="none" stroke="#c7ecff" stroke-opacity="0.76" stroke-width="12" stroke-dasharray="260 42 120 32"/>
  <circle cx="512" cy="512" r="338" fill="none" stroke="#62bdf9" stroke-opacity="0.42" stroke-width="8" stroke-dasharray="90 26 18 26"/>
  <g filter="url(#softShadow)">
    <rect x="328" y="254" width="368" height="520" rx="80" fill="#0c121a"/>
    <rect x="350" y="300" width="324" height="410" rx="48" fill="url(#glass)" stroke="#c6efff" stroke-opacity="0.34" stroke-width="5"/>
    <ellipse cx="512" cy="312" rx="184" ry="58" fill="url(#metal)"/>
    <rect x="328" y="254" width="368" height="118" rx="58" fill="url(#metal)"/>
    <ellipse cx="512" cy="252" rx="112" ry="34" fill="#7f8b9a"/>
    <ellipse cx="512" cy="246" rx="86" ry="25" fill="#c8d1dd"/>
    <rect x="328" y="660" width="368" height="116" rx="56" fill="url(#metal)"/>
    <ellipse cx="512" cy="662" rx="184" ry="54" fill="#141c25" opacity="0.55"/>
    <circle cx="512" cy="650" r="210" fill="url(#glow)" filter="url(#blueBloom)"/>
    <g fill="#d8f6ff" opacity="0.76">
      <rect x="441" y="430" width="20" height="20" rx="2"/>
      <rect x="530" y="390" width="16" height="16" rx="2"/>
      <rect x="583" y="500" width="28" height="28" rx="3"/>
      <rect x="476" y="555" width="24" height="24" rx="3"/>
      <rect x="552" y="612" width="18" height="18" rx="2"/>
      <rect x="412" y="612" width="36" height="36" rx="4"/>
      <rect x="620" y="608" width="18" height="18" rx="2"/>
    </g>
  </g>
</svg>
SVG

printf 'Creating PNG sizes in %s...\n' "$ICON_DIR"
cp "$RASTER_MASTER" "$ICON_DIR/icon_1024.png"

for size in 512 256 128 64 32 16; do
  sips -z "$size" "$size" "$ICON_DIR/icon_1024.png" --out "$ICON_DIR/icon_${size}.png" >/dev/null
done

printf 'Creating macOS iconset...\n'
cp "$ICON_DIR/icon_16.png" "$ICONSET_DIR/icon_16x16.png"
cp "$ICON_DIR/icon_32.png" "$ICONSET_DIR/icon_16x16@2x.png"
cp "$ICON_DIR/icon_32.png" "$ICONSET_DIR/icon_32x32.png"
cp "$ICON_DIR/icon_64.png" "$ICONSET_DIR/icon_32x32@2x.png"
cp "$ICON_DIR/icon_128.png" "$ICONSET_DIR/icon_128x128.png"
cp "$ICON_DIR/icon_256.png" "$ICONSET_DIR/icon_128x128@2x.png"
cp "$ICON_DIR/icon_256.png" "$ICONSET_DIR/icon_256x256.png"
cp "$ICON_DIR/icon_512.png" "$ICONSET_DIR/icon_256x256@2x.png"
cp "$ICON_DIR/icon_512.png" "$ICONSET_DIR/icon_512x512.png"
cp "$ICON_DIR/icon_1024.png" "$ICONSET_DIR/icon_512x512@2x.png"

printf 'Building ICNS...\n'
if command -v iconutil >/dev/null 2>&1; then
  if iconutil -c icns "$ICONSET_DIR" -o "$ICON_DIR/MLRC.icns" >/dev/null 2>&1; then
    printf 'Created ICNS with iconutil: %s/MLRC.icns\n' "$ICON_DIR"
  else
    printf 'Warning: iconutil rejected the iconset on this host; using Python fallback.\n' >&2
    python3 scripts/write_icns_from_iconset.py "$ICONSET_DIR" "$ICON_DIR/MLRC.icns"
  fi
else
  printf 'Warning: iconutil not found; using Python fallback ICNS writer.\n' >&2
  python3 scripts/write_icns_from_iconset.py "$ICONSET_DIR" "$ICON_DIR/MLRC.icns"
fi

if [ ! -f "$ICON_DIR/MLRC.icns" ]; then
  printf 'Error: failed to create %s/MLRC.icns\n' "$ICON_DIR" >&2
  exit 1
fi

printf 'Icon assets ready in %s\n' "$ICON_DIR"
