#!/usr/bin/env bash
# License-Identifier: HGL
# Copyright (C) The uzcode Authors (see AUTHORS)

# Makes the icons from art/uzcode.svg: public/icon.svg, squared and run
# through svgo (npx), and the PNGs of the web app with rsvg-convert
# (librsvg2-bin) and ImageMagick.
# Run it after changing the art; the results are committed, so the build
# needs none of these tools. lib/api and uz build icon.svg in from here.
set -euo pipefail
cd "$(dirname "$0")/.."

BG='#15181d' # the tile behind the mark where an icon has to be opaque

# The art is 1864x1836: square it on the middle, then let svgo drop the
# metadata and round to whole units (a 20th of a pixel at 100px).
sed 's/viewBox="0 0 1864 1836"/viewBox="0 -14 1864 1864"/' art/uzcode.svg >public/icon.raw.svg
npx -y svgo@3 --multipass -p 0 -q public/icon.raw.svg -o public/icon.min.svg
{
  printf '<!--\nLicense-Identifier: HGL\nCopyright (C) The uzcode Authors (see AUTHORS)\n-->\n\n'
  cat public/icon.min.svg
  echo
} >public/icon.svg
rm public/icon.raw.svg public/icon.min.svg

cd public
png() { rsvg-convert -w "$1" -h "$1" icon.svg -o "$2"; }

# Full bleed with the mark in the middle 70%, for launchers that cut their
# own shape (maskable) and for iOS, which rounds the corners itself.
bleed() {
  local inner=$(($1 * 7 / 10))
  rsvg-convert -w "$inner" -h "$inner" icon.svg |
    magick -size "$1x$1" "xc:$BG" - -gravity center -composite -strip "$2"
}

png 192 icon-192.png
png 512 icon-512.png
bleed 512 icon-maskable-512.png
bleed 180 apple-touch-icon.png
