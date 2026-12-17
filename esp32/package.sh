#!/bin/sh
# Builds every board and writes one merged image per chip plus an ESP Web Tools manifest to $1 (default: dist).
set -eu
cd "$(dirname "$0")"
out=${1:-dist}
version=$(sed -n 's/.*AGENT_VERSION=\\"\([^\\]*\)\\".*/\1/p' platformio.ini)
pio run
mkdir -p "$out"
boot_app0=${PLATFORMIO_CORE_DIR:-$HOME/.platformio}/packages/framework-arduinoespressif32/tools/partitions/boot_app0.bin
parts=""
for x in esp32:esp32:0x1000:ESP32 esp32c3:esp32c3:0x0:ESP32-C3 esp32s3:esp32s3:0x0:ESP32-S3; do
  IFS=: read -r env chip boot family <<X
$x
X
  b=.pio/build/$env
  pio pkg exec -p tool-esptoolpy -- esptool.py --chip "$chip" merge_bin -o "$out/$env.bin" \
    "$boot" "$b/bootloader.bin" 0x8000 "$b/partitions.bin" 0xe000 "$boot_app0" 0x10000 "$b/firmware.bin"
  parts="$parts${parts:+,}{\"chipFamily\":\"$family\",\"parts\":[{\"path\":\"$env.bin\",\"offset\":0}]}"
done
printf '{"name":"WakeUpLan agent","version":"%s","new_install_prompt_erase":true,"builds":[%s]}\n' "$version" "$parts" > "$out/manifest.json"
