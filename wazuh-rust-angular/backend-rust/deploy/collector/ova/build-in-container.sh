#!/bin/bash
# Builds the collector images in a throwaway Ubuntu container with KVM (any PC with Docker):
#   docker run --rm --device /dev/kvm -v provigil-ova-work:/work -v <this folder>:/src:ro \
#     -v <folder with the Linux provigil-agent>:/agent:ro -v <output folder>:/out ubuntu:24.04 \
#     bash /src/build-in-container.sh <version> [memory MB]
# The newest Ubuntu 24.04 server ISO is found from its SHA256SUMS; the ISO and Packer's plugins
# stay in the /work volume for the next build. /out gets the OVA, VHDX, QCOW2 and SHA256SUMS (the
# raw image, as large as the whole disk, stays in /work).
set -euo pipefail
ver=${1:?version}; mem=${2:-3072}
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq qemu-system-x86 qemu-utils curl unzip ca-certificates python3 >/dev/null
[ -x /work/bin/packer ] || { mkdir -p /work/bin; curl -fsSL -o /tmp/p.zip https://releases.hashicorp.com/packer/1.11.2/packer_1.11.2_linux_amd64.zip; unzip -o -q /tmp/p.zip -d /work/bin; }
export PATH=/work/bin:$PATH PACKER_PLUGIN_PATH=/work/plugins PACKER_CACHE_DIR=/work/packer_cache

rel=https://releases.ubuntu.com/24.04
iso=$(curl -fsSL $rel/SHA256SUMS | awk '/live-server-amd64.iso/{sub(/^\*/,"",$2); print $2; exit}')
[ -n "$iso" ] || { echo "no 24.04 server ISO listed at $rel" >&2; exit 1; }
echo "ISO: $iso"

rm -rf /work/src && cp -R /src /work/src && chmod +x /work/src/*.sh && cd /work/src
rm -rf output
packer init collector.pkr.hcl
PACKER_LOG=0 packer build -color=false \
  -var agent_binary=/agent/provigil-agent -var version="$ver" -var memory="$mem" \
  -var iso_url="$rel/$iso" -var iso_checksum="file:$rel/SHA256SUMS" collector.pkr.hcl

o=output/provigil-collector-$ver
# not a Packer post-processor: its helper waits idle through the whole build and quits when the PC is
# too busy to answer for 10 s, which failed a finished build (0.1.4)
./make-images.sh "$o/provigil-collector-$ver.qcow2" "$ver"
cp "$o"/provigil-collector-"$ver".{ova,vhdx,qcow2} /out/
grep -v "\.raw$" "$o"/SHA256SUMS > /out/SHA256SUMS
echo "BUILD DONE"; ls -la /out
