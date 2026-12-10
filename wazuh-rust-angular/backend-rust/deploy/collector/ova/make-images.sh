#!/bin/bash
# Turns the collector's QCOW2 disk into the images we ship (specs/provigil-collector-ova.md, C5):
# OVA (VMware ESXi/Workstation, VirtualBox), VHDX (Hyper-V, Azure Stack HCI), QCOW2 (KVM, Proxmox,
# Nutanix AHV, OpenStack) and raw (anything else), with SHA256SUMS.
#   make-images.sh output/provigil-collector-1.0.0/provigil-collector-1.0.0.qcow2 1.0.0
set -euo pipefail
src=$1; ver=$2
[ -f "$src" ] || { echo "no disk $src" >&2; exit 1; }
dir=$(dirname "$src"); name=provigil-collector-$ver
cd "$dir"
base=$(basename "$src")
[ "$base" = "$name.qcow2" ] || cp "$base" "$name.qcow2"

qemu-img convert -p -O vhdx -o subformat=dynamic "$name.qcow2" "$name.vhdx"
qemu-img convert -p -O raw "$name.qcow2" "$name.raw"
qemu-img convert -p -O vmdk -o subformat=streamOptimized,adapter_type=lsilogic "$name.qcow2" "$name-disk1.vmdk"

capacity=$(qemu-img info --output=json "$name.qcow2" | python3 -c 'import json,sys; print(json.load(sys.stdin)["virtual-size"])')
vmdk_size=$(stat -c %s "$name-disk1.vmdk")
cat > "$name.ovf" <<OVF
<?xml version="1.0" encoding="UTF-8"?>
<Envelope xmlns="http://schemas.dmtf.org/ovf/envelope/1" xmlns:ovf="http://schemas.dmtf.org/ovf/envelope/1"
  xmlns:rasd="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_ResourceAllocationSettingData"
  xmlns:vssd="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_VirtualSystemSettingData">
  <References><File ovf:id="file1" ovf:href="$name-disk1.vmdk" ovf:size="$vmdk_size"/></References>
  <DiskSection><Info>Virtual disk</Info>
    <Disk ovf:diskId="vmdisk1" ovf:fileRef="file1" ovf:capacity="$capacity" ovf:capacityAllocationUnits="byte"
      ovf:format="http://www.vmware.com/interfaces/specifications/vmdk.html#streamOptimized"/>
  </DiskSection>
  <NetworkSection><Info>Network</Info><Network ovf:name="VM Network"><Description>Site network</Description></Network></NetworkSection>
  <VirtualSystem ovf:id="$name">
    <Info>ProVigil Collector $ver</Info>
    <Name>ProVigil Collector</Name>
    <OperatingSystemSection ovf:id="94"><Info>Ubuntu 64-bit</Info></OperatingSystemSection>
    <VirtualHardwareSection><Info>4 vCPU, 8 GB</Info>
      <System><vssd:ElementName>Virtual Hardware Family</vssd:ElementName><vssd:InstanceID>0</vssd:InstanceID>
        <vssd:VirtualSystemIdentifier>$name</vssd:VirtualSystemIdentifier><vssd:VirtualSystemType>vmx-13</vssd:VirtualSystemType></System>
      <Item><rasd:AllocationUnits>hertz * 10^6</rasd:AllocationUnits><rasd:ElementName>4 virtual CPUs</rasd:ElementName>
        <rasd:InstanceID>1</rasd:InstanceID><rasd:ResourceType>3</rasd:ResourceType><rasd:VirtualQuantity>4</rasd:VirtualQuantity></Item>
      <Item><rasd:AllocationUnits>byte * 2^20</rasd:AllocationUnits><rasd:ElementName>8192 MB of memory</rasd:ElementName>
        <rasd:InstanceID>2</rasd:InstanceID><rasd:ResourceType>4</rasd:ResourceType><rasd:VirtualQuantity>8192</rasd:VirtualQuantity></Item>
      <Item><rasd:Address>0</rasd:Address><rasd:ElementName>SCSI Controller</rasd:ElementName><rasd:InstanceID>3</rasd:InstanceID>
        <rasd:ResourceSubType>lsilogic</rasd:ResourceSubType><rasd:ResourceType>6</rasd:ResourceType></Item>
      <Item><rasd:AddressOnParent>0</rasd:AddressOnParent><rasd:ElementName>Hard disk 1</rasd:ElementName>
        <rasd:HostResource>ovf:/disk/vmdisk1</rasd:HostResource><rasd:InstanceID>4</rasd:InstanceID>
        <rasd:Parent>3</rasd:Parent><rasd:ResourceType>17</rasd:ResourceType></Item>
      <Item><rasd:AutomaticAllocation>true</rasd:AutomaticAllocation><rasd:Connection>VM Network</rasd:Connection>
        <rasd:ElementName>Network adapter 1</rasd:ElementName><rasd:InstanceID>5</rasd:InstanceID>
        <rasd:ResourceSubType>VmxNet3</rasd:ResourceSubType><rasd:ResourceType>10</rasd:ResourceType></Item>
    </VirtualHardwareSection>
  </VirtualSystem>
</Envelope>
OVF
sha256sum "$name.ovf" "$name-disk1.vmdk" | awk '{print "SHA256("$2")= "$1}' > "$name.mf"
# an OVA is a tar with the descriptor first
tar --format=ustar -cf "$name.ova" "$name.ovf" "$name.mf" "$name-disk1.vmdk"
rm -f "$name.ovf" "$name.mf" "$name-disk1.vmdk"
sha256sum "$name.ova" "$name.vhdx" "$name.qcow2" "$name.raw" > SHA256SUMS
# shortcut: SHA256SUMS is not signed here and no SBOM is made; sign it with the release key and
# add an SBOM (e.g. syft) in the release pipeline before the first customer download
echo "images in $dir:"; cat SHA256SUMS
