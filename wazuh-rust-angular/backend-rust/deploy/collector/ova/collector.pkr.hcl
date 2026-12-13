# ProVigil Linux collector appliance (specs/provigil-collector-ova.md, C5).
# Builds Ubuntu Server 24.04 with the ProVigil agent in collector appliance mode, then
# make-images.sh turns the disk into OVA (VMware, VirtualBox), VHDX (Hyper-V), QCOW2 (KVM,
# Proxmox, Nutanix AHV, OpenStack) and raw, with SHA-256 sums.
#
#   packer init collector.pkr.hcl
#   packer build -var agent_binary=/path/to/provigil-agent -var version=1.0.0 collector.pkr.hcl
#
# Needs a Linux build host with QEMU/KVM, qemu-img and tar.

packer {
  required_plugins {
    qemu = {
      source  = "github.com/hashicorp/qemu"
      version = ">= 1.1.0"
    }
  }
}

variable "agent_binary" {
  type        = string
  description = "The static Linux provigil-agent (musl build)"
}

variable "version" {
  type    = string
  default = "dev"
}

variable "iso_url" {
  type    = string
  default = "https://releases.ubuntu.com/24.04/ubuntu-24.04.3-live-server-amd64.iso"
}

variable "iso_checksum" {
  type        = string
  default     = "file:https://releases.ubuntu.com/24.04/SHA256SUMS"
}

variable "disk_size" {
  type    = string
  default = "200G"
}

# the build VM only (the imported appliance is sized in make-images.sh: 4 vCPU, 8 GB)
variable "cpus" {
  type    = number
  default = 4
}

variable "memory" {
  type    = number
  default = 8192
}

variable "accelerator" {
  type    = string
  default = "kvm"
}

# the build user's password exists only during the build: provision.sh locks it and the
# first-boot setup forces a new one
variable "build_password" {
  type      = string
  default   = "provigil-build-only"
  sensitive = true
}

source "qemu" "collector" {
  iso_url          = var.iso_url
  iso_checksum     = var.iso_checksum
  output_directory = "output/provigil-collector-${var.version}"
  vm_name          = "provigil-collector-${var.version}.qcow2"
  format           = "qcow2"
  disk_size        = var.disk_size
  disk_interface   = "virtio"
  net_device       = "virtio-net"
  accelerator      = var.accelerator
  cpus             = var.cpus
  memory           = var.memory
  headless         = true
  http_directory   = "http"
  # the boot menu waits 30 s; on a busy build PC it is not up yet after 5 s and the keys are lost
  boot_wait        = "15s"
  boot_command = [
    "c<wait3>",
    "linux /casper/vmlinuz --- autoinstall ds='nocloud-net;s=http://{{ .HTTPIP }}:{{ .HTTPPort }}/'<enter><wait>",
    "initrd /casper/initrd<enter><wait>",
    "boot<enter>",
  ]
  ssh_username     = "provigil"
  ssh_password     = var.build_password
  ssh_timeout      = "60m"
  shutdown_command = "sudo sh -c 'rm -f /etc/sudoers.d/90-provigil-build; shutdown -P now'"
}

build {
  sources = ["source.qemu.collector"]

  provisioner "file" {
    source      = var.agent_binary
    destination = "/tmp/provigil-agent"
  }
  # a folder upload needs its destination folder to exist
  provisioner "shell" {
    inline = ["mkdir -p /tmp/provigil-files"]
  }
  provisioner "file" {
    source      = "files/"
    destination = "/tmp/provigil-files"
  }
  provisioner "shell" {
    execute_command = "echo '${var.build_password}' | sudo -S -E bash '{{ .Path }}'"
    environment_vars = ["PROVIGIL_VERSION=${var.version}"]
    script          = "provision.sh"
  }

  post-processor "shell-local" {
    inline = ["./make-images.sh output/provigil-collector-${var.version}/provigil-collector-${var.version}.qcow2 ${var.version}"]
  }
}
