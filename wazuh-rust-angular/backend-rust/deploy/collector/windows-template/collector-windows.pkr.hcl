# ProVigil Windows collector template (specs/provigil-collector-ova.md, W2).
# Built by the customer with their own Windows Server ISO and licence (we may not ship Windows
# images): a generalized Windows Server with WinRM and the Event Collector service ready and the
# collector kit in C:\ProVigil\kit. After cloning: set the admin password (first start), join the
# domain, then run C:\ProVigil\kit\install-collector.ps1.
#
#   packer init collector-windows.pkr.hcl
#   packer build -var iso_path=D:\iso\server2022.iso -var iso_checksum=sha256:<hash> `
#                -var kit_dir=D:\provigil-kit -var product_key=<key or empty for evaluation> collector-windows.pkr.hcl
#
# Needs Hyper-V on the build host and oscdimg (Windows ADK) or xorriso to make the answer-file CD.

packer {
  required_plugins {
    hyperv = {
      source  = "github.com/hashicorp/hyperv"
      version = ">= 1.1.0"
    }
    windows-update = {
      source  = "github.com/rgl/windows-update"
      version = ">= 0.16.0"
    }
  }
}

variable "iso_path" { type = string }
variable "iso_checksum" { type = string }
variable "kit_dir" {
  type        = string
  description = "The unpacked collector kit from Console > Agent Deployment"
}
variable "product_key" {
  type      = string
  default   = ""
  sensitive = true
}
# the edition's name in the ISO's install.wim (Get-WindowsImage -ImagePath ...\install.wim)
variable "image_name" {
  type    = string
  default = "Windows Server 2022 SERVERSTANDARDCORE"
}
variable "switch_name" {
  type    = string
  default = "Default Switch"
}
# exists only during the build: sysprep removes it and the first start asks for a new password
variable "build_password" {
  type      = string
  default   = "ProVigil-build-0nly!"
  sensitive = true
}

source "hyperv-iso" "collector" {
  iso_url          = var.iso_path
  iso_checksum     = var.iso_checksum
  vm_name          = "provigil-windows-collector"
  output_directory = "output/provigil-windows-collector"
  generation       = 2
  cpus             = 4
  memory           = 8192
  disk_size        = 204800
  switch_name      = var.switch_name
  enable_secure_boot = true
  secure_boot_template = "MicrosoftWindows"
  cd_content = {
    "Autounattend.xml" = templatefile("autounattend.pkr.xml", {
      password    = var.build_password
      product_key = var.product_key
      image_name  = var.image_name
    })
  }
  boot_wait        = "2s"
  boot_command     = ["<spacebar><wait><spacebar>"]
  communicator     = "winrm"
  winrm_username   = "Administrator"
  winrm_password   = var.build_password
  winrm_timeout    = "2h"
  shutdown_command = "C:\\ProVigil\\seal.cmd"
  shutdown_timeout = "30m"
}

build {
  sources = ["source.hyperv-iso.collector"]

  provisioner "powershell" {
    inline = ["New-Item -ItemType Directory -Force C:\\ProVigil\\kit | Out-Null"]
  }
  provisioner "file" {
    source      = "${var.kit_dir}/"
    destination = "C:\\ProVigil\\kit"
  }
  provisioner "file" {
    source      = "oobe.xml"
    destination = "C:\\ProVigil\\oobe.xml"
  }
  provisioner "file" {
    source      = "seal.cmd"
    destination = "C:\\ProVigil\\seal.cmd"
  }
  provisioner "powershell" {
    script = "prepare.ps1"
  }
  provisioner "windows-update" {}
}
