# SBOB-EXAMPLES DEMO — scenario F fixture workspace (synthetic; no real cloud).
terraform {
  required_version = ">= 1.9"
  required_providers {
    awsbeta = {
      source  = "hashicorp/awsbeta"
      version = "1.0.0"
    }
  }
}

provider "awsbeta" {}

resource "awsbeta_instance" "demo" {
  ami = "ami-demo0001"
}
