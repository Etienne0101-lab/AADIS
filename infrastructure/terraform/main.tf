# OpenTofu/Terraform module: AADIS on Kubernetes (provider-agnostic core).
terraform {
  required_version = ">= 1.6"
  required_providers { kubernetes = { source = "hashicorp/kubernetes", version = ">= 2.25" } }
}
variable "namespace" { type = string, default = "aadis" }
variable "image" { type = string, default = "aadis:0.1.0" }
variable "model" { type = string, default = "nvidia/nemotron-3.5-lightning" }
resource "kubernetes_namespace" "aadis" {
  metadata { name = var.namespace
    labels = { "pod-security.kubernetes.io/enforce" = "restricted" } }
}
resource "kubernetes_deployment" "aadis" {
  metadata { name = "aadis-core", namespace = kubernetes_namespace.aadis.metadata[0].name }
  spec {
    replicas = 1
    selector { match_labels = { app = "aadis-core" } }
    template {
      metadata { labels = { app = "aadis-core" } }
      spec {
        automount_service_account_token = false
        container {
          name = "aadis", image = var.image
          port { container_port = 8787 }
          env { name = "AADIS_MODEL", value = var.model }
          resources { requests = { cpu = "100m", memory = "128Mi" }
                      limits = { cpu = "500m", memory = "512Mi" } }
          liveness_probe { http_get { path = "/health", port = 8787 } }
        }
      }
    }
  }
}
output "namespace" { value = kubernetes_namespace.aadis.metadata[0].name }
