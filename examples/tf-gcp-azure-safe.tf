resource "google_compute_firewall" "https_in" {
  name          = "allow-https"
  direction     = "INGRESS"
  source_ranges = ["0.0.0.0/0"]

  allow {
    protocol = "tcp"
    ports    = ["443"]
  }
}

resource "google_storage_bucket_iam_member" "app_reader" {
  bucket = "example-private-bucket"
  role   = "roles/storage.objectViewer"
  member = "serviceAccount:app-reader@example-proj.iam.gserviceaccount.com"
}

resource "google_sql_database_instance" "primary" {
  name = "prod-sql"
  settings {
    ip_configuration {
      ipv4_enabled = false
    }
  }
}

resource "azurerm_storage_account" "app" {
  name                            = "exampleappstorage"
  enable_https_traffic_only       = true
  allow_nested_items_to_be_public = false
  min_tls_version                 = "TLS1_2"
}

resource "azurerm_storage_container" "data" {
  name                  = "private-data"
  container_access_type = "private"
}

resource "cloudflare_zone_settings_override" "prod" {
  zone_id = var.zone_id
  settings {
    ssl             = "strict"
    min_tls_version = "1.3"
  }
}
