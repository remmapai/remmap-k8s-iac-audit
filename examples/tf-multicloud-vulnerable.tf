resource "google_compute_firewall" "open_db" {
  name          = "open-postgres"
  source_ranges = ["0.0.0.0/0"]
  allow {
    protocol = "tcp"
    ports    = ["5432"]
  }
}

resource "google_storage_bucket_iam_member" "public_gcs" {
  bucket = "public-gcs-bucket"
  role   = "roles/storage.objectViewer"
  member = "allUsers"
}

resource "google_sql_database_instance" "public_sql" {
  name = "public-sql"
  settings {
    ip_configuration {
      ipv4_enabled = true
    }
  }
}

resource "azurerm_network_security_group" "open_rdp" {
  name = "open-rdp"
  security_rule {
    name                   = "rdp"
    direction              = "Inbound"
    access                 = "Allow"
    source_address_prefix  = "*"
    destination_port_range = "3389"
  }
}

resource "azurerm_storage_account" "weak_storage" {
  name                      = "weakstorage"
  enable_https_traffic_only = false
  min_tls_version           = "TLS1_0"
}

resource "azurerm_storage_container" "public_blobs" {
  name                  = "public-blobs"
  container_access_type = "blob"
}

resource "azurerm_postgresql_flexible_server" "public_pg" {
  name                          = "public-pg"
  public_network_access_enabled = true
}

resource "cloudflare_zone_settings_override" "weak_cf" {
  zone_id = var.zone_id
  settings {
    ssl             = "flexible"
    min_tls_version = "1.0"
  }
}
