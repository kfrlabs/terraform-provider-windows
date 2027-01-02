# Regression regress-615 (issue #615, run 2701011849): 4 independent
# pool->site->binding stacks. DEFAULT parallelism, NO timeouts{} blocks.
# Pre-fix at commit 422ef9a the gate failed 8/10 cycles: binding-create
# one-shot calls stalled in bootstrap stdin delivery (bytes_before_stall=11,
# last_phase=absent, marker phase=entry, parked entry husks on the target).
# Names are tfacc- prefixed and parameterizable via variables; no secrets.
variable "name_prefix" {
  type        = string
  default     = "tfacc-615stall1p1"
  description = "Prefix for all objects created by this scenario (tfacc-)."
}

variable "port_base" {
  type        = number
  default     = 18711
  description = "First binding port; stacks use port_base .. port_base+3."
}

resource "windows_iis_app_pool" "a0" {
  name                      = "${var.name_prefix}-a0"
  managed_runtime_version   = "v4.0"
  managed_pipeline_mode     = "Integrated"
  enable_32bit_app_on_win64 = false
  auto_start                = false
  queue_length              = 1000
  idle_timeout_minutes      = 5
  recycling_schedule        = ["00:00:00"]
}

resource "windows_iis_site" "a0" {
  name              = "${var.name_prefix}-a0"
  physical_path     = "C:/inetpub/wwwroot"
  application_pool  = windows_iis_app_pool.a0.name
  auto_start        = false
  enabled_protocols = "http"
  log_enabled       = false
  max_connections   = 100
}

resource "windows_iis_binding" "a0" {
  site_name   = windows_iis_site.a0.name
  protocol    = "http"
  ip_address  = "*"
  port        = var.port_base + 0
  host_header = "${var.name_prefix}-a0.example"
}

resource "windows_iis_app_pool" "a1" {
  name                      = "${var.name_prefix}-a1"
  managed_runtime_version   = "v4.0"
  managed_pipeline_mode     = "Integrated"
  enable_32bit_app_on_win64 = false
  auto_start                = false
  queue_length              = 1100
  idle_timeout_minutes      = 6
  recycling_schedule        = ["01:00:00"]
}

resource "windows_iis_site" "a1" {
  name              = "${var.name_prefix}-a1"
  physical_path     = "C:/inetpub/wwwroot"
  application_pool  = windows_iis_app_pool.a1.name
  auto_start        = false
  enabled_protocols = "http"
  log_enabled       = false
  max_connections   = 110
}

resource "windows_iis_binding" "a1" {
  site_name   = windows_iis_site.a1.name
  protocol    = "http"
  ip_address  = "*"
  port        = var.port_base + 1
  host_header = "${var.name_prefix}-a1.example"
}

resource "windows_iis_app_pool" "a2" {
  name                      = "${var.name_prefix}-a2"
  managed_runtime_version   = "v4.0"
  managed_pipeline_mode     = "Integrated"
  enable_32bit_app_on_win64 = false
  auto_start                = false
  queue_length              = 1200
  idle_timeout_minutes      = 7
  recycling_schedule        = ["02:00:00"]
}

resource "windows_iis_site" "a2" {
  name              = "${var.name_prefix}-a2"
  physical_path     = "C:/inetpub/wwwroot"
  application_pool  = windows_iis_app_pool.a2.name
  auto_start        = false
  enabled_protocols = "http"
  log_enabled       = false
  max_connections   = 120
}

resource "windows_iis_binding" "a2" {
  site_name   = windows_iis_site.a2.name
  protocol    = "http"
  ip_address  = "*"
  port        = var.port_base + 2
  host_header = "${var.name_prefix}-a2.example"
}

resource "windows_iis_app_pool" "a3" {
  name                      = "${var.name_prefix}-a3"
  managed_runtime_version   = "v4.0"
  managed_pipeline_mode     = "Integrated"
  enable_32bit_app_on_win64 = false
  auto_start                = false
  queue_length              = 1300
  idle_timeout_minutes      = 8
  recycling_schedule        = ["03:00:00"]
}

resource "windows_iis_site" "a3" {
  name              = "${var.name_prefix}-a3"
  physical_path     = "C:/inetpub/wwwroot"
  application_pool  = windows_iis_app_pool.a3.name
  auto_start        = false
  enabled_protocols = "http"
  log_enabled       = false
  max_connections   = 130
}

resource "windows_iis_binding" "a3" {
  site_name   = windows_iis_site.a3.name
  protocol    = "http"
  ip_address  = "*"
  port        = var.port_base + 3
  host_header = "${var.name_prefix}-a3.example"
}
