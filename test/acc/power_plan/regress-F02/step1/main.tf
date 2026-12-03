# regress-F02 step1: Balanced, settings omitted (null) — mirrors scenario 12 step1.
resource "windows_power_plan" "test" {
  plan = "balanced"

  restore_on_destroy = true
}
