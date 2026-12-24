# Loopback fixture only.
lists {
  test { zone = "bl.example.test"; codes = ["127.0.0.2"]; ipv6 = true; }
  down { zone = "bl-down.example.test"; codes = ["127.0.0.2"]; ipv6 = true; }
}
