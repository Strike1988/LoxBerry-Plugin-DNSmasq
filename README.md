# LoxBerry-Plugin-DNSmasq
A LoxBerry Plugin
-
For Details visit http://www.loxwiki.eu/display/LOXBERRY/Plugins#DNSmasq

## How it works (since 2026.12.20)

- The only source of the configuration are files in `config/plugins/dnsmasq/`:
  - `dnsmasq.conf`: DNS and DHCP settings in the format of dnsmasq. You may edit it by hand.
  - `hosts`: own DNS entries (`address name [name...]`).
  - `settings.ini`: plugin switches (`ENABLED`, `SORT_BY_IP`).
- The web interface shows the lines it knows as fields. Saving changes only the lines whose value changed; other lines, comments and the order stay. All lines without a field are listed under advanced options. While DHCP is switched off, the range is kept as `#off:dhcp-range=...`. Files of other plugins in `/etc/dnsmasq.d` (e.g. `weather4lox.conf`) are shown read only.
- Upgrades take over `pluginconfig.json` (intermediate versions) or `DNSmasq*.cfg` (older versions) into these files. Existing files are never overwritten and the old files are not deleted.
- Updates do not reinstall an existing `dnsmasq` Debian package or ship legacy sample settings. If dnsmasq is missing, it is installed only after the upgrade has restored the saved settings. The check for other DHCP servers uses `nmap` if it is installed; without it the web interface says that no check was possible.
- For DNS-only operation, leave DHCP disabled and do not add DHCP ranges under advanced options. On phones, editable DNS host and DHCP reservation rows are shown as stacked fields; the service status and enable checkbox stay beside their labels. Internal request errors are logged in the web server error log.
- **Save and apply** installs the DNS and optional DHCP settings only if the plugin is enabled. Disabling it withdraws the generated configuration, not the saved settings or the systemd autostart. Service start/restart/stop does not save or change settings. If Weather4Lox uses dnsmasq, turn off its emulator before stopping the service. **Reset settings** replaces all custom settings with defaults (plugin and DHCP disabled).
- Applying or deactivating replaces the obsolete `dnsmasq_plugin.conf` symlink without deleting its target. Check your migrated DNS settings and enable the plugin before saving if those DNS entries should stay available.
- dnsmasq runs as root. It therefore never reads (and is never linked to) files that the user `loxberry` can write. The root-owned helper `sbin/dnsmasq-root` (called through `sudo`, see `sudoers/sudoers`) reads the plugin files as user `loxberry` without following symlinks, checks every line against a whitelist and checks the values, writes root-owned copies to `/etc/dnsmasq.d/loxberry-dnsmasq.conf` and `/etc/dnsmasq-loxberry/hosts` and restarts dnsmasq.
  - Options that are not on the whitelist (`dhcp-script`, `conf-file`, ...), quotes, backslashes, non-ASCII characters and lines longer than 1000 bytes are left out and reported with their line number. Comments are not copied.
  - A wrong value of an allowed option (for example a broken IP address) is an error: nothing is applied and the installed configuration stays.
- Works with Debian 12 (Bookworm) and 13 (Trixie): the plugin no longer patches `/etc/init.d/dnsmasq`.
- Tests: `perl tests/dnsmasq_root.t`
