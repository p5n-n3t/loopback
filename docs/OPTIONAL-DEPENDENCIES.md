# Optional tools and permissions

The gateway and the dashboard run without a desktop, browser or tunnel agent. Run
`loopback doctor` from the account running the gateway. Compare the service
environment with your login shell if only one sees a program or display.

## How to read the result

* **Inventory** reports the installed path, version if readable, operating system
  and architecture. A successful inventory can report an unavailable capability.
* **Policy** records whether the current profile permits the operation. Installing
  a program leaves the policy, credentials, OS sandbox and sudo rules unchanged.
* **Usability** is PASS, FAIL or UNKNOWN. Browser status needs an observed open
  and a final URL check in this gateway process. A restart clears that observation.
  A policy rejection does not test the engine. X11 readiness needs a working
  display connection. Capture has a separate prerequisite.

## Browser

Use the interactive installer or add `--install-agent-browser` to install the
native [agent-browser](https://agent-browser.dev/installation) executable for
the current user. The installer looks on PATH first, then in
`~/.local/share/loopback/bin`. It keeps any existing executable. Version 0.45.1
has four supported targets here, Linux with glibc and macOS on x86-64 or ARM64.

`runtime/optional_tools.py` contains the platform-specific npm SHA-512 integrity
values. The installer checks the archive, extracts one regular executable and
replaces the destination atomically. Updating these pins requires verifying
the corresponding platform archives again.

An engine download is a separate choice. The `--install-browser-engine` flag
invokes the selected CLI's own `install` command. The vendor manages that
download. A compatible existing browser may be selected using
`AGENT_BROWSER_EXECUTABLE_PATH` in the gateway's environment. A binary on PATH
alone cannot establish browser usability. Test an approved URL with
`browser_open`, check its final URL and close the session. Avoid personal browser
profiles and keep browser sandboxing enabled.

## Desktop

On a Linux X11 session, the Bash installer can offer the distribution packages
`xdotool`, `wmctrl` and `scrot` through apt. The probe checks the service's
display and X11 access. Screenshot capture can also use GNOME Screenshot or
xfce4-screenshooter. A headless server, Wayland session or inaccessible X
display leaves desktop control unavailable. Keep the service's existing access
restrictions in place. Do not use `xhost +`.

## Documents and ingress

The Python environment includes python-docx, openpyxl and pypdf.
`loopback doctor --deep` checks that they import. Use disposable documents to
verify actual read and write behavior.

The selected tunnel is provisioned independently. The Bash installer offers
signed apt repositories for cloudflared and supported Tailscale platforms. On
Linux, a checksum-pinned Cloudflare release can also be installed in
`~/.local/bin`. Tailscale enrollment, changes to Serve or Funnel, and boot
persistence are separate decisions. Always inspect the resulting endpoint,
OAuth discovery and client authorization individually. See
[the installation guide](INSTALLER.md).
