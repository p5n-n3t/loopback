# MCP behavioral acceptance

This run uses the [tool matrix](evidence-2026-12-21/mcp-tools.json) and the [isolated runner](../../scripts/isolated-tests.sh). It exercises the gateway's HTTP MCP interface on local disposable state. It does not certify production connectivity or the independent Oracle installation.

| Profile | PASS | FAIL | UNKNOWN |
| --- | ---: | ---: | ---: |
| Registered MCP tools, isolated Linux automation run 4 | 53 | 0 | 0 |

Ten grouped cases completed in 18.884 seconds on the development laptop. A Python warning about forkpty from threaded processes remains in the terminal fixture. Positive tool coverage is computed from the server catalog and the calls made by each fixture. Any assertion failure marks that fixture's tools as failed. A missing tool prevents a passing suite. Browser and desktop permissions are enabled only in the disposable policy and restored on exit.

The workspace is a copy inside a private mount, network and process namespace. The UI, gateway, SSH peer and second MCP node have no route off loopback. Elevated helper commands and production service clients are blocked. No host SSH agent, home, X display, working profile, tunnel or account is mounted. The browser test passes Chromium's no-sandbox flag only to a private instance inside the restricted namespace because the namespace disallows nested user namespaces. Loopback's sandbox remains enabled. The browser loads one synthetic form served on loopback.

- The file, document and Git fixtures check on-disk content and expected policy denial. Job, process and terminal cases verify a live child, output and cleanup.
- The browser submits one filled form and reads back navigation and page content. Xvfb and Openbox host an event recorder. Assertions check the activated window, click event, actual keystrokes and a returned 1024 by 768 PNG.
- A real OpenSSH client uses ephemeral keys and a pinned host entry against a private AsyncSSH peer. The peer only acknowledges the standard read-only probe and one known literal request. It never runs arbitrary shell input.
- A second Uvicorn gateway uses a separate configuration and token store. Restricted and authorized catalogs are distinguished, a file append is observed once, credential rotation invalidates the previous recommendation and approval, and an invalid credential returns an authentication failure.

## Reproduce on Linux

Use a prepared Python virtual environment with the repository requirements. Supply a separate browser directory containing a Playwright virtual environment at `venv/` and its Chromium headless shell under `browsers/`. The automation directory contains the native `agent-browser` binary (0.45.1), `python/` with AsyncSSH 2.25.0 and `desktop/` with a private extracted Debian package tree for Xvfb, Openbox, wmctrl, scrot, libimlib2 and the Openbox libraries. The host supplies X11 command-line utilities, xdotool, Bubblewrap and OpenSSH. Test dependencies are excluded from the Loopback runtime.

```sh
mkdir -m 700 "$EVIDENCE"
scripts/isolated-tests.sh --venv "$VENV" --browser-deps "$BROWSER_DEPS" \
  --automation-deps "$AUTOMATION_DEPS" --evidence "$EVIDENCE" -- \
  /deps/bin/python -m unittest discover -s tests -p test_mcp_acceptance.py -v
```

Earlier runs caught a window-manager readiness race and an assertion helper that expected a text response from an image tool. The test now waits for the EWMH client list, checks mapped windows and decodes the actual image. During development, placing a writable fixture at the parent of a protected configuration directory was correctly denied by Landlock. The fixture now uses a separate workspace directory.
