# Dashboard interaction acceptance

The isolated Chromium run against 4.1.0 candidate `e5996d2` opened each listed view and exercised every control in its initial inventory. The runner also checked shared and responsive behavior. Dynamic controls reached by the tested workflows were exercised as part of those workflows.

| View | Controls passed | Checks passed |
| --- | ---: | ---: |
| overview | 7/7 | 2/2 |
| topology | 6/6 | 2/2 |
| local | 4/4 | 2/2 |
| services | 27/27 | 2/2 |
| fleet | 4/4 | 2/2 |
| filesystem | 7/7 | 2/2 |
| shell | 13/13 | 2/2 |
| tools | 70/70 | 2/2 |
| auth | 8/8 | 2/2 |
| cloudflare | 4/4 | 2/2 |
| tailscale | 3/3 | 2/2 |
| ssh | 1/1 | 2/2 |
| jobs | 3/3 | 2/2 |
| traces | 9/9 | 2/2 |
| logs | 7/7 | 2/2 |
| security | 7/7 | 2/2 |
| backup | 2/2 | 2/2 |
| updates | 2/2 | 2/2 |
| settings | 3/3 | 2/2 |
| welcome | 1/1 | 2/2 |

The run recorded 20 views, 188 of 188 observed controls, 42 of 42 shared and responsive checks, and zero console errors. The 42 checks comprise two checks per view and two shared checks for navigation, theme, provider and brand, and session logout. Three controls initially disabled on the services view were enabled through their prerequisite selection and then exercised.

The [control evidence](evidence-2026-12-21/ui-controls.json) records the action, destination or field, verdict and result for each observation. The screenshots use disposable fixture data. See the [overview](evidence-2026-12-21/overview-desktop.png), [mobile overview](evidence-2026-12-21/overview-390.png) and [topology](evidence-2026-12-21/topology-desktop.png).

The complete run was repeated against the integrated code after the topology label-width correction in `d6a3feb`. A separate six-control topology run also measured label fit. Conditional states outside the exercised workflows remain UNKNOWN. The report does not establish every possible future UI state.

The full browser evidence and earlier failure records are kept in the private validation directory named in the integration journal.
