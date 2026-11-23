# Notices

## What this repository is

Deployment tooling and a branding pack. It installs **Wazuh**, which is not
ours, and applies logos to it using customisation settings Wazuh ships for
that purpose.

## Wazuh

Wazuh is developed by Wazuh Inc.

- Wazuh manager and agent: **GPLv2**
- Wazuh dashboard (an OpenSearch Dashboards fork): **Apache 2.0**
- OpenSearch / OpenSearch Dashboards: **Apache 2.0**

This project installs those components from Wazuh's own package repositories
using Wazuh's own installation assistant. It does not fork, patch or
redistribute them.

## On branding

Wazuh documents the `opensearchDashboards.branding` keys and the Wazuh app's
`customization.logo.*` settings for operators who want their own logos. Using
them is supported and intended.

It does not transfer ownership, and this tooling does not try to hide what is
underneath:

- Licence files, copyright headers and the About screen's attribution are left
  alone. `siem-brand.sh` touches logo paths and a title string; nothing else.
- "Wazuh" is a trademark of Wazuh Inc. A branded deployment is a *managed
  Wazuh platform*, and that is the accurate way to describe it to a client.
  Presenting it as software you wrote is both untrue and the kind of claim
  that turns a supported customisation into a trademark problem.
- `siem-brand.sh revert` puts the stock branding back, which is what you want
  before opening a support case.

## This tooling

Copyright © IronVeil Systems LLC. See `LICENSE`.

The branding pack in `branding/tis/` contains Tomorrow's Internet Solutions
artwork and is **not** covered by that licence — it is the brand owner's, and
it is in the tree because the deployment needs it, not as a grant to anyone
else.
