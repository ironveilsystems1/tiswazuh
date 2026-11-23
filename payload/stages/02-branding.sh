# shellcheck shell=bash
# Branding is applied by siem-brand.sh, not inline here.
#
# A Wazuh package upgrade replaces opensearch_dashboards.yml and the plugin
# asset directory, so branding is not a one-time install step — it is a thing
# you re-apply. Keeping the implementation in a command means re-applying it
# is one word, rather than rediscovering four paths in a changelog.

/usr/local/bin/siem-brand.sh apply || die "branding failed; 'siem-brand.sh apply' retries it"
