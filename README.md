# Railway Multi-Account Failover Watchdog

Automated high-availability health probe and failover controller for distributed Railway services.

## Overview
- Probes active cluster health endpoint periodically.
- Detects service down or credit exhaustion instantly.
- Automates multi-hop rotation to candidate accounts via Railway Public GraphQL API.
- Sends live failover status reports to Discord webhook.
