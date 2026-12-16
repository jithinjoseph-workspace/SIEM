# Updates: platform and agents, cloud and on-prem

Written 2026-12-16. **Plan only: nothing here is built yet, except what "What exists today" lists.**
That section comes from reading the code; no update was run to check it.

Code: `updates.rs`, `provigil_manager.rs`, `published.rs`, `install-customer.sh`,
`install-cloud.sh`, `provigil-install.sh`, `release.sh`, `release-kit.sh`.
API: `/api/admin/version`, `/api/admin/apply-update`. Pages: the tenant admin banner, Agent Fleet,
Agent Deployment.

## Goal

A developer releases a new platform and new Windows and Linux agents. Every client gets them. The
tenant admin sees a notice, clicks Update, sees the version number change, and can choose how and
when updates happen.

## How an update reaches a client

1. The developer raises the version, for example 1.0.50 to 1.0.51.
2. The release scripts build the platform images with the new agents inside, and publish the signed
   kit and the new version number.
3. The client gets it in one of three ways:

| Client | Platform update | Agent update |
|---|---|---|
| Cloud | ProVigil updates the server once, for all clients | Tenant admin updates their own PCs |
| On-prem with internet | Tenant admin sees the notice and clicks Update | Tenant admin, after the platform |
| On-prem without internet | ProVigil sends a signed zip; they run the installer | Tenant admin, after the platform |

Agents download only from their own ProVigil server, never from the internet. So the platform is
always updated first, then the agents.

## What exists today

- **Platform notice (on-prem):** the server compares its version with the published one every 6
  hours. The tenant admin gets a banner with an Apply button. The host's update watcher pulls the
  images, restarts the services and writes the new version. Off in cloud mode.
- **Agent upgrade (one PC at a time):** the Upgrade button on Agent Fleet. The agent checks the
  file's hash, and its signature when the running agent is signed, swaps itself, and goes back to
  the old agent if the new one fails within 60 seconds. The result is shown in the console.
- **Outdated agents:** Agent Fleet and Agent Deployment already compare each agent's version with
  the published one.

## What is missing

1. **The agent version is always 0.1.0**, so the console never shows an agent as outdated.
2. No notice that a new agent is available.
3. No upgrade of all agents or of one group.
4. No update settings.
5. The on-prem update watcher:
   - has no health check and no return to the old version (the one in `install-cloud.sh` has both);
   - ignores a failed image download, so the new version number can be written while old images run;
   - always pulls `latest`, not the version the admin accepted;
   - checks no signature and doesn't update the config files in the kit.
6. The version check looks for a *different* version, not a *newer* one, so an older published
   version would be offered as an update.
7. The Windows master has no update button: the new installer is run by hand.
8. No release notes in the notice.

## Steps

### Step 1: versions and notices

- The agent takes its version from the platform's release version at build time.
- The update check offers only a newer version.
- Two notices for the tenant admin: "Platform 1.0.51 is available" and "Agent 1.0.51 is available,
  12 PCs are outdated". Each has short release notes.
- On cloud, the tenant admin sees only the agent notice; the super admin sees the platform notice.

Done when: after a release, an old agent shows as outdated, and after its upgrade the new version
shows without any manual change.

### Step 2: update many agents

- "Update all" and "Update group" on Agent Fleet, using the existing per-agent upgrade.
- Small batches, not all PCs at once.
- Stops by itself when several PCs fail.
- Shows waiting, done, failed and offline PCs. An offline PC is updated when it comes back.

Done when: a group with one offline PC and one failing PC ends with the right state for each.

### Step 3: update settings page

| Setting | Choices | Default |
|---|---|---|
| Agent updates | Manual or automatic | Manual |
| Allowed time | For example 01:00 to 04:00 | Any time |
| Test group | One group first, the rest after some days | None |
| Pause | Stops all agent updates | Off |

The settings are per client. Changes and updates are written to the audit log.

Done when: an automatic update starts only inside the allowed time, and the test group goes first.

### Step 4: safer platform update

- Pull the exact version the admin accepted, and check the signature before using it.
- Back up before the update.
- Health check after it, and automatic return to the old version when it fails.
- Write the new version number only when the new version is healthy.
- Update the kit's config files too, and keep the client's own settings.
- On a hosted server only the super admin can start it. Check first which mode
  `provigil-install.sh --domain` sets, because the tenant admin's button is hidden only in cloud mode.
- A simpler path for the Windows master.

Done when: a deliberately broken version goes back to the old one by itself, with no data lost.

## Order and open points

Steps 1 and 2 come first: they give the notice, the click and the version change for agents. Step 4
must be done before clients depend on the Apply button.

- `siem-agent-linux` belongs to another developer, who must raise its version with each release.
- Decide how a database change is handled when a platform update goes back to the old version.
- Decide how long an old agent must keep working with a newer platform.
