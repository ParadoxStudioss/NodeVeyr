<div align="center">
  <img src="branding/banners/github-social-preview.png" alt="NodeVeyr — Server Orchestration Platform" width="100%" />

  <h1>NodeVeyr</h1>
  <p><strong>Beyond server administration.</strong></p>
  <p>The next generation of FiveM server orchestration, intelligence and infrastructure management.</p>

  <img alt="Development status: Pre-release" src="https://img.shields.io/badge/Status-Pre--release-818CF8?style=flat-square&labelColor=151D29" />
  <img alt="Target: FiveM and FXServer" src="https://img.shields.io/badge/Target-FiveM%20%2F%20FXServer-F5C675?style=flat-square&labelColor=151D29" />
  <img alt="Deployment target: Docker" src="https://img.shields.io/badge/Deployment-Docker-2496ED?style=flat-square&logo=docker&logoColor=white&labelColor=151D29" />
  <img alt="Compatibility target: Pterodactyl" src="https://img.shields.io/badge/Target-Pterodactyl-52D6BA?style=flat-square&labelColor=151D29" />
  <img alt="Architecture: Self-hosted" src="https://img.shields.io/badge/Architecture-Self--Hosted-52D6BA?style=flat-square&labelColor=151D29" />

  <br />
  <br />
  <a href="#the-platform">Platform</a> ·
  <a href="#the-ecosystem">Ecosystem</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#deployment">Deployment</a> ·
  <a href="#development-status">Development</a> ·
  <a href="#security">Security</a>
</div>

---

> [!IMPORTANT]
> **NodeVeyr is under development.** This README describes the intended product and release architecture, not a verified inventory of shipped features. Installation packages, compatibility claims and production readiness will be confirmed through release testing. Do not deploy an unverified development build to a production server.

## The platform

Running a FiveM server should not mean spending more time managing infrastructure than building the community behind it.

NodeVeyr is an independent, self-hosted orchestration platform designed to bring the entire FiveM server lifecycle into one place: installation, administration, monitoring, development, deployment, maintenance and recovery.

Built around the official FXServer runtime, NodeVeyr aims to provide an alternative to txAdmin without rebuilding the FiveM game server or requiring owners to replace their existing hosting infrastructure.

**The goal is not another panel that tells you a server is offline. The goal is a platform that helps you understand what happened, what it affected, and how to recover.**

### Designed around six principles

| Principle | What it means |
| --- | --- |
| **Container-native** | Designed for ordinary Docker containers and compatible Pterodactyl hosting environments, without privileged host access. |
| **Self-sustaining** | Automated installation, independent supervision and scheduled, recoverable software updates. |
| **Operational intelligence** | Correlated telemetry, diagnostics, resource analysis and actionable incident evidence. |
| **Distributed by design** | Centralized administration of independent FiveM servers, without making their operation dependent on the cluster primary. |
| **Experience matters** | A highly interactive, motion-driven web interface and a matching in-game administration experience. |
| **Security first** | Explicit permissions, scoped credentials, audit trails and verified software releases. |

## The ecosystem

NodeVeyr is designed as a modular platform. The following capabilities form the target scope of the first complete release.

| Module | Responsibility |
| --- | --- |
| **NodeVeyr Core** | FXServer installation, lifecycle supervision, console streaming, resource control and crash recovery. |
| **NodeVeyr Panel** | Real-time command center, interactive dashboards, administration and contextual workspaces. |
| **NodeVeyr Bridge** | Integration with the FiveM runtime, player events and server-authorized in-game administrative actions. |
| **NodeVeyr Updater** | Release discovery, signed packages, maintenance scheduling, version activation and rollback. |
| **NodeVeyr Cluster** | Secure node enrollment, centralized administration, synchronization and coordinated maintenance. |
| **NodeVeyr Blackbox** | Persistent incident evidence, crash timelines, structured logs and post-incident reporting. |
| **NodeVeyr Intelligence** | Anomaly detection, performance correlation, resource diagnostics and evidence-based remediation recommendations. |
| **NodeVeyr Studio** | Resource editing, dependency analysis, Git integration, staging, deployment and version recovery. |
| **NodeVeyr Guard** | Authentication, granular permissions, security controls, session management and administrative auditing. |
| **NodeVeyr Vault** | Backup scheduling, integrity checks, restoration and disaster recovery. |
| **NodeVeyr Automation** | Conditional workflows, scheduled operations, approval gates and event-driven maintenance. |
| **NodeVeyr Connect** | Discord integration, webhooks, developer APIs, SDKs and extension infrastructure. |

### A command center, not a collection of pages

The web panel is designed around persistent navigation, contextual workspaces and meaningful motion. Selecting a player, resource or server opens an animated inspector that can expand into a dedicated workspace without losing the user's current context.

The planned experience includes live charts, animated cluster topology, a command palette, notification center, expandable inspectors, fluid navigation and responsive operational controls. Motion should improve clarity rather than interrupt workflow, with reduced-motion support and keyboard accessibility built in.

### Administration inside FiveM

A dedicated NUI administration menu will bring NodeVeyr's visual identity and operational controls directly into the game.

- Inspect players, sessions, moderation records and administrative notes.
- Manage reports, warnings, kicks, bans and allowlists.
- Access permission-controlled teleportation, spectating, staff duty and supported character actions.
- Inspect entities and vehicles, issue announcements and review server diagnostics.
- Extend supported functionality through standalone, ESX, QBCore, Qbox and custom framework adapters.

All privileged operations are intended to be validated and audited on the server side. Framework-dependent actions will only be exposed when supported.

### Intelligence that explains, not just alerts

NodeVeyr Blackbox and Intelligence are intended to connect operational events into a coherent incident timeline.

A resource deployment, increasing database latency, server hitches and player disconnections should not be four isolated alerts. They should become one investigation with timestamps, supporting evidence and possible causes.

Core diagnostics are designed to operate locally through rules, statistical analysis and event correlation. External AI services are optional, not a requirement for essential operation. Suspected causes must remain clearly distinguishable from verified findings.

## Architecture

NodeVeyr is designed to operate alongside official FXServer artifacts inside a single non-root container. The management application, process supervisor and updater have distinct responsibilities so that a failure in one component does not unnecessarily interrupt the others.

```mermaid
flowchart TD
    Browser[Web Administration]
    Client[FiveM Client]
    Releases[Signed NodeVeyr Releases]

    subgraph Container[Docker / Pterodactyl Container]
        Bootstrap[Bootstrap and Recovery]
        Panel[Panel and API]
        Updater[Updater]
        Core[Core Process Supervisor]
        Store[(Persistent Data)]
        FX[Official FXServer]
        Bridge[NodeVeyr Bridge and CFX Resources]

        Bootstrap --> Panel
        Bootstrap --> Updater
        Bootstrap --> Core
        Panel --> Core
        Panel --> Store
        Updater --> Bootstrap
        Core --> FX
        FX --- Bridge
        Bridge <-->|Authenticated integration| Panel
    end

    Browser <-->|HTTPS / WebSocket| Panel
    Client <-->|Game connection| FX
    Releases -->|Verify and stage| Updater
```

*Conceptual architecture. Component boundaries and implementation details remain subject to technical validation.*

### Independent servers. Unified management.

Every installation is intended to support three operating modes:

| Mode | Description |
| --- | --- |
| **Standalone** | Operate and manage a single independent FiveM server. |
| **Cluster primary** | Manage local FXServer operations and act as the control plane for connected installations. |
| **Cluster member** | Join a primary through an authenticated enrollment process while preserving local operation. |

```mermaid
flowchart TD
    Owner[Master Administrator] --> Primary[NodeVeyr Primary]
    Primary --- Local[Local FXServer]
    Dev[Development Member] <-->|Secure channel| Primary
    Staging[Staging Member] <-->|Secure channel| Primary
    Prod[Production Member] <-->|Secure channel| Primary
    Dev --> D[Independent FXServer]
    Staging --> S[Independent FXServer]
    Prod --> P[Independent FXServer]
```

Cluster enrollment uses a primary URL and a temporary, single-use token, followed by unique revocable node credentials. Members are designed to retain local server operation when their primary becomes unavailable.

Clustering coordinates independent game servers; it does not merge game worlds or combine OneSync sessions.

### Updates without unnecessary interruption

NodeVeyr's planned update mechanism separates release discovery from release activation.

```mermaid
flowchart LR
    A[Discover] --> B[Download and verify]
    B --> C[Wait for maintenance]
    C --> D[Activate release]
    D --> E{Health checks}
    E -->|Pass| F[Confirm]
    E -->|Fail| G[Recover previous version]
```

The default maintenance window is local midnight, using the detected container timezone with an administrator override. Releases are intended to be staged and cryptographically verified before activation, with persistent data protected from application file replacement.

Where component boundaries permit, updating the panel should not disconnect players. Runtime updates requiring an FXServer restart must follow the configured maintenance policy and provide appropriate advance notice.

## Deployment

NodeVeyr targets self-hosted Linux environments, ordinary Docker deployments and compatible Pterodactyl installations.

### Pterodactyl installation target

The planned release will include an importable Pterodactyl egg. Its intended installation flow is:

1. Import the NodeVeyr egg with the necessary hosting administrator permissions.
2. Configure the trusted NodeVeyr GitHub release repository, container image and allocated ports.
3. Install the bootstrap and verified initial application release.
4. Start the container; NodeVeyr discovers and installs supported official FXServer artifacts and CFX resources if required.
5. Complete the secure initial setup, create the master account and configure the Cfx.re server license key.
6. Launch FXServer and connect through FiveM.

The release repository is intended to be configurable without rewriting the installer. Changing a repository URL must not bypass release-signing trust.

### Planned deployment requirements

- A supported Linux environment and compatible container image.
- Persistent writable storage for configuration, resources and application data.
- Allocated game TCP/UDP ports and a management endpoint.
- A valid Cfx.re server license key and any required runtime access.
- Appropriate HTTPS configuration for externally exposed management endpoints.
- Network access for initial downloads and optional update checks.

Exact runtime versions, minimum resource requirements, installation commands and egg paths will be published when the release has been verified. No root privileges, Docker socket access, external database or mandatory NodeVeyr cloud account are intended for normal single-container operation.

> [!NOTE]
> Custom eggs, port allocations and container image changes may require hosting provider assistance. NodeVeyr is intended to operate on compatible stock Pterodactyl infrastructure and does not require the separate NodeAevor hosting panel.

## Development status

The project targets a complete first release rather than a dashboard-only preview. Development is organized into 18 planned implementation stages and two conditional recovery and release-audit stages.

| Engineering track | Target deliverables |
| --- | --- |
| Foundation | Secure setup, persistence, bootstrap, authentication, process supervision and official FXServer installation. |
| Runtime and administration | FiveM connectivity, console, resources, players, staff, moderation and framework adapters. |
| Experience | Branded web interface, motion system, interactive dashboards and in-game NUI. |
| Reliability | Signed releases, update recovery, clustering, telemetry and Blackbox. |
| Developer platform | Studio, diagnostics, deployment, backups, automation and integrations. |
| Release engineering | Pterodactyl egg, installation packages, migration tools, documentation and security testing. |

A stage is only considered complete once its required implementation and verification evidence are recorded. The recovery stages exist to resolve incomplete work and validate the release, not to conceal missing functionality.

### Release quality gates

Before a build can be described as production-ready, it must demonstrate:

- A real FiveM client can connect, spawn, play, disconnect and reconnect.
- Fresh installation and persistent restart behavior work in supported Docker and Pterodactyl environments.
- Updates are authenticated, scheduled and recoverable after failure.
- Cluster members remain operational during primary disconnection.
- Web and in-game administrative permissions are enforced server-side.
- Existing server data is protected through installation, updates and supported migrations.
- The complete interface uses genuine application state rather than simulated operational data.

Unexecuted tests are not passing tests. A beautiful interface is not proof of a functioning server.

## Security

NodeVeyr will handle sensitive server operations and administrative credentials. Its security model is intended to include deny-by-default authorization, MFA, scoped API credentials, revocable cluster identities, audit logging, signed updates and strict separation of customer data from application releases.

Never include license keys, credentials, signing keys, private player identifiers or unredacted logs in public issues or commits. If you discover a vulnerability, use the repository's private vulnerability reporting mechanism if enabled, or contact the maintainers privately rather than publishing exploit details.

## Contributing

Technical feedback, reproducible bug reports, compatibility findings and interface suggestions are welcome through the repository's available collaboration channels. When reporting an issue, include the relevant application and FXServer versions, deployment environment, reproduction steps and sanitized logs where appropriate.

Contributions should preserve existing functionality, respect security boundaries, include meaningful tests and document operational changes. Review the repository's contribution and licensing terms before submitting or redistributing code.

## License and acknowledgments

NodeVeyr is an independently developed project. Its distribution license will be defined in the repository's `LICENSE` file when finalized. No license grant is implied by this README.

The project builds on the FiveM ecosystem and draws technical reference from the following upstream projects and documentation:

- [FiveM and FXServer](https://github.com/citizenfx/fivem) · [Official documentation](https://docs.fivem.net/)
- [txAdmin](https://github.com/citizenfx/txAdmin)
- [Pterodactyl Panel](https://github.com/pterodactyl/panel) · [Wings](https://github.com/pterodactyl/wings)
- [Docker](https://docs.docker.com/)

All third-party software remains subject to its respective licensing terms. NodeVeyr is not affiliated with or endorsed by Cfx.re, Rockstar Games, Take-Two Interactive or Pterodactyl.

---

<div align="center">
  <img src="branding/icons/app-icon-128.png" alt="NodeVeyr symbol" width="64" />
  <h3>Built for infrastructure. Designed for developers. Engineered for reliability.</h3>
  <p><strong>One platform. Every server. Complete control.</strong></p>
  <sub>NODEVEYR · SERVER ORCHESTRATION PLATFORM</sub>
</div>
