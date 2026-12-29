# Security Policy / Sicherheitsrichtlinie

[English](#english) | [Deutsch](#deutsch)

---

<a name="english"></a>
## English

### Supported Versions

| Version | Supported | Notes |
|---------|-----------|-------|
| `1.6.x` | :white_check_mark: | Current active release branch |
| `< 1.6` | :x: | Legacy release -- please upgrade |

### Reporting a Vulnerability

If you discover a potential security vulnerability in `lock-master`, please report it responsibly:

1. **Do not put vulnerability details into a public issue.**
2. **Preferred Method**: Use GitHub Private Vulnerability Reporting via  
   [Security Advisories](https://github.com/open201miles/lock-master/security/advisories) → *New draft security advisory*.
3. **Detail-free fallback** (if the advisory link shows no reporting form): open a
   [security contact request](https://github.com/open201miles/lock-master/issues/new?title=Security%20contact%20request)
   that contains only the words "Security contact request". A maintainer will then arrange a private channel.
4. There is no monitored security mailbox. Please do not report by email.

Include detailed reproduction steps, environment details (OS, Python version), affected lock types, and an impact assessment.

### Security Guarantees & Architecture

- **Local-First & Zero-Egress**: `lock-master` executes 100% locally on the filesystem. It does not initiate outbound network requests, collect telemetry, or transmit workspace data.
- **Unprivileged User-Mode (Non-Elevation)**: Designed to operate entirely with standard user privileges. It does not require or request root or administrator elevation.
- **Path Traversal & Root Boundary Protection**: Target directories and lock roots configured via `lock_roots.json` are traversed defensively with depth limits and directory skipping to prevent arbitrary path traversal.
- **Atomic Locking & File Collision Resilience**: Exclusive lock creation relies on atomic filesystem semantics (`open("x")`) where supported, preventing race conditions between concurrent agents.
- **Safe Stale Lock Pruning**: The `prune_stale_locks.py` tool includes `--dry-run` inspection mode so maintainers and automated supervisors can preview deletions before unlinking files.

### Response Time & SLA Commitments

- **Initial Response**: Within 48 hours for acknowledgment of submitted vulnerability reports.
- **Technical Triage**: Within 5 business days with vulnerability confirmation and severity rating.
- **Remediation & Patching**: Coordinated fix and security release within 30 calendar days for confirmed vulnerabilities across all supported versions (`1.6.x`).

---

<a name="deutsch"></a>
## Deutsch

### Unterstützte Versionen

| Version | Unterstützt | Anmerkungen |
|---------|-------------|-------------|
| `1.6.x` | :white_check_mark: | Aktueller Hauptzweig |
| `< 1.6` | :x: | Veraltet -- bitte aktualisieren |

### Sicherheitslücken melden

Wenn Sie eine Sicherheitslücke in `lock-master` entdecken, melden Sie diese bitte verantwortungsvoll:

1. **Schreiben Sie keine Schwachstellendetails in ein öffentliches GitHub-Issue.**
2. **Bevorzugter Weg**: Nutzen Sie die private Sicherheitsberatung auf GitHub via  
   [Security Advisories](https://github.com/open201miles/lock-master/security/advisories) → *New draft security advisory*.
3. **Ausweichweg ohne Details** (falls der Link kein Meldeformular zeigt): eine
   [Sicherheitskontakt-Anfrage](https://github.com/open201miles/lock-master/issues/new?title=Security%20contact%20request)
   eröffnen, die nur die Worte „Security contact request“ enthält. Ein Maintainer vereinbart dann einen vertraulichen Kanal.
4. Es gibt kein überwachtes Postfach für Sicherheitsmeldungen. Bitte nicht per E-Mail melden.

Bitte geben Sie eine genaue Problembeschreibung, Reproduktionsschritte, Betriebssystem-/Python-Version und das erwartete Sicherheitsrisiko an.

### Sicherheitsgarantien & Architektur

- **Local-First & Zero-Egress**: `lock-master` arbeitet vollständig lokal auf dem Dateisystem. Es werden keine Daten übertragen, keine Telemetrie erhoben und keine externen Netzwerkverbindungen aufgebaut.
- **Unprivilegierter User-Mode (Non-Elevation)**: Die Ausführung erfordert keinerlei Administrator- oder Root-Rechte.
- **Pfadgrenzen & Traversal-Schutz**: Konfigurierte Projektwurzeln in `lock_roots.json` werden kontrolliert durchsucht; Verzeichnistiefen und Ausschlüsse verhindern unautorisierte Pfadüberschreitungen.
- **Atomares Sperren & Kollisionsschutz**: Die Erstellung exklusiver Sperren nutzt atomare Dateisystem-Primitive (`open("x")`), um Race Conditions zwischen parallelen KI-Agenten zu unterbinden.
- **Sicheres Bereinigen verfallener Sperren**: Das Werkzeug `prune_stale_locks.py` bietet `--dry-run`-Vorschauen, um versehentliches Löschen aktiver Sperren auszuschließen.

### Reaktionszeiten & SLA-Zusagen

- **Erstreaktion**: Innerhalb von 48 Stunden zur Eingangsbestätigung eingereichter Meldungen.
- **Technische Triage**: Innerhalb von 5 Werktagen mit Schweregrad-Einstufung und Bestätigung.
- **Behebung & Patches**: Zeitnahe Bereitstellung von Sicherheitsadvisories und koordinierter Patch-Release innerhalb von 30 Kalendertagen für bestätigte Schwachstellen auf allen unterstützten Zweigen (`1.6.x`).
