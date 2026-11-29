# Security Policy

## Geltungsbereich

Diese Policy gilt für den offenen Kern der Datenschleuse in diesem Repository
(AGPL-3.0: Presidio-Integration, LiteLLM-Guardrail, Streaming-Re-Identifikation,
Quasi-Identifier-Layer, Schutzklassen-Modell, Docker-/Coolify-Deploy).

Cockpit-Dashboard und Self-Learning-Filter sind proprietär und nicht Teil
dieses Repos (siehe [Lizenz](README.md#-lizenz)) — Meldungen dazu bitte
ebenfalls über den Kontakt unten.

## Unterstützte Versionen

Das Projekt befindet sich in der Beta-Phase (siehe Status-Badge in der
[README](README.md)). Es gibt noch keine versionierten Releases mit
langfristigem Support — Sicherheitsfixes fließen direkt in `main`.

Ab der ersten veröffentlichten Version (Git-Tag `v*`) entstehen fertige
Images auf GHCR (`ghcr.io/oliverhees/datenschleuse`,
`ghcr.io/oliverhees/datenschleuse-analyzer`, siehe
[DEPLOY.md](docs/DEPLOY.md)). Ein Sicherheitsfix fließt weiterhin in `main`
und erscheint mit der nächsten Version als neues Image. Wer per Digest pinnt,
wechselt dafür aktiv auf den neuen Digest — ein gepinntes Image ändert sich
nie von selbst.

## Sicherheitslücke melden

**Bitte keine Sicherheitslücken über öffentliche GitHub Issues melden.**

Stattdessen per E-Mail an **oliverhees@gmail.com**, mit:

- Beschreibung der Lücke
- Schritte zur Reproduktion
- Betroffene Komponente (Guardrail, Presidio-Config, QI-Layer,
  Schutzklassen-Modell, Docker-/Coolify-Setup, Admin-UI, ...)
- Potenzielle Auswirkung (z. B. PII-Leak, Auth-Bypass, Tier-3-Umgehung)

Ich bestätige den Eingang innerhalb von 72 Stunden und halte dich über den
Fortschritt auf dem Laufenden. Bei kritischen Lücken (insbesondere: PII
verlässt das System trotz aktivem Guardrail im Klartext, oder der harte
Tier-3-Block lässt sich umgehen) priorisiere ich den Fix.

Ich bitte um angemessene Zeit zur Behebung, bevor Details öffentlich gemacht
werden (Coordinated Disclosure).

## Dieses Repository liefert keine Editor- oder Agenten-Hooks mit

Ein Klon dieses Repositories führt beim Öffnen in einem Editor oder
KI-Agenten **keinen Code aus diesem Repository** aus. Es gibt kein
`.claude/`- und kein `.cursor/`-Verzeichnis, keine `settings.json` mit
Hook-Befehlen und keine Shell-Skripte, die automatisch bei einer Sitzung,
vor einem Befehl oder nach einem Werkzeugaufruf starten. Beide
Verzeichnisse sind in `.gitignore` gesperrt.

Das war nicht immer so: Bis 11/2026 lagen hier versionierte Hooks. Wer das
Repo klonte und in einem Agenten-Editor öffnete, führte damit Skripte aus
dem Repo aus — mit seinen eigenen Zugangsdaten und seinem Netz. Und jeder
Pull Request auf diese Dateien wäre Codeausführung bei allen Maintainern
gewesen, verpackt als Prozessverbesserung. Begründung, Alternativen und
Grenzen dieser Entscheidung:
[ADR-0008](docs/adr/0008-keine-mitgelieferten-agenten-hooks.md).

Was das **nicht** heißt: Build- und Testbefehle (`docker compose up`,
`test/*.sh`, die Python-Tests) startest du weiterhin selbst, und sie führen
selbstverständlich Code aus diesem Repo aus. Der Unterschied ist, dass du
sie anstößt. Eine neue Datei, die Code ohne dein Zutun startet, ist ein
Befund und gehört gemeldet.

## Bekannte, konzeptionelle Grenzen

Kein Ersatz für eine Meldung, aber zur Einordnung, was *keine* Sicherheitslücke
im engeren Sinn ist:

- **PII-Erkennungsrate ist nie 100 %.** Die Datenschleuse ist eine technische
  Zusatzschutzschicht nach Art. 25 DSGVO, keine Zertifizierung und kein
  Freifahrtschein — siehe [Ehrliche DSGVO-Einordnung](README.md#️-ehrliche-dsgvo-einordnung-bitte-lesen).
- **Fail-Closed-Prinzip:** Maskierungsfehler blockieren die Anfrage.
  Re-Identifikationsfehler lassen Platzhalter im Klartext der Antwort stehen
  (kein PII-Leak, nur eine UX-Verschlechterung).
- **Tier-3-Block ist bewusst hart codiert**, ohne Override-/Bypass-Parameter
  (siehe [Schutzklassen-Modell](README.md#schutzklassen-modell-drei-sensitivitätsstufen)).
  Ein gefundener Umgehungsweg ist immer meldenswert.
