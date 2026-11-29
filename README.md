<div align="center">

**🚧 STATUS: BETA v1.1**

![Datenschleuse — Deine Daten. Deine Regeln.](docs/assets/datenschleuse-release.png)

# 🔒 AIIANER-DATENSCHLEUSE

**Der offene, selbst-hostbare PII-Anonymisierungs-Proxy für LLM-Anfragen.**

[![Lizenz: AGPL v3](https://img.shields.io/badge/Lizenz-AGPL--3.0-blue.svg)](LICENSE)
[![Status](https://img.shields.io/badge/Status-Beta%20v1.1-orange.svg)](#-status)
[![Stack](https://img.shields.io/badge/Stack-LiteLLM%20%2B%20Presidio-informational.svg)](#-architektur)
[![Sprache](https://img.shields.io/badge/Fokus-🇩🇪%20Deutsch%2FDACH-black.svg)](#-was-erkannt-wird)

*Hänge sie zwischen dein Tool und die KI. Personenbezogene Daten verlassen dein System nie im Klartext.*

[Quickstart](#-quickstart) · [Architektur](#-architektur) · [Sicherheitsmodell](#-sicherheitsmodell) · [Coolify-Deploy](docs/DEPLOY.md) · [Wiki](../../wiki) · [Lizenz](#-lizenz)

</div>

---

## Inhaltsverzeichnis

- [Warum die Datenschleuse](#warum-die-datenschleuse)
- [Was uns unterscheidet](#-was-uns-unterscheidet)
- [Features](#-features)
- [Quickstart](#-quickstart)
- [Architektur](#-architektur)
- [Sicherheitsmodell](#-sicherheitsmodell)
  - [Fail-Policy](#fail-policy-verfügbarkeit-vs-datenschutz)
  - [Blockierte Anfragen erkennen](#blockierte-anfragen-erkennen)
  - [Schutzklassen-Modell](#schutzklassen-modell-drei-sensitivitätsstufen)
  - [Quasi-Identifier](#quasi-identifier-session-übergreifende-akkumulation)
  - [Zitate im Multi-Turn](#zitate-citations-was-durchgeht-und-was-nicht)
- [Was erkannt wird](#-was-erkannt-wird)
- [Eigene Begriffe und Muster](docs/EIGENE-MUSTER.md)
- [Ehrliche DSGVO-Einordnung](#️-ehrliche-dsgvo-einordnung-bitte-lesen)
- [Lizenz](#-lizenz)
- [Status](#-status)
- [Kein Bock auf Selbst-Hosten?](#-kein-bock-auf-selbst-hosten)
- [Mitmachen](#-mitmachen)

---

## Warum die Datenschleuse

Sobald du mit einer Cloud-KI arbeitest (egal ob über [Hermes](https://github.com/NousResearch/hermes-agent), ChatGPT-kompatible Clients oder eigene Tools), gehen deine Prompts an fremde Server. Kundenname hier, Rechnungsnummer da, vielleicht die Steuer-ID aus Versehen mit reinkopiert — macht fast jeder, macht sich aber kaum einer Gedanken drüber.

Die Datenschleuse ist ein **OpenAI-kompatibler Proxy**, der personenbezogene Daten lokal erkennt, durch Platzhalter ersetzt, nur den anonymisierten Text an das KI-Modell schickt und die echten Werte in der Antwort wieder einsetzt. Du biegst nur die `base_url` deines Tools auf die Datenschleuse um — sonst ändert sich nichts an deinem Workflow.

Der Unterschied zu den meisten Lösungen am Markt: Closed-Source-Enterprise-Tools mit Preisen auf Anfrage, oder Erkennung nur auf Einzelwort-Ebene ("Rechnungsnummer 12345" ja, aber "42, männlich, Ingenieur in Weimar" als re-identifizierende Kombination nein). Die Datenschleuse ist offen, selbst hostbar, und geht mit dem [Quasi-Identifier-Feature](#quasi-identifier-session-übergreifende-akkumulation) über Einzelwort-Erkennung hinaus.

## 🏆 Was uns unterscheidet

Es gibt zwei Arten von Alternativen: fertige Closed-Source-Enterprise-Tools (Preise auf Anfrage, Blackbox) und DIY-Setups, die sich selbst aus LiteLLM + Presidio zusammenbauen (die Basis, auf der auch wir aufsetzen). Gegen beide unterscheiden wir uns konkret:

| | Closed-Source-Enterprise-Tools | DIY LiteLLM+Presidio | Datenschleuse |
|---|---|---|---|
| **Code einsehbar** | ❌ Blackbox | ✅ | ✅ AGPL-3.0 |
| **Preis** | Auf Anfrage, meist vierstellig+ | Kostenlos, aber Marke Eigenbau | Kostenlos (selbst hosten) oder gebuchte Instanz |
| **Erkennung über Einzelwörter hinaus** | Unterschiedlich, meist Blackbox | ❌ Presidio erkennt Einzelentitäten, keine Kombinationen | ✅ [Quasi-Identifier-Layer](#quasi-identifier-session-übergreifende-akkumulation): PLZ+Geburtsjahr+Geschlecht+Beruf werden session-übergreifend erkannt und generalisiert |
| **Streaming ohne Wartezeit** | Unterschiedlich | ❌ LiteLLMs Standard-Guardrail buffert die komplette Antwort, bevor re-identifiziert wird — Streaming fühlt sich an wie non-Streaming | ✅ Eigener Sliding-Window-Guardrail, echtes Token-Streaming bleibt erhalten |
| **Deutsche Entitäten** | Unterschiedlich | ❌ Presidio erkennt out of the box kaum deutsche Formate | ✅ Eigene Recognizer für Steuer-ID, Sozialversicherungsnummer, Handelsregisternummer, KFZ-Kennzeichen |
| **Abgestufter Umgang mit besonders sensiblen Daten** | Unterschiedlich | ❌ Alles läuft gleich durch die Pipeline | ✅ [Schutzklassen-Modell](#schutzklassen-modell-drei-sensitivitätsstufen): Art. 9/10 DSGVO-Daten (Gesundheit, Religion, sexuelle Orientierung, Gewerkschaft, Vorstrafen) werden hart blockiert, keine Config-Umgehung möglich |
| **Fail-Verhalten bei Fehlern** | Unterschiedlich | Meist nicht spezifiziert | ✅ Fail-closed by Design: Maskierungsfehler blockieren die Anfrage, nie unmaskiert durchlassen |

Ehrlich gesagt: Die Basis-Idee (LiteLLM + Presidio) ist nicht unsere Erfindung, das macht im DACH-Raum niemand allein. Unser Mehrwert liegt in dem, was fehlt, wenn man das nur aus der Doku zusammenbaut: streaming-sichere Re-Identifikation, deutsche Recognizer, Quasi-Identifier-Erkennung und das Schutzklassen-Modell — alles live gegen echte Anfragen getestet, nicht nur in der Theorie.

## ✨ Features

- **OpenAI-kompatibler Drop-in-Proxy** — nur `base_url` umbiegen, kein Umbau am eigenen Tool nötig.
- **Deutsche Custom-Recognizer** — Steuer-ID, Sozialversicherungsnummer, Handelsregisternummer, KFZ-Kennzeichen. Genau das, was Standard-Presidio nicht erkennt.
- **Streaming-sichere Re-Identification** — eigener Sliding-Window-Guardrail statt LiteLLMs Full-Buffer-Ansatz, erhält echtes Token-Streaming.
- **Quasi-Identifier-Erkennung** — Session-übergreifende Akkumulation, generalisiert statt löscht (PLZ→Region, Jahr→Dekade, …).
- **Schutzklassen-Modell** — 3-Stufen-Sensitivitätsklassifizierung, Stufe 3 (Art. 9/10 DSGVO) ist eine harte Code-Garantie, nie konfigurierbar.
- **Mehrere Modelle wählbar** — mehrere `model_list`-Einträge, automatische Erkennung durch OpenAI-kompatible Clients (inkl. Hermes' Modell-Picker).
- **Eingebautes Admin-Dashboard** — LiteLLM Admin-UI (`/ui`) zeigt Zeitpunkt, Modell, Kosten, Guardrail-Ergebnisse — **nie Klartext-Content** (`turn_off_message_logging`, live verifiziert: die Spalten sind komplett leer).
- **Zitate (`citations`) im Multi-Turn** — Anthropic hängt Zitat-Blöcke an Assistant-Nachrichten; schickt dein Client die Historie zurück, laufen die **Dokument-Zitate** durch: Struktur wird geprüft, der Freitext darin (zitierte Textstelle, Dokumenttitel) läuft durch denselben Masker wie jeder andere Text — ob ein Name darin erkannt wird, entscheidet die Erkennung, und die ist bei Dokumenttiteln in Dateinamen-Form **nicht zuverlässig** —, und in der Antwort stehen wieder die echten Werte — gestreamt wie ungestreamt. Zitate aus Web- und Suchergebnissen sind **nicht** dabei: [Zitate: was durchgeht und was nicht](#zitate-citations-was-durchgeht-und-was-nicht).
- **Fail-closed by default** — Presidio nicht erreichbar → Request wird geblockt, nie unmaskiert durchgelassen.
- **Blocks maschinenlesbar** — jede blockierte Anfrage trägt eine feste Kennung (`datenschleuse_blocked` plus Grund), damit dein Client „blockiert aus inhaltlichem Grund" von „Dienst vorübergehend nicht erreichbar" unterscheiden kann: [Blockierte Anfragen erkennen](#blockierte-anfragen-erkennen).
- **Sichere Standards** — Ports nur auf `127.0.0.1`, kein Debug-Log, keine API-Doku-Seiten, Container ohne Root, Erkennung mit schreibgeschütztem Dateisystem: [DEPLOY.md → Sichere Standards](docs/DEPLOY.md#sichere-standards-und-was-sich-beim-update-ändert).
- **AGPL-3.0** — der Kern ist echtes Open Source, keine Marketing-Lizenz.

## 🚀 Quickstart

```bash
# 1. Konfiguration vorbereiten: legt .env mit erzeugten Zufallswerten an
#    (Master-Key, Admin-UI-Passwort, Datenbank-Passwort, State-Key; nichts davon
#    wird ausgegeben). Die Datenschleuse startet nicht mit Beispielwerten.
bash tools/init-env.sh
# Danach nur noch deinen eigenen EUROUTER_API_KEY in .env eintragen.
# Von Hand statt Skript: .env.example nach .env kopieren und jeden leeren Wert
# selbst erzeugen (Kommandos in den Kommentaren der Datei), zum Beispiel:
#   echo "sk-$(openssl rand -hex 32)"    # Master-Key
#   openssl rand -hex 32                 # Admin-UI- und Datenbank-Passwort

# 2. Modelle prüfen
# In litellm/config.yaml die Modell-IDs an die eurouter.ai-Modellliste
# anpassen (GET https://api.eurouter.ai/api/models für die aktuelle Liste)
# -- mehrere model_list-Einträge möglich, jeder taucht als wählbares Modell
# in OpenAI-kompatiblen Clients auf.

# 3. Starten (baut beide Images aus diesem Repo)
docker compose up --build

# 4. Testen (in zweitem Terminal; der Master-Key kommt aus deiner .env)
set -a; . ./.env; set +a
bash test/test-anonymisierung.sh
```

Deine Tools sprechen die Datenschleuse dann so an:
- **Base-URL:** `http://localhost:4000/v1`
- **API-Key:** der `DATENSCHLEUSE_MASTER_KEY` aus deiner `.env`
- **Modell:** `datenschleuse-gpt` (oder je nach `model_list`-Konfiguration)
- **Admin-Dashboard:** `http://localhost:4000/ui` (Login: `UI_USERNAME`/`UI_PASSWORD` aus deiner `.env`)

Die Ports sind nur vom eigenen Rechner aus erreichbar (`127.0.0.1`). Nutzt du eigene Begriffe (`rules/custom-rules.yml`), muss der Proxy unter deiner Nutzer-ID laufen: Standard ist `1000`, sonst `DATENSCHLEUSE_UID=$(id -u)` und `DATENSCHLEUSE_GID=$(id -g)` in die `.env`. Kommst du von einem älteren Stand: [DEPLOY.md → Sichere Standards](docs/DEPLOY.md#sichere-standards-und-was-sich-beim-update-ändert).

**Fertige Images:** Ab der ersten veröffentlichten Version gibt es `ghcr.io/oliverhees/datenschleuse` (Proxy) und `ghcr.io/oliverhees/datenschleuse-analyzer` (Erkennung) für amd64 und arm64, mit Herkunftsnachweis und SBOM — per Digest pinnen. Bis zu diesem ersten Release baut `docker compose up --build` aus dem Repo. Details: [DEPLOY.md → Weg C](docs/DEPLOY.md#weg-c--fertige-images-ab-der-ersten-veröffentlichten-version).

**Lieber auf einem eigenen Server deployen?** Siehe [DEPLOY.md](docs/DEPLOY.md) für den Coolify-Ein-Klick-Weg.

## 🧩 Architektur

```
Dein Tool  ──►  Datenschleuse (LiteLLM)  ──►  Presidio (erkennt + maskiert DE-PII)
                       │                              │
                       │  nur anonymisierter Text     │
                       ▼                              ▼
                 eurouter.ai (EU)  ──►  Antwort  ──►  Re-Identification lokal  ──►  Dein Tool
```

**Stack:** [LiteLLM](https://litellm.ai) (Proxy) + [Microsoft Presidio](https://microsoft.github.io/presidio/) (Erkennung) + eigene deutsche Recognizer + eigener Custom-Guardrail (`litellm/datenschleuse_guardrail.py`) für streaming-sichere Re-Identification, Quasi-Identifier und Schutzklassen.
**Backend:** forwardet an [eurouter.ai](https://www.eurouter.ai?ref=06ZUHPBK) (EU-gehostet, GDPR, Zero Data Retention) — Gürtel und Hosenträger: EU-Hosting *plus* PII-Stripping davor.
**Persistenz:** Postgres (LiteLLM Admin-UI/Spend-Logs, nie Message-Content) + verschlüsseltes, TTL-begrenztes SQLite (Quasi-Identifier-Session-State).

**Bilder (multimodal):** Ein Screenshot transportiert dieselben Daten wie Text, wird aber von der Textmaskierung nicht erfasst. **Der Compose-/Coolify-Standard ist `block`: Bilder werden abgelehnt** (fail-closed; Compose setzt die Policy explizit, ohne gesetzte Policy hängt der Code-Default von der gesetzten Redactor-URL ab). Der Redactor ([presidio-image-redactor](https://microsoft.github.io/presidio/image-redactor/), OCR + schwarze Boxen) ist ein optionaler Dienst und startet nicht mit `docker compose up`. Aktivieren:

```bash
# in der .env:
DATENSCHLEUSE_IMAGE_POLICY=redact
# Redactor-Dienst mitstarten:
docker compose --profile images up -d
```

| Policy | Verhalten |
|---|---|
| `block` (Standard) | Bilder werden abgelehnt. Sicher ohne Zusatzcontainer. |
| `redact` | Bild wird geschwärzt, bevor es rausgeht. Braucht Profil `images` (Redactor-Dienst). Fehler beim Schwärzen ⇒ Request blockiert. |
| `pass` | Bilder gehen **ungeprüft** raus. Nur bewusst setzen. |

Der API-Client sieht bei einem Block nur eine neutrale Meldung („Bitte den Betreiber kontaktieren"); die Aktivierungsanleitung steht im Server-Log und in der Doku. Auf Coolify sind Bilder standardmäßig blockiert; `redact` ist dort nicht vorgesehen. Details, Upgrade-Hinweis und Coolify: [docs/DEPLOY.md](docs/DEPLOY.md).

Zwei ehrliche Grenzen: Der Image-Redactor bringt seine eigene Presidio-Instanz mit und kennt die **deutschen Custom-Recognizer nicht** — im Bild greifen nur die eingebauten Typen. Und Bilder, die als externe `http`-URL statt eingebettet ankommen, werden blockiert, weil das Modell sie serverseitig abrufen würde, also an der Schleuse vorbei.

**Tool-Calls (agentische Clients):** Für Agenten ist `content` nicht der Hauptkanal — Kundendaten stehen im Normalbetrieb in `tool_calls[].function.arguments`. Die Datenschleuse maskiert diese Argumente **strukturerhaltend**: der JSON-String wird geparst, ersetzt werden nur die Werte (und Schlüssel), die Syntax bleibt intakt — sonst wäre der Tool-Aufruf beim Modell unbrauchbar. Dasselbe gilt für `function_call` (Legacy-Format), `name` und `refusal`. Auf dem Rückweg greift die Re-Identifikation ebenso in Antwort-`tool_calls` und in der Gedankenkette von Reasoning-Modellen (`reasoning_content`) — auch im Streaming, wo beide in Fragmenten ankommen und ein Platzhalter mitten durch einen Chunk brechen kann.

Welche Felder einer **Nachricht** dabei wie behandelt werden, ist abschließend festgelegt — **was nicht in dieser Liste steht, wird blockiert**, statt ungeprüft durchzulaufen:

| Feld | Behandlung |
|---|---|
| `content` | maskiert (String und Part-Liste; andere Formen blockieren) |
| `name`, `refusal`, `reasoning_content` | maskiert |
| `tool_calls[].function.arguments` | maskiert, JSON-strukturerhaltend |
| `tool_calls[].function.name`, `function_call` | maskiert |
| `role` | validiert (nur Protokoll-Rollen) |
| `tool_call_id`, `tool_calls[].id` | validiert als opake ID — bewusst **nicht** maskiert, sonst bricht die Zuordnung von Aufruf und Ergebnis |
| `cache_control` | validiert (Caching-Marker, kein Anwendertext) |
| alles andere | **blockiert** (fail-closed) |

Jedes Textfeld muss auch wirklich Text sein: ein `arguments` als Objekt statt als JSON-String wird blockiert, nicht stillschweigend übersprungen. Und der fertig maskierte `arguments`-String läuft noch einmal durch die Erkennung — findet sie dort noch etwas, geht die Anfrage nicht raus. Diese Nachprüfung gilt für `tool_calls[].function.arguments` und das Legacy-Feld `function_call.arguments`; Text-Parts und Zitate durchlaufen sie nicht (Details: [Security-Baseline](docs/foundation/security-baseline.md)).

Der Grund für diese Form: dieselbe Lücke ist viermal aufgetreten (Content-Parts, `content`-Container, Felder neben `content`, Felder innerhalb eines Parts). Ursache war jedes Mal, dass geprüft wurde, was man kannte, und der Rest still durchlief. Ein neues Feld der OpenAI-API erzwingt jetzt eine bewusste Entscheidung, statt lautlos ein Leck zu öffnen.

Das gilt auch **innerhalb** eines content-Parts: Neben dem Part-*Typ* ist jetzt auch die *Feldebene* erfasst — ein Part mit erlaubtem Typ darf keine zusätzlichen, ungeprüften Felder mehr mitbringen. Damit ist die zuvor an dieser Stelle dokumentierte offene Ebene geschlossen; die Zusage „alles andere wird blockiert" gilt auf allen Ebenen einer Nachricht.

Eine Grenze, die bleibt: „validiert" heißt Struktur, nicht Inhalt. Bei `DATENSCHLEUSE_IMAGE_POLICY=pass` wird die Bild-URL unverändert weitergereicht — steht in ihrem Pfad oder ihrer Query ein personenbezogener Wert, wird der nicht maskiert. Für Bild-URLs aus Nutzereingaben sind `redact` oder `block` die richtige Wahl.

Details zu jeder Komponente: [Wiki → Architektur](../../wiki/Architektur).

## 🛡️ Sicherheitsmodell

Dieser Abschnitt erklärt die Entscheidungen. Die **verbindliche Fassung** — welches Feld einer Anfrage maskiert, welches nur validiert und welches blockiert wird, jeweils mit Begründung — steht in [`docs/foundation/security-baseline.md`](docs/foundation/security-baseline.md). Wenn eine Anfrage blockiert und du wissen willst warum, schlägst du dort nach.

### Fail-Policy: Verfügbarkeit vs. Datenschutz

Die Datenschleuse sitzt inline im Anfrageweg. Fällt Presidio aus, hat das zwei mögliche Verhalten:

- **Fail-closed (so implementiert):** Die Anfrage wird geblockt. Du bekommst gar keine Antwort, statt einer unmaskierten. **Konsequenz:** Ist Presidio down, kannst du über die Datenschleuse gar keine KI-Anfragen mehr stellen — sie wird zum Single Point of Failure für deinen gesamten KI-Zugriff.
- **Fail-open (bewusst NICHT implementiert):** Bei Presidio-Ausfall würde die Anfrage unmaskiert durchgereicht. Mehr Verfügbarkeit, aber genau in dem Moment, wo der Schutz am nötigsten wäre (Störung), fällt er weg — für ein Privacy-Tool ein inakzeptabler Trade-off.

Wir wählen **fail-closed**, weil ein verlorener Request ärgerlich, aber ein PII-Leck nicht rückgängig zu machen ist. Anpassbar in `litellm/datenschleuse_guardrail.py` (`_analyze()`), aber das ist eine bewusste Abweichung vom Standard, keine Konfigurationsoption.

### Blockierte Anfragen erkennen

Blockt die Datenschleuse eine Anfrage (fail-closed, Schutzklasse, ungeprüftes Feld …), steht im Fehlerkörper eine feste Kennung und im Header `x-datenschleuse-error: datenschleuse_blocked`:

```json
{"error": {"message": "…", "type": "internal_server_error", "param": null, "code": "500",
  "provider_specific_fields": {"datenschleuse": {"code": "datenschleuse_blocked", "reason": "sensitivity_tier_3"}}}}
```

`reason` ist einer von `sensitivity_tier_3`, `sensitivity_tier_2_approval_required`, `analyzer_unavailable`, `custom_rules_incomplete`, `request_rejected`. Prüfe im Client auf diese Kennung, nicht auf den Meldungstext — der ändert sich mit jedem neuen Block-Grund. Ein Block aus inhaltlichem Grund (`sensitivity_tier_3`, `sensitivity_tier_2_approval_required`, `custom_rules_incomplete`, `request_rejected`) ist nicht wiederholbar: dieselbe Anfrage blockt erneut. `analyzer_unavailable` ist dagegen ein vorübergehender Ausfall der Erkennung (fail-closed, nichts ging raus); sobald der Dienst wieder läuft, kann dieselbe Anfrage später erneut gesendet werden.

Standard ist `DATENSCHLEUSE_BLOCK_RESPONSE=compat`: Status 500 und Meldung bleiben genau wie vorher, nur die Kennung kommt dazu — bestehende Clients merken nichts. `type`/`param` sind dabei **kein Vertragsbestandteil** und hängen von der LiteLLM-Version ab (siehe Link unten) — verlasse dich im Client nie auf diese beiden Felder. Mit `strict` antwortet die Datenschleuse mit **HTTP 422** und `type: "datenschleuse_blocked"`. Das Feld `error.code` kann die Kennung nicht tragen, LiteLLM schreibt dort immer den Status hinein. Vertrag und Messung: [`docs/foundation/security-baseline.md`](docs/foundation/security-baseline.md) → „Block-Antwort".

### Schutzklassen-Modell: drei Sensitivitätsstufen

Nicht jede Anfrage ist gleich heikel. Bevor überhaupt maskiert wird, ordnet die Datenschleuse jede Nachricht einer von drei Schutzklassen zu:

| Stufe | Beispiel | Verhalten |
|-------|----------|-----------|
| **1 — niedrig sensibel** | normaler Inhalt | Geht nach normaler PII-Maskierung an die Cloud. |
| **2 — vertraulich** | Gehalt, Vertragsnummer, „NDA"/„vertraulich" + Personenbezug | Anonymisierung **und** explizite Freigabe (`metadata.sensitivity_approval: true`) nötig. Ohne Freigabe: **blockiert**. |
| **3 — höchst sensibel** | Gesundheit, Religion, sexuelle Orientierung, Gewerkschaft (Art. 9 DSGVO) + strafrechtliche Verurteilungen (Art. 10) + Personenbezug | **NIE an die Cloud, auch nicht anonymisiert.** |

Stufe 3 ist eine **harte Zusage im Code, keine Konfigurationsoption** — nicht per Config, Header oder Freigabe-Flag umgehbar. Die Durchsetzungsfunktion (`enforce_tier_3_block`) nimmt bewusst keinen Bypass-Parameter entgegen. Die Klassifizierung ist regelbasiert (Signalwörter aus `presidio/sensitivity-keywords.yml`) und liefert immer eine nachvollziehbare Begründung — kein Blackbox-Gate. Details: [`docs/SENSITIVITY-INTEGRATION.md`](docs/SENSITIVITY-INTEGRATION.md).

### Quasi-Identifier: Session-übergreifende Akkumulation

**Quasi-Identifier (QI)** sind einzeln harmlos, in Kombination re-identifizierend. Klassiker (Sweeney): **PLZ + Geburtsdatum + Geschlecht identifiziert ~87 % der Menschen eindeutig.** Presidio ist zustandslos und sieht jede Nachricht isoliert — die Gefahr entsteht erst, wenn sich solche Merkmale über eine Konversation hinweg ansammeln.

Fünf deutsche QI-Typen werden über eigene Recognizer erkannt — **Postleitzahl, Geburtsjahr, TVöD-/Besoldungsgruppe, Geschlecht, Beruf** — und **verschlüsselt, lokal, TTL-begrenzt** pro Session akkumuliert. Ab einem Schwellwert an *unterschiedlichen* QI-Typen wird neu auftretendes QI **generalisiert statt gelöscht** (Rest-Nutzwert bleibt erhalten):

| QI-Typ | Beispiel | Generalisierung |
|--------|----------|-----------------|
| Postleitzahl | `84028` | `Region Bayern (Süd)/…` |
| Geburtsjahr | `1979` | `Ende der 1970er` |
| TVöD/Besoldung | `TVöD E13` | `gehobenes Einkommensband (öffentlicher Dienst)` |
| Geschlecht | `männlich` | `[Geschlecht anonymisiert]` |
| Beruf | `Bürgermeister` | bleibt stehen, zählt zum Session-Risiko (Beruf+Ort) |

Schwellwert konfigurierbar über `qi_risk_preset` in `litellm/config.yaml`: `utility` (5, permissiv) · `balanced` (3, **Default**) · `paranoid` (1, maximal streng). Ist `qi_risk_preset` nicht gesetzt, bleibt der QI-Layer komplett aus.

> **Ehrliche Grenze:** LiteLLM erzeugt keine stabile Session-ID von sich aus — der Client muss eine mitschicken (`litellm_session_id` bzw. Header `x-litellm-session-id`). Fehlt sie, fällt die Datenschleuse auf den API-Key-Hash als groben Session-Proxy zurück (ein Key ≈ ein Nutzer, bündelt parallele Chats). Akzeptable Näherung, keine exakte Konversations-Grenze.

### Zitate (`citations`): was durchgeht und was nicht

Arbeitest du mit Anthropic-Modellen und Dokument-Zitaten, hängen an den Antworten `citations`-Blöcke. Schickt dein Client die Historie zurück — der Normalfall im Multi-Turn — laufen die durch die Datenschleuse: Die Struktur wird gegen ein festes Register geprüft, der Freitext darin (zitierte Textstelle, Dokumenttitel) läuft durch denselben Masker wie jeder andere Text (bei Dokumenttiteln in Dateinamen-Form ist die Erkennung allerdings nicht zuverlässig, eine Erkennungslücke — siehe die Liste unten), und in der Antwort werden die Platzhalter wieder durch die echten Werte ersetzt — im Stream genauso wie ohne.

**Durch dürfen dabei nur die drei Dokument-Zitattypen** (`char_location`, `page_location`, `content_block_location`). Die beiden übrigen — `search_result_location` und `web_search_result_location` — blockieren: sie tragen mit `encrypted_index` einen opaken Provider-Token ohne dokumentierte Längengrenze, der byte-identisch durchlaufen müsste und deshalb nicht maskierbar ist.

Vier Dinge, die du als Betreiber kennen musst:

- **Zitat-Positionen können nach der Re-Identifizierung verrutschen.** Die Zeichen-Indizes eines Zitats (`start_char_index`/`end_char_index`) beziehen sich auf das Dokument **so, wie es gesendet wurde** — also auf die maskierte Fassung. Ist ein Platzhalter länger oder kürzer als der echte Wert, zeigen sie im zurückübersetzten Klartext nicht mehr exakt auf dieselbe Stelle. Der zitierte Text selbst stimmt, nur die Positionsangabe wandert. Zitate auf Seiten- oder Block-Ebene sind davon nicht betroffen.
- **Web-Search-Zitate blockieren die Folgeanfrage.** Nutzt du Anthropics eingebautes Web-Search-Tool, schickt der Client im nächsten Turn die Such-Blöcke unverändert mit zurück. Die Datenschleuse blockt das fail-closed, und zwar an **zwei** Stellen: am Part-Typ (`server_tool_use`, `web_search_tool_result`) und am Zitat-Typ (`web_search_result_location`). Nur eine davon zu öffnen würde nichts reparieren — die Anfrage scheiterte dann eben an der anderen. **Multi-Turn mit Anthropic-Web-Search funktioniert durch diese Datenschleuse nicht.** Das ist eine bewusst akzeptierte Einschränkung, kein Bug — die Blockmeldung nennt die Part-Typen beim Namen und verweist auf die Baseline, damit du das auseinanderhalten kannst. Kommt ein Web-Search-Zitat in einer *Antwort* an, werden dessen Platzhalter sehr wohl aufgelöst — der Rückweg deckt alle fünf Zitattypen ab.
- **Der erste Turn ist damit nicht „geprüft und in Ordnung".** Das Top-Level-Feld `tools`, über das Web-Search überhaupt erst aktiviert wird, prüft dieser Guardrail derzeit gar nicht (eigenes Register in Arbeit). Er läuft durch, weil dort nichts hinschaut — nicht, weil dort etwas freigegeben hätte.
- **Dokumenttitel in Dateinamen-Form werden nicht zuverlässig erkannt.** Der Titel (`document_title`) geht nachweislich durch den Masker — der Pfad ist geschlossen. Ob dort ein Personenname gefunden wird, entscheidet aber die Erkennung, und die ist eine Heuristik: Mit einem lokalen Analyzer gemessen blieben Titel mit Dateiendung wie `Arztbrief_Mustermann.pdf` oder `Arztbrief Max Mustermann.pdf` ohne Treffer und gingen unverändert an das Modell; ob ein Name erkannt wird, hängt von Trennzeichen und Umfeld ab und ist nicht vorhersagbar. Das ist eine **Erkennungslücke**, keine Pfadlücke. Schicke Dokumenttitel mit Personennamen deshalb nicht mit, sondern entferne sie vorher selbst. Messung und Umfang: [`docs/foundation/security-baseline.md`](docs/foundation/security-baseline.md) → Abschnitt zu `citations`, „Grenze (Security-Audit Sec-L1)“.

Warum wir das so gelassen haben und was es kosten würde, es zu öffnen: [`docs/foundation/security-baseline.md`](docs/foundation/security-baseline.md) → „Bekannte Einschränkung: Anthropics natives Web-Search-Tool".

## 🇩🇪 Was erkannt wird

Standard (über Presidio, deutsch): Namen, Orte, E-Mail, Telefon, Kreditkarte, IBAN, IP-Adresse.
Eigene deutsche Recognizer: **Steuer-ID, Sozialversicherungsnummer, Handelsregisternummer, KFZ-Kennzeichen.**

### Wie gut wird erkannt — die ehrliche Fassung

Gemessen wird gegen einen eigenen deutschen Testkorpus (325 Fälle, `test/corpus/`), jederzeit selbst wiederholbar: `python3 test/corpus-benchmark.py` misst den Rohzustand des Analyzers ohne Wortliste, `--stopwords presidio/de-stopwords.yml` misst mit der Nicht-PII-Wortliste, die der Guardrail seit DATENSCHLE-82 mitsendet.

**Recall: 92,9 %.** Hier stand vorher 100 % — auf einem Korpus mit 84 handverlesenen, kurzen, syntaktisch einfachen Fällen, auf dem das Modell besser abschnitt als auf seiner eigenen Evaluationsmenge. Das war kein Qualitätsbeleg, sondern ein zu leichter Korpus. Das eingesetzte Sprachmodell `de_core_news_lg` gibt für Personennamen in seinen eigenen Metadaten **92,02 % Recall** an. Selbst nachsehen:

```bash
docker exec datenschleuse-analyzer python -c \
  "import de_core_news_lg; print(de_core_news_lg.load().meta['performance'])"
```

Der Korpus wurde gehärtet (DATENSCHLE-94): 241 neue Fälle mit Nachnamen, die Alltagswörter sind (`Menge`, `Koch`, `Bauer`), Namen ohne Anrede, Adressen und Organisationen im Fließtext, deutschen JSON-Schlüsseln neben echten Werten, Quasi-Identifiern und satzinitialen Verben in ASCII- und Umlautschreibung als Negativ-Beispiele, dazu ein **Hold-out-Split**, der nie zum Abstimmen dient. Über alle 281 Pflicht-Entitäten werden jetzt 261 gefunden; bei Personen sind es 89,1 %, bei Organisationen 50,0 %. Die größte Lücke sind Nachnamen, die zugleich Alltagswörter sind (`Bauer`, `Koch`, `Menge`): 13 der 20 verfehlten Entitäten. Auf dem Hold-out liegt der Recall bei 91,7 % (nur 48 Entitäten, entsprechend grob).

**Precision: Hier stand vorher 100 %. Die Zahl ist zurückgezogen.** Sie kam zustande, weil der Korpus auf der Negativ-Seite ausschließlich die Regex-Recognizer beprobte (IBAN, Telefon, KFZ, Aktenzeichen, Firma); die statistische Erkennung war unbeprobt. Nachdem sie beprobt wurde und der Korpus gehärtet ist, sieht es so aus:

| Kennzahl | Ziel | Rohzustand, ohne Wortliste | **mit Wortliste — ausgelieferte Konfiguration** |
|---|---|---|---|
| Recall (Pflicht-Entitäten) | ≥ 95 % | 92,9 % | 92,9 % |
| Precision (aus Negativ-Fällen) | ≥ 90 % | 83,1 % | **89,4 %** |
| Störquote (PII-freie Texte mit Fehlalarm) | ≤ 10 % | 42,1 % (48 von 114) | **26,3 %** (30 von 114) |

**Gut jeder vierte PII-freie Text wird weiterhin gestört** (30 von 114), und das Ziel ist verfehlt. Ohne die Wortliste waren es vier von zehn. Satzinitiale Verben und Substantive stören dabei nach wie vor in knapp jedem dritten Fall (15 von 46), zusammenhängender Fließtext fast nie (1 von 22) — die gemischte Quote verdünnt, deshalb weist `benchmark-results.json` sie je Kategorie aus.

Die rechte Spalte ist die ausgelieferte Konfiguration. Die gemessene Nicht-PII-Wortliste (`presidio/de-stopwords.yml`, derzeit 14 Einträge) wird vom Guardrail seit DATENSCHLE-82 an jeden Presidio-Aufruf gehängt, in Maskierung und Verifikationsdurchlauf gleichermaßen. Sie deckt ausschließlich **deutsche Schema-Schlüssel** ab — `bestellnummer`, `lieferdatum`, `zahlungsart` und ähnliche Komposita, die das Modell als Orte oder Namen meldet. Das ist eng, und zwar mit Absicht: Der Recall ist mit und ohne Liste identisch (261 von 281 Pflicht-Entitäten). Die Zahlen der rechten Spalte sind durch den Guardrail-Pfad selbst gemessen (`test/guardrail-benchmark.py`, gegen einen laufenden Analyzer) und stimmen mit dem Benchmark-Lauf mit Liste überein. Die Wirkung beschreibt [`docs/foundation/erkennungsziel.md`](docs/foundation/erkennungsziel.md) §7; warum es die Liste gibt, welche Gegenkontrollen sie absichern und welche Alternativen verworfen wurden: [ADR-0002](docs/adr/0002-nicht-pii-wortliste.md).

**Was „ausgeliefert" hier belegt und was nicht:** Belegt sind die Verdrahtung im Code (der Guardrail sendet `allow_list`, `allow_list_match` und `regex_flags`) und die Layout-Simulation `test/test_deploy_layout.py`, die aus Dockerfile- und Compose-Dateien das `/app`-Layout nachbaut und den Guardrail darin importiert und konstruiert. Ein echter Docker-Build und ein Container-Start wurden dafür **nicht** ausgeführt.

**Das Erkennungsziel ist damit nicht erreicht, und es wird nicht abgesenkt, bis es passt.** Recall, Precision und Störquote stehen rot. Die Störquote und die Precision stehen aus einem benannten Grund rot: Groß geschriebene deutsche Alltagswörter am Satzanfang — Verbformen wie `Aendere`, `Fasse`, `Übersetze`, dazu `Spaeter` und `Rueckruf` — erzeugen denselben Span wie ein echter Nachname. Das trifft ASCII-Umschrift und echte Umlautschreibung gleichermaßen. Die Wortliste sieht nur diesen Span, nicht den Kontext — sie kann den Fehlalarm nicht unterdrücken, ohne den Namen mitzunehmen. `Menge` und `Füge` sind reale deutsche Familiennamen und standen genau deshalb schon einmal zu Unrecht auf der Liste. Das braucht einen kontextsensitiven Recognizer und ist offen.

Zur Reichweite der Absicherung, damit auch das nicht zu gut klingt: Der Benchmark-Runner liegt im Repo und ist jederzeit wiederholbar, und `test/test_erkennungsziel_gate.py` sichert die Schwellen gegen stilles Absenken. Was **nicht** läuft: Ein gemessener Lauf gegen diese Schwellen (`--check-targets`) ist in der CI nicht verdrahtet. Die Schwelle kann also nicht heimlich gesenkt werden — dass sie eingehalten wird, erzwingt heute noch niemand automatisch.

Zum Nachschlagen: Zielpapier mit allen Schwellen und ihrer Herleitung in [`docs/foundation/erkennungsziel.md`](docs/foundation/erkennungsziel.md), die Entscheidung über die Wortliste in [ADR-0002](docs/adr/0002-nicht-pii-wortliste.md). `test/corpus/benchmark-results.json` ist der letzte eingecheckte Messlauf und entspricht der **rechten** Spalte der Tabelle oben (325 Fälle, mit Wortliste), also der ausgelieferten Konfiguration.

Was das für den Betrieb heißt: Der teure Fehler ist übersehene PII, und dort steht die Datenschleuse gut da — nur eben auf einem Korpus gemessen, der leichter ist als die Realität. Der häufige Fehler sind Fehlalarme; die kosten Nutzbarkeit, nicht Schutz. Beides steht hier, weil ein Sicherheitswerkzeug, das nur seine Bestwerte zeigt, sich nicht einschätzen lässt.

### Und was sie nicht kennt: eure eigenen Begriffe

Kundennamen, Projektnamen, interne Kürzel, Produkt- und Mandantenbezeichnungen
kann keine generische Erkennung kennen — die heißen bei euch anders als überall
sonst. Dafür hinterlegt ihr **eigene Begriffe und Regex-Muster**:

```bash
./tools/datenschleuse-rules add kunde-nordwind \
    --entity Kundenname --term "Nordwind Logistik" \
    --example "Angebot fuer Nordwind Logistik rausgeschickt"
```

Sofort wirksam — kein Rebuild, kein Neustart. Deterministisch, **kein
ML-Training**: gespeichert werden nur eure Muster, nie Trefferdaten. Jede Regel
trägt ihren eigenen Testfall und geht ohne grünen Test gar nicht erst live.
Anleitung: [`docs/EIGENE-MUSTER.md`](docs/EIGENE-MUSTER.md).

## 🔁 Der Round-Trip, bewiesen

Die zentrale Behauptung — *Klartext rein, Platzhalter zum Modell, Klartext zurück* — ist nicht nur unit-getestet, sondern gegen den echten Stack mitgeschnitten: der Upstream-Payload wird an der Vertrauensgrenze protokolliert, und dort steht nachweislich `<PERSON_0>` statt „Maria Meier". Inklusive Streaming über zerrissene Chunk-Grenzen hinweg.

Selbst nachvollziehen: `./test/run-e2e-roundtrip.sh` — Details und Artefakte in [E2E-ROUNDTRIP-BEWEIS.md](docs/E2E-ROUNDTRIP-BEWEIS.md).

## ⚠️ Ehrliche DSGVO-Einordnung (bitte lesen)

Die Datenschleuse **reduziert das Risiko erheblich**, indem Personendaten gar nicht erst im Klartext an den Modellanbieter gehen. Sie ist eine technische Maßnahme im Sinne von **Art. 25 DSGVO** (Datenschutz durch Technikgestaltung), eine zusätzliche Schutzschicht. Aber:

- Pseudonymisierung nimmt die Daten rechtlich **nicht** aus dem DSGVO-Scope.
- Die Datenschleuse ist **kein** Compliance-Zertifikat und **kein** Ersatz für eine Datenschutz-Folgenabschätzung. Wir bewerben sie nie als „DSGVO-konform".
- Keine PII-Erkennung ist zu 100 % perfekt. Es gibt immer ein Restrisiko (False Negatives).
- **Beta-Hinweis:** Wenn du eine von uns/der Community gehostete Beta-Instanz nutzt (statt selbst zu hosten), läuft die Presidio-Analyse auf diesem fremden Server, nicht mehr lokal bei dir. Zum Testen okay — für echte, sensible Produktivdaten: selbst hosten (siehe [DEPLOY.md](docs/DEPLOY.md)).

Diese Ehrlichkeit ist Absicht. Wer dir etwas anderes verspricht, verkauft dir Marketing.

## 📜 Lizenz

Der Kern (dieser Proxy, die Presidio-Integration, die deutschen Recognizer) steht unter der **[GNU Affero General Public License v3.0 (AGPL-3.0)](LICENSE)** — eine von der Open Source Initiative anerkannte, echte Open-Source-Lizenz. Frei nutzbar, frei veränderbar, frei weitergebbar. Der Copyleft-Effekt: wer die Datenschleuse verändert und als Netzwerkdienst anbietet (auch ohne den Code selbst weiterzugeben), muss den veränderten Quellcode ebenfalls offenlegen. Das verhindert, dass jemand den Kern in ein geschlossenes, proprietäres Produkt forkt, ohne etwas zurückzugeben.

Ein späteres Portal/Cockpit (Dashboard, Self-Learning-Filter-UI) kann separat lizenziert oder als gehosteter Dienst angeboten werden — das ist bewusst getrennt vom offenen Kern.

## 🔧 Status

**Beta — live gegen einen echten eurouter.ai-Key verifiziert**, nicht nur konzeptionell:

- [x] Presidio-Analyzer lädt das deutsche Modell + alle Custom-Recognizer
- [x] Maskierung kommt beim Modell nachweislich anonymisiert an, mit echten Modellaufrufen verifiziert (GPT-4o-mini *und* Claude Sonnet 5)
- [x] Streaming-sichere Re-Identification live bestätigt — inklusive eines echten Grenzfalls, bei dem ein Platzhalter-Wort über drei Chunks samt zwischengeschobenem leeren `finish_reason`-Chunk fragmentiert ankam
- [x] Fail-closed bestätigt: Presidio nicht erreichbar → Request wird geblockt
- [x] Quasi-Identifier-Erkennung + Generalisierung live bestätigt
- [x] Schutzklassen-Modell live bestätigt (Stufe-3-Block mit nachvollziehbarer Begründung)
- [x] Admin-Dashboard (`/ui`) + Audit-Trail ohne Klartext-Content live bestätigt
- [ ] Hermes-Desktop-Modell-Picker-Test (Mechanismus verifiziert, echter Klicktest in Hermes selbst noch offen)
- [ ] Self-Learning-Filter (eigene Muster im laufenden Betrieb nachtragen) — konzipiert, noch nicht gebaut
- [ ] Fertige Images auf GHCR — Release-Workflow und Smoke-Test liegen im Repo, das erste Release steht aus

Vollständige, laufend gepflegte Kriterienliste: [`ISA.md`](ISA.md). Aktueller Projektstand: [`PROJEKT-STATUS.md`](PROJEKT-STATUS.md). Vision, Markt, Roadmap: [`KONZEPT.md`](KONZEPT.md).

## 🏠 Kein Bock auf Selbst-Hosten?

Du kannst die Datenschleuse komplett selbst hosten (siehe [Coolify-Deploy](docs/DEPLOY.md)) — deine Infrastruktur, deine Daten, kein Mittelsmann. Wenn du das aber nicht selbst aufsetzen willst: **erteil uns den Auftrag, wir richten dir eine eigene Instanz ein.** Eigene Instanz pro Kunde, kein gemeinsamer Topf, kein geteilter eurouter-Key. Kontakt: [aiianer.de](https://aiianer.de) oder [Issues](../../issues).

## 🤝 Mitmachen

Issues, PRs und Diskussionen willkommen — siehe [CONTRIBUTING.md](CONTRIBUTING.md) für den vollständigen Ablauf (lokales Setup, Recognizer-Regel, PR-Erwartungen) und den [Verhaltenskodex](CODE_OF_CONDUCT.md). Bevor du eine neue deutsche Entität als Recognizer einreichst: Recognizer + Testfall + Benchmark-Eintrag gehören zusammen (siehe `CLAUDE.md`).

Öffentliche Fehler und Wünsche laufen ausschließlich über [GitHub Issues](../../issues). Dort steht auch, woran gerade gearbeitet wird; ein anderes öffentliches Board gibt es nicht.

Fragen, Ideen, "das brauche ich auch für XY": [Wiki](../../wiki) oder [Issues](../../issues).

---

<div align="center">

Made with 🔒 für die DACH-KI-Community · [AGPL-3.0](LICENSE)

Mit ❤️ und Leidenschaft von **Oliver Hees – Der Aiianer**
Community: **[aiianer.de](https://aiianer.de)**

</div>
