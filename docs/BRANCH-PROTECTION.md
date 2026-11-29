# Branch-Protection (Ruleset `main-protection`)

Gesetz 4 der Verfassung sagt: niemals direkt auf `main`, immer PR. Durchsetzen
kann das nur der Server. Lokale Git-Hooks, die es frueher hier taten, liefert
dieses Repository nicht mehr mit (`docs/adr/0008-keine-mitgelieferten-agenten-hooks.md`):
ein lokaler Hook greift ohnehin nicht, wenn jemand auf einem anderen Rechner
arbeitet oder ihn umgeht.

Dieses Dokument haelt fest, was serverseitig gilt, und ist die Anleitung dazu:
ein Befehl zum Anlegen, einer zum Pruefen, einer zum Zurueckdrehen.

> **Status: AKTIV.** Das Ruleset `main-protection` (ID 21091840) ist seit dem
> 2026-08-20 aktiv und gilt ausnahmslos (`bypass_actors` ist leer, auch fuer
> Oliver). Aenderungen daran sind eine Governance-Entscheidung und treffen
> ausschliesslich Oliver — ein Worker kann das aktive Ruleset nicht anpassen.

---

## Ist-Zustand

Stand **2026-11-29, selbst geprueft**:

```console
$ gh api repos/oliverhees/datenschleuse/rulesets \
    --jq '.[] | {id, name, enforcement, target}'
{"enforcement":"active","id":21091840,"name":"main-protection","target":"branch"}

$ gh api repos/oliverhees/datenschleuse/rules/branches/main --jq '[.[].type]'
["deletion","non_fast_forward","pull_request","required_status_checks"]

$ gh api repos/oliverhees/datenschleuse/rulesets/21091840 \
    --jq '.rules[] | select(.type=="required_status_checks")
          | [.parameters.required_status_checks[].context]'
["test","syntax-check","security","gates"]
```

Konkret heisst das: ein direkter Push auf `main` wird abgewiesen, `main` kann
nicht geloescht und nicht force-gepusht werden, und ein Merge braucht gruene
Pflicht-Checks. **Die Liste der Pflicht-Checks ist noch nicht auf dem Stand
dieses Repositorys** — sie enthaelt `gates`, einen Check, den kein Job mehr
meldet. Was daraus folgt, steht unten unter "Der entfallene Check `gates`".

Diese Momentaufnahme kann veralten. Verbindlich ist immer die Ausgabe der drei
Befehle oben, nicht der hier abgedruckte Text.

### Historische Momentaufnahme (Stand DATENSCHLE-61, vor der Aktivierung)

Bis zum 2026-08-20 gab es kein Ruleset, keine klassische Branch-Protection und
keinen required Status-Check; `gh api .../rulesets` lieferte `[]` und
`gh api .../branches/main/protection` ein `404 Branch not protected`. Direkte
Pushes auf `main` gingen durch, und rote Checks verhinderten keinen Merge. Das
beschreibt die Vergangenheit und nicht den heutigen Zustand — es steht hier nur,
weil die Begruendungen weiter unten (E1 bis E3) aus dieser Zeit stammen.

---

## Was die Vorlage durchsetzt

Datei: [`.github/ruleset-main-protection.json`](../.github/ruleset-main-protection.json)

| Regel | Wirkung |
|-------|---------|
| `deletion` | `main` kann nicht geloescht werden |
| `non_fast_forward` | kein Force-Push auf `main` (Gesetz 4) |
| `pull_request` | kein direkter Push — jede Aenderung braucht einen PR |
| `required_status_checks` | `test`, `syntax-check`, `security` muessen gruen sein |

`strict_required_status_checks_policy: true` verlangt zusaetzlich, dass der
Branch vor dem Merge auf dem Stand von `main` ist.

### Warum die Context-Namen exakt stimmen muessen

Ein required Status-Check wird ueber seinen **Namen** gematcht. Steht in der
Vorlage ein Name, den kein Job jemals meldet, wartet GitHub dauerhaft auf einen
Check, der nie kommt — **kein PR ist dann mehr mergebar**. Genau das waere
passiert, wenn die Vorlage noch den alten Namen `lint` enthalten haette; der Job
heisst seit DATENSCHLE-49 `syntax-check`.

Die Namen wurden gegen die tatsaechlich von GitHub gemeldeten Check-Runs des
letzten PRs geprueft (nicht gegen die YAML-Datei allein):

```console
$ gh api repos/oliverhees/datenschleuse/commits/<PR-HEAD-SHA>/check-runs \
    --jq '.check_runs[] | "\(.name) | \(.conclusion) | \(.app.slug) | \(.app.id)"'
security      | success | github-actions | 15368
syntax-check  | success | github-actions | 15368
test          | success | github-actions | 15368
```

### Der entfallene Check `gates`

Der frueher vierte Check `gates` ist entfallen, weil der zugehoerige Job und
sein Skript entfernt wurden.

**Im aktiven Ruleset steht `gates` noch als Pflicht-Check. Der Repo-Eigentuemer
muss ihn dort abwaehlen** -- sonst wartet GitHub dauerhaft auf einen Check, den
kein Job mehr meldet, und **kein Pull Request ist mehr mergebar**. Das ist keine
Vorsichtsmassnahme fuer den Fall, dass das Ruleset einmal aktiviert wird: es ist
aktiv, der Check steht drin (siehe Ist-Zustand oben), und die Abwahl ist eine
Pflicht-Nacharbeit, nicht eine Option.

Die Vorlage `.github/ruleset-main-protection.json` ist bereits angepasst und
nennt nur noch die drei Checks; sie wirkt aber erst, wenn das Ruleset daraus neu
angelegt wird. Das laufende Ruleset aendert sie nicht. Vorgehen:

```bash
# aktuelle Liste ansehen
gh api repos/oliverhees/datenschleuse/rulesets/21091840 \
  --jq '.rules[] | select(.type=="required_status_checks")
        | [.parameters.required_status_checks[].context]'
```

Danach `gates` in Settings > Rules > Rulesets > `main-protection` unter
*Require status checks to pass* entfernen (oder das Ruleset per API mit der
angepassten Vorlage aktualisieren). Erwartet danach: `test`, `syntax-check`,
`security`.

Die zugrundeliegende Pflege-Regel steht direkt darunter.

`integration_id: 15368` in der Vorlage pinnt jeden Check auf die GitHub-Actions-
App. Ohne diese ID wuerde ein beliebiger anderer App-Status mit dem passenden
Namen den Check erfuellen.

### Pflege-Regel

**Wer einen Job in `.github/workflows/ci.yml` umbenennt oder entfernt, aendert
im selben PR `.github/ruleset-main-protection.json` — und nach dem Merge das
aktive Ruleset.** Sonst blockiert der alte Name jeden weiteren Merge. Diese
Reihenfolge ist bewusst unbequem: erst Ruleset auf beide Namen erweitern, dann
umbenennen, dann alten Namen entfernen. Beim Entfernen eines Jobs ist die
Reihenfolge umgekehrt: erst den Context aus dem aktiven Ruleset nehmen, dann
den Job loeschen.

---

## 1. Aktivieren (erledigt am 2026-08-20 — Befehl fuer eine Neuanlage)

Das Ruleset ist angelegt und aktiv; dieser Abschnitt ist die Anleitung fuer den
Fall, dass es neu erzeugt werden muss (etwa nach einem harten Rollback).

```bash
gh api -X POST repos/oliverhees/datenschleuse/rulesets \
  --input .github/ruleset-main-protection.json
```

Ausfuehren aus dem Repo-Root. Der Befehl gibt das angelegte Ruleset inklusive
`id` zurueck — diese `id` wird fuer Pruefung und Rollback gebraucht. Beim
bestehenden Ruleset ist sie `21091840`. Die Vorlage nennt nur die drei
tatsaechlich gemeldeten Checks, eine Neuanlage daraus traegt den `gates`-Fehler
also nicht mit.

Voraussetzung: `gh auth status` zeigt einen Token mit `repo`-Scope fuer
`oliverhees`. Das Repo ist public und User-eigen; Rulesets sind in dieser
Konstellation ohne kostenpflichtigen Plan verfuegbar.

## 2. Pruefen

```bash
# Existiert das Ruleset und ist es aktiv?
gh api repos/oliverhees/datenschleuse/rulesets \
  --jq '.[] | {id, name, enforcement}'

# Was gilt effektiv fuer main? (ohne aktives Ruleset: [])
gh api repos/oliverhees/datenschleuse/rules/branches/main \
  --jq '[.[].type]'

# Welche Checks sind wirklich required?
gh api repos/oliverhees/datenschleuse/rulesets/21091840 \
  --jq '.rules[] | select(.type=="required_status_checks")
        | .parameters.required_status_checks'
```

Erwartet: `["deletion","non_fast_forward","pull_request","required_status_checks"]`
und die drei Contexts `test`, `syntax-check`, `security`.

Solange der vierte Context `gates` noch in der Ausgabe steht, ist die
Pflicht-Nacharbeit oben noch offen und kein Pull Request mergebar.

Funktionale Gegenprobe (soll **fehlschlagen**):

```bash
git push origin main   # erwartet: rejected — protected branch
```

## 3. Zurueckdrehen

Weich — Ruleset bleibt erhalten, greift aber nicht mehr:

```bash
gh api -X PUT repos/oliverhees/datenschleuse/rulesets/<ID> \
  -f enforcement=disabled
```

Hart — Ruleset komplett entfernen:

```bash
gh api -X DELETE repos/oliverhees/datenschleuse/rulesets/<ID>
```

Danach zur Kontrolle nochmal `gh api repos/oliverhees/datenschleuse/rules/branches/main`
— muss wieder `[]` liefern.

### Wenn CI ausfaellt und nichts mehr mergebar ist

Das ist der Grund, warum kein Dauer-Bypass eingerichtet ist: Faellt ein
Check-Provider aus (z. B. die gitleaks-Action im `security`-Job), ist der
richtige Weg, das Ruleset kurz auf `disabled` zu setzen, zu mergen und wieder zu
aktivieren. Das steht in der Ruleset-Historie und ist damit nachvollziehbar —
ein stehender Bypass waere es nicht.

---

## Begruendete Einstellungen (Oliver)

Drei Punkte sind bewusst so gesetzt. Sie gelten seit der Aktivierung am
2026-08-20 im aktiven Ruleset — das hier sind keine Vorschlaege mehr, sondern
die Begruendungen fuer den geltenden Zustand. Sie stehen hier, damit sie nicht
stillschweigend mitlaufen und bei einer Aenderung nachgelesen werden koennen.

### E1 — `required_approving_review_count: 0`

**Gesetzt: 0.** (Geprueft im aktiven Ruleset.)

GitHub laesst niemanden den eigenen PR approven. Oliver ist der einzige Mensch
im Repo, Agents koennen nicht approven. Bei `1` waere jeder PR, den Oliver
selbst aufmacht, dauerhaft nicht mergebar — eine Blockade ohne Sicherheitsgewinn.
Die Qualitaetssicherung leistet hier nicht ein Klick, sondern die CI: `test`
erzwingt Gesetz 2, `security` den Secrets- und CVE-Scan. Die inhaltliche
Pruefung (Sicherheit, Qualitaet, Doku, QA) laeuft ausserhalb dieses Repos und
schlaegt sich im Pull Request nieder, nicht in Dateien im Repo.

Ehrlich dazu: `dismiss_stale_reviews_on_push: true` ist bei 0 erforderlichen
Approvals wirkungslos und steht nur da, damit die Einstellung stimmt, falls die
Zahl je erhoeht wird. `required_review_thread_resolution: true` wirkt dagegen
unabhaengig davon — offene Review-Threads blockieren den Merge auch bei 0.

### E2 — Bypass fuer Oliver?

**Gesetzt: kein Bypass (`bypass_actors: []`).** (Geprueft im aktiven Ruleset.)

Anders als bei der klassischen Branch-Protection sind Repo-Admins bei Rulesets
**nicht** automatisch ausgenommen. Ein leeres `bypass_actors` heisst also
wirklich: die Regel gilt ausnahmslos, auch fuer Oliver. Das ist der Punkt der
Uebung — eine Regel, die der Haupt-Committer jederzeit umgehen kann, schuetzt
genau gegen nichts.

Der Notausgang ist nicht der Bypass, sondern der Rollback-Befehl oben: sichtbar,
protokolliert, in Sekunden erledigt. Falls Oliver das anders sieht, waere die
Alternative ein Bypass mit `bypass_mode: "pull_request"` (greift nur in PRs,
nicht beim Direkt-Push) statt `"always"`.

### E3 — Welche Checks sind required?

**Gesetzt: alle drei — `test`, `syntax-check`, `security`.** Im aktiven Ruleset
steht zusaetzlich noch `gates`; dessen Abwahl ist die offene Pflicht-Nacharbeit
oben.

- `test` — Gesetz 2, kein Code ohne gruene Tests.
- `security` — Gesetz 5, gitleaks-Secrets-Scan und das CVE-Gate.
- `syntax-check` — billig, schnell, faengt kaputte Python-Dateien.

Alle drei laufen bei jedem PR gegen `main`: der Workflow hat keine `paths`-Filter
und keine Job-`if`-Bedingungen, es kann also kein Job stillschweigend
uebersprungen werden und den Merge blockieren.

Zu bedenken: `security` haengt an externen Faktoren (gitleaks-Action,
Trivy-Datenbank). Faellt das aus, blockiert es zu Recht — der Umgang damit
steht unter "Wenn CI ausfaellt".

---

## Release (Veroeffentlichung der Images)

`.github/workflows/release.yml` verweigert jede Veroeffentlichung von einem
Commit, der nicht auf `main` liegt, und einen manuellen Start von einem anderen
Branch. Zwei Einstellungen kann nur der Repo-Eigentuemer vornehmen; sie lassen
sich aus der Workflow-Datei weder anlegen noch pruefen (nicht verifiziert):

1. **Environment `release`** (Settings > Environments > New environment):
   *Required reviewers* = Oliver, *Deployment branches and tags* = nur `main`
   und Tags `v*`. Ohne dieses Environment laufen die Jobs `approve` und
   `publish` ohne Pause durch. Es gibt zwei Freigaben je Release: vor dem Push
   der Digests (`approve`) und vor dem Taggen (`publish`, nach Smoke-Test und
   CVE-Scan).
2. **Tag-Schutz fuer `v*`** (Settings > Rules > Rulesets > New tag ruleset,
   Ziel `v*`): Erstellen, Aktualisieren und Loeschen nur fuer Oliver, keine
   Umgehung. Die Pruefung im Workflow faengt einen Tag auf einem fremden
   Commit ab; der Tag-Schutz verhindert, dass ein bestehender Release-Tag
   verschoben wird.
