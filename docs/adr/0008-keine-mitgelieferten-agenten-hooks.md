# ADR-0008: Keine mitgelieferten Agenten-Hooks

- Status: **akzeptiert**
- Datum: 2026-11-29
- Work Item: wird außerhalb dieses Repositorys geführt (öffentliches Repo)
- Ersetzt: [ADR-0004](0004-prozess-infrastruktur-versionieren.md)
- Betroffene Dateien: `.gitignore`, `.dockerignore`, `CLAUDE.md`,
  `SECURITY.md`, `.github/workflows/ci.yml`,
  `.github/ruleset-main-protection.json`, `docs/BRANCH-PROTECTION.md`,
  `docs/foundation/methoden.md`; entfernt: `.claude/`, `.gates/`,
  `.github/scripts/check-laufzettel.sh`, `test/test_gates_laufzettel.py`,
  `docs/foundation/plane-playbook.md`

> **Kurzfassung.** ADR-0004 holte die Prozess-Infrastruktur (Hooks, Agenten-
> Rollen, Slash-Befehl, `settings.json`) absichtlich **ins** Repository, damit
> die Verfassung nicht Prozesse vorschreibt, deren Ausführung fehlt. Das war
> für ein privates Repository richtig und ist für ein **öffentliches** falsch:
> Ein mitgelieferter Hook ist Codeausführung bei jedem, der das Repo klont und
> in einem Agenten-Editor öffnet. Ab jetzt gilt: **Dieses Repository enthält
> das Produkt und seine Doku. Aufgaben, Gedächtnis und Prüfung laufen
> außerhalb.**

---

## Kontext

Seit ADR-0004 lagen 17 Dateien unter `.claude/` im Repo: 8 Shell-Hooks
(`session-brief.sh`, `worklog.sh`, `guard.sh`, `track.sh`, `scope.sh`,
`stop-gate.sh`, `verdict.sh`, `test-hooks.sh`), 7 Agenten-Rollen, ein
Slash-Befehl und `settings.json` — die Datei, die die Hooks verdrahtet.

Dazu kam der „Laufzettel": `verdict.sh` schrieb Prüf-Urteile nach
`.gates/<gate>.json`, und der CI-Job `gates`
(`.github/scripts/check-laufzettel.sh`) ließ einen Pull Request nur durch,
wenn diese Urteile vorlagen und auf den aktuellen Inhalt gepinnt waren.

Zwei Dinge haben sich seit ADR-0004 geändert:

1. **Das Repository ist öffentlich.** `settings.json` verdrahtet Hooks, die
   ohne Zutun des Nutzers laufen: zwei bei `SessionStart`, einer **vor jedem
   Bash-Aufruf**, einer **nach jedem Werkzeugaufruf**. Wer das Repo klont und
   in einem Agenten-Editor öffnet, führt damit Skripte aus diesem Repo aus —
   mit seinen Zugangsdaten, in seinem Netz, auf seinem Rechner. Er hat das
   nicht angestoßen und sieht es nicht.
2. **Jeder künftige Pull Request auf `.claude/hooks/**` wäre ein
   Angriffsweg.** Eine Änderung an einem Hook ist für einen Reviewer eine
   Prozessverbesserung; ausgeführt wird sie bei allen Maintainern, bevor
   irgendein Test läuft. Das ist die teuerste Sorte Beitrag, die ein
   öffentliches Repo annehmen kann — und sie sieht harmlos aus.

Unabhängig davon ist die Prüfschicht umgezogen: Sicherheit, Qualität, Doku
und QA prüfen Menschen und Agenten außerhalb dieses Repositorys am Pull
Request. Der Laufzettel hatte damit keinen Schreiber mehr, aber weiterhin
einen Pflicht-Check in der CI — ein Gate, das niemand mehr füllen konnte.

## Entscheidung

`.claude/` und `.cursor/` sind aus dem Repository entfernt und in
`.gitignore` gesperrt; der Laufzettel (CI-Job `gates`, Prüfskript,
`.gates/`) ist ersatzlos entfallen. `CLAUDE.md` formuliert die Gesetze so,
dass sie ohne mitgelieferte Hooks und ohne Nennung interner Werkzeuge
gelten.

## Alternativen

- **Hooks behalten, aber nur dokumentieren statt verdrahten** (Hooks im Repo,
  `settings.json` draußen). Verworfen: Die Fehlerrichtung bleibt. Es genügt
  eine einzige `settings.json` beim Nutzer oder eine Vorlage, die „einfach
  mal" kopiert wird, und die Skripte laufen wieder. Außerdem bleibt der
  Angriffsweg über Pull Requests auf die Skripte offen.
- **Hooks in ein eigenes, privates Repository auslagern.** Verworfen für
  diese Entscheidung, nicht ausgeschlossen für später: Die Abläufe, die die
  Hooks durchsetzten (Testpflicht, kein Force-Push, Prüfung vor dem Merge),
  sind heute Regeln der Arbeitsumgebung und der CI. Ein zweites Repo nur für
  Skripte, die niemand mehr aufruft, wäre Ballast.
- **Allow-List in `.gitignore` enger ziehen** (nur `*.sh` erlauben o. ä.).
  Verworfen: ändert nichts am Kern. Das Problem ist nicht, *welche* Dateien
  dort liegen, sondern dass dort überhaupt etwas liegt, das bei anderen
  Leuten anläuft.
- **Job `gates` behalten und auf „immer grün" setzen.** Verworfen: Ein Check,
  der nie rot wird, ist eine Lüge im Pull Request. Entweder ein Gate prüft
  etwas, oder es verschwindet.

## Konsequenzen

**Leichter.** Ein Klon dieses Repos führt beim Öffnen keinen Code aus diesem
Repo aus (`SECURITY.md` sagt das zu). Beiträge von außen können keine
Hook-Skripte mehr einschleusen. Die CI besteht nur noch aus Checks, die
etwas messen: `test`, `syntax-check`, `security`.

**Schwerer.** Was früher ein Hook erzwang, erzwingt jetzt niemand lokal:
Testpflicht (Gesetz 2), kein Force-Push (Gesetz 4), Prüfung vor dem Merge
(Gesetz 5/10). Das ist ehrlich gesagt eine Verschiebung von „blockiert" zu
„wird bemerkt":

- Testpflicht hängt an der Disziplin des Autors und am CI-Job `test`.
- Force-Push und Direkt-Push auf `main` hängen am Ruleset `main-protection`
  (`docs/BRANCH-PROTECTION.md`) — serverseitig, also stärker als der frühere
  lokale Hook, aber nur wenn das Ruleset aktiv ist.
- Die Frische einer Prüfung (früher der SHA-Pin im Verdict) ist jetzt eine
  Regel der Prüfer: Wer nach einer Prüfung noch etwas am Pull Request
  ändert, löst eine neue Prüfung aus.

**Für künftige Aufgaben.** Keine Datei im Repo darf Code starten, den der
Nutzer nicht selbst anstößt. Neue Prüf- oder Prozesslogik kommt in
`.github/workflows/` (läuft bei GitHub, nicht beim Nutzer) oder in die
Arbeitsumgebung des Teams — nicht in ein Verzeichnis, das ein Editor
automatisch liest.

**Pflicht-Nacharbeit beim Merge.** Der Check `gates` war ein erforderlicher
Status-Check im aktiven Ruleset `main-protection`. Er muss dort vom
Repo-Eigentümer abgewählt werden; `.github/ruleset-main-protection.json` ist
in diesem Zug schon angepasst. Solange der Check dort steht und kein Job ihn
mehr meldet, ist kein Pull Request mehr mergebar (Pflege-Regel in
`docs/BRANCH-PROTECTION.md`).

**Was ADR-0004 richtig gesehen hat, und was davon bleibt.** Seine Kernaussage
war: Eine Verfassung, die Prozesse vorschreibt, ohne dass irgendwo steht, wie
sie ausgeführt werden, ist eine leere Zusage. Das gilt weiter. Die Antwort ist
nur nicht mehr „Ausführung ins Repo", sondern „Ausführung dort, wo sie
hingehört, und im Repo steht, wo das ist" — siehe Gesetz 0 in `CLAUDE.md`.
