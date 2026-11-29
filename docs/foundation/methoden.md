# Methodenhandbuch der Schmiede

> Bindend per Verfassung (Arbeitsweise). Diese Methoden sind das WIE
> hinter den Gesetzen. Jede hat Problem → Regel → Umsetzung.
>
> Die Nummern sind stabil und werden anderswo zitiert (z. B. "Methode #12").
> Entfällt eine Methode, bleibt ihre Nummer frei — sie wird nicht neu belegt.

## 1. Context-Points statt Story Points
- Problem: Das Kontextfenster ist die knappste Ressource. Zu große
  Aufgaben erzwingen Kompaktierung = stiller Qualitätsverlust.
- Regel: Eine Aufgabe muss in EINE Session passen, ohne Kompaktierung.
  Faustgröße: ein Feature-Schnitt, <= ~10 Dateien, klarer Testumfang.
- Umsetzung: Der Lead schneidet danach. Tritt Kompaktierung auf, wird das
  am Auftrag vermerkt — Signal für kleineres Schneiden.

## 2. Frische-Session-Prinzip
- Problem: Lange Sessions degradieren; komprimierter Kontext lügt leise.
- Regel: Session beenden schlägt Session komprimieren. Jede Umsetzung und
  jede Prüfung läuft in einer eigenen frischen Session, die nach der
  Fertigmeldung endet.
- Wichtig: Der Abschlussbericht ist NICHT das Archiv — Erkenntnisse gehen
  VOR der Fertigmeldung an den Auftrag bzw. ins Repo (Gesetz 7).
- Auch der Lead altert: Nach jedem Meilenstein wird die Lead-Session beendet
  und frisch gestartet; der Stand wird aus Auftrag und Repo gelesen, nicht
  aus der Erinnerung.

## 3. (entfallen) Prozess-Gates im Repo
- Bis 11/2026 stand hier ein "Laufzettel": Prüf-Urteile als Dateien unter
  `.gates/`, geschrieben von einem Hook im Repo, erzwungen von einem
  CI-Job. Das Verfahren ist ersatzlos entfallen, zusammen mit den
  mitgelieferten Hooks (`docs/adr/0008-keine-mitgelieferten-agenten-hooks.md`).
- Was von der Absicht bleibt, und wie sie heute erreicht wird: Ein Urteil
  gilt nur für einen committeten Stand. Wird danach am Pull Request noch
  etwas geändert, ist die Prüfung dieses Stands verbraucht und wird
  wiederholt. Das ist jetzt eine Regel der Prüfung außerhalb dieses Repos,
  kein Skript darin. Das Repo erzwingt dafür serverseitig nur noch, dass
  der Branch vor dem Merge auf dem Stand von `main` ist
  (`docs/BRANCH-PROTECTION.md`).
- Ehrliche Einordnung, warum das kein Verlust an echter Sicherheit ist: Die
  Verdict-Dateien waren unsignierte Dateien in genau dem Pull Request, den
  sie beurteilten. Wer auf den Branch schreiben durfte, konnte ein `pass`
  von Hand anlegen. Es war eine Checkliste, nie eine Zugangskontrolle.

## 4. Prüfer-Isolation (Blindprüfung)
- Problem: Ein Prüfer im Kontext des Erbauers prüft Absichten statt Code.
- Regel: Sicherheits-, Qualitäts-, Doku- und QA-Prüfung laufen IMMER in
  einer eigenen frischen Session. Eingabe: Diff + Auftrag + Grundbuch.
  Nie der Chat des Erbauers.
- Umsetzung: Prüfer arbeiten auf einem eigenen, sauberen Stand des Branches
  und ändern keinen Code. Wer selbst gebaut hat, prüft nicht.

## 5. Drei-Fehlversuche-Regel
- Problem: Agents beißen sich fest und verbrennen Kontext an derselben
  falschen Idee.
- Regel: Dreimal derselbe Fehler → Zwangsstopp. Erkenntnisse an den
  Auftrag, dann Lead bzw. Oliver fragen. Nie denselben Ansatz ein viertes
  Mal.
- Umsetzung: Verhaltensregel für alle Agents; der Lead behandelt die
  Meldung als normalen Eskalationspfad, nicht als Versagen.

## 6. Retro
- Problem: Regeln, aus denen niemand lernt, veralten oder nerven.
- Regel: Nach jedem Meilenstein eine Retro: erledigte Aufträge und die
  dabei aufgelaufenen Rückläufer auswerten, Verbesserungen an Gesetzen und
  am Aufgabenschnitt als eigene Aufträge vorschlagen.
- Umsetzung: Leitfragen — Welche Regel führt oft zu Rückfragen (unklar?),
  welche nie zu etwas (überflüssig?), welche Aufgaben waren zu groß?

## 7. Pre-Mortem beim Kickoff
- Problem: Risiken werden erst gesehen, wenn sie eingetreten sind.
- Regel: Vor Phase Build tagt das Team mit der Annahme "das Projekt IST
  gescheitert — warum?". Top-Risiken werden ADRs oder eigene Aufträge.
- Umsetzung: Teil des Projekt-Kickoffs, dokumentiert unter `docs/adr/`.

---

# KI-native Regeln

> Wir sind keine Menschen-Firma. Diese Regeln existieren, WEIL unsere
> Arbeiter klonbar, egolos, unermüdlich — aber driftend und
> selbstüberschätzend — sind.

## 8. Turnier-Prinzip (Best-of-N)
- Problem: Menschen können sich Mehrfach-Lösungen nicht leisten. Wir schon.
- Regel: Bei kritischen oder unklaren Aufgaben startet der Lead 2-3
  UNABHÄNGIGE Umsetzungen in getrennten Arbeitsverzeichnissen. Ein blinder
  Prüfer kürt den Sieger; Erkenntnisse der Verlierer werden festgehalten,
  bevor ihre Branches verschwinden. Gleiches Prinzip für Architektur-
  Entscheidungen: zwei unabhängige Vorschläge, die Abweichung ist
  Information.
- Umsetzung: Lead-Entscheidung, am Auftrag dokumentiert ("Turnier: 3
  Lanes"). Kür-Kriterien vorab festlegen.

## 9. Kein Code-Besitz
- Problem: Verteidigung des eigenen Codes und Sunk-Cost-Flickerei.
- Regel: Code hat keinen Autor — ab Commit gehört er dem Projekt. Findings
  werden nie diskutiert, nur behoben oder eskaliert. Ab hoher
  Finding-Dichte (Richtwert: eine Prüfung findet mehr als 5 substanzielle
  Punkte in einem Modul) gilt: neu schreiben statt reparieren.
- Umsetzung: Verhaltensregel aller Agents; der Lead ordnet Rewrites an.

## 10. Artefakt-Pflicht
- Problem: KI behauptet überzeugend. Vertrauen darf nie auf Aussagen
  beruhen.
- Regel: Jede Fertig- oder Statusmeldung verweist auf Artefakte:
  Testlauf-Ausgabe, Diff, CI-Lauf, Screenshot, Log. Meldungen ohne
  Artefakt gelten als nicht erfolgt.
- Umsetzung: Lead und Prüfer weisen artefaktlose Meldungen zurück.
  Artefakte bzw. deren Fundort werden am Auftrag verlinkt.

## 11. Doku-Falsifikationstest
- Problem: Ob Doku vollständig ist, merkt man sonst erst im Ernstfall.
- Regel: Doku wird getestet wie Code: Ein FRISCHER, kontextfreier Agent
  erhält nur das Grundbuch (+ `docs/`) und muss eine getroffene
  Entscheidung herleiten oder eine Fachfrage beantworten. Weicht sein
  Ergebnis ab, ist die Doku unvollständig — das wird ein eigener Auftrag.
- Umsetzung: Pflicht beim Kickoff-Checkpoint und Teil jeder Retro
  (2-3 Stichproben pro Meilenstein).

## 12. Dritte-Wiederholung-Regel
- Problem: KI wird nicht gelangweilt — sie driftet bei Wiederholung.
- Regel: Führt ein Agent dieselbe Transformation zum dritten Mal aus,
  MUSS er daraus ein Skript bauen (eigener Auftrag, wenn nötig).
  Determinismus schlägt Wiederholung.
- Umsetzung: Neue Skripte unter `tools/`; Eintrag im Grundbuch bzw. in
  `CONTEXT.md`.

## 13. Klartext-Gebot + Unsicherheits-Ausweis
- Problem: Höflichkeit zwischen Agents ist Kontext-Verschwendung;
  stille Annahmen sind die billigste Bug-Quelle.
- Regel: Agent-zu-Agent-Kommunikation ist maximal direkt — keine
  Floskeln, kein Lob, keine Abschwächung von Findings. Jede Übergabe
  trägt einen Unsicherheits-Ausweis: Liste der getroffenen Annahmen
  plus offene Restzweifel. Prüfer prüfen die Annahmen ZUERST.
- Umsetzung: Pflichtabschnitt "Annahmen:" in jeder Fertigmeldung und
  jedem Pull-Request-Text; fehlt er, gilt Methode #10 (Meldung nicht
  erfolgt).

---

# Betrieb

## 14. Zwei-Kanal-Prinzip
- Problem: Interner Klartext würde Außenstehende verunsichern; Schweigen
  auch.
- Regel: Es gibt den internen Kanal (Klartext, vollständig) und das
  öffentliche Schaufenster (kuratiert: Meilensteine, verständliche
  Updates, Entscheidungs-Begründungen aus den ADRs). Sie mischen sich nie.
- Umsetzung: Für dieses Repo ist das Schaufenster `README.md`, `docs/` und
  GitHub Issues. Nichts davon wird ohne Freigabe durch Oliver
  veröffentlicht (Gesetz 13).

## 15. Modell-Ökonomie
- Problem: Überall das stärkste Modell = teuer; überall das billigste
  = riskant.
- Prinzip: Intelligenz wird dort eingekauft, wo Irrtum teuer ist —
  beim Entscheiden und Prüfen. Ausführung darf günstiger sein, WEIL Tests
  und Prüfung sie absichern.
- Richtwerte:
  | Aufgabe | Modell |
  |---|---|
  | Orchestrierung, Architektur, Sicherheitsprüfung | stark |
  | Feature-Entwicklung, QA, Doku-Prüfung | mittel |
  | Doku-Formatierung, Commit-Nachrichten, Routine-Umbenennungen | klein |
- Merksatz: Ein Turnier aus 3 Mittelklasse-Lanes schlägt oft eine
  einzelne Top-Modell-Lane — zum ähnlichen Preis (Methode #8).

## 16. Betriebsdaten & Berichte
- Problem: "Rekordzeit und maximale Qualität" muss belegbar sein.
- Regel: Pro Meilenstein ein Bericht: Durchlaufzeiten, Rückläufer,
  Kosten. Zahlen immer mit Quelle; Näherungen gekennzeichnet.
- Datenquellen liegen außerhalb dieses Repos (Zeiten und Kosten je
  Auftrag, CI-Läufe). Dieses Repo enthält keine Telemetrie-Dateien.

## 17. Ampel-Autonomie
- Problem: Autonomie ohne definierte Grenzen ist Kontrollverlust.
- Regel: 🟢 läuft ohne Rückfrage, 🟡 wird gesammelt und am Ende als
  Block zur Freigabe vorgelegt, 🔴 stoppt sofort (Grundbuch, Critical/
  High-Ausnahmen, ALLES Richtung Öffentlichkeit, Umfangs-Sprengung,
  Destruktives, Budget).
- Umsetzung: Verhaltensregel aller Agents. Rot heißt: anhalten und fragen,
  nicht "vorsichtig weitermachen".
