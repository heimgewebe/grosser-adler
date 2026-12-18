# Großer Adler — Source Map v2

| Fakt | bevorzugte Authority | Adler-V1-Pfad | Semantik |
|---|---|---|---|
| lokaler HEAD / Dirty-State | Git | `git_status` | primär |
| Commitinhalt | Git | `git_show` | primär |
| PR-HEAD / Base / CI / Reviews | GitHub | `github_pr` | primär für GitHub |
| Servicezustand | user-/system-systemd | `service_status` | beobachtet beide Scopes; wählt genau einen aktiven/geladenen Scope, Doppelbelegung bleibt unbekannt |
| Service-Prozessbaum | Prozesssicht + aufgelöster systemd MainPID/ControlGroup | `service_runtime` | same-UID, cgroup-gebundene Hostbeobachtung im selben Scope |
| laufende Runtime-/Release-Identität | systemd MainPID/ControlGroup + `/proc/<pid>/cgroup` + `/proc/<pid>/exe` + `/proc/<pid>/cmdline` + prozessgebundene immutable Release-Mappings + installierte Release-Metadaten | `service_runtime.runtime_identity` | `release_id` darf bei eindeutiger Prozessbindung beobachtet werden; ein nur vom Deployment-Manifest behaupteter Commit bleibt `null`, deshalb `identity_complete=false` |
| positive TCP/UDP-Listener-Evidenz | `ss` mit cgroup-Metadaten | `service_runtime` | nur positive cgroup-korrelierte Evidenz; kein Beweis für Abwesenheit |
| Grabowski-Lane-Ziel | Grabowski Work-Lane-Receipt + registrierter Git-Worktree | `get_work_target(lane_id)` | Autorität nur für `lane_id → repo/worktree/branch/purpose`; keine Aussage über Korrektheit der Arbeit |
| Bureau Task/Run | Bureau StateStore | kein V1-Adapter | unbekannt, bis ein realer Bedarf einen direkten Adapter rechtfertigt |
| Agent Run | Agent-/Workspace-Store | kein V1-Adapter | unbekannt, bis ein realer Bedarf einen direkten Adapter rechtfertigt |
| Adler Finding | Adler append-only Store | `list_findings` | kanonische Adler-eigene Beobachtungshistorie |
| aktuelle Lane-Sicht | Adler Finding Store + exaktes Lane-Ziel + aktueller Worktree-HEAD | `publish_worktree_inbox` | berechnete, ersetzbare Sicht; keine zweite Historie |

## Regeln
1. Primärevidenz vor Operatorzusammenfassung.
2. Fehlende, abgeschnittene oder nicht lesbare Quellen bleiben `incomplete`/`unknown`; keine negative Existenzaussage aus partieller Beobachtung.
3. `get_work_target` bestimmt nur das von Grabowski registrierte Arbeitsziel. Adler rekonstruiert die fachliche/technische Korrektheit weiterhin unabhängig aus Primärquellen.
4. Findings werden nicht über Task-, Checkout- oder Current-Work-Resolver zugeordnet. Für `adler-finding-v1` ist ab Schema 2 das optionale `target_lane_id` die kanonische Lane-Bindung (exakt 32 lowercase Hex-Zeichen). Der exakte Subject-Wert `lane:<id>` bleibt Compatibility-Fallback, wenn `target_lane_id` fehlt; bei beiden Angaben müssen die IDs übereinstimmen. Historische Schema-1-Records dürfen kein `target_lane_id` enthalten und binden nur über diesen exakten Subject-Fallback. Kein Routing aus Freitext oder `evidence_refs`.
5. Der zentrale Finding Store ist Historie; der externe Adler-Inbox-Store enthält nur checkpoint-gebundene aktuelle Sichten. `.adler/inbox.json` ist ein von Grabowski verwalteter Zeiger darauf.
6. V1 besitzt keinen `supervise_work`-Lifecycle, kein Adler-current_work, keine Delivery Queue, keine ACKs und keine Admission Engine.
7. Listener-Beobachtung belegt nur positiv zugeordnete TCP/UDP-Listener; ein leeres oder unvollständig attribuiertes Ergebnis ist keine Abwesenheitsbehauptung.
8. Identity-Felder, die Secret-Redaction benötigen würden, werden fail-closed abgewiesen statt identitätskollabierend gespeichert.
9. Gleichnamige User- und System-Units werden gemeinsam beobachtet. `active` und `reloading` gelten als laufend; konkurrierende `activating`-/`deactivating`-Zustände bleiben mehrdeutig. Genau ein laufender Scope gewinnt nur ohne konkurrierenden Übergang; sonst darf nur genau eine geladene Unit gewählt werden. Mehrdeutigkeit bleibt fail-closed.
10. Operatoraussagen sind Claims, keine Primärevidenz. Runtime-Identität wird nicht aus Grabowski-Status oder Chatprosa übernommen; installierte Release-Metadaten dürfen einen prozessgebundenen `release_id` corroborieren, aber ein darin genannter `repo_head` wird ohne unabhängige Commit-Primärevidenz nicht als verifiziert ausgegeben.
11. Unabhängige Beobachtung ist kein unabhängiges fachliches Urteil; same-turn Adler zählt nie als Independent Decision Review.

## Dienstdiagnose und historische Ausfälle

`service_runtime.evidence_by_claim` trennt Dienstzustand, Prozessbaum derselben UID, positive Ressourcenbeobachtungen, prozessgebundene Release-ID, Revision und positive Listenerbefunde. Ein vollständiger Prozessbefund verifiziert keine Revision. Bei lückenhafter Prozesssicht bleiben einzelne Ressourcenbeobachtungen nutzbar.

`service_logs.incident_history` ist unabhängig von der Vollständigkeit des Journals. Die optionale lokale Incident-Datei (Schema 1, maximal 512 Ereignisse und bestehendes JSON-Bytelimit) liefert bis zu drei jüngste Ausfälle des exakten Unit-Namens. Auch eine inzwischen verschwundene Unit kann so zugeordnet werden, sofern der historische Manager eindeutig ist. Boot- und Ereignis-ID sowie Zeitstempel dienen der Korrelation. Ein bestätigter vorausgehender Speicherbefund bis 120 Sekunden liefert nur sein Alter. Er belegt keine Ursache.

`source_missing`, `access_denied`, `unusable_source`, `unresolved_scope` und `no_retained_match` unterscheiden Leselücken von einer erfolglosen Suche im begrenzten Bestand. Keiner dieser Zustände schließt frühere Fehler aus.
