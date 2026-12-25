# Bilgewatch

Weboberfläche, die zeigt, welche Schwachstellen in den Images, Containern, Verzeichnissen und Paketen eines Docker-Hosts stecken. Weitere Server mit oder ohne Docker lassen sich über einen kleinen Agenten einbinden. Bilgewatch wiederholt die Scans nach Zeitplan, hält fest, was neu und was behoben ist, und leitet daraus konkrete Schritte ab.

Gescannt wird mit [Trivy](https://trivy.dev). [Syft](https://github.com/anchore/syft) und [Grype](https://github.com/anchore/grype) ergänzen Programme, die ohne Paket im Image liegen und die Trivy deshalb nicht findet, etwa PHP, Node.js und Redis in den offiziellen Images.

Wie die Teile zusammenspielen, zeigt [So funktioniert Bilgewatch](docs/funktionsweise.md) mit Diagrammen.

## Start

```sh
cp .env.example .env      # optional
docker compose pull
docker compose up -d
docker compose exec bilgewatch bilgewatch admin anna     # ersten Admin anlegen
```

Der letzte Befehl gibt einen Link aus, über den man das Passwort setzt. Er gilt 24 Stunden und nur einmal.

Das Image kommt von `ghcr.io/nisenbeck/bilgewatch`. Ist es privat, braucht der Server vorher einmalig `docker login ghcr.io` mit einem Token (classic), der `read:packages` darf. Selbst bauen geht mit `docker compose up -d --build`.

Die Oberfläche läuft auf <http://127.0.0.1:8088>. Für den Zugriff von anderen Rechnern braucht es einen Reverse Proxy mit HTTPS, siehe [nginx](#nginx).

Beim ersten Start liest der lokale Agent alle Images ein, die mit einem Container zuerst. Bilgewatch scannt davon die Images, zu denen ein Container gehört, dazu Verzeichnisse und Host. Sollen auch unbenutzte Images dabei sein, unter Settings im Reiter "Scans" bei "Automatic scans include" auf "All targets" stellen. Vorher lädt Bilgewatch die Schwachstellendaten, dafür sollten etwa 10 GB auf der Platte frei sein.

## Seiten

| Seite | Inhalt |
|---|---|
| Dashboard | Anzeichen eines Angriffs, dringende CVEs mit nächstem Schritt, Ziele mit den meisten Findings, Probleme beim Betrieb, Trend und Zeit bis zur Behebung |
| Issues | Kombinationen von Problemen, die einem Angreifer einen Weg hinein oder weiter geben, nach Dringlichkeit sortiert |
| Map | Karte vom Host über Compose-Projekt, Container und Image bis zu Paket und CVE, auf Wunsch nur mit den Pfaden zu dringenden CVEs. Das Kartensymbol in den Tabellen springt direkt zu einem Ziel, einem Paket oder einer CVE |
| Actions | Neuere Images, Container mit altem Image, neuere Versionen, Paketupdates, Basis-Images, Support-Ende, nicht mehr gepflegte Images und Aufräumliste, teils mit fertigem Docker-Befehl |
| Inventory | Alle Ziele mit Betriebssystem, Alter und Status, dazu eine Seite pro Compose-Projekt mit Update-Befehl |
| Hosts | Alle überwachten Server. Andere Server mit Agent hinzufügen, freigeben und entfernen |
| Hosts, Missing updates | Welche Pakete könnte apt auf welchem Server aktualisieren, und welche bekommen gar keine Updates mehr? Dazu Programme, die nicht von apt kommen |
| Findings | Suche und Filter über alle Ziele, CSV-Export |
| Packages | In welchen Images steckt Paket X in welcher Version? |
| Benchmark | Einstellungen aller Container im Vergleich mit dem CIS Docker Benchmark |
| Exceptions | Akzeptierte Risiken und ausgeschlossene Ziele mit Begründung und Ablaufdatum |
| Settings | Scans, private Registries, Backup, Benutzer, Protokoll ("Audit log"), fremde Programme mit Version und Lizenz ("Third-party tools") und das eigene Konto |

Der Knopf "Report" auf dem Dashboard erstellt eine Zusammenfassung für einen Host, ein Projekt oder alles, zum Drucken oder als PDF. "Compare images" im Inventory stellt die Schwachstellen zweier Images gegenüber, zum Beispiel vor einem Versionswechsel. Die rote Zahl am Dashboard zählt Probleme beim Betrieb von Bilgewatch selbst.

Zu jedem Image gibt es außerdem Findings, Paketliste, Layer mit Build-Befehl, Basis-Image und eine SBOM zum Herunterladen, wahlweise als CycloneDX oder SPDX. Sie enthält die Pakete von Trivy und die Programme, die nur Syft findet. Schwachstellen stehen nicht darin, dafür gibt es die Findings und ihren CSV-Export.

Der Schalter links zeigt entweder nur benutzte Ziele ("In use") oder alle, also auch Images ohne Container. Tabellen lassen sich per Klick auf die Überschrift sortieren.

### Issues

Ein Finding ist ein einzelnes Problem. Ein Issue verbindet mehrere davon zu einem Angriffsweg, zum Beispiel einen offenen Port, ein Image mit ausgenutzter CVE und einen eingebundenen Docker-Socket. Bilgewatch meldet:

- Anzeichen eines Angriffs ab Severity High
- Container mit offenem Port und einer dringenden CVE oder einer kritischen CVE mit Fix, mit höherer Severity, wenn der Container auch noch den Host kontrollieren kann
- offene Container, die den Host kontrollieren können, Secrets im Image haben oder Software ohne Support enthalten
- Datenbank- und Verwaltungsports im Netz
- Server mit dringenden CVEs, für die es ein Update gibt

Ist ein Port nur auf dem Server selbst offen, könnte ihn ein Reverse Proxy veröffentlichen. Solche Issues stehen eine Stufe tiefer und verschwinden, wenn der Container als intern markiert ist. Unter jedem Issue steht, welche anderen Container ein Angreifer über dasselbe Docker-Netzwerk erreicht.

Als Weg in einen Container zählen nur CVEs, die sich laut CVSS über das Netzwerk ausnutzen lassen oder bei denen der Angriffsweg unbekannt ist. Lücken, für die ein Angreifer schon ein Programm auf dem System ausführen muss, bleiben normale Findings und stehen unter "Act now" weiter unten.

Auf der Seite Hosts lässt sich pro Server festlegen, ob er aus dem Internet erreichbar und wie wichtig er ist. Das verschiebt die Severity seiner Issues um höchstens eine Stufe je Angabe: "Important" hebt sie an, "Not important" und "Only own network" senken sie, "Open to the internet" hebt nur die Issues des Servers selbst an. Anzeichen eines Angriffs bleiben immer Critical.

Issues werden bei jedem Aufruf aus den offenen Findings berechnet. Ein Update zählt nach dem nächsten Scan, eine Ausnahme sofort.

### Priorität

"Act now" enthält Anzeichen eines Angriffs ab Severity High, CVEs, die laut [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) bereits ausgenutzt werden, sowie CVEs mit Severity High oder Critical und einer Angriffswahrscheinlichkeit ab 10 % laut [EPSS](https://www.first.org/epss/). Ziele mit offenem Port stehen oben. Das Support-Ende kommt von [endoflife.date](https://endoflife.date). Alle drei Quellen werden täglich geladen, abschaltbar mit `THREAT_FEEDS=off`.

Führt die Distribution eine CVE nur als Medium, zählt sie trotzdem als dringend, wenn der allgemeine CVSS-Wert mindestens 9 beträgt und die Angriffswahrscheinlichkeit ab 10 % liegt.

Ein älterer Fund kann später dringend werden, etwa wenn CISA die CVE in die Liste aufnimmt oder eine Ausnahme abläuft. Er trägt dann sieben Tage lang den Hinweis "Newly urgent" und lässt sich in den Findings danach filtern. Für Funde, die schon vor dem Update auf diese Version dringend waren, gilt der Tag ihres ersten Scans.

### Weg eines Angreifers

In den Details einer CVE steht, über welchen Container ein Angreifer an das betroffene Paket kommt. Die rote Linie heißt, dass andere Rechner einen Port des Containers öffnen können. Bei der gestrichelten Linie ist der Port nur auf dem Server selbst offen, ein Reverse Proxy kann ihn trotzdem veröffentlichen. Bilgewatch liest die Regeln des Proxys nicht aus. Deshalb lässt sich pro Container festlegen, ob er öffentlich oder intern ist. Öffentliche Container zählen überall als "Open to network" und rücken unter "Act now" nach oben, interne nicht. Die Einstellung steht in den Details der CVE und auf der Seite des Containers.

Ob das Programm im Container das betroffene Paket wirklich verwendet, weiß Bilgewatch nicht. Bei Paketen direkt auf einem Server zeigt es keinen Weg, weil es dessen offene Dienste nicht kennt.

### Copy for AI

Jedes Finding und jedes Issue hat den Knopf "Copy for AI". Er kopiert es als Markdown, um es in Claude Code oder ein ähnliches Werkzeug einzufügen. Enthalten sind die Beschreibung und alle betroffenen Server, Images, Container, Compose-Projekte und Pakete, in der Zeile eines einzelnen Ziels nur dieses. Der Auftrag darin verlangt, nur lesend zu untersuchen, eine Lösung vorzuschlagen und erst nach ausdrücklicher Bestätigung etwas zu ändern.

Das ist eine Anweisung, keine technische Sperre. Wer sichergehen will, startet das Werkzeug im Planungsmodus oder ohne Schreibrechte. Texte aus Images und Datenbanken könnten von einem Angreifer stammen, sie sind deshalb als Daten markiert. Mit dem Einfügen gehen Servernamen und Pfade an den Anbieter der KI.

### Unbenutzte Volumes

"Clean up" unter Actions zeigt auch Volumes, die kein Container benutzt. Volumes ohne eigenen Namen legt Docker für viele Images automatisch an, zum Beispiel für jede Testdatenbank, und sie bleiben nach dem Löschen des Containers liegen. Benannte Volumes stehen einzeln in der Liste. Vor dem Löschen immer den Inhalt prüfen, denn auch ein gestopptes Projekt kann sein Volume noch brauchen. Die Größen fragt der Agent höchstens alle zwölf Stunden ab, weil Docker dafür alle Dateien liest.

### Neuere Versionen

Für Images mit Versions-Tag sucht Bilgewatch in der Registry nach höheren Versionen mit gleicher Tag-Form, für `node:20-slim` also etwa `node:24-slim`. Bei offiziellen Images zählen nur Versionen, die noch Support bekommen. Wird ein Image benutzt und hat keinen Support mehr, scannt Bilgewatch die Kandidaten einmal pro Woche selbst und zeigt, wie viele Schwachstellen beim Wechsel übrig bleiben. Bei allen anderen Images startet man den Scan unter Actions von Hand. Die Kandidaten werden dafür aus der Registry geladen, aber nicht in Docker gespeichert.

### Images ohne neue Builds

Ein Image kann das neueste zu seinem Tag und trotzdem veraltet sein, weil der Hersteller aufgehört hat. Unter Actions stehen solche Images beim Support-Ende, auch wenn sie nur als Basis-Image dienen.

- "Not maintained" heißt, dass das Repository auf Docker Hub archiviert ist oder seine Beschreibung sagt, dass es das Image oder den Tag nicht mehr pflegt. Bilgewatch zeigt den Text an. Es sucht darin nach englischen Formulierungen wie "no longer maintained" und erkennt nicht jede.
- "No new build" ist nur ein Hinweis und gilt für alle Registries. Das Image ist älter als 45 Tage, und für kritische oder hohe Schwachstellen seiner Systempakete gibt es bereits einen Fix. Bei Tags mit fester Versionsnummer ist das normal, dort hilft ein neuerer Tag.

### Container-Prüfungen

Bilgewatch prüft die Einstellungen aller Container: privilegierter Modus, eingebundener Docker-Socket, sensible Host-Verzeichnisse, geteilte Namespaces, gefährliche Capabilities, im Netz erreichbare Ports und abgeschaltetes Seccomp oder AppArmor.

Der eigene Proxy taucht dort ebenfalls auf, weil er den Docker-Socket braucht. Wer das akzeptiert, legt dafür eine Ausnahme an.

Die Seite Benchmark prüft außerdem 24 Punkte nach dem CIS Docker Benchmark 1.6.0, etwa Benutzer, Speicherlimit und schreibgeschütztes Dateisystem. Übernommen sind nur die Nummern, Texte und Severity stammen von Bilgewatch. Docker selbst und der Host werden dabei nicht geprüft, eine Zertifizierung ersetzt die Seite also nicht. Einige Werte schickt erst der aktuelle Agent, bis dahin steht dort "Not known".

### Anzeichen eines Angriffs

Schwachstellen zeigen, wo jemand einbrechen könnte. Weitere Prüfungen suchen nach Spuren, dass es schon passiert ist:

- **Bösartige Pakete:** Bilgewatch vergleicht die Paketlisten aller Images und Verzeichnisse mit den [Meldungen der OpenSSF](https://github.com/ossf/malicious-packages), also gekaperten oder untergeschobenen Paketen bei npm, PyPI, RubyGems und anderen. Der Abgleich läuft lokal, die Namen der eigenen Pakete verlassen den Server nicht. Der erste Abruf lädt rund 270 MB, danach holt Bilgewatch stündlich nur die Änderungen. Kommt eine Meldung dazu, werden betroffene Ziele neu gescannt. Mit `THREAT_FEEDS=off` entfällt diese Prüfung.
- **Neue Programme in Containern:** Der Agent fragt Docker etwa stündlich, was sich in jedem laufenden Container seit dem Start geändert hat, und meldet ausführbare Dateien, die nicht aus dem Image stammen. Liegt so eine Datei in einem temporären Ordner, ist sie versteckt oder ersetzt sie ein Programm des Images, bekommt das Finding die Severity High, sonst Medium.
- **Veränderte Systemdateien:** Einmal am Tag vergleicht der Agent Programme und Bibliotheken des Servers mit den Prüfsummen ihrer Debian- oder Ubuntu-Pakete. Bei einer Abweichung prüft er stündlich nach.
- **Hintertüren:** Etwa stündlich sucht der Agent auf dem Server nach vier Dingen, die dort normalerweise nicht vorkommen: Einträge in `/etc/ld.so.preload`, ein zweiter Benutzer mit der UID 0, SUID-Programme von root unter `/usr` und `/opt` ohne Paket sowie systemd-Dienste und systemweite Cronjobs, die ein Programm aus `/tmp`, `/var/tmp` oder `/dev/shm` starten. Alle Treffer haben die Severity High.

Ein Finding ist kein Beweis. Container, die beim Start Software nachinstallieren, lösen die zweite Prüfung aus, von Hand ersetzte Programme die dritte. Für bekannte Dateien legt man eine Ausnahme an, am besten nur für die einzelne Datei.

Ein EDR ersetzt das nicht. Bilgewatch sieht nur Dateien, und zwar mit bis zu einem Tag Verzögerung. Es erkennt keine Prozesse, keine Netzwerkverbindungen und keine Angriffe, die nur im Speicher ablaufen. In Containern fehlen Volumes, tmpfs und Skripte ohne Ausführungsrecht, zum Beispiel PHP-Webshells. Auf dem Server fehlen SSH-Schlüssel, persönliche Crontabs und Dateien ohne Paket, die kein SUID-Bit haben. Wer dort root ist, kann außerdem die Prüfsummen oder den Agenten selbst fälschen.

### Zählweise

- Eine CVE in einem Quellpaket eines Ziels ist ein Finding. `trivy` auf der Kommandozeile zählt jedes Binärpaket einzeln und meldet deshalb mehr.
- "Fix available" heißt, dass die Distribution ein Paket mit dem Fix hat. "Fixed upstream" steht bei Programmen und Bibliotheken in einem Image, für die es zwar eine korrigierte Version gibt, die der Hersteller des Images aber erst übernehmen muss.
- Kernel-CVEs erscheinen nur für den laufenden Kernel des Hosts. Auf Debian sind das oft mehrere hundert ohne Fix, weil Debian viele davon offen lässt. In Images stammen sie aus Header-Paketen und werden weggelassen. Die Übersicht des Ziels nennt die Anzahl.
- nginx, PostgreSQL, MariaDB, Docker und Node.js aus den Paketquellen der Hersteller vergleicht Grype mit den allgemeinen CVE-Daten, denn die Daten der Distribution gelten für diese Pakete nicht. Dafür muss in den Einstellungen "Programs without a package" eingeschaltet sein. Dasselbe gilt für das Hauptprogramm in Docker Hardened Images, zum Beispiel Python oder Node.js. Andere fremde Pakete, etwa von Checkmk, InfluxDB oder Rspamd, prüft niemand. Bei Hosts meldet der Agent die Herkunft aus den Paketlisten, denn Trivy hält manche davon für Pakete der Distribution. Erkennt Bilgewatch so ein Paket, nennt es die Übersicht des Ziels unter "Recommended steps".
- Steckt die Korrektur eines solchen Programms nur in einer neueren Versionsreihe, steht dort "Fix not in sources", denn ein Update innerhalb der Reihe bringt sie nicht.
- Tragen mehrere Tags dasselbe Image, ist jeder Tag ein eigenes Ziel.
- "New" sind Findings, die nach dem ersten Scan eines Ziels dazugekommen sind.

## Weitere Ziele

**Registry-Images** im Inventory unter "Add registry image" eintragen.

**Verzeichnisse** in `docker-compose.yml` beim Dienst `local-agent` unterhalb von `/scan` mounten. Jeder Ordner wird ein eigenes Ziel:

```yaml
- /srv/compose:/scan/compose:ro
```

Der Agent läuft ohne Sonderrechte. Dateien, die weder root gehören noch für alle lesbar sind, kann er nicht prüfen. Er liest die Verzeichnisse einmal am Tag neu ein und sofort, wenn man in der Oberfläche einen Scan startet.

**Der Host** ist für Debian und Ubuntu vorbereitet.

### Fehlende Updates der Server

Der Agent vergleicht die Paketlisten von apt mit den installierten Paketen. Er startet kein `apt-get`, lädt die Listen also nicht selbst und installiert nichts. Aktuell sind sie nur, wenn der Server sie regelmäßig lädt. Debian macht das ohne Weiteres nicht, sondern erst mit `unattended-upgrades` oder mit dieser Einstellung:

```sh
echo 'APT::Periodic::Update-Package-Lists "1";' | sudo tee /etc/apt/apt.conf.d/02periodic
```

Damit lädt der vorhandene Timer `apt-daily` einmal am Tag die Listen, installiert aber nichts. Sind die Listen älter als drei Tage, steht "Old lists" am Server, denn dann können Updates fehlen. Das gilt auch, wenn `apt-get update` zwar läuft, aber scheitert: Hat die Distribution die geladenen Listen vor mehr als sieben Tagen signiert, zählt dieses Datum.

- "Security" heißt, dass das Update aus einer Sicherheitsquelle der Distribution kommt.
- "On hold" sind Pakete mit `apt-mark hold` oder Versionen, die eine Regel in `/etc/apt/preferences.d` verhindert. Regeln in der einzelnen Datei `/etc/apt/preferences` sieht der lokale Agent nicht. Sie zählen nicht als fehlend.
- "Without a source" sind Pakete, die in keiner Quelle mehr stehen, meist Reste eines älteren Release. Ihre Schwachstellen behebt kein Update, auch wenn Debian einen Fix nennt. Die Übersicht des Hosts zählt unter "Recommended steps" auf, welche dieser Pakete Findings verursachen. Was niemand mehr braucht, entfernt `apt-get autoremove --purge`, den Rest einzeln prüfen. Selbst installierte `.deb`-Dateien stehen ebenfalls dort.
- Bei den Schwachstellen eines Servers gilt ein Fix nur dann als verfügbar, wenn die Paketquellen des Servers ihn anbieten. Gibt es ihn nur in der Distribution, steht dort "Fix not in sources" und im Detail die Version.
- "Package sources" zeigt für jede Paketquelle, wann sie zuletzt geantwortet hat. "No answer" heißt, dass apt es danach noch einmal versucht hat, aber seit mehr als einem Tag nichts mehr von ihr bekommt. Das meldet auch das Dashboard, denn von dort fehlen dann unbemerkt neue Updates. "Too old" heißt, dass die Quelle zwar antwortet, ihr Anbieter sie aber nicht mehr pflegt. Quellen, die noch nie geantwortet haben, kennt Bilgewatch nicht. Übertragen wird nur der Name des Servers, nicht die ganze Adresse, weil darin ein Schlüssel stehen kann.
- "Restart needed" heißt, dass ein neuerer Kernel installiert ist als der, der gerade läuft. Erst ein Neustart aktiviert ihn. Ob einzelne Dienste noch alte Bibliotheken benutzen, erkennt Bilgewatch nicht.
- "Without a package" sind Programme unter `/usr/local` und `/opt`, die zu keinem Paket gehören. apt aktualisiert sie nicht. Skripte stehen nicht in der Liste.
- Updates, die Ubuntu erst an einen Teil der Rechner verteilt, erscheinen, sobald sie für alle freigegeben sind.

### Programme ohne Paket

Kennen die Scanner in `/usr/local` oder `/opt` Programme oder Bibliotheken, ist der Ordner zusätzlich ein Ziel im Inventory, mit seinen Schwachstellen. Das klappt bei Programmen in Go, bei Rust nur mit eingebauten Versionsdaten, bei Bibliotheken von Node.js, Python, PHP, Ruby und Java sowie bei bekannten Programmen wie nginx oder Redis. Alles andere steht nur in der Liste, und seine Schwachstellen kennt Bilgewatch nicht. Der Agent liest diese Ordner einmal am Tag neu ein und überspringt, was sein Benutzer nicht lesen darf. In `/home` und `/root` sucht er nicht.

Wer das für den eigenen Server nicht will, entfernt die beiden Pfade beim Dienst `local-agent` aus der `docker-compose.yml`.

## Andere Server

Ein Agent prüft stündlich, ob sich auf seinem Server etwas geändert hat, und schickt dann einen Bericht, mindestens aber einmal am Tag. Darin stehen die Paketliste, die fehlenden Updates und die Programme ohne Paket. Findet er Docker, kommen Images und Container dazu, auch wenn Docker erst später installiert wird. Bilgewatch baut nie eine Verbindung zu diesen Servern auf und kann dort nichts auslösen. Voraussetzung sind Debian ab 11 oder Ubuntu ab 22.04 mit systemd auf amd64.

Derselbe Agent läuft im Container `local-agent` auch für den Server, auf dem Bilgewatch selbst installiert ist. Alle Server werden damit auf die gleiche Weise geprüft. Der lokale Agent schaut jede Minute nach neuen Containern und braucht keine Freigabe.

Die Berichte nimmt der Dienst `agents` entgegen. Er hat einen eigenen Port und braucht einen eigenen Hostnamen. In `.env` eintragen und danach `docker compose up -d` ausführen:

```sh
COMPOSE_PROFILES=agents
AGENT_URL=https://agents.example.org
```

Die Vorlage für nginx ist [docs/nginx/bilgewatch-agents.conf](docs/nginx/bilgewatch-agents.conf).

Neue Server brauchen keine Änderung an nginx. Unter Hosts auf "Add host" klicken und den angezeigten Befehl auf dem Server ausführen. Er lädt den Agenten, vergleicht die Prüfsumme und installiert ihn. Danach erscheint der Server auf der Seite und wartet auf die Freigabe. Der Code im Befehl gilt 15 Minuten und nur einmal. Er taucht weder in der Prozessliste noch im Protokoll von sudo auf.

Beim ersten Lauf mit Docker lädt der Agent Trivy und Syft von Bilgewatch, zusammen etwa 260 MB. Für jedes Image braucht er vorübergehend dessen Größe an Plattenplatz, bei Images mit Java kommen einmalig rund 1,6 GB für eine Datenbank dazu.

Auf dem Server selbst:

```sh
/usr/local/lib/bilgewatch-agent/bilgewatch-agent show              # Was wird übertragen?
sudo systemctl start bilgewatch-agent                              # Sofort prüfen, senden nur bei Änderungen
journalctl -u bilgewatch-agent                                     # Protokoll
sudo /usr/local/lib/bilgewatch-agent/bilgewatch-agent uninstall    # Entfernen
```

Der Agent aktualisiert sich nicht selbst. Auf der Seite Hosts steht dann eine von zwei Markierungen und darunter der Befehl für das Update. "Old agent" heißt, dass seine Berichte nicht mehr zu Bilgewatch passen. Bei "Update available" funktioniert er noch, ihm fehlt aber eine Verbesserung.

Nach Secrets und Fehlern im Aufbau der Images sucht der Agent auf dem Server selbst. Übertragen werden davon nur Fundstelle und Regel, nicht der gefundene Text.

Verzeichnisse auf einem anderen Server trägt man dort mit `sudo systemctl edit bilgewatch-agent` ein. Mehrere trennt ein Doppelpunkt, und der Benutzer des Agenten muss sie lesen können. Unter `/home` geht das wegen der Absicherung des Dienstes nicht.

```ini
[Service]
Environment=BILGEWATCH_DIRS=/srv/app:/opt/tool
```

Ob es für die Images anderer Server Neueres gibt, fragt Bilgewatch nur bei Docker Hub, bei Registries mit gespeichertem Zugang und bei solchen, die auch der eigene Server benutzt. Kandidaten für neuere Versionen scannt es dort nicht von selbst.

## Private Registries

Zugänge unter Settings im Reiter "Registries" eintragen. Bilgewatch testet den Login vor dem Speichern und benutzt ihn für Scans, Tag-Vorschläge und die Suche nach neueren Images.

Für ghcr.io braucht es den GitHub-Benutzernamen und ein Personal Access Token (classic) mit dem Scope `read:packages`. Verlangt die Organisation SSO, muss das Token dafür freigeschaltet sein.

Die Zugangsdaten liegen unverschlüsselt im Volume, nur für root lesbar. Deshalb immer Tokens verwenden, die nur lesen dürfen. Die Oberfläche gibt gespeicherte Passwörter nicht wieder aus.

Vorhandene Docker-Logins lassen sich übernehmen, indem man die beiden Stellen zu `DOCKER_CONFIG` in `docker-compose.yml` aktiviert. Die `config.json` muss die Zugangsdaten selbst enthalten, ein Credential Helper funktioniert im Container nicht.

## nginx

Bilgewatch verschlüsselt seine Verbindungen nicht selbst, das übernimmt ein Reverse Proxy. Oberfläche und Agenten haben getrennte Ports und damit getrennte Vorlagen:

| Port | Zweck | Vorlage |
|---|---|---|
| 8088 (`PORT`) | Oberfläche. Ohne Anmeldung gibt es nur die Login-Seite | [bilgewatch.conf](docs/nginx/bilgewatch.conf) |
| 8089 (`AGENT_PORT`) | Annahme der Agenten, nur mit `COMPOSE_PROFILES=agents` | [bilgewatch-agents.conf](docs/nginx/bilgewatch-agents.conf) |

Durch die Trennung lässt sich die Oberfläche auf bestimmte Netze beschränken, ohne dass die Agenten davon betroffen sind. In der Vorlage stehen dafür `allow` und `deny`.

Den Hostnamen der Oberfläche in `.env` eintragen:

```sh
ALLOWED_HOSTS=bilgewatch.example.org
```

Bei einem anderen Reverse Proxy ist wichtig:

- `Host` muss unverändert ankommen, sonst lehnt Bilgewatch die Anfragen ab. Wer die Oberfläche zusätzlich über einen SSH-Tunnel öffnet, trägt auch `localhost` in `ALLOWED_HOSTS` ein.
- An `X-Forwarded-For` muss der Proxy die Adresse des Browsers selbst setzen oder hinten anhängen. Danach zählt Bilgewatch Fehlversuche. Fehlt der Header, teilen sich alle Benutzer ein Limit.
- Die Anmeldung funktioniert nur über HTTPS, außer auf `localhost` und `127.0.0.1`.

Beide Ports sind nur auf 127.0.0.1 gebunden. Läuft der Reverse Proxy auf einem anderen Rechner, muss die Strecke dorthin geschützt sein, denn Passwörter gehen dort im Klartext durch.

Ein Unterpfad funktioniert ebenfalls, dann mit `location /bilgewatch/` und `proxy_pass http://127.0.0.1:8088/;`. Das Limit für die Anmeldung braucht dafür eine eigene `location`. Im Link des Befehls `admin` fehlt der Unterpfad, dort von Hand ergänzen. Besser ist ein eigener Hostname, denn andere Anwendungen auf demselben Hostnamen bekommen das Sitzungs-Cookie mitgeschickt.

Ein SSO kann zusätzlich davor stehen. Bilgewatch wertet dessen Benutzernamen nicht aus, man meldet sich also zweimal an. Den zweiten Faktor von Bilgewatch kann man dann abschalten.

## Benutzer, Rollen und Protokoll

Admins dürfen alles. Benutzer mit der Rolle "Read only" sehen alle Seiten außer der Benutzerverwaltung und dem Protokoll, können aber nichts ändern und auch keinen Scan starten.

Neue Benutzer legt ein Admin unter Settings im Reiter "Users" an und schickt ihnen den angezeigten Link. Damit setzen sie ihr Passwort selbst. Genauso funktioniert "Reset", dabei enden das alte Passwort, der zweite Faktor und alle Sitzungen sofort. Das eigene Passwort ändert man mit einem Klick auf den Namen unten im Menü.

Jeder Benutzer braucht einen zweiten Faktor (TOTP), also eine Authenticator-App oder einen Passwortmanager mit dieser Funktion. Eingerichtet wird er nach der ersten Anmeldung, vorher zeigt Bilgewatch keine Daten. Bei "Users" lässt sich die Pflicht abschalten, zum Beispiel wenn ein SSO davor schon einen zweiten Faktor verlangt. Ist das Telefon weg, setzt ein Admin das Konto mit "Reset" zurück.

Kommt kein Admin mehr hinein, hilft auf dem Server derselbe Befehl wie bei der Einrichtung. Er legt den Benutzer an oder setzt Passwort und zweiten Faktor zurück und macht ihn zum Admin:

```sh
docker compose exec bilgewatch bilgewatch admin anna
```

- Passwörter brauchen mindestens 15 Zeichen, bekannte Folgen wie `password` oder `123456789` zählen dabei kaum. Gespeichert wird nur ein Hash mit Argon2id.
- Eine Sitzung endet nach zwölf Stunden ohne Klick, spätestens nach sieben Tagen.
- Nach 20 Fehlversuchen von einer Adresse oder 50 für einen Benutzernamen ist die Anmeldung für höchstens 15 Minuten gesperrt. Bestehende Sitzungen laufen weiter. Programme auf dem Bilgewatch-Host können `X-Forwarded-For` fälschen und damit das Limit je Adresse umgehen, nicht aber das je Benutzername. Ein Fremder kann einen Benutzer auf diese Weise aussperren, dagegen hilft die Beschränkung auf eigene Netze in nginx.
- Nach fünf falschen Codes des zweiten Faktors in 15 Minuten oder 20 an einem Tag nimmt Bilgewatch keine weiteren an und meldet das auf dem Dashboard. Wer so weit kommt, kennt das Passwort. War es nicht der Benutzer selbst, sollte ein Admin das Konto zurücksetzen, das hebt auch die Sperre auf. Jeder Code gilt nur einmal.

Das Protokoll unter "Audit log" hält jede Anmeldung und jede Änderung mit Benutzer, Zeit und Einzelheiten fest, zum Beispiel den alten und neuen Wert einer Einstellung. Auch abgelaufene Ausnahmen stehen dort. In der Oberfläche lässt es sich nicht ändern, und nach einem Jahr werden Einträge gelöscht. Dieselben Zeilen schreibt Bilgewatch ins Container-Log, dazu abgelehnte Versuche. Nur die Einträge der Befehle `admin` und `restore` stehen dort nicht, sondern allein im Audit log:

```sh
docker compose logs bilgewatch | grep audit:
```

## Sicherheit

- Der Docker-Socket bedeutet Root-Rechte auf dem Host. Ihn sieht nur der Container `docker-proxy`. Er hat kein Netzwerk und lässt ausschließlich lesende Abfragen durch.
- Diese Abfragen stellt nur der Container `local-agent`. Aus Container-Daten entfernt der Proxy vorher Umgebungsvariablen, Labels und Befehle. Nur Projekt, Dienst und Verzeichnis aus den Compose-Labels kommen durch. Von Volumes gibt er Name, Datum und Größe weiter, nicht den Inhalt oder den Speicherort. Für die Suche nach neuen Programmen liest er die Liste der geänderten Dateien eines Containers und gibt davon nur Pfad und Größe der ausführbaren weiter. Er sieht außerdem `/etc` des Servers, weil der Agent dort sonst Passwort-Hashes und private Schlüssel lesen könnte. Heraus gibt er nur Treffer der Suche nach Hintertüren, also Namen und Pfade, keine Befehlszeilen.
- Bilgewatch selbst hat weder Zugriff auf Docker noch auf Dateien des Servers. Es liest die Berichte des Agenten aus einem gemeinsamen Ordner und zeigt Befehle für Docker nur zum Kopieren an.
- In den Ordner `backup/` darf nur ein eigener Container ohne Netzwerk schreiben. Der Scanner kann Sicherungen weder ändern noch direkt löschen. Ein übernommener Scanner könnte aber über 14 Tage hinweg alle guten Stände durch wertlose verdrängen. Dagegen hilft nur eine Kopie auf einem anderen Rechner.
- Alle Container laufen mit schreibgeschütztem Dateisystem. Bis auf `backup`, der eine Capability zum Schreiben braucht, haben sie keine. Bilgewatch und der lokale Agent haben je ein Speicherlimit (`MEM_LIMIT`) und brechen ab, wenn weniger als 1 GB Plattenplatz frei ist.
- Scanner verarbeiten fremde Dateien. Sollte ein präpariertes lokales Image eine Lücke in Trivy oder Syft ausnutzen, käme es im lokalen Agenten an den Inhalt aller lokalen Images und Verzeichnisse und ins Internet, aber nicht an die Datenbank und die Registry-Zugänge. Registry-Images und Kandidaten liest Bilgewatch selbst ein. Eine Lücke dort beträfe die Zugänge und die Datenbank, aber nicht Docker. Der lokale Agent läuft als root ohne Capabilities. Er sieht deshalb unter `/usr`, `/opt` und `/scan` auch Dateien, die nur root lesen darf. Wer in `/opt` Passwörter oder Schlüssel ablegt, kann diesen Ordner in der Compose-Datei entfernen. Dort findet Bilgewatch dann keine Programme mehr.
- Auf anderen Servern hat ein ausgenutzter Scanner die Rechte des Agenten: Er kann lokale Images und alle Dateien lesen, die jeder Benutzer des Servers lesen darf. Er kann falsche Berichte schicken und ins Internet, den Server aber nicht verändern. Zugangsdaten sollten deshalb nie für alle lesbar sein.
- Ohne Anmeldung liefert die Oberfläche nur die Login-Seite aus. Alle anderen Seiten, Dateien und Abfragen brauchen eine Sitzung. Eine Seite zur Ersteinrichtung gibt es nicht, damit dort niemand schneller sein kann als der Betreiber.
- Benutzer, Passwort-Hashes und Sitzungen liegen in einer eigenen Datei im Volume. Von Sitzungen und Einmalcodes ist nur der Hash gespeichert. Die Schlüssel des zweiten Faktors stehen dort im Klartext, weil Bilgewatch die Codes damit berechnen muss. In Sicherungen sind sie nicht enthalten.
- Der Dienst `agents` nimmt Verbindungen fremder Server an. Er hat keine Datenbank, keinen Zugriff auf Docker und kein gemeinsames Netz mit Bilgewatch. Er prüft die Berichte und legt sie in einem Ordner ab. Bilgewatch prüft sie dort noch einmal, weil es auch diesem Dienst nicht traut. Wer den Dienst übernimmt, kann trotzdem Berichte aller anderen Server fälschen. Der eigene Server ist davon nicht betroffen, weil dessen Berichte in einem anderen Ordner liegen.
- Jeder Server hat ein eigenes Token, von dem Bilgewatch nur den Hash speichert. Es gilt nur von der Adresse, mit der sich der Server angemeldet hat. Meldet er sich von einer anderen, steht das auf dem Dashboard. Die Adresse kommt aus dem Header `X-Real-IP`, den Programme auf dem Bilgewatch-Host fälschen können. Ein Token läuft nicht ab. Um es zu tauschen, den Server unter Hosts löschen und mit einem neuen Code anmelden. Seine bisherigen Ergebnisse gehen dabei verloren.
- Ein übernommener Server kann seine eigenen Daten verfälschen, also zum Beispiel Schwachstellen verschweigen. Findings anderer Server, Regeltexte von Bilgewatch und Ausnahmen kann er nicht ändern. Titel und Empfehlungen zu Einstellungen in Images und Dateien übernimmt Bilgewatch deshalb nur vom eigenen Server. Meldet nur ein anderer Server so eine Regel, stehen dort ihre Nummer, ein Link und die Meldung dieses Servers. Berichte mit ungewöhnlich vielen Einträgen lehnt Bilgewatch ab. Befehle, die Bilgewatch für ihn anzeigt, sollten auch nur dort ausgeführt werden.
- Den Installationsbefehl zeigt Bilgewatch an, und er läuft auf dem anderen Server als root. Wer Bilgewatch übernimmt, könnte dort einen veränderten Befehl anzeigen. Bestehende Agenten holen sich nichts, was nicht zu den eingebauten Prüfsummen passt.
- Der Agent läuft unter einem eigenen Benutzer ohne Rechte. Den Docker-Socket sieht nur ein zweiter Dienst, der als root läuft, aber weder Netzwerk noch Capabilities hat und ausschließlich lesende Abfragen durchlässt. Von Programmen ohne Paket überträgt der Agent Pfad, Datum und Version. Übertragen werden weder Umgebungsvariablen noch Dateien aus Images. Build-Befehle stehen im Bericht, aber ohne die Werte von Variablen und Build-Argumenten. Erkannte Passwörter darin sind geschwärzt. Eine Garantie ist das nicht, deshalb gehören Passwörter nicht in Build-Befehle.
- Unbekannte Hostnamen und Anfragen, die eine andere Webseite auslöst, werden abgelehnt.

Ausgehende Verbindungen:

| Ziel | Zweck |
|---|---|
| mirror.gcr.io, ghcr.io | Trivy-Datenbanken |
| grype.anchore.io | Grype-Datenbank |
| cisa.gov, epss.empiricalsecurity.com, endoflife.date | Bedrohungsdaten und Support-Zeiträume |
| api.github.com | Neueste Versionen von Trivy, Syft und Grype, nur als Anzeige |
| raw.githubusercontent.com | offizielle Kopie der CISA-Liste, falls cisa.gov den Server abweist |
| osv-vulnerabilities.storage.googleapis.com | Liste bösartiger Pakete |
| Registries der vorhandenen Images | Suche nach neueren Images und Versionen, Scan von Registry-Images und Kandidaten |
| hub.docker.com | Hinweise, ob ein Image von Docker Hub noch gepflegt wird |
| Maven Central | möglich beim Scan von Java-Archiven und `pom.xml` |

Trivys Java-Datenbank und Prüfregeln laden der lokale Agent und die Agenten anderer Server selbst von mirror.gcr.io oder ghcr.io.

Namen selbst gebauter Images schickt Bilgewatch nicht an Docker Hub. Es erkennt sie an Merkmalen des Images, eine Garantie ist das nicht. Unter Settings lässt sich die Suche nach neueren Images abschalten.

## Betrieb

- **Daten** liegen im Volume `bilgewatch_data`. Mit rund 100 Zielen sind das etwa 8 GB, fast alles davon Schwachstellendatenbanken. Der lokale Agent hat ein eigenes Volume für seine Listen und Trivys Java-Datenbank. Während er ein Image einliest, braucht er zusätzlich etwa dessen Größe.
- **Sicherung:** Bilgewatch schreibt täglich einen vollständigen Stand der Datenbank nach `backup/` neben der `docker-compose.yml` und behält die letzten 14 Tage. Unter Settings lässt sich zusätzlich von Hand eine anlegen. Registry-Zugänge und Benutzer sind nicht enthalten. Die Dateien sind nur für root lesbar und liegen auf demselben Rechner. Für den Ernstfall sollte sie das normale Server-Backup mitnehmen.
- **Wiederherstellen** geht nur auf dem Server, im Ordner der `docker-compose.yml`. Der erste Befehl zeigt die vorhandenen Sicherungen:

  ```sh
  docker compose exec bilgewatch bilgewatch restore
  docker compose exec bilgewatch bilgewatch restore bilgewatch-20260102-030405.db.gz
  ```

  Bilgewatch sichert vorher den aktuellen Stand, startet neu und scannt alle Ziele. Protokoll und Benutzer bleiben dabei erhalten, die Pflicht zum zweiten Faktor ist danach eingeschaltet. Andere Server müssen danach unter Hosts neu freigegeben werden.
- **Umzug auf einen anderen Host:** Bilgewatch dort starten, die Sicherungsdatei mit `sudo` in den Ordner `backup/` legen, Namen beibehalten und wie oben wiederherstellen. Benutzer und Registry-Zugänge dort neu anlegen.
- **Überwachung:** Das Dashboard meldet, wenn Scans fehlschlagen oder ausbleiben, eine Prüfung nicht möglich war, ein Server zwölf Stunden lang nichts schickt, die Schwachstellendaten veralten, der Plattenplatz knapp wird oder die Sicherung nicht klappt.
- **Weniger Platz:** Ohne "Programs without a package" unter Settings entfällt die Grype-Datenbank mit etwa 4 GB.
- **Scanner aktualisieren:** Dependabot öffnet jeden Montag Pull Requests für neue Versionen von Trivy, Syft, Grype, Go, Alpine, den Go-Modulen und den GitHub-Actions. Nach dem Merge entsteht das Image `edge`. Auf dem Server kommt die Änderung mit dem nächsten Release an. Von Hand geht es über die `FROM`-Zeilen im `Dockerfile`. Die Schwachstellendaten holen sich die Scanner selbst.
- **Versionen:** Die laufende Version steht unten im Menü. Welche Images es gibt, hängt vom Auslöser des Workflows `.github/workflows/image.yml` ab:

  | Tag | Inhalt |
  |---|---|
  | `1` | Neuestes Release der ersten Reihe, voreingestellt in der `docker-compose.yml` |
  | `1.2`, `1.2.3` | Neuestes Release von 1.2 oder genau diese Version |
  | `latest` | Das zuletzt erstellte Release |
  | `edge` | Stand von `main`, neu gebaut bei jedem Push und jeden Montag |

  Aktuelle Alpine-Pakete kommen deshalb jeden Montag nur in `edge` an, in den anderen Images erst mit dem nächsten Release.

  Auf dem Server holt `docker compose pull && docker compose up -d` den neuen Stand. Damit Bilgewatch ein privates Image selbst prüfen kann, den Zugang auch unter Registries eintragen.
- **Release erstellen:** Ein Tag mit Nachricht genügt. Der Workflow testet, baut das Image und legt das Release auf GitHub an, die Nachricht wird zum Text des Releases:

  ```sh
  git tag -a v1.2.3 -m "Kurze Beschreibung der Änderungen"
  git push origin v1.2.3
  ```

  Die erste Zahl steigt, wenn beim Update etwas von Hand zu tun ist. Server mit dem Image `1` bekommen so ein Release nicht von selbst, dort muss man die Zahl in der `docker-compose.yml` ändern. Die zweite Zahl steigt bei neuen Funktionen, die dritte bei Korrekturen.
- **Aufbewahrung:** behobene Findings 90 Tage, Scans 180 Tage, verschwundene Images 30 Tage, verschwundene Container 7 Tage.
- **Tests** laufen bei jedem Push und jedem Pull Request auf GitHub. Nur wenn alle bestehen, entsteht ein neues Image. Lokal genügt Docker:

  ```sh
  docker build --target build .   # Unit-Tests
  ui/run.sh                       # Oberfläche im Browser, mit festen Testdaten
  UI_BROWSER=firefox ui/run.sh    # Dasselbe in Firefox, oder mit webkit wie in Safari
  ```

Die Schriften Archivo und IBM Plex Mono liegen in `web/fonts` und stehen unter der SIL Open Font License.
