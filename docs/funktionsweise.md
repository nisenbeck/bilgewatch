# So funktioniert Bilgewatch

Bilgewatch besteht aus zwei Teilen. Agenten lesen auf jedem Server, was dort installiert ist, und schicken Listen davon. Bilgewatch vergleicht diese Listen mit den Schwachstellendaten und zeigt das Ergebnis. Installation und Bedienung stehen in der [README](../README.md).

## Überblick

```mermaid
flowchart LR
    browser([Browser]) --> nginx

    subgraph host["Server mit Bilgewatch"]
        nginx["nginx"]
        subgraph compose["Docker Compose"]
            bw["bilgewatch<br/>Login, Oberfläche, Scans, Datenbank"]
            agents["agents<br/>Annahme der Berichte"]
            local["local-agent"]
            proxy["docker-proxy<br/>nur lesende Abfragen"]
            backup["backup"]
        end
        docker[("Docker-Socket")]
        files[("Paketdaten des Servers")]
        backups[("Ordner backup/")]
    end

    subgraph other["Anderer Server"]
        agent["bilgewatch-agent"]
        dproxy["Docker-Proxy des Agenten"]
        odocker[("Docker-Socket,<br/>falls vorhanden")]
        ofiles[("Paketdaten")]
    end

    internet(["Schwachstellendaten,<br/>Registries"])

    nginx -- "Port 8088, eigener Login" --> bw
    nginx -- "Port 8089, Token je Server" --> agents
    agents -- "Dateien im gemeinsamen Ordner" --> bw
    local -- "Dateien im gemeinsamen Ordner" --> bw
    local --> proxy --> docker
    local --> files
    bw --> backup --> backups
    bw --> internet
    agent -- "HTTPS mit eigenem Token" --> nginx
    agent --> dproxy --> odocker
    agent --> ofiles
```

Die Pfeile zeigen, wer die Verbindung aufbaut oder die Daten weitergibt. Von Bilgewatch führt kein Pfeil zu einem anderen Server, denn es kann dort nichts auslösen.

| Dienst | Aufgabe | Zugriff |
|---|---|---|
| `bilgewatch` | Anmeldung, Oberfläche, Vergleich mit den Schwachstellendaten, Datenbank | Internet, eigene Daten. Kein Docker, keine Dateien des Servers |
| `local-agent` | Liest den eigenen Server ein | Docker nur über den Proxy, Paketdaten, `/usr/local` und `/opt` nur lesend |
| `docker-proxy` | Lässt lesende Abfragen an Docker durch und entfernt Umgebungsvariablen | Docker-Socket, kein Netzwerk |
| `agents` | Nimmt Berichte anderer Server an, prüft sie und legt sie ab | Eigener Port und eigenes Netz, keine Datenbank |
| `backup` | Schreibt die Sicherungen | Ordner `backup/`, kein Netzwerk |

## Anmeldung

```mermaid
sequenceDiagram
    actor Admin
    actor Neu as Neuer Benutzer
    participant B as Bilgewatch

    Admin->>B: Benutzer anlegen, unter Settings bei "Users" oder mit dem Befehl "admin"
    B-->>Admin: Link mit Einmalcode, 24 Stunden gültig
    Admin->>Neu: Link weitergeben
    Neu->>B: Code und eigenes Passwort
    B-->>Neu: Sitzungs-Cookie
    Neu->>B: Zweiten Faktor einrichten und mit einem Code bestätigen
    Note over Neu,B: Jede weitere Anmeldung braucht Passwort und Code
    loop jede Anfrage
        Neu->>B: Cookie
        B->>B: Sitzung und Rolle prüfen
    end
```

Den ersten Admin legt der Befehl auf dem Server an, denn eine Seite zur Ersteinrichtung gibt es nicht. Ein vergessenes Passwort oder ein verlorenes Telefon behandelt man auf demselben Weg. Rollen gelten ab der nächsten Anfrage, eine neue Anmeldung ist nicht nötig.

## Vom Paket zum Finding

```mermaid
sequenceDiagram
    participant A as Agent
    participant B as Bilgewatch
    participant D as Schwachstellendaten

    A->>A: Pakete, Images und Container lesen
    A->>B: Bericht mit Paketliste, Containern, fehlenden Updates und Programmen ohne Paket
    loop für jedes neue Image
        A->>A: Inhalt mit Trivy und Syft auflisten, nach Secrets suchen
        A->>B: Liste des Images
    end
    B->>B: Scan für alles Neue einplanen
    B->>D: aktuelle Daten laden
    B->>B: Listen mit Trivy und Grype abgleichen
    B->>B: Ergebnis mit dem letzten Scan vergleichen: neu, offen, behoben
    Note over B: Jede Nacht um 03:00 Uhr noch einmal,<br/>weil neue Schwachstellen bekannt werden
```

Ein Image liest der Agent nur einmal ein, weil sich sein Inhalt nicht ändert. Für den nächtlichen Scan braucht Bilgewatch den Agenten nicht, dafür reicht die gespeicherte Liste.

Der lokale Agent schaut jede Minute nach Änderungen, die Agenten anderer Server jede Stunde. Registry-Images und die Kandidaten für neuere Versionen liest Bilgewatch selbst ein.

## Einen Server hinzufügen

```mermaid
sequenceDiagram
    actor Admin
    participant B as Bilgewatch
    participant S as Neuer Server

    Admin->>B: Hosts, "Add host"
    B-->>Admin: Befehl mit Code, 15 Minuten und einmal gültig
    Admin->>S: Befehl ausführen
    S->>B: Agent laden, Prüfsumme vergleichen
    S->>S: eigenes Token erzeugen, Dienst einrichten
    S->>B: Anmeldung mit Code, Token und erstem Bericht
    B-->>Admin: Der Server wartet auf die Freigabe
    Admin->>B: Adresse prüfen, "Accept"
    B->>B: Server scannen
    loop jede Stunde
        S->>B: Bericht, wenn sich etwas geändert hat, sonst einmal am Tag
    end
```

Das Token entsteht auf dem neuen Server, Bilgewatch speichert nur den Hash. Es gilt nur von der Adresse, mit der sich der Server angemeldet hat, solange man das nicht unter Hosts ändert.

## Was "Fix" bedeutet

Die Schwachstellendaten sagen nur, in welcher Version ein Fehler behoben ist. Ob man diese Version auch bekommt, hängt vom Ziel ab.

```mermaid
flowchart TD
    start{"Gibt es eine<br/>korrigierte Version?"}
    start -- nein --> none["Kein Fix"]
    start -- ja --> kind{"Wo steckt<br/>die Schwachstelle?"}
    kind -- "Paket auf einem Server" --> source{"Bieten die Paketquellen<br/>des Servers sie an?"}
    source -- ja --> yes["Fix available"]
    source -- nein --> nosource["Fix not in sources"]
    kind -- "Systempaket in einem Image" --> yes
    kind -- "Programm oder Bibliothek" --> upstream["Fixed upstream"]
```

| Anzeige | Was zu tun ist |
|---|---|
| Fix available | Auf einem Server die Updates installieren. Bei einem Image das neue Image holen oder das eigene neu bauen |
| Fixed upstream | Bei fremden Images auf eine neue Version des Herstellers warten. Im eigenen Projekt die Abhängigkeit aktualisieren |
| Fix not in sources | Meist ein Rest aus einem älteren Release. Steht das Paket unter Hosts bei "Without a source", kann es weg, falls es niemand braucht. Sonst kommt das Update oft wenige Stunden später |

Die Prüfung der Paketquellen setzt aktuelle Paketlisten voraus. Fehlen sie oder sind sie älter als drei Tage, übernimmt Bilgewatch die Angabe aus den Schwachstellendaten. Das gilt auch für den Kernel, denn ein neuer Kernel ist für apt ein neues Paket und kein Update des alten.

## Wo die Daten liegen

| Ort | Inhalt |
|---|---|
| Volume `data` | Datenbank mit Findings, Einstellungen und Protokoll, letzte Berichte aller Server, Registry-Zugänge, Benutzer und Sitzungen in einer eigenen Datei, Schwachstellendaten |
| Volume `local-in` | Berichte des lokalen Agenten, bis Bilgewatch sie abholt |
| Volume `agent-in` | Berichte anderer Server, bis Bilgewatch sie abholt |
| Volume `agent-auth` | Prüfsummen der gültigen Codes und Tokens |
| Volume `local-agent` | Listen des lokalen Agenten und Trivys Java-Datenbank |
| Ordner `backup/` | Tägliche Sicherungen der Datenbank |

Was der Agent überträgt und was nicht, steht in der README unter [Sicherheit](../README.md#sicherheit).
