# AeroxChat-Server

Der Server hinter [AeroxChat](https://github.com/devteck-creator/AeroxChat), einem privaten Android-Messenger von [DevTeck](https://devteck.de). Er leitet verschlüsselte Nachrichten weiter und hält sie höchstens vorübergehend im Arbeitsspeicher. Konten, Passwörter oder eine Datenbank gibt es nicht.

**Was dieses Repository nicht beweist:** Du kannst hier nachlesen, was der Server tut. Dass auf dem Server von DevTeck genau dieser Code läuft, lässt sich von außen nicht prüfen. Die Verschlüsselung der App ist deshalb so gebaut, dass sie dem Server nicht vertrauen muss.

## Was der Server sieht

| | |
|---|---|
| Inhalt von Nachrichten und Anrufen | nein, Ende-zu-Ende-verschlüsselt |
| Empfänger, Zeitpunkt und ungefähre Größe | ja |
| Absender | nur bei Kontaktanfragen an eine eingetippte ID und bei sehr alten App-Versionen, sonst nicht ([Beschreibung](https://github.com/devteck-creator/AeroxChat/blob/main/docs/sealed-sender.md)) |
| Zweiter Haken (ab App 2.14.0) | dass eine Nachricht angekommen ist und wie lange die anonyme Verbindung des Absenders darauf wartet, nicht wer er ist. Fälschen kann der Server die Bestätigung nicht |
| IP-Adresse beim Senden | nein, solange die App über Tor sendet (ab Werk an) |
| IP-Adresse beim Empfangen | ja, außer „Über Tor empfangen“ ist in der App eingeschaltet |
| Anrufe | ab Werk nur das verschlüsselte Klingeln. Mit „Anrufe über den Server“ auch IP-Adressen, Zeitpunkt und Dauer ([Beschreibung](https://github.com/devteck-creator/AeroxChat/blob/main/docs/calls.md)) |

Gespeichert wird nur im Arbeitsspeicher: wartende Nachrichten bis zum Abholen (höchstens 7 Tage), wer gerade verbunden ist, und kurzlebige Prüfwerte. Ein Neustart löscht alles, auch Nachrichten, die noch warten. Der Code protokolliert keine IDs, Inhalte oder IP-Adressen. Was ein Reverse-Proxy davor protokolliert, stellt sein Betreiber ein.

## Aufbau

| Datei | Aufgabe |
|---|---|
| `main.py` | Endpunkte, Warteschlangen, WebSocket |
| `auth.py` | Anmeldung per Signatur je Anfrage ([Beschreibung](https://github.com/devteck-creator/AeroxChat/blob/main/docs/server-auth-spec.md)) |
| `passes.py` | Zustellausweise für Nachrichten ohne Absenderangabe |
| `arrivals.py` | reicht dem wartenden Absender sofort weiter, dass seine Nachricht angekommen ist |
| `size_limits.py` | Größenlimits und Schutz vor Verstopfen |
| `calls.py` | reicht verschlüsselte Anruf-Pakete durch |
| `tor/` | Onion-Dienst für das Senden und Empfangen über Tor |

## Tests

```
python -m venv venv
venv/bin/pip install -r requirements.txt
venv/bin/pip install httpx pytest
venv/bin/python -m pytest -q
```

Unter Windows heißt der Ordner `venv\Scripts` statt `venv/bin`.

`requirements.txt` nennt jedes Paket mit fester Version und Prüfsumme, auch die indirekten. Andere Dateien installiert pip nicht.

## Selbst betreiben

Gebraucht werden Docker und ein Reverse-Proxy mit TLS davor, zum Beispiel Caddy. Die fertige App spricht nur mit dem Server von DevTeck: Adresse, Onion-Adresse und die erwarteten Zertifikate stehen fest in ihrem Quellcode. Für einen eigenen Server musst du sie dort ändern und die App selbst bauen. Auch `/api/v1/version` in `main.py` gehört angepasst.

```
echo "AEROX_PUBLIC_HOST=chat.example.org" > .env
docker compose up -d --build
docker compose exec tor cat /var/lib/tor/aerox/hostname
```

- Der Proxy muss den Pfad unverändert weitergeben und `X-Forwarded-For` selbst setzen. Er sollte keine Kopfzeilen protokollieren: Wer einen Zustellausweis kennt, kann dem Empfänger Nachrichten ins Postfach legen (lesen oder fälschen kann er nichts).
- Startest du den Server ohne das `Dockerfile`, setze `UVICORN_WS_PING_INTERVAL=0`. Neuere uvicorn-Versionen trennen sonst Handys, die nicht rechtzeitig auf Pings antworten.
- Der geheime Schlüssel der Onion-Adresse liegt im Volume `onion`. `docker compose down -v` löscht ihn.

| Variable | Standard | Bedeutung |
|---|---|---|
| `AEROX_PUBLIC_HOST` | `trivor.devteck.de` | Hostname, den die App unterschreibt |
| `AEROX_AUTH_MODE` | `enforce` | Nur `observe` schaltet die Prüfung ab. Für Tests, nie im Betrieb |
| `AEROX_ADMIN_TOKEN` | leer | Mit Wert gibt es `/api/v1/_auth_stats`: Zähler der Anmeldungen, keine IDs |
| `AEROX_MAX_MESSAGE_BYTES` | 80 MB | eine Nachricht |
| `AEROX_MAX_SMALL_BYTES` | 64 KB | alle anderen Anfragen |
| `AEROX_QUEUE_MAX_MESSAGES` | 500 | wartende Nachrichten je Empfänger |
| `AEROX_QUEUE_MAX_BYTES` | 160 MB | wartende Daten je Empfänger |
| `AEROX_QUEUE_TOTAL_BYTES` | 512 MB | alle Warteschlangen zusammen |
| `AEROX_QUEUE_TRANSIT_BYTES` | 160 MB | zusätzlich nur für große Nachrichten an Empfänger, die gerade verbunden sind. Muss über `AEROX_MAX_MESSAGE_BYTES` liegen |
| `AEROX_QUEUE_TOTAL_MESSAGES` | 100000 | alle wartenden Nachrichten zusammen |
| `AEROX_INFLIGHT_BYTES` | 256 MB | laufende große Uploads zusammen |
| `AEROX_INFLIGHT_ADDRESS_BYTES` | 96 MB | davon höchstens so viel von einem Anschluss. Muss über `AEROX_MAX_MESSAGE_BYTES` liegen |
| `AEROX_INFLIGHT_TOR_BYTES` | 160 MB | davon höchstens so viel über Tor, alle zusammen. Muss über `AEROX_MAX_MESSAGE_BYTES` liegen |
| `AEROX_QUEUE_TTL_SECONDS` | 7 Tage | so lange wartet eine Nachricht höchstens |
| `AEROX_WS_MAX_TEXT` | 4096 | Text, den ein Client über den WebSocket schicken darf |
| `AEROX_ONION_PEER` | `10.231.77.3` | feste Adresse des Containers `tor` aus `docker-compose.yml`. Was von dort kommt, zählt als Tor, egal was in seinen Kopfzeilen steht |

## Bekannte Grenzen

- Schlüssel kann sich jeder beliebig viele erzeugen, deshalb kann ein Fremder den Platz füllen. Große Nachrichten (über 64 KB) an verbundene Empfänger kommen trotzdem an: Für sie gibt es eigenen Platz, und andere große, die nur herumliegen, weichen. Stören lässt sich das nur, solange jemand dauernd viele Daten nachschickt.
- Für Empfänger, die nicht verbunden sind, lässt sich der Platz weiterhin füllen. Große Nachrichten an sie warten dann bis zu einem Tag. Füllt jemand alles mit Tausenden kleinen Nachrichten, trifft es auch Text, bis zu 7 Tage lang. Die App versucht es in dieser Zeit 24 Stunden lang erneut.
- Muss eine große Nachricht weichen, sendet die App des Absenders sie später noch einmal, solange der Empfänger sie nicht bestätigt hat (höchstens 7 Tage). Für neue Profilbilder gilt das nicht.
- Sind zu viele große Uploads zugleich unterwegs, weichen nur solche, die fast stehen. Wer über Tor ständig Daten nachschiebt, kann große Uploads anderer über Tor weiterhin aufhalten.
- Gegen reine Masse (DDoS) schützt der Server nicht selbst.
- Der Code wurde bisher nicht von unabhängiger Stelle geprüft.

## Sicherheitslücke gefunden?

Bitte nicht öffentlich als Issue melden, sondern über „Report a vulnerability“ im Reiter „Security“ dieses Repositorys.

## Lizenz

Copyright (C) 2026 DevTeck

Freie Software unter der GNU Affero General Public License, nur Version 3 (AGPL-3.0-only). Der volle Text steht in [`LICENSE`](LICENSE). Die Software wird ohne jede Gewährleistung bereitgestellt.
