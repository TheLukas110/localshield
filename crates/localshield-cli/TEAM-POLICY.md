# Signierte Team-Policy / Signed team policy

## Deutsch

`localshield policy pull` lädt genau ein signiertes Paket. Nur dieser Befehl
greift auf die konfigurierte Quelle zu. `start`, `scan`, `mcp-wrap` und
`mcp-proxy` prüfen das lokale Paket bei jedem Laden. Laufende Instanzen nach
einem Update neu starten. Ab dem signierten Ablaufzeitpunkt blockieren auch
bereits laufende Instanzen bei der nächsten Detektorprüfung.

1. Das Team legt eine vollständige [Policy](../../docs/policy.md) mit explizitem
   `preset` an. Nur gebündeltes NER oder `[ner] enabled = false` ist zulässig.
   Das Paket wird signiert, nicht verschlüsselt. Zugriff auf Quelle und lokale
   Dateien beschränken. Keine Zugangsdaten einbetten.
2. Den öffentlichen Ed25519-Schlüssel unabhängig von der Quelle prüfen und
   zusammen mit der Teamkennung, einer aktuellen Mindestversion und genau einer
   Quelle wie unten in `team/trust.toml` hinterlegen. Das Verzeichnis liegt
   neben der globalen `policy.toml`, gewöhnlich unter
   `~/.config/localshield/team/` oder `$XDG_CONFIG_HOME/localshield/team/`.
   Unter Windows ohne `XDG_CONFIG_HOME` und `HOME` gilt
   `%USERPROFILE%\.config\localshield\team\`.
   Einen absoluten, administrativ geschützten Pfad verwenden. Nur bei der
   Ersteinrichtung die Datei `team/current` mit der Zeile `0` anlegen.
3. Das Verzeichnis `team/` aktiviert den verwalteten Modus. Globale
   `policy.toml`, projektlokale `.localshield.toml`, CLI-Preset und NER-Overrides
   führen dann zum Abbruch. Lokale Regeln vorher in die signierte Policy
   übernehmen. Ohne gültiges Paket bleibt der Betrieb gesperrt.
   Für verwaltete Installationen im vertrauenswürdigen Starter
   `LOCALSHIELD_REQUIRE_TEAM=1` setzen. Sobald diese Variable gesetzt ist
   (auch bei leerem Wert), blockiert auch ein fehlendes Verzeichnis den Start.
4. `localshield policy pull` ausführen und nur bei Exit 0 neu starten.
   Exit 2 signalisiert einen Fehler. Vor der atomaren Umschaltung bleibt die
   bisherige Version unverändert. Die Laufzeit lädt ausschließlich den durch
   `current` bestimmten Stand und weicht bei Fehlern auf keine andere Datei aus.
   Eine fachliche Rücknahme erfordert eine neue, höhere signierte Version.

## English

Only `localshield policy pull` contacts the configured source. Each `start`,
`scan`, `mcp-wrap` and `mcp-proxy` load verifies the local bundle. Restart
running processes to apply an update. After signed expiry, the next detector
check fails even in an already running process.

1. Prepare a complete [policy](../../docs/policy.md) with an explicit `preset`.
   Use bundled NER or disable it in the signed policy. Signatures provide no
   confidentiality. Restrict access to the source and local copies and exclude
   credentials.
2. Independently verify the public Ed25519 key. Provision `team/trust.toml`
   with that key, the team ID, a current minimum version and exactly one
   source. Use an absolute, administrator-controlled configuration root,
   normally `~/.config/localshield/team/` or `$XDG_CONFIG_HOME/localshield/team/`.
   On Windows without `XDG_CONFIG_HOME` or `HOME`, use
   `%USERPROFILE%\.config\localshield\team\`.
   On first enrollment only, initialize `team/current` with the single line `0`.
3. The presence of `team/` enables managed mode. Incorporate local rules into
   the signed policy first. Global `policy.toml`, project `.localshield.toml`,
   CLI presets and NER overrides conflict with managed mode and block startup.
   A missing or invalid bundle blocks operation. For managed deployments set
   `LOCALSHIELD_REQUIRE_TEAM=1` in the trusted launcher. Presence of this variable,
   even when empty, also blocks startup if the directory itself disappears.
4. Run `localshield policy pull` and restart only on exit 0. Exit 2 indicates
   failure. Until atomic activation the previous version remains selected.
   Only the snapshot selected by `current` can load. To revert a rule, sign a
   new release with a higher version.

## Konfiguration / Configuration

```toml
team = "example-team"
public_key = "<64 hex digits of the raw Ed25519 public key>"
minimum_version = 12

[source]
https = "https://policies.example.invalid/main/team.bundle"
# Alternative: git_dir = "/srv/policies.git"
```

**DE** HTTPS benötigt eine direkte Datei-URL, z. B. die Raw-URL eines
Git-Servers. Keine Redirects, Umgebungsproxys, URL-Zugangsdaten, Query oder
Fragmente. Alternativ liest `git_dir` den Blob `HEAD:team.bundle` aus einem
administrativ aktualisierten lokalen Git-Spiegel oder `.git`-Verzeichnis.
Git und Spiegel müssen vertrauenswürdig sein. Es erfolgt kein Checkout und
kein automatischer Git-Netzzugriff. Zeitlimit für den Abruf 15 Sekunden.

**EN** Use a direct HTTPS file URL, including a Git host's raw endpoint.
Redirects, environment proxies, URL credentials, queries and fragments are
disabled. Alternatively, `git_dir` reads the committed `HEAD:team.bundle`
from a trusted, externally synchronized local Git mirror or `.git` directory.
Use a trusted Git executable. No checkout or automatic Git network fetch occurs.
The fetch deadline is 15 seconds.

## Paket erstellen / Build a bundle

**DE** Auf dem separaten Signiersystem mit OpenSSL 3 ausführen. `SIGNING_KEY`
verweist auf den privaten Ed25519-Schlüssel außerhalb des Repositories.
`VERSION` strikt erhöhen, `EXPIRES` als zukünftige UTC-Unixzeit in Sekunden
setzen. Nur `team.bundle` als Binärdatei veröffentlichen.

**EN** Run on a separate signing host with OpenSSL 3. Set `SIGNING_KEY` to the
private Ed25519 key path outside the repository. Increase `VERSION` strictly
and set `EXPIRES` to a future UTC Unix timestamp in seconds. Publish only the
binary `team.bundle`.

```sh
set -eu
umask 077
work=$(mktemp -d)
trap 'rm -f -- "$work/message" "$work/signature" && rmdir "$work"' EXIT
printf 'localshield-team-v1\nexample-team\n%s\n%s\n' "${VERSION:?}" "${EXPIRES:?}" > "$work/message"
cat policy.toml >> "$work/message"
openssl pkeyutl -sign -rawin -inkey "${SIGNING_KEY:?}" -in "$work/message" -out "$work/signature"
cat "$work/signature" "$work/message" > team.bundle
```

**DE** Format ist die 64-Byte-Signatur gefolgt von exakt den signierten Bytes
mit LF-Trennung, Teamkennung aus 1–64 ASCII-Zeichen `[A-Za-z0-9._-]`, positiven
Dezimalzahlen ohne führende Nullen und höchstens 2 MiB UTF-8-TOML.

**EN** The 64-byte signature precedes the exact signed bytes. Use LF separators,
a 1–64 character ASCII team ID matching `[A-Za-z0-9._-]`, positive decimal
integers without leading zeros and at most 2 MiB of UTF-8 TOML.

### Öffentlicher Schlüssel / Public key

**DE** Auf dem Signiersystem den öffentlichen Schlüssel mit OpenSSL 3 anzeigen.
Bei `ED25519 Public-Key` die 32 Bytes unter `pub:` ohne Doppelpunkte und
Leerraum als `public_key` eintragen. Diese 64 Hexzeichen über einen unabhängig
abgesicherten Kanal abgleichen.

**EN** On the signing host, display the public key with OpenSSL 3. Check for
`ED25519 Public-Key` and copy the 32 bytes under `pub:` into `public_key`,
omitting colons and whitespace. Verify the 64 hex digits through an
independently authenticated channel.

```sh
openssl pkey -in "${SIGNING_KEY:?}" -pubout | openssl pkey -pubin -text_pub -noout
```

## Betriebsgrenzen / Operational limits

**DE** Konfigurationspfad, Prozessumgebung, Systemuhr und lokaler Versionsstand
sind Vertrauensanker. Wer sie austauschen oder einen kompletten alten lokalen
Stand wiederherstellen kann, liegt außerhalb des Schutzmodells. `a` und `b`
sind die beiden Paketspeicher. `current` enthält Version, Speicher und SHA-256.
Verwaiste temporäre Dateien entfernt der nächste gültige Pull unter exklusiver
Sperre. Ein unterbrochener Erststart mit Paket und Versionsstand 0 erfordert
eine kontrollierte Neueinrichtung. Bei beschädigtem Stand oder Schlüsselwechsel
kontrolliert mit neuer Mindestversion oberhalb des letzten freigegebenen
Standes neu provisionieren. Bei einem Synchronisationsfehler nach dem
Umbenennen kann die neue Version bereits ausgewählt sein.

**EN** Protect configuration paths, environment, clock and local state.
Replacement of these trust anchors or restoration of an entire older local
snapshot is outside the threat model. The two bundle slots are `a` and `b`.
`current` records version, slot and SHA-256. The next valid pull removes orphaned staging
files under an exclusive lock. An interrupted first install with a bundle
and version 0 requires controlled re-enrollment.
For corrupt state or key rotation, re-enroll under administrative control
with a minimum version above the last approved release. A sync failure after
rename can leave the new version selected.
