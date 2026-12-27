# localshield · Installer

## Deutsch

Im Verzeichnis `apps/desktop/src-tauri` auf dem jeweiligen Zielsystem ausführen.
Voraussetzungen sind Python ab 3.9, Rust gemäß Cargo.toml, native Tauri-Build-Abhängigkeiten
und Tauri CLI 2.13.1 (`cargo install tauri-cli --version 2.13.1 --locked`).
Linux und macOS verwenden bevorzugt ein vorhandenes `tauri` im PATH.
Die Offline-Tests brauchen weder Signierschlüssel noch Netzwerk. Der erste Paketbau
kann Build-Werkzeuge herunterladen. Zeitstempel und Notarisierung benötigen Netzwerk.

```sh
cargo tree --offline --locked --depth 0
python3 -B -m unittest discover -s tests
python3 -B package_desktop.py
python3 -B package_desktop.py --sign
```

Die ersten beiden Befehle prüfen das separate Tauri-Lockfile und die Paketierung.
Nach Änderungen an `icons/source.svg` erzeugt `cargo run --locked --example desktop_icons`
die Desktop-Icons einschließlich des 32-Pixel-Bitmap-Eintrags für Windows neu.
Bei fehlenden Abhängigkeiten zuerst den Cargo-Cache vorbereiten. Bei veraltetem
Lockfile mit gefülltem Cache `cargo tree --offline --depth 0` ausführen, den
Diff von `Cargo.lock` prüfen und beide Prüfungen wiederholen.

Ohne `--sign` entstehen unsignierte Testpakete. Für eine Veröffentlichung
`--sign` verwenden. Nur nach Exitcode 0 die ausgegebenen Dateien aus
`target/release/bundle/` übernehmen, unter Linux zusammen mit den zugehörigen
`.asc`-Dateien. Jedes Zielformat muss vorhanden sein. Bereits ein leerer,
veralteter oder nicht regulärer Installer bricht den gesamten Lauf vor der
Signierung durch das Skript ab. Frühere Versionen vor dem Build aus den
Paketordnern verschieben.
Die Ausgabe externer Werkzeuge wird zum Schutz der Signierdaten unterdrückt.

| System | Pakete und Signierung |
|---|---|
| Linux | DEB und AppImage. GnuPG mit `--assert-signer` erforderlich. `GPG_FINGERPRINT` auf den vollständigen, unabhängig bestätigten Fingerabdruck (40 oder 64 Hexzeichen) setzen. Beide Signaturen mit `gpg --assert-signer "$GPG_FINGERPRINT" --verify DATEI.asc DATEI` prüfen. Ein anderer gültiger Schlüssel wird abgelehnt. |
| macOS | DMG. `APPLE_SIGNING_IDENTITY` auf den vollständigen Namen des Developer-ID-Application-Zertifikats im Schlüsselbund setzen. `NOTARY_PROFILE` bezeichnet ein vorhandenes Schlüsselbundprofil von `xcrun notarytool`. Das Skript prüft bei App und DMG die Apple-Vertrauenskette und den Zertifikatsnamen, notarisiert das DMG und prüft das angeheftete Ticket. |
| Windows | MSI und NSIS-EXE mit WebView2-Offlineinstaller. Windows SDK samt SignTool und PowerShell installieren. `WINDOWS_CERTIFICATE_THUMBPRINT` auf den 40-stelligen Fingerabdruck des Codesignaturzertifikats im persönlichen Zertifikatspeicher setzen. Authenticode mit SHA-256 und DigiCert-Zeitstempel. |

Private Schlüssel und Passwörter bleiben im Systemschlüsselbund bzw. beim Signieragenten.
Vor Freigabe auf einem sauberen Zielsystem installieren, Tray und eingebettete UI prüfen
und deinstallieren. Keine echten Nutzerdaten oder Live-API-Aufrufe verwenden.

## English

Run the commands below from `apps/desktop/src-tauri` on each target OS.
Use Python 3.9+, Rust as specified in Cargo.toml, native Tauri build prerequisites
and Tauri CLI 2.13.1 (`cargo install tauri-cli --version 2.13.1 --locked`).
Linux and macOS prefer an existing `tauri` on PATH. Tests run offline without keys.
Initial packaging may download build tools. Timestamping and notarization require network access.

```sh
cargo tree --offline --locked --depth 0
python3 -B -m unittest discover -s tests
python3 -B package_desktop.py
python3 -B package_desktop.py --sign
```

The first two commands check the separate Tauri lockfile and packaging. Populate
the Cargo cache first if dependencies are missing. For a stale lockfile with a
populated cache, run `cargo tree --offline --depth 0`, review the `Cargo.lock`
diff and repeat both checks.
After editing `icons/source.svg`, run `cargo run --locked --example desktop_icons`
to regenerate desktop icons including the 32-pixel Windows bitmap entry.

Omitting `--sign` builds unsigned test installers. Use `--sign` for releases.
Only distribute the listed files under `target/release/bundle/` after exit code 0.
Include matching Linux `.asc` files. Each target format is required. Any empty,
stale or non-regular installer stops the entire batch before the script signs
files. Move previous versions out of the bundle directories before building.
External tool output is suppressed to protect signing details.

| Host | Installers and signing |
|---|---|
| Linux | DEB and AppImage. Use GnuPG with `--assert-signer`. Set `GPG_FINGERPRINT` to the independently confirmed full fingerprint (40 or 64 hex digits). Check both signatures with `gpg --assert-signer "$GPG_FINGERPRINT" --verify FILE.asc FILE`. A different valid key is rejected. |
| macOS | DMG. Set `APPLE_SIGNING_IDENTITY` to the full Developer ID Application certificate name in Keychain and `NOTARY_PROFILE` to an existing `xcrun notarytool` Keychain profile. The script checks Apple trust and the certificate name for both app and DMG, notarizes the DMG and validates its stapled ticket. |
| Windows | MSI and NSIS EXE with offline WebView2 installer. Install Windows SDK with SignTool and PowerShell. Set `WINDOWS_CERTIFICATE_THUMBPRINT` to the 40-digit hexadecimal code signing certificate thumbprint in the personal certificate store. Authenticode uses SHA-256 and DigiCert timestamping. |

Keep private keys and passwords in the system keychain or signing agent.
Before release, install on a clean target, check the tray and embedded UI, then uninstall.
Use synthetic data and no live API calls.
