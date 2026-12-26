# localshield · Installer

## Deutsch

Im Verzeichnis `apps/desktop/src-tauri` auf dem jeweiligen Zielsystem ausführen.
Voraussetzungen sind Python ab 3.9, Rust gemäß Cargo.toml, native Tauri-Build-Abhängigkeiten
und Tauri CLI 2.13.1 (`cargo install tauri-cli --version 2.13.1 --locked`).
Linux und macOS verwenden bevorzugt ein vorhandenes `tauri` im PATH.
Die Offline-Tests brauchen weder Signierschlüssel noch Netzwerk. Der erste Paketbau
kann Build-Werkzeuge herunterladen. Zeitstempel und Notarisierung benötigen Netzwerk.

```sh
python3 -B -m unittest discover -s tests
python3 -B package_desktop.py
python3 -B package_desktop.py --sign
```

Der zweite Befehl erzeugt unsignierte Testpakete. Für eine Veröffentlichung nur
den dritten Befehl verwenden. Nur nach Exitcode 0 die ausgegebenen Dateien aus
`target/release/bundle/` übernehmen, unter Linux zusammen mit den zugehörigen
`.asc`-Dateien. Alte und unvollständige Dateien können im Verzeichnis verbleiben.
Die Ausgabe externer Werkzeuge wird zum Schutz der Signierdaten unterdrückt.

| System | Pakete und Signierung |
|---|---|
| Linux | DEB und AppImage. Mit installiertem GnuPG und `GPG_FINGERPRINT` des privaten Schlüssels im lokalen Schlüsselbund. Beide abgetrennten Signaturen mit `gpg --verify DATEI.asc DATEI` und dem vertrauenswürdigen öffentlichen Schlüssel prüfen. |
| macOS | DMG. `APPLE_SIGNING_IDENTITY` auf den vollständigen Namen des Developer-ID-Application-Zertifikats im Schlüsselbund setzen. `NOTARY_PROFILE` bezeichnet ein vorhandenes Schlüsselbundprofil von `xcrun notarytool`. Die App wird signiert, das DMG signiert, notarisiert und mit dem Ticket versehen. |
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
python3 -B -m unittest discover -s tests
python3 -B package_desktop.py
python3 -B package_desktop.py --sign
```

The second command builds unsigned test installers. Use the third for releases.
Only distribute the listed files under `target/release/bundle/` after exit code 0.
Include matching Linux `.asc` files. Stale or incomplete files may remain.
External tool output is suppressed to protect signing details.

| Host | Installers and signing |
|---|---|
| Linux | DEB and AppImage. Install GnuPG and set `GPG_FINGERPRINT` to the full fingerprint of the signing key in the local keyring. Verify both detached signatures with `gpg --verify FILE.asc FILE` and the trusted public key. |
| macOS | DMG. Set `APPLE_SIGNING_IDENTITY` to the full Developer ID Application certificate name in Keychain and `NOTARY_PROFILE` to an existing `xcrun notarytool` Keychain profile. The app is signed and the DMG is signed, notarized and stapled. |
| Windows | MSI and NSIS EXE with offline WebView2 installer. Install Windows SDK with SignTool and PowerShell. Set `WINDOWS_CERTIFICATE_THUMBPRINT` to the 40-digit hexadecimal code signing certificate thumbprint in the personal certificate store. Authenticode uses SHA-256 and DigiCert timestamping. |

Keep private keys and passwords in the system keychain or signing agent.
Before release, install on a clean target, check the tray and embedded UI, then uninstall.
Use synthetic data and no live API calls.
