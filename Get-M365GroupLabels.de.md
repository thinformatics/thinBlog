# Microsoft Teams – Sensitivity Labels in einer sensiblen Umgebung prüfen

Dieses Betriebshandbuch gilt für [Get-M365GroupLabels.ps1 in Revision 4eaccb3](https://github.com/thinformatics/thinBlog/blob/4eaccb3eb06ade831297f63ccb8ae07da9d859f4/Get-M365GroupLabels.ps1). Die Anleitung lässt sich lokal speichern und ohne Chat oder KI-Assistent abarbeiten.

**KI-Hinweis** – Das Skript wurde mit OpenAI Codex entwickelt. Zur Laufzeit werden keine KI-Dienste aufgerufen. Die Anmeldung und die Datenabfrage benötigen Microsoft Entra und Microsoft Graph in der öffentlichen Microsoft-Cloud. Die HTML-Datei läuft lokal, enthält eingebettetes JavaScript und lädt keine externen Ressourcen.

## Vorschau des HTML-Berichts

![Beispielbericht mit 70 Prozent Label-Abdeckung und einer Tabelle mit Teamnamen, Sensitivity Labels, Besitzern und Beschreibungen](assets/teams-label-report.png)

Im fiktiven Beispiel haben **7 von 10 Teams ein Label (70 %)**. Die Tabelle zeigt nur diese sieben Teams. Suche und Label-Filter grenzen die Liste ein. Die Quote oben bezieht sich weiterhin auf alle zehn Teams. Ein Klick auf den Teamnamen öffnet die Details.

## 1. Einsatz vorab prüfen

Das Skript zählt Teams anhand der Microsoft-365-Gruppen mit der Bereitstellungsoption `Team`. Es liest das **Containerlabel** der Gruppe. Es untersucht weder Dateien noch Nachrichten. Der Graph-Batch verwendet HTTP POST als Transport für GET-Abfragen. Das Skript ändert keine Gruppen, Labels oder Besitzer.

| Bestandteil | Voraussetzung |
| --- | --- |
| Arbeitsplatz | Verwaltetes System, unterstützte PowerShell 7 ab 7.2, vorzugsweise 64 Bit. Für den Bericht ausreichend RAM und lokalen Speicher bereitstellen. |
| Modul | Nur `Microsoft.Graph.Authentication`. Die Schnittstelle wurde mit Version 2.29.1 lokal getestet. Die intern freigegebene Version vorab im Testmandanten prüfen. |
| Mandant | Laut [Graph-Gruppenreferenz](https://learn.microsoft.com/graph/api/resources/group?view=graph-rest-1.0) erfordert `assignedLabels` Microsoft Entra ID P1. |
| Anwendung | Delegiert `Group.Read.All` mit Admin-Zustimmung sowie `User.ReadBasic.All` gemäß Einwilligungsrichtlinie. Keine Anwendungsberechtigungen und kein Clientgeheimnis erforderlich. |
| Benutzer | Internes Mitglied mit den üblichen Verzeichnisleserechten. Eingeschränkte Konten können unvollständige Daten erhalten. Keine globale Administratorrolle zur Ausführung erforderlich. |
| Optionales Audit | Nur bei `-AuditDays` größer null zusätzlich delegiert `AuditLog.Read.All` mit Admin-Zustimmung und z. B. Entra-Rolle Reports Reader. |

Die Anwendung kann mehr lesen, als der Bericht ausgibt. Vor Freigabe den [Berechtigungsumfang](https://learn.microsoft.com/graph/permissions-reference#groupreadall) prüfen. Für getrennte Zuständigkeiten eine eigene Single-Tenant-App als öffentlichen Client für interaktive Desktop-Anmeldung nach der [Microsoft-Anleitung](https://learn.microsoft.com/powershell/microsoftgraph/authentication-commands) konfigurieren, Benutzerzuweisung einschränken und die Anwendungs-ID als `-ClientId` übergeben. Die für die Plattform erforderlichen Redirect-URIs einschließlich WAM beachten. Ohne ClientId erfolgt die Anmeldung über die Standardanwendung von Microsoft Graph PowerShell. Bereits erteilte Zustimmungen bleiben bestehen. Für einen strikt auditfreien Betrieb eine eigene App ohne Auditfreigabe verwenden.

## 2. Skript herunterladen und prüfen

**Ziel dieses Schritts** ist eine lokale, geprüfte Kopie von `Get-M365GroupLabels.ps1`. Es wird nur die Skriptdatei heruntergeladen. Die Modulinstallation und der erste Lauf folgen in Schritt 3. Wer das Skript bereits von der IT erhalten hat, kann mit Schritt 3 beginnen und dort den bereitgestellten Pfad einsetzen.

Auf einem zugelassenen Windows-Rechner **PowerShell 7** mit `pwsh -NoProfile` öffnen. Den gesamten folgenden Block kopieren. Der Block legt einen versionsbezogenen Ordner im lokalen Benutzerprofil an. Bei wiederholter Ausführung prüft er die vorhandene Datei erneut. Die Ausgabe nennt den vollständigen Pfad, beide Prüfsummen und den Signaturstatus.

```powershell
$revision = '4eaccb3eb06ade831297f63ccb8ae07da9d859f4'
$stage = Join-Path $env:LOCALAPPDATA 'TeamsLabelReport\4eaccb3'
New-Item -Path $stage -ItemType Directory -Force -ErrorAction Stop | Out-Null
$scriptFile = Join-Path $stage 'Get-M365GroupLabels.ps1'
if (!(Test-Path -LiteralPath $scriptFile)) {
    $uri = "https://raw.githubusercontent.com/thinformatics/thinBlog/$revision/Get-M365GroupLabels.ps1"
    Invoke-WebRequest -Uri $uri -OutFile $scriptFile -ErrorAction Stop
}
$expected = '0A427B2B966C8657B9B51187FC4960494E0018312AEECE91121560E8CB1ADB70'
$actual = (Get-FileHash -LiteralPath $scriptFile -Algorithm SHA256 -ErrorAction Stop).Hash
"Datei       $scriptFile"
"Soll        $expected"
"Ist         $actual"
if ($actual -ne $expected) { throw 'Prüfsumme weicht ab. Datei nicht ausführen.' }
'OK – Prüfsumme stimmt überein.'
Get-AuthenticodeSignature -LiteralPath $scriptFile |
    Format-List Path, Status, StatusMessage
```

**Erwartetes Ergebnis** ist `OK – Prüfsumme stimmt überein.` und für die veröffentlichte Datei `NotSigned`. Das selbst erstellte Berichtsskript hat keine Herausgebersignatur. Die Signaturen des Microsoft-Moduls sind davon unabhängig. Bei abweichendem Hash nicht fortfahren. Der Hash gilt für die Raw-Datei mit LF-Zeilenenden.

**Bei getrennter Beschaffung** prüft die IT Quelltext, Anmeldung, Graph-Aufrufe und lokale Ausgaben. Revision und SHA-256 über einen unabhängigen, intern freigegebenen Kanal bestätigen. Nur freigegebene Artefakte übertragen und Hash am Ziel erneut prüfen. Bei Signaturpflicht das Skript intern signieren lassen und den neuen Hash sowie die Vertrauenskette verifizieren. Sicherheitsrichtlinien beibehalten. Auf dem Zielrechner ist dann kein GitHub-Zugang nötig.

## 3. Modul vorbereiten, lokal testen und Bericht starten

### 3.1 Microsoft-Modul einmalig installieren

Die folgenden Schritte auf dem **ausführenden Rechner unter dem späteren Benutzerkonto** in PowerShell 7 durchführen. Version und bereits verfügbare Installationen prüfen.

```powershell
"PowerShell $($PSVersionTable.PSVersion)"
Get-Module Microsoft.Graph.Authentication -ListAvailable | Format-List Name, Version, Path
```

Ist bereits eine freigegebene Version aufgeführt, direkt bei 3.2 weitermachen. Bleibt die Modulliste leer und ist die PowerShell Gallery zugelassen, das Modul einmalig installieren.

```powershell
Install-Module -Name Microsoft.Graph.Authentication -Scope CurrentUser -Repository PSGallery -ErrorAction Stop
```

Alternativ stellt die IT das geprüfte Modul einschließlich Abhängigkeiten über die interne Softwareverteilung bereit. Für die Beschaffung kann sie `Save-Module` mit der freigegebenen Version nutzen. Das Speichern allein installiert das Modul noch nicht. Bei umgeleiteten Dokumentenordnern kann auch eine CurrentUser-Installation auf einer Netzwerkfreigabe liegen.

### 3.2 Ohne Anmeldung prüfen

In einer neuen PowerShell 7 mit `pwsh -NoProfile` diesen Block ausführen. Die folgenden Beispiele für den Bericht in **derselben Sitzung** ausführen. Bei interner Verteilung den ersten Pfad ersetzen. Für die Berichte einen zugriffsbeschränkten, verschlüsselten Speicherort ohne externe Synchronisation verwenden. Das Skript legt fehlende Unterordner an und übernimmt die dort geltenden Zugriffsrechte.

```powershell
$scriptFile = Join-Path $env:LOCALAPPDATA 'TeamsLabelReport\4eaccb3\Get-M365GroupLabels.ps1'
$output = Join-Path $env:LOCALAPPDATA 'TeamsLabelReport\Berichte'
if (!(Test-Path -LiteralPath $scriptFile -PathType Leaf)) { throw "Skript fehlt: $scriptFile" }
& $scriptFile -CheckOnly -OutputDirectory $output
```

Erst nach **„Lokale Prüfung erfolgreich“** mit 3.3 fortfahren. Der Test lädt das Modul, prüft die benötigten Befehle und öffnet eine temporäre Prüfdatei, die beim Schließen gelöscht wird. Die Mandantenberechtigungen werden erst beim tatsächlichen Lauf geprüft.

#### Meldung „Methodenaufruf wird nur für Kerntypen in diesem Sprachmodus unterstützt“

Direkt nach dem Fehler die Position abfragen. Die Ausgabe kann interne Pfade enthalten.

```powershell
$lastFailure = $Error[0]
$ExecutionContext.SessionState.LanguageMode
$lastFailure.ScriptStackTrace
$lastFailure.InvocationInfo.PositionMessage
```

Die ältere Revision 9bef443 scheitert unter `ConstrainedLanguage` bereits bei der Pfadauflösung. Schritt 2 mit dieser Anleitung wiederholen und in Schritt 3.2 den **neuen Skriptpfad** setzen. Die neue Version zeigt beim lokalen Test den Sprachmodus an. Die Berichtslogik wurde in diesem Modus mit simulierten Graph-Antworten und bereits geladenem Modul geprüft.

Das Microsoft-Modul muss auf dem jeweiligen Gerät selbst geladen und ausgeführt werden dürfen. Verweist der Fehler auf Moduldateien, die IT um Prüfung der freigegebenen Modulversion und der Anwendungssteuerung bitten. Keine Sicherheitsrichtlinien ändern. Siehe [PowerShell-Sprachmodi](https://learn.microsoft.com/powershell/module/microsoft.powershell.core/about/about_language_modes).

#### Wenn PowerShell das Modul findet, aber nicht laden kann

`Get-Module -ListAvailable` zeigt auffindbare Dateien. Den tatsächlichen Import in einer frischen Sitzung separat testen. Die ältere Skriptversion kann auch bei Importfehlern eine allgemeine Meldung zu `#requires` anzeigen.

```powershell
Get-ExecutionPolicy -List | Format-List Scope, ExecutionPolicy
$ExecutionContext.SessionState.LanguageMode
try {
    Import-Module Microsoft.Graph.Authentication -PassThru -ErrorAction Stop |
        Format-List Name, Version, Path
} catch {
    $_ | Format-List Exception, FullyQualifiedErrorId, CategoryInfo, ScriptStackTrace -Force
    $_.Exception.Message
}
```

- Bei einer Herausgeberabfrage die betroffene Datei und die Freigabe mit der IT prüfen. Keine pauschale dauerhafte Vertrauensentscheidung treffen. Bei abgelehnter Ausführung kann der Import scheitern.
- Bei einem Netzwerkpfad die [PowerShell-Ausführungsrichtlinie](https://learn.microsoft.com/powershell/module/microsoft.powershell.core/about/about_execution_policies) und Anwendungssteuerung von der IT prüfen lassen. Eine verwaltete lokale Modulinstallation kann die IT bereitstellen. Keine Richtlinien umgehen.
- Bei einem Fehler der IT die erste konkrete Importmeldung, Version und Modulpfad mitteilen. Interne Pfade und Benutzernamen vor externer Weitergabe entfernen.

### 3.3 Bericht ohne Audit erstellen

Die Beispieldomäne durch den eigenen Mandanten ersetzen. Eine eigene App-Registrierung ist optional. Bei der Anmeldung Konto, Organisation, App und angeforderte Rechte prüfen.

```powershell
$tenant = 'contoso.onmicrosoft.com'
$params = @{
    TenantId = $tenant
    OutputDirectory = $output
    # ClientId = 'Hier die freigegebene Anwendungs-ID einsetzen'
}
& $scriptFile @params | Out-Null
```

`Out-Null` unterdrückt die Ausgabe der personenbezogenen Ergebnisobjekte in der Konsole. Die Zusammenfassung und die Dateipfade bleiben sichtbar. Die Berichte heißen `Teams-Labels-yyyyMMdd-HHmmss.csv` und `.html`. Ohne Pfadangabe wird das Benutzerprofil verwendet.

**Fester Dateiname** – Alternativ zum letzten Aufruf die folgenden Befehle verwenden. CSV und HTML erhalten denselben Basisnamen. Vorhandene Dateien werden nicht überschrieben.

```powershell
$fixed = $params.Clone()
$fixed.Remove('OutputDirectory')
$fixed.CsvPath = Join-Path $output 'Teams-Inventar.csv'
& $scriptFile @fixed | Out-Null
```

## 4. Große Mandanten und Fortsetzung

Für einen langen Lauf kann ein lokaler Zwischenstand sinnvoll sein. Standardmäßig ist er deaktiviert. Die ersten beiden Parameter im Beispiel entsprechen den Standardwerten.

```powershell
& $scriptFile @params -BatchSize 20 -MaxRetries 5 -EnableCheckpoint | Out-Null
```

- `BatchSize` akzeptiert 1 bis 20 Anfragen. Bei HTTP 429, 503 und 504 wartet das Skript gemäß Retry-After oder mit wachsendem Abstand. `MaxRetries` (0 bis 10) zählt zusätzliche Versuche nach der SDK-Verarbeitung. Jede Teilanfrage unterliegt den [Graph-Limits](https://learn.microsoft.com/graph/throttling#throttling-and-batching).
- Die angezeigte Datei `Teams-Owners-<GUID>.jsonl` enthält Kontokennung, Mandant, App-ID und Besitzerangaben im Klartext. Sie bleibt auch nach Erfolg erhalten. Wie die Berichte schützen, nur eigene geprüfte Dateien verwenden und nach interner Aufbewahrungsregel löschen.
- Nach Abbruch denselben Mandanten, Benutzer und dieselbe App verwenden. Bei einer neuen Sitzung zuerst die Variablen aus Abschnitt 3 erneut setzen. Den konkreten Dateinamen aus dem Lauf einsetzen.

```powershell
$checkpoint = Join-Path $output 'Teams-Owners-HIER-GUID-EINSETZEN.jsonl'
& $scriptFile @params -ResumeFrom $checkpoint | Out-Null
```

Beim Fortsetzen liest das Skript Gruppen und Labels erneut und übernimmt gespeicherte Besitzer für übereinstimmende Gruppen-IDs. Es schreibt einen neuen Zwischenstand. Die ursprüngliche Datei bleibt erhalten. Besitzerwechsel seit der ersten Abfrage können fehlen. Für einen aktuellen vollständigen Abgleich ohne `-ResumeFrom` neu starten. Für Bestands- und Auditabfragen gibt es keine Zwischenstände.

## 5. Ergebnisse validieren und Sitzung beenden

Die HTML-Quote ist die Anzahl bestätigter Teams mit Label geteilt durch alle erkannten Teams. Unbekannte Labelzustände zählen zum Nenner. Die CSV und die Detailtabelle enthalten ausschließlich bestätigte Teams mit Label. Die HTML-Suche ändert die Gesamtquote nicht. Ist JavaScript gesperrt, die CSV verwenden. Die HTML-Datei enthält auch bei aktiven Filtern alle exportierten Daten.

```powershell
# Den tatsächlich ausgegebenen CSV-Pfad einsetzen.
$csv = Join-Path $output 'Teams-Inventar.csv'
Import-Csv -LiteralPath $csv -Delimiter ';' |
    Group-Object TenantId,OwnerStatus | Select-Object Name,Count
Disconnect-MgGraph | Out-Null
```

- Mandanten-ID und Anzahl der CSV-Zeilen mit der Zusammenfassung abgleichen. Keine Zeilen bei null gelabelten Teams sind korrekt. Bei unerwartet null Teams oder unbekanntem Status Berechtigungen, Lizenz und Vergleichsbestand prüfen.
- Bei OwnerStatus ungleich OK die betroffenen Gruppen kontrollieren. Fehlende Rückgaben belegen keine Besitzerlosigkeit. Die [Graph-v1.0-Schnittstelle](https://learn.microsoft.com/graph/api/group-list-owners?view=graph-rest-1.0) kann bei bestimmten Besitzertypen eingeschränkt sein.
- Bei 401 oder 403 Anmeldung und genehmigte Berechtigungen prüfen. Bei anhaltender Drosselung später fortsetzen. Nach einem Abbruch nur vollständig erzeugte und geprüfte Berichte verwenden.
- Optional mit separater Freigabe `-AuditDays 7` hinzufügen. Dies kann viele [Verzeichnisereignisse](https://learn.microsoft.com/graph/api/directoryaudit-list?view=graph-rest-1.0) einlesen. Ein Treffer ist ein Hinweis. Fehlende Ereignisse erlauben keine Aussage über Zeitpunkt oder Zuweisenden.
- Sitzung schließen. Ausgaben, Zwischenstände und etwaige Konsolenprotokolle gemäß Schutzbedarf behandeln. Für Updates eine neue Revision prüfen und freigeben.
