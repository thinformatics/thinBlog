# Microsoft Teams – Sensitivity Labels in einer sensiblen Umgebung prüfen

Dieses Betriebshandbuch gilt für [Get-M365GroupLabels.ps1 in Revision 79ff03f](https://github.com/thinformatics/thinBlog/blob/79ff03fafb81a5e8710ba9001880c93d3b452cf4/Get-M365GroupLabels.ps1). Die Anleitung lässt sich lokal speichern und ohne Chat oder KI-Assistent abarbeiten.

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

## 2. Nur die geprüfte Skriptdatei beziehen

Auf einem zugelassenen Beschaffungssystem in einer neuen PowerShell-7-Sitzung arbeiten. Die folgenden Beispiele verwenden Windows-Pfade. Einen **leeren, zugriffsbeschränkten** Arbeitsordner bereitstellen. Keine anderen Skripte oder Daten aus dem Repository übernehmen.

```powershell
$stage = 'C:\Transfer\TeamsReview'
$revision = '79ff03fafb81a5e8710ba9001880c93d3b452cf4'
$file = Join-Path $stage 'Get-M365GroupLabels.ps1'
if (Test-Path -LiteralPath $file) { throw 'Zieldatei existiert bereits.' }
$uri = "https://raw.githubusercontent.com/thinformatics/thinBlog/$revision/Get-M365GroupLabels.ps1"
Invoke-WebRequest -Uri $uri -OutFile $file -ErrorAction Stop
$expected = 'D254F998CD66B033BECA688F3787EA2FA2CD7159EBBD5F74F626996E898DDBFE'
if ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne $expected) {
    throw 'Prüfsumme weicht ab. Datei sperren und Herkunft klären.'
}
Get-AuthenticodeSignature -FilePath $file
```

Der Hash gilt für die unveränderte Raw-Datei mit LF-Zeilenenden. Ein Windows-Git-Checkout kann Zeilenenden ändern. Die Prüfsumme aus demselben Repository allein belegt die Herkunft nicht. Den Commit und den Hash über einen separat freigegebenen internen Kanal bestätigen. Diese Version hat keine Herausgebersignatur.

1. Quelltext in einem lokalen Editor prüfen. Besonders Anmeldung, Graph-Endpunkte, Schreibzugriffe, HTML und eingebettetes JavaScript kontrollieren. Internen Review und Freigabe dokumentieren.
2. Modul über die interne Softwareverteilung bereitstellen. Falls vorgesehen, auf dem Beschaffungssystem mit `Save-Module -Name Microsoft.Graph.Authentication -RequiredVersion <freigegebene Version> -Repository PSGallery -Path $stage` beziehen. Den Platzhalter ersetzen. Herkunft, Signaturen, Abhängigkeiten und Integrität nach dem internen Verfahren prüfen. Das Modulverzeichnis in einen freigegebenen PowerShell-Modulpfad verteilen.
3. Nur freigegebene Artefakte auf das Administrationssystem übertragen. Den Hash dort erneut gegen den genehmigten Wert prüfen. Bei Signaturpflicht das geprüfte Skript intern signieren lassen, den neuen Hash dokumentieren und Signatur sowie Vertrauenskette verifizieren. Ausführungsrichtlinien und Anwendungskontrollen beibehalten.
4. Skript und Ausgabedaten getrennt aufbewahren. Einen verschlüsselten, zugriffsbeschränkten Ausgabeordner ohne automatische externe Synchronisation verwenden. Das Skript legt den Ordner nicht an. Auf dem Zielsystem ist kein GitHub-Zugriff erforderlich.

## 3. Ausführung ohne Audit

Eine frische Konsole mit `pwsh -NoProfile` öffnen. Beispielpfade und Mandanten-ID ersetzen. Zunächst mit einer freigegebenen Testumgebung und bekannten Teams mit und ohne Label prüfen. Bei der Anmeldung Konto, Organisation, App und angeforderte Rechte kontrollieren. Bei unerwarteten Anforderungen abbrechen.

```powershell
$scriptFile = 'C:\AdminTools\Get-M365GroupLabels.ps1'
$output = 'D:\Geschuetzt\TeamsReports'
$tenant = 'contoso.onmicrosoft.com'
$PSVersionTable.PSVersion
Get-Module Microsoft.Graph.Authentication -ListAvailable | Select-Object Version,Path
Get-Help $scriptFile -Full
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
