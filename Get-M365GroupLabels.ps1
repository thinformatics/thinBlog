#requires -Version 7.2

<#
.SYNOPSIS
    Ermittelt den Anteil der Teams mit Sensitivity Label und exportiert CSV und HTML.
    Mit KI-Unterstützung entwickelt (OpenAI Codex). Die Ausführung
    benötigt weder KI-Dienste noch einen API-Schlüssel.

    App-Registrierung (Microsoft Graph, delegiert): Group.Read.All (Admin Consent)
    und User.ReadBasic.All. Benutzer: internes Mitglied mit üblichen Leserechten
    im Verzeichnis. Im Standardbetrieb ist keine Administratorrolle erforderlich.
    Nur bei AuditDays > 0: zusätzlich AuditLog.Read.All (Admin Consent) für die App
    und für den Benutzer z. B. die Entra-Rolle Reports Reader (Berichtsleser).

.DESCRIPTION
    Verwendet die interaktive Anmeldung der Microsoft Graph PowerShell. Ohne ClientId
    wird die Standardanwendung des SDK verwendet. Die Zustimmung zu User.ReadBasic.All
    hängt von den Einwilligungsrichtlinien des Mandanten ab. Gäste und eingeschränkte
    Konten können unvollständige Ergebnisse erhalten.

    Voraussetzung für assignedLabels laut Microsoft: Microsoft Entra ID P1.
    Installation in PowerShell ab 7.2:
        Install-Module Microsoft.Graph.Authentication -Scope CurrentUser

    Alle von Graph zurückgegebenen Teams zählen für die Quote. Nur Teams mit einer
    Label-ID werden exportiert. Fehlende Labeldaten werden separat gezählt.
    Die Berichte enthalten personenbezogene Daten. Vor dem Teilen Zugriff prüfen.

.PARAMETER CheckOnly
    Prüft den Import des Graph-Moduls und den Schreibzugriff auf den Ausgabeordner
    ohne Anmeldung und ohne Bericht. Erstellt fehlende Ordner und eine temporäre Prüfdatei.
.PARAMETER TenantId
    Mandanten-ID oder Domäne. Ohne Angabe entscheidet die interaktive Anmeldung.
.PARAMETER ClientId
    Optionale Anwendungs-ID einer eigenen App für die interaktive Anmeldung
    (öffentlicher Client mit den oben genannten delegierten Berechtigungen).
.PARAMETER TeamsOnly
    Aus Kompatibilitätsgründen akzeptiert. Der Bericht umfasst immer nur Teams.
.PARAMETER AuditDays
    0 (Standard) überspringt die Auditabfrage und fordert keine Auditberechtigung an.
    1 bis 365 durchsucht verfügbare Entra-Ereignisse. Aufbewahrung und protokollierte
    Felder begrenzen die Aussagekraft. Der letzte Treffer ist ein Hinweis auf eine
    Zuweisung. Ein fehlender Treffer sagt nichts über das Alter des Labels aus.
.PARAMETER OutputDirectory
    Ausgabeordner für beide Berichte. Fehlende Ordner werden angelegt.
    Alternativ CsvPath angeben.
.PARAMETER BatchSize
    Anzahl der Besitzerabfragen je Graph-Batch (1 bis 20).
.PARAMETER MaxRetries
    Zusätzliche Versuche bei HTTP 429, 503 und 504 nach der SDK-Verarbeitung.
.PARAMETER EnableCheckpoint
    Speichert Besitzer je Batch im Ausgabeordner. Die JSONL-Datei enthält Personendaten.
.PARAMETER ResumeFrom
    Lokale JSONL-Datei eines früheren Laufs. Übernimmt dessen Besitzerstand und
    erzeugt einen neuen Checkpoint. Nur eigene vertrauenswürdige Dateien verwenden.
.PARAMETER CsvPath
    Ziel für CSV und gleichnamige HTML-Datei. Standard ist das Benutzerprofil mit
    Zeitstempel im Dateinamen. Vorhandene Dateien werden nicht überschrieben.
.EXAMPLE
    ./Get-M365GroupLabels.ps1 -TenantId contoso.onmicrosoft.com
.EXAMPLE
    ./Get-M365GroupLabels.ps1 -TenantId contoso.onmicrosoft.com -AuditDays 30 -CsvPath ./Teams.csv
.OUTPUTS
    PSCustomObject pro Team mit bestätigtem Label.
.NOTES
    KI-Hinweis: Dieses Skript wurde mit OpenAI Codex entwickelt.
    Wartung: Die Graph-Abfrage liefert Berichtszeilen. Export-TeamReport definiert
    die Spalten beider Formate. Die HTML-Ansicht läuft lokal im Browser.
.LINK
    https://learn.microsoft.com/graph/api/group-list-owners
.LINK
    https://learn.microsoft.com/graph/api/resources/group
.LINK
    https://learn.microsoft.com/graph/api/directoryaudit-list
.LINK
    https://learn.microsoft.com/graph/permissions-reference
#>
[CmdletBinding()]
param(
    [switch]$CheckOnly,
    [string]$TenantId,
    [switch]$TeamsOnly,
    [ValidateRange(0,365)] [int]$AuditDays = 0,
    [string]$CsvPath,
    [string]$ClientId,
    [string]$OutputDirectory,
    [ValidateRange(1,20)] [int]$BatchSize = 20,
    [ValidateRange(0,10)] [int]$MaxRetries = 5,
    [switch]$EnableCheckpoint,
    [string]$ResumeFrom
)
$ErrorActionPreference = 'Stop'
if ($OutputDirectory -and $CsvPath) { throw 'OutputDirectory und CsvPath schließen sich aus.' }
if (!$CsvPath) {
    if (!$OutputDirectory) { $OutputDirectory = $HOME }
    $CsvPath = Join-Path $OutputDirectory ("Teams-Labels-" + (Get-Date -Format yyyyMMdd-HHmmss) + ".csv")
}
$constrained = $ExecutionContext.SessionState.LanguageMode -eq 'ConstrainedLanguage'
if ($constrained) {
    Write-Verbose 'ConstrainedLanguage aktiv. Die lokale Richtlinie muss das Graph-Modul zulassen.'
}
if ($CsvPath -notmatch '\.csv$') { throw 'Bitte einen CSV-Dateinamen angeben.' }
$directory = Split-Path -Path $CsvPath -Parent
if (!$directory) { $directory = '.' }

$htmlPath = $CsvPath -replace '\.csv$', '.html'
foreach ($path in $CsvPath,$htmlPath) {
    if (Test-Path -LiteralPath $path) { throw "Datei existiert bereits: $path" }
}
# Expliziter Import zeigt bei einem defekten oder blockierten Modul die konkrete Ursache.
$moduleName = 'Microsoft.Graph.Authentication'
$graphModule = Get-Module -Name $moduleName | Select-Object -First 1
if (!$graphModule) {
    $available = @(Get-Module -Name $moduleName -ListAvailable)
    if (!$available.Count) {
        throw "$moduleName ist in dieser PowerShell-Sitzung nicht auffindbar. Über die IT bereitstellen lassen oder bei freigegebener PSGallery ausführen: Install-Module $moduleName -Scope CurrentUser"
    }
    try {
        $graphModule = Import-Module -Name $moduleName -PassThru -ErrorAction Stop
    } catch {
        $paths = $available.Path -join [Environment]::NewLine
        throw "$moduleName gefunden, aber Import fehlgeschlagen.`n$paths`n$($_.Exception.Message)`nDetails in einer frischen PowerShell: Import-Module $moduleName -Verbose -ErrorAction Stop"
    }
}
foreach ($command in 'Connect-MgGraph','Get-MgContext','Invoke-MgGraphRequest') {
    if ($graphModule.ExportedCommands.Keys -notcontains $command) {
        throw "Das geladene Modul $($graphModule.Path) stellt $command nicht bereit. Import in einer neuen Sitzung prüfen."
    }
}

try {
    if (!(Test-Path -LiteralPath $directory -PathType Container)) {
        New-Item -Path $directory -ItemType Directory -Force | Out-Null
    }
    $directory = (Resolve-Path -LiteralPath $directory).ProviderPath
    if ($CheckOnly) {
        $probe = Join-Path $directory "teams-test-$([guid]::NewGuid()).tmp"
        $created = New-Item -Path $probe -ItemType File -ErrorAction Stop
        Remove-Item -LiteralPath $created.FullName -ErrorAction Stop
    }
} catch {
    throw "Ausgabeordner '$directory' konnte nicht angelegt oder geprüft werden. $($_.Exception.Message)"
}
if ($CheckOnly) {
    Write-Output "Sprachmodus: $($ExecutionContext.SessionState.LanguageMode)"
    Write-Output "PowerShell $($PSVersionTable.PSVersion)"
    Write-Output "Modul geladen: $moduleName $($graphModule.Version)"
    Write-Output "Modulpfad: $($graphModule.Path)"
    Write-Output "Ausgabeordner beschreibbar: $directory"
    Write-Output 'Lokale Prüfung erfolgreich. Keine Anmeldung oder Graph-Abfrage durchgeführt.'
    return
}
$base = 'https://graph.microsoft.com/v1.0'

# Graph kann den gesamten Request oder einzelne Antworten im Batch drosseln.
function Get-RetryDelay($Headers, [int]$Attempt) {
    $delay = @(2,4,8,16,32,64,120,120,120,120,120)[$Attempt]
    $value = [string]$Headers.'Retry-After'
    if ($value -match '^\d+$') { return (1, [int]$value | Measure-Object -Maximum).Maximum }
    if ($value) {
        try {
            $seconds = ((Get-Date -Date $value) - (Get-Date)).TotalSeconds
            if ($seconds -gt 0) { return [decimal]::Ceiling($seconds) }
        } catch { Write-Verbose 'Retry-After nicht lesbar.' }
    }
    return $delay
}

function Invoke-ReportRequest([string]$Uri, [string]$Body) {
    $options = @{
        Uri = $Uri
        Method = 'GET'
        OutputType = 'HttpResponseMessage'
        SkipHttpErrorCheck = $true
    }
    if ($Body) {
        $options.Method = 'POST'
        $options.Body = $Body
        $options.ContentType = 'application/json'
    }
    for ($attempt = 0; ; $attempt++) {
        if ($constrained) {
            # Im eingeschränkten Sprachmodus verarbeitet das SDK die HTTP-Antwort.
            $options.OutputType = 'Hashtable'
            $options.StatusCodeVariable = 'graphStatus'
            $options.ResponseHeadersVariable = 'graphHeaders'
            $graphStatus = $null
            $graphHeaders = $null
            $data = Invoke-MgGraphRequest @options
            if ($graphStatus -eq 200) { return $data }
            if ($graphStatus -notin 429,503,504 -or $attempt -ge $MaxRetries) {
                throw "Graph HTTP $graphStatus. SDK-Antwort prüfen."
            }
            $delay = Get-RetryDelay $graphHeaders $attempt
            Write-Warning "Graph HTTP $graphStatus. Neuer Versuch in $delay s."
            Start-Sleep -Seconds $delay
            continue
        }
        $response = Invoke-MgGraphRequest @options
        try {
            $code = [int]$response.StatusCode
            if ($code -eq 200) {
                $json = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
                return ConvertFrom-Json -InputObject $json -AsHashtable
            }
            if ($code -notin 429,503,504 -or $attempt -ge $MaxRetries) {
                throw "Graph HTTP $code nach $($attempt+1) Versuch(en)."
            }
            $delay = Get-RetryDelay @{'Retry-After'=[string]$response.Headers.RetryAfter} $attempt
        } finally {
            $response.Dispose()
        }
        Write-Warning "Graph HTTP $code. Neuer Versuch in $delay s."
        Start-Sleep -Seconds $delay
    }
}

# Antworten können in beliebiger Reihenfolge eintreffen. Die Gruppen-ID dient
# als Korrelations-ID. Nur fehlgeschlagene Teilanfragen erneut senden.
function Get-OwnerBatch([string[]]$Ids) {
    $pending = $Ids
    for ($attempt = 0; $pending.Count; $attempt++) {
        $requests = @(foreach ($id in $pending) {
            @{ id=$id; method='GET'; url="/groups/$id/owners?`$select=id,displayName,mail,userPrincipalName" }
        })
        $body = ConvertTo-Json -InputObject @{requests=$requests} -Depth 5 -Compress
        $batch = Invoke-ReportRequest "$base/`$batch" $body
        if (!$batch.responses) { throw 'Batch ohne Antworten. Ausführung abgebrochen.' }
        $byId = @{}
        foreach ($part in $batch.responses) { $byId[$part.id] = $part }
        $retry = @()
        $delay = 0.0
        foreach ($id in $pending) {
            $part = $byId[$id]
            if ($part.status -eq 401) { throw 'Anmeldung abgelaufen. Bitte erneut anmelden.' }
            if ((!$part -or $part.status -in 429,503,504) -and $attempt -lt $MaxRetries) {
                $retry += $id
                $wait = Get-RetryDelay $part.headers $attempt
                if ($wait -gt $delay) { $delay = $wait }
                continue
            }
            $state = 'Lesefehler'
            $owners = @()
            if ($part.status -eq 200 -and $null -ne $part.body.value) {
                # Folgeseiten vor dem Speichern vollständig lesen.
                $owners = @($part.body.value)
                if ($part.body.'@odata.nextLink') {
                    $owners += @(Get-GraphItems $part.body.'@odata.nextLink')
                }
                $state = 'OK'
                if (!$owners.Count) { $state = 'Keine zurueckgegeben' }
                elseif (($owners | Where-Object { !$_.displayName } | Select-Object -First 1)) { $state = 'Details unvollstaendig' }
            } else {
                Write-Warning "Besitzer $id nicht lesbar (HTTP $($part.status))."
            }
            @{
                Id = $id
                Status = $state
                Names = $(foreach ($owner in $owners) {
                    "$($owner.displayName) <$($owner.userPrincipalName ?? $owner.mail ?? $owner.id)>"
                }) -join ' | '
                Ids = $owners.id -join ' | '
            }
        }
        $pending = $retry
        if ($pending.Count) {
            Write-Warning "$($pending.Count) Teilanfragen werden in $delay s wiederholt."
            Start-Sleep -Seconds $delay
        }
    }
}

# Die erste Zeile bindet den lokalen Cache an Mandant, Konto und Anwendung.
# Der Gruppenbestand wird bei jedem Start neu gelesen. Nur Besitzer werden übernommen.
function Get-TeamOwners([string[]]$Ids, [string]$Directory) {
    $cache = @{}
    $context = Get-MgContext
    $identity = @{Version=1;Tenant=$context.TenantId;Account=$context.Account;Client=$context.ClientId}
    $file = $null
    if ($ResumeFrom) {
        Write-Warning 'Wiederaufnahme: Bereits gespeicherte Besitzer werden nicht erneut abgefragt.'
        $file = (Get-Item -LiteralPath $ResumeFrom).FullName
        $lines = @(Get-Content -LiteralPath $file -Encoding utf8)
        $header = ConvertFrom-Json -InputObject $lines[0]
        foreach ($key in $identity.Keys) {
            if ($header.$key -ne $identity[$key]) { throw "Checkpoint passt nicht zur Anmeldung ($key)." }
        }
        for ($i=1; $i -lt $lines.Count; $i++) {
            if (!$lines[$i]) { continue }
            try { $record = ConvertFrom-Json -InputObject $lines[$i] -ErrorAction Stop }
            catch {
                if ($i -lt $lines.Count-1) { throw }
                Write-Warning 'Unvollständige letzte Checkpoint-Zeile ignoriert.'
                break
            }
            if ($record.Id -and $record.Status -ne 'Lesefehler') { $cache[$record.Id] = $record }
        }
        $lines = $null
    }
    # Beim Fortsetzen entsteht eine neue Datei. Die Eingabedatei bleibt unverändert.
    $writer = $null
    try {
        if ($EnableCheckpoint -or $ResumeFrom) {
            $file = Join-Path $Directory "Teams-Owners-$([guid]::NewGuid()).jsonl"
            $writer = $true
            ConvertTo-Json -InputObject $identity -Compress | Out-File -LiteralPath $file -Encoding utf8 -NoClobber
            $Ids | ForEach-Object {
                if ($cache[$_]) { ConvertTo-Json -InputObject $cache[$_] -Compress }
            } | Out-File -LiteralPath $file -Encoding utf8 -Append
            Write-Host "Checkpoint: $file"
        }
        $todo = @(foreach ($id in $Ids) { if (!$cache[$id]) { $id } })
        $start = Get-Date
        for ($offset=0; $offset -lt $todo.Count; $offset += $BatchSize) {
            $last = $offset + $BatchSize - 1
            if ($last -ge $todo.Count) { $last = $todo.Count - 1 }
            $saved = @()
            $results = Get-OwnerBatch -Ids $todo[$offset..$last]
            foreach ($result in $results) {
                $cache[$result.Id] = $result
                if ($writer -and $result.Status -ne 'Lesefehler') {
                    $saved += ConvertTo-Json -InputObject $result -Compress
                }
            }
            if ($saved.Count) { Add-Content -LiteralPath $file -Value $saved -Encoding utf8 }
            $remaining = $todo.Count - $last - 1
            $done = $Ids.Count - $remaining
            $eta = [int](((Get-Date) - $start).TotalSeconds * $remaining / ($last+1))
            Write-Progress -Activity 'Besitzer lesen' -Status "$done / $($Ids.Count)" -SecondsRemaining $eta -PercentComplete (100*$done/$Ids.Count)
        }
    } finally {
        Write-Progress -Activity 'Besitzer lesen' -Completed
    }
    return $cache
}

function Get-GraphItems([string]$Uri) {
    while ($Uri) {
        $page = Invoke-ReportRequest -Uri $Uri
        if ($null -eq $page.value) { throw "Unerwartete Graph-Antwort bei $Uri" }
        $page.value
        $Uri = $page.'@odata.nextLink'
    }
}

# Die Exportfunktion benötigt keine Graph-Verbindung. Für Tests genügen lokale Zeilen.

function Export-TeamReport {
    param(
        [object[]]$Rows,
        [int]$Total,
        [int]$Unknown,
        [string]$TenantName,
        [int]$AuditDays,
        [string]$CsvPath,
        [string]$HtmlPath
    )
    $count = $rows.Count
    $ownerIssues = @($rows | Where-Object OwnerStatus -ne 'OK').Count
    $ownerNote = "Besitzerangaben prüfen: $ownerIssues"
    if ($ownerIssues) { Write-Warning $ownerNote }
    if ($ResumeFrom) { $ownerNote += ' · Enthält Besitzer aus einem früheren Lauf.' }
    $without = $total - $count - $unknown
    $percent = if ($total) { [decimal]::Round((100 * $count / $total), 1) } else { 0 }
    $rate = if ($total) { $percent.ToString('0.#',[cultureinfo]'de-DE') + ' %' } else { '–' }
    $width = $percent.ToString([cultureinfo]::InvariantCulture)
    # Reihenfolge und Anzeigenamen für CSV und HTML an einer Stelle pflegen.
    $fields = [ordered]@{
        Name='Team'; LabelName='Sensitivity Label'; Owners='Besitzer'; Description='Beschreibung'
        Mail='E-Mail'; Visibility='Sichtbarkeit'; OwnerStatus='Besitzerabfrage'
        GroupId='Gruppen-ID'; LabelId='Label-ID'; OwnerIds='Besitzer-IDs'
        TenantId='Mandant'; IsTeam='Team vorhanden'; LabelStatus='Labelstatus'
    }
    if ($AuditDays) {
        $fields.AuditStatus='Auditstatus'; $fields.AuditTimeUtc='Zeitpunkt (UTC)'
        $fields.AuditActor='Ausgeführt von'; $fields.AuditLabelId='Audit-Label-ID'; $fields.AuditEventId='Ereignis-ID'
    }
    $columns = [string[]]$fields.Keys
    $rows = @($rows | Sort-Object Name | Select-Object -Property $columns)
    if ($count) {
        # Nur die CSV-Kopie gegen Formelauswertung in Tabellenprogrammen schützen.
        $rows | ForEach-Object {
            $item = $_
            $changed = $false
            $safe = [ordered]@{}
            foreach ($column in $columns) {
                $value = $item.$column
                if ($value -is [string] -and $value -match '^\s*[=+@-]') { $value = "'" + $value; $changed = $true }
                $safe[$column] = $value
            }
            if ($changed) { ConvertFrom-Json -InputObject (ConvertTo-Json -InputObject $safe -Compress) }
            else { $item }
        } | Export-Csv -LiteralPath $CsvPath -Encoding utf8BOM -Delimiter ';' -NoTypeInformation -NoClobber
    } else {
        ($columns -join ';') | Out-File -LiteralPath $CsvPath -Encoding utf8BOM -NoClobber
    }

    function ConvertTo-HtmlText($Value) {
        if ([string]::IsNullOrWhiteSpace([string]$Value)) { return '–' }
        ([string]$Value).Replace('&','&amp;').Replace('<','&lt;').Replace('>','&gt;')
    }
    # EscapeHtml verhindert, dass Gruppentexte den script-Block beenden.
    # Spaltennamen nur einmal übertragen. Jede Datenzeile ist ein Array in Spaltenreihenfolge.
    $packed = @(foreach ($row in $rows) {
        ,@($row.PSObject.Properties.Value)
    })
    $payload = ConvertTo-Json -InputObject $packed -Depth 4 -Compress -EscapeHandling EscapeHtml
    $packed = $null
    $headings = ConvertTo-Json -InputObject $fields -Compress -EscapeHandling EscapeHtml
    $auditNote = if ($AuditDays) { "Auditzeitraum: $AuditDays Tage. Treffer sind Hinweise auf die letzte erkennbare Zuweisung." }
    @"
<!doctype html><html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Microsoft Teams · Sensitivity Labels</title>
<style>
*{box-sizing:border-box}
body{margin:0 auto;padding:clamp(12px,3vw,40px);max-width:1550px;background:#f5f7fa;color:#17324b;font:14px/1.45 system-ui}
small,dt,footer{color:#516579}h1{font-size:25px;margin:5px 0 16px}
section,nav,footer{display:flex;gap:12px;align-items:center;flex-wrap:wrap}
section{background:#12304c;color:white;border-radius:9px;padding:12px 18px;gap:1.5em}
strong{color:#74efd1;font-size:23px}progress{accent-color:#36c9a7;width:130px}
main{background:white;border:1px solid #d6e0e9;border-radius:9px;margin-top:18px}
nav,footer{padding:12px}input,select,button{font:inherit;color:inherit;background:white;border:1px solid #c9d6e1;border-radius:5px;padding:6px 10px;max-width:100%}
input{flex:1;min-width:180px}button,select{cursor:pointer}button:disabled{opacity:.45;cursor:default}
.wrap{overflow:auto;max-height:62vh}table{width:100%;min-width:760px;border-spacing:0;table-layout:fixed;text-align:left}
th{position:sticky;top:0;background:#e8eff5;z-index:1}th,td{padding:8px 12px;border-bottom:1px solid #e1e8ef}
td{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}th button,td button{border:none;background:none;padding:0;font-weight:600;text-align:left;width:100%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
td button{color:#095e91}button:hover:enabled{text-decoration:underline}tr:hover,td[colspan]{background:#f4f9fc}
mark{background:#def5ee;color:#075e50;padding:2px 7px;border-radius:4px}dl{white-space:pre-wrap;display:grid;grid-template-columns: minmax(135px,18%) 1fr;gap:5px;margin:8px;overflow-wrap:anywhere}dd{margin:0}
#status{margin-right:auto}th[aria-sort=ascending] button:after{content:' ↑'}th[aria-sort=descending] button:after{content:' ↓'}
</style></head><body>
<small>MICROSOFT TEAMS · $(ConvertTo-HtmlText $TenantName) · $(Get-Date -Format 'dd.MM.yyyy HH:mm')</small>
<h1>Abdeckung mit Sensitivity Labels</h1>
<section><strong>$rate</strong><progress aria-label="Abdeckung" max="100" value="$width"></progress>
<b>$count von $total Teams mit Label</b><span>Ohne Label: $without</span><span>Unbekannt: $unknown</span></section>
<main><nav><input id="query" type="search" aria-label="Teams durchsuchen" placeholder="Team, Besitzer, Beschreibung oder ID suchen">
<select id="label" aria-label="Sensitivity Label"><option value="">Alle Labels</option></select>
<button id="reset">Filter löschen</button></nav>
<div class="wrap"><table aria-label="Teams mit Label"><thead><tr>
<th style="width:26%"><button data-key="Name">Team</button></th>
<th style="width:22%"><button data-key="LabelName">Sensitivity Label</button></th>
<th style="width:25%"><button data-key="Owners">Besitzer</button></th>
<th><button data-key="Description">Beschreibung</button></th>
</tr></thead><tbody></tbody></table></div>
<footer><span id="status" role="status"></span><label>Pro Seite <select id="size"><option>25</option><option>50</option><option>100</option></select></label>
<button id="prev">Zurück</button><button id="next">Weiter</button></footer></main>
<p><small>$ownerNote<br>Teamnamen anklicken für alle Details. Die Quote bezieht sich immer auf die gesamte Organisation. $auditNote</small></p>
<noscript>Für die interaktive Liste bitte JavaScript aktivieren oder die CSV öffnen.</noscript>
<script>
const fields = $headings;
const columns = Object.keys(fields);
const rows = ($payload).map(values => Object.fromEntries(columns.map((name,i)=>[name,values[i]])));
const el = id => document.getElementById(id);
const query = el('query'), label = el('label'), body = document.querySelector('tbody');
const headers = document.querySelectorAll('th button');
const collator = new Intl.Collator('de',{numeric:true,sensitivity:'base'});
const index = new WeakMap();
let sortedBy;
const labelOf = r => r.LabelName || r.LabelId || 'Unbekannt';
for(const name of [...new Set(rows.map(labelOf))].sort(collator.compare)) label.add(new Option(name,name));
let page = 0, key = 'Name', direction = 1, results = [];
function add(parent,tag,text){
    const node = document.createElement(tag);
    node.textContent = text || '–';
    parent.append(node);
    return node;
}
// Nur die aktuelle Seite aufbauen. Details entstehen erst beim Öffnen.
function render(){
    const size = Number(el('size').value), start = page * size;
    body.replaceChildren();
    for(const r of results.slice(start,start+size)){
        const line = body.insertRow();
        const toggle = add(line.insertCell(),'button','▸  '+r.Name);
        toggle.title = r.Name;
        toggle.setAttribute('aria-expanded','false');
        add(line.insertCell(),'mark',labelOf(r)).title = labelOf(r);
        const owners = (r.Owners || '').split(' | ').filter(Boolean);
        const first = owners[0]?.replace(/\s+<[^>]+>$/,'') || r.OwnerStatus;
        const owner = line.insertCell();
        owner.textContent = first + (owners.length>1 ? '  (+'+(owners.length-1)+')' : '');
        owner.title = owners.join('\n');
        const desc = line.insertCell();
        desc.textContent = desc.title = r.Description || '–';
        let detail;
        toggle.onclick = () => {
            if(!detail){
                detail = body.insertRow(line.sectionRowIndex+1);
                const cell = detail.insertCell();
                cell.colSpan = 4;
                const list = document.createElement('dl');
                cell.append(list);
                for(const [field,title] of Object.entries(fields)){
                    add(list,'dt',title);
                    add(list,'dd',String(r[field] ?? '').split(' | ').join('\n'));
                }
            } else detail.hidden = !detail.hidden;
            toggle.textContent = (detail.hidden ? '▸  ' : '▾  ')+r.Name;
            toggle.setAttribute('aria-expanded',String(!detail.hidden));
        };
    }
    el('status').textContent = results.length ? (start+1)+'–'+Math.min(start+size,results.length)+' von '+results.length+' Teams' : 'Keine passenden Teams';
    el('prev').disabled = page===0;
    el('next').disabled = start+size>=results.length;
    document.querySelector('.wrap').scrollTop = 0;
}
// Filter ändern nur die Liste, nicht die mandantenweite Quote.
function refresh(){
    page = 0;
    const term = query.value.trim().toLowerCase();
    if(sortedBy!==key+direction){
        rows.sort((a,b) => direction * collator.compare(a[key] || '',b[key] || ''));
        sortedBy = key+direction;
    }
    results = rows.filter(r => {
        if(label.value && labelOf(r)!==label.value) return false;
        if(!term) return true;
        if(!index.has(r)) index.set(r,Object.values(r).join(' ').toLowerCase());
        return index.get(r).includes(term);
    });
    for(const h of headers) h.parentElement.setAttribute('aria-sort',h.dataset.key===key ? (direction===1?'ascending':'descending') : 'none');
    render();
}
for(const h of headers) h.onclick = () => {
    direction = key===h.dataset.key ? -direction : 1;
    key = h.dataset.key;
    refresh();
};
el('prev').onclick = () => {page--;render()};
el('next').onclick = () => {page++;render()};
el('reset').onclick = () => {query.value = label.value = '';refresh()};
let timer;
query.oninput = () => {clearTimeout(timer); timer=setTimeout(refresh,200)};
label.onchange = el('size').onchange = refresh;
refresh();
</script></body></html>
"@ | Out-File -LiteralPath $htmlPath -Encoding utf8 -NoClobber
    Write-Host "$count von $total Teams mit Label ($rate) | Ohne Label: $without | Unbekannt: $unknown"
    Write-Host "CSV: $CsvPath`nHTML: $htmlPath"
    $rows
}

# 1. Interaktiv anmelden. Audit ist ausdrücklich optional.
$auth = @{
    Scopes = @('Group.Read.All','User.ReadBasic.All')
    ContextScope = 'Process'
    NoWelcome = $true
}
if ($ClientId) { $auth.ClientId = $ClientId }
if ($TenantId) { $auth.TenantId = $TenantId }
if ($AuditDays) { $auth.Scopes += 'AuditLog.Read.All' }
Connect-MgGraph @auth | Out-Null
$tenant = (Get-MgContext).TenantId

# 2. Alle Teams vor der Labelprüfung zählen, damit die Bezugsgröße erhalten bleibt.
$filter = [uri]::EscapeDataString("groupTypes/any(g:g eq 'Unified')")
$fields = 'id,displayName,description,mail,visibility,resourceProvisioningOptions,assignedLabels'
$total = 0
$unknown = 0
$labels = @{}
$groups = @{}
Get-GraphItems "$base/groups?`$filter=$filter&`$select=$fields&`$top=999" | ForEach-Object {
    if ($_.resourceProvisioningOptions -contains 'Team') {
        $total++
        $ids = @($_.assignedLabels.labelId | Where-Object { $_ })
        if ($ids.Count) {
            $labels[$_.id] = $ids
            $groups[$_.id] = $_
        } elseif ($null -eq $_.assignedLabels -or $_.assignedLabels.Count) {
            $unknown++
        }
    }
}
Write-Host "$total Teams gefunden, davon $($groups.Count) mit Label."
# 3. Je Gruppe den jüngsten erfolgreichen Wechsel zur aktuellen Label-ID suchen.
# Graph liefert Ereignisse nicht zwingend in zeitlicher Reihenfolge.
$events = @{}
$auditState = 'Nicht abgefragt'
if ($AuditDays -and $labels.Count) {
    $since = [datetime]::UtcNow.AddDays(-$AuditDays).ToString('yyyy-MM-ddTHH:mm:ssZ')
    $filter = [uri]::EscapeDataString("activityDateTime ge $since and category eq 'GroupManagement'")
    $auditState = 'Kein Nachweis'
    try {
        Get-GraphItems "$base/auditLogs/directoryAudits?`$filter=$filter" | ForEach-Object {
            $entry = $_
            if ($entry.result -eq 'success') {
                foreach ($target in $entry.targetResources) {
                    $id = $target.id
                    if (!$id -or !$labels[$id]) { continue }
                    foreach ($change in $target.modifiedProperties) {
                        if ($change.displayName -notmatch 'label') { continue }
                        foreach ($labelId in $labels[$id]) {
                            $pattern = [regex]::Escape($labelId)
                            if ($change.newValue -notmatch $pattern -or $change.oldValue -match $pattern) { continue }
                            $time = ([datetime]$entry.activityDateTime).ToUniversalTime()
                            if ($events[$id] -and $events[$id].Time -ge $time) { continue }
                            $actor = $entry.initiatedBy
                            $events[$id] = @{
                                Time = $time
                                Actor = $actor.user.userPrincipalName ?? $actor.user.displayName ?? $actor.user.id ?? $actor.app.displayName ?? $actor.app.appId
                                Id = $entry.id
                                Label = $labelId
                            }
                        }
                    }
                }
            }
        }
    } catch {
        Write-Warning "Auditabfrage fehlgeschlagen: $_"
        $events.Clear()
        $auditState = 'Lesefehler'
    }
}

# 4. Besitzer nur für Teams im Export abfragen. Fehler pro Team ausweisen.
$ownerCache = Get-TeamOwners -Ids @($labels.Keys) -Directory $directory
$rows = @(foreach ($group in $groups.Values) {
    $id = $group.id
    $ownerInfo = $ownerCache[$id]
    $hit = $events[$id]
    $row = @{
        TenantId = $tenant
        GroupId = $id
        Name = $group.displayName
        IsTeam = $group.resourceProvisioningOptions -contains 'Team'
        Description = $group.description
        Mail = $group.mail
        Visibility = $group.visibility
        LabelStatus = 'Mit Label'
        LabelName = $group.assignedLabels.displayName -join ' | '
        LabelId = $labels[$id] -join ' | '
        OwnerStatus = $ownerInfo.Status
        Owners = $ownerInfo.Names
        OwnerIds = $ownerInfo.Ids
        AuditStatus = if ($hit) { 'Treffer' } elseif ($labels[$id]) { $auditState } else { 'Entfaellt' }
        AuditTimeUtc = if ($hit) { $hit.Time.ToString('o') }
        AuditActor = $hit.Actor
        AuditLabelId = $hit.Label
        AuditEventId = $hit.Id
    }
    if ($constrained) { ConvertFrom-Json -InputObject (ConvertTo-Json -InputObject $row -Compress) }
    else { [pscustomobject]$row }
})
$groups.Clear()
$ownerCache.Clear()
$labels.Clear()
$events.Clear()

$reportParameters = @{
    Rows       = $rows
    Total      = $total
    Unknown    = $unknown
    TenantName = $TenantId ? $TenantId : $tenant
    AuditDays  = $AuditDays
    CsvPath    = $CsvPath
    HtmlPath   = $htmlPath
}
Export-TeamReport @reportParameters
