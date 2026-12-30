#requires -Version 7.2
#requires -Modules Microsoft.Graph.Authentication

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
    [string]$TenantId,
    [switch]$TeamsOnly,
    [ValidateRange(0,365)] [int]$AuditDays = 0,
    [string]$CsvPath,
    [string]$ClientId
)
$ErrorActionPreference = 'Stop'
if (!$CsvPath) { $CsvPath = Join-Path $HOME ("Teams-Labels-" + (Get-Date -Format yyyyMMdd-HHmmss) + ".csv") }
$CsvPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($CsvPath)
if ([IO.Path]::GetExtension($CsvPath) -ine '.csv') { throw 'Bitte einen CSV-Dateinamen angeben.' }
$htmlPath = [IO.Path]::ChangeExtension($CsvPath, '.html')
foreach ($path in $CsvPath,$htmlPath) {
    if (Test-Path -LiteralPath $path) { throw "Datei existiert bereits: $path" }
}
$base = 'https://graph.microsoft.com/v1.0'

function Get-GraphItems([string]$Uri) {
    while ($Uri) {
        $page = Invoke-MgGraphRequest -Method GET -Uri $Uri -OutputType Hashtable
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
    $without = $total - $count - $unknown
    $percent = if ($total) { [Math]::Round(100 * $count / $total, 1) } else { 0 }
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
            $copy = $_.PSObject.Copy()
            foreach ($p in $copy.PSObject.Properties) {
                if ($p.Value -is [string] -and $p.Value -match '^\s*[=+@-]') { $p.Value = "'" + $p.Value }
            }
            $copy
        } | Export-Csv -LiteralPath $CsvPath -Encoding utf8BOM -Delimiter ';' -NoTypeInformation -NoClobber
    } else {
        ($columns -join ';') | Out-File -LiteralPath $CsvPath -Encoding utf8BOM -NoClobber
    }

    function ConvertTo-HtmlText($Value) {
        if ([string]::IsNullOrWhiteSpace([string]$Value)) { return '–' }
        [Net.WebUtility]::HtmlEncode([string]$Value)
    }
    # EscapeHtml verhindert, dass Gruppentexte den script-Block beenden.
    $payload = ConvertTo-Json -InputObject @($rows) -Depth 4 -Compress -EscapeHandling EscapeHtml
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
<p><small>Teamnamen anklicken für alle Details. Die Quote bezieht sich immer auf die gesamte Organisation. $auditNote</small></p>
<noscript>Für die interaktive Liste bitte JavaScript aktivieren oder die CSV öffnen.</noscript>
<script>
const rows = $payload;
const fields = $headings;
const el = id => document.getElementById(id);
const query = el('query'), label = el('label'), body = document.querySelector('tbody');
const headers = document.querySelectorAll('th button');
const collator = new Intl.Collator('de',{numeric:true,sensitivity:'base'});
const index = rows.map(r => Object.values(r).join(' ').toLowerCase());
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
    results = rows.filter((r,i) => (!label.value || labelOf(r)===label.value) && index[i].includes(term));
    results.sort((a,b) => direction * collator.compare(a[key] || '',b[key] || ''));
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
query.oninput = label.onchange = el('size').onchange = refresh;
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
$groups = @(Get-GraphItems "$base/groups?`$filter=$filter&`$select=$fields&`$top=999" |
    Where-Object { $_.resourceProvisioningOptions -contains 'Team' })
$total = $groups.Count
$unknown = 0

$labels = @{}
foreach ($group in $groups) {
    $ids = @($group.assignedLabels.labelId | Where-Object { $_ })
    if ($ids.Count) { $labels[$group.id] = $ids }
    elseif ($null -eq $group.assignedLabels -or $group.assignedLabels.Count) { $unknown++ }
}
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
                            $time = [datetimeoffset]$entry.activityDateTime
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
$i = 0
$rows = @(foreach ($group in $groups) {
    $id = $group.id
    if (!$labels[$id]) { continue }
    Write-Progress -Activity 'Besitzer lesen' -Status $group.displayName -PercentComplete (100 * $i++ / $labels.Count)
    $owners = @()
    $ownerState = 'OK'
    try {
        $owners = @(Get-GraphItems "$base/groups/$id/owners?`$select=id,displayName,mail,userPrincipalName")
        if (!$owners.Count) { $ownerState = 'Keine zurueckgegeben' }
        elseif ($owners.Where({ !$_.displayName },'First').Count) { $ownerState = 'Details unvollstaendig' }
    } catch {
        $ownerState = 'Lesefehler'
        Write-Warning "Besitzer $id : $_"
    }
    $hit = $events[$id]
    [pscustomobject]@{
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
        OwnerStatus = $ownerState
        Owners = ($owners | ForEach-Object {
            "$($_.displayName) <$($_.userPrincipalName ?? $_.mail ?? $_.id)>"
        }) -join ' | '
        OwnerIds = $owners.id -join ' | '
        AuditStatus = if ($hit) { 'Treffer' } elseif ($labels[$id]) { $auditState } else { 'Entfaellt' }
        AuditTimeUtc = if ($hit) { $hit.Time.UtcDateTime.ToString('o') }
        AuditActor = $hit.Actor
        AuditLabelId = $hit.Label
        AuditEventId = $hit.Id
    }
})
Write-Progress -Activity 'Besitzer lesen' -Completed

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
