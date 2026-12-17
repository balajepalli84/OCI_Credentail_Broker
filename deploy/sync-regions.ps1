param(
    [Parameter(Mandatory)][string]$Profile,
    [Parameter(Mandatory)][string]$TenancyId,
    [Parameter(Mandatory)][string]$BrokerCompartment,
    [Parameter(Mandatory)][string]$Region,
    [string]$ConfigFile = (Join-Path $HOME '.oci/config')
)
$ErrorActionPreference = 'Stop'
$options = @('--config-file', $ConfigFile, '--profile', $Profile, '--auth', 'security_token', '--region', $Region)
$response = & oci iam region-subscription list --tenancy-id $TenancyId @options
if ($LASTEXITCODE -ne 0) { throw 'Could not list subscriptions' }
$regions = @{}
foreach ($row in ($response | ConvertFrom-Json).data) {
    if ($row.status -ne 'READY') { continue }
    $name = $row.'region-name'
    $key = $row.'region-key'
    if ($name -cnotmatch '^[a-z0-9]+(-[a-z0-9]+)+-[0-9]+$' -or $key -cnotmatch '^[A-Z0-9]{3}$' -or $regions.ContainsValue($key)) {
        throw 'Unexpected region name or key'
    }
    $regions.Add($name, $key)
}
if (!$regions.ContainsKey($Region)) { throw 'The deployment region is missing from subscriptions' }
$table = @('--table-name-or-id','cb_meta','--compartment-id',$BrokerCompartment)
$doc = @{tenancy=$TenancyId; regions=$regions; synced_at=[DateTime]::UtcNow.ToString('o')}
$file = New-TemporaryFile
try {
    @{id='region-subscriptions'; doc=$doc} | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $file.FullName -Encoding utf8NoBOM
    $result = & oci nosql row update @table --force --value ('file://' + $file.FullName) @options
    if ($LASTEXITCODE -ne 0) { throw 'Region snapshot write failed' }
    $saved = & oci nosql row get @table --key id:region-subscriptions --consistency ABSOLUTE @options
    if ($LASTEXITCODE -ne 0) { throw 'Region snapshot read failed' }
    $actual = ($saved | ConvertFrom-Json -AsHashtable).data.value.doc
    if ($actual.tenancy -ne $TenancyId -or $actual.regions.Count -ne $regions.Count) { throw 'Snapshot mismatch' }
    foreach ($name in $regions.Keys) {
        if ($actual.regions[$name] -cne $regions[$name]) { throw 'Region key mismatch' }
    }
    Write-Output "Verified $($regions.Count) ready regions in cb_meta."
} finally {
    Remove-Item -LiteralPath $file.FullName
}
