param(
	[Parameter(Mandatory = $true)][string] $OutputPath
)

$ErrorActionPreference = 'Stop'
$now = Get-Date
$dateKey = $now.ToString('yyyyMMdd', [System.Globalization.CultureInfo]::InvariantCulture)
if ([string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
	throw 'LOCALAPPDATA is required to store the daily build counter.'
}
$counterDirectory = Join-Path $env:LOCALAPPDATA 'MemInspUI\BuildVersionCounters'
$counterPath = Join-Path $counterDirectory ("BuildCounter_{0}.txt" -f $dateKey)
$mutex = New-Object System.Threading.Mutex($false, 'Local\MemInspUI.BuildVersionCounter')
$locked = $false
try {
	try {
		$locked = $mutex.WaitOne([TimeSpan]::FromSeconds(60))
	} catch [System.Threading.AbandonedMutexException] {
		$locked = $true
	}
	if (-not $locked) { throw 'Timed out waiting for the build version counter.' }
	New-Item -ItemType Directory -Path $counterDirectory -Force | Out-Null
	$counter = 0
	if (Test-Path -LiteralPath $counterPath) {
		$raw = Get-Content -LiteralPath $counterPath -Raw
		if (-not [int]::TryParse($raw.Trim(), [ref]$counter) -or $counter -lt 0) {
			throw "Invalid build counter contents at $counterPath"
		}
	}
	if ($counter -ge 65535) { throw "Build counter exceeded version component limit (65535) for $dateKey." }
	$counter++
	Set-Content -LiteralPath $counterPath -Value $counter -Encoding ASCII

	$versionNumeric = '{0},{1},{2},{3}' -f $now.Year, $now.Month, $now.Day, $counter
	$versionString = '{0}.{1}.{2}.{3}' -f $now.Year, $now.Month, $now.Day, $counter
	$content = @(
		"#define VER_FILEVERSION $versionNumeric"
		"#define VER_FILEVERSION_STR `"$versionString`""
		"#define VER_PRODUCTVERSION $versionNumeric"
		"#define VER_PRODUCTVERSION_STR `"$versionString`""
	) -join "`r`n"
	$directory = Split-Path -Parent $OutputPath
	if (-not [string]::IsNullOrWhiteSpace($directory)) {
		New-Item -ItemType Directory -Path $directory -Force | Out-Null
	}
	Set-Content -LiteralPath $OutputPath -Value $content -Encoding ASCII
} finally {
	if ($locked) { $mutex.ReleaseMutex() }
	$mutex.Dispose()
}
