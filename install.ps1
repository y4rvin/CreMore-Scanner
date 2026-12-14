param([switch]$Check)
# ASCII source also runs under Windows PowerShell 5.1.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Set-Location -LiteralPath $PSScriptRoot
$script:Ready = $true
function Report([string]$State, [string]$Code, [string]$Value = '') {
    $line = "$State $Code"
    if ($Value) { $line += " $Value" }
    Write-Output $line
    if ($State -eq 'FAIL') { $script:Ready = $false }
}
function Stop-Install([string]$Code) { Report FAIL $Code; Write-Output 'NOT_READY'; exit 1 }
# docker compose writes progress to stderr. Windows PowerShell 5.1 turns each redirected native stderr line into an error
# record, and under 'Stop' the first progress line would end the install; only the exit code decides.
function Invoke-Compose { $ErrorActionPreference = 'Continue'; & docker compose @args }
$envPath = Join-Path $PSScriptRoot '.env'
if ((Test-Path -LiteralPath $envPath) -and
    ((Get-Item -LiteralPath $envPath).Attributes -band [IO.FileAttributes]::ReparsePoint)) { Stop-Install CONFIG_ENV_INVALID }
try { $script:EnvText = if (Test-Path -LiteralPath $envPath -PathType Leaf) { [IO.File]::ReadAllText($envPath) } else { '' } }
catch { Stop-Install CONFIG_ENV_INVALID }
function Setting([string]$Name, [string]$Default = '') {
    $value = [Environment]::GetEnvironmentVariable($Name, 'Process')
    if (-not $value) {
        $matches = [regex]::Matches($script:EnvText, ('(?m)^\s*' + [regex]::Escape($Name) + '=([^\r\n]*)'))
        if ($matches.Count) { $value = $matches[$matches.Count - 1].Groups[1].Value.Trim().Trim('"').Trim("'") }
    }
    if ($value) { return $value }
    return $Default
}
# Write .env as LF without a BOM: a temporary file in the same folder, then an atomic replace (the first write moves it in).
function Write-EnvText([string]$Text) {
    $temporaryEnv = Join-Path $PSScriptRoot ('.env.' + [Guid]::NewGuid().ToString('N') + '.tmp')
    try {
        [IO.File]::WriteAllText($temporaryEnv, $Text, [Text.UTF8Encoding]::new($false))
        if (Test-Path -LiteralPath $envPath) { [IO.File]::Replace($temporaryEnv, $envPath, [NullString]::Value) }
        else { [IO.File]::Move($temporaryEnv, $envPath) }
    } finally { if (Test-Path -LiteralPath $temporaryEnv) { Remove-Item -LiteralPath $temporaryEnv } }
    $script:EnvText = $Text
}
# Whether this host gets an IMDSv2 token within one second (an EC2 instance). No proxy, no redirect.
function Test-Imds {
    try {
        $request = [Net.HttpWebRequest]::Create('http://169.254.169.254/latest/api/token')
        $request.Method = 'PUT'; $request.Proxy = $null; $request.AllowAutoRedirect = $false; $request.Timeout = 1000
        $request.ContentLength = 0
        $request.Headers.Add('X-aws-ec2-metadata-token-ttl-seconds', '60')
        $response = $request.GetResponse()
        try { return ([int]$response.StatusCode -eq 200) } finally { $response.Close() }
    } catch { return $false }
}
# The host reaches instance metadata but the api container does not: the instance's response hop limit is 1 (a container is
# one more hop). The script does not change it.
function Test-HopLimit {
    if ((Setting AWS_EC2_METADATA_DISABLED 'true') -ne 'false' -or -not (Test-Imds)) { return }
    $probe = "import urllib.request as u; u.build_opener(u.ProxyHandler({})).open(u.Request('http://169.254.169.254/latest/api/token', method='PUT', headers={'X-aws-ec2-metadata-token-ttl-seconds': '60'}), timeout=2)"
    $null = Invoke-Compose @composeFiles exec -T api python -c $probe 2>$null
    if ($LASTEXITCODE -ne 0) {
        Report WARN EC2_METADATA_HOP_LIMIT
        Write-Output '  -> Set the instance metadata hop limit to 2: aws ec2 modify-instance-metadata-options --instance-id <ID> --http-put-response-hop-limit 2'
    }
}
# The console address: this server's plain loopback address, or the HTTPS front (PUBLIC_HOST, else CREMORE_BIND_ADDRESS) when
# the console is opened on an internal address.
function Write-ConsoleAddress {
    $bind = Setting CREMORE_BIND_ADDRESS '127.0.0.1'
    if ($bind -match '^(127\.|::1$|\[::1\]$)') { Write-Output "http://127.0.0.1:$consolePort"; return }
    $hostName = Setting PUBLIC_HOST $bind
    if ($hostName.Contains(':')) { $hostName = "[$hostName]" }
    Write-Output 'The CreMore console and API have no sign-in. Do not open them outside the internal network (to the internet).'
    if ((Setting PUBLIC_TLS 'internal') -ne 'files') { Write-Output 'Browsers warn about the certificate once - to stop it, see docs/onboarding/onprem.md' }
    Write-Output "https://$hostName"
}
function Port([string]$Name, [string]$Default) {
    $value = Setting $Name $Default
    if ($value -notmatch '^[0-9]{1,5}$' -or [int]$value -lt 1 -or [int]$value -gt 65535) { Stop-Install CONFIG_PORT_INVALID }
    return [int]$value
}
$consolePort = Port CONSOLE_PORT 3100
$apiPort = Port API_PORT 18080
$ports = @($consolePort, $apiPort)
# The .env setting that moves a host port (a second install on this server picks other values)
function Get-PortKey([int]$Number) { if ($Number -eq $consolePort) { 'CONSOLE_PORT' } else { 'API_PORT' } }
# Image names follow the Compose project name. deploy/compose/setup.yml is not next to .env, so pass the name on.
$projectName = Setting COMPOSE_PROJECT_NAME
if ($projectName) { $env:COMPOSE_PROJECT_NAME = $projectName }
# This server's Compose files. COMPOSE_FILE (split servers) is read by Compose itself. Otherwise a company
# PostgreSQL (database host other than the bundled db) uses the management role file without the bundled database.
$composeFiles = @()
if (-not (Setting COMPOSE_FILE) -and (Setting CREMORE_DATABASE_URL) -match '^[^:/?#]+://(?:[^@/?#]*@)?(\[[^\]]*\]|[^:/?#]+)' -and $Matches[1] -ne 'db') {
    $composeFiles = @('-f', 'compose.management.yml')
}

function Set-BuildArguments {
    $script:buildArgs = @('--build')
    $script:setupBuildArgs = @('--build')
    $script:setupFiles = @('-f', 'deploy/compose/setup.yml')
    $separator = Setting COMPOSE_PATH_SEPARATOR ';'
    $paths = (Setting COMPOSE_FILE).Split([string[]]@($separator), [StringSplitOptions]::None)
    foreach ($file in $paths) {
        if (($file.Replace('\', '/') -split '/')[-1] -eq 'compose.release.yml') {
            $script:buildArgs = @('--no-build', '--pull', 'always')
        }
    }
    if ($script:buildArgs -contains '--no-build') {
        $script:setupBuildArgs = @('--pull', 'always')
        $script:setupFiles += @('-f', 'deploy/compose/setup.release.yml')
        $image = Setting CREMORE_SETUP_IMAGE
        if (-not $image) {
            Write-Output 'Release image installation requires CREMORE_SETUP_IMAGE'
            Stop-Install CONFIG_ENV_INVALID
        }
        $env:CREMORE_SETUP_IMAGE = $image
    }
}
Set-BuildArguments

# Verify the release's signed Compose bytes before any Docker command. The setup image must be
# the worker digest in the same signed overlay; a mutable image tag is not an installation input.
function Test-ReleaseAssets {
    if ($script:buildArgs -notcontains '--no-build') { return }
    if (-not (Get-Command cosign -ErrorAction SilentlyContinue)) { Stop-Install RELEASE_COSIGN_REQUIRED }
    $identity = Setting CREMORE_RELEASE_CERT_IDENTITY
    $issuer = Setting CREMORE_RELEASE_CERT_ISSUER 'https://token.actions.githubusercontent.com'
    $separator = Setting COMPOSE_PATH_SEPARATOR ';'
    $paths = (Setting COMPOSE_FILE).Split([string[]]@($separator), [StringSplitOptions]::None)
    $mainSeen = $false
    foreach ($file in $paths) {
        $base = ($file.Replace('\', '/') -split '/')[-1]
        if ($base -notmatch '^compose\.release(?:\.[A-Za-z0-9_-]+)?\.yml$') { continue }
        $directory = Split-Path -Path $file -Parent
        if (-not $directory) { $directory = '.' }
        $sums = Join-Path $directory 'SHA256SUMS'
        $bundle = Join-Path $directory 'SHA256SUMS.bundle.json'
        if (-not (Test-Path -LiteralPath $file -PathType Leaf) -or
            -not (Test-Path -LiteralPath $sums -PathType Leaf) -or
            -not (Test-Path -LiteralPath $bundle -PathType Leaf)) { Stop-Install RELEASE_ASSET_MISSING }
        $ErrorActionPreference = 'Continue'
        if ($identity) {
            $null = & cosign verify-blob $sums --bundle $bundle `
                --certificate-identity $identity --certificate-oidc-issuer $issuer 2>$null
        } else {
            $null = & cosign verify-blob $sums --bundle $bundle `
                --certificate-identity-regexp '^https://github.com/y4rvin/CreMore-Scanner/\.github/workflows/release\.yml@refs/heads/main$' `
                --certificate-oidc-issuer https://token.actions.githubusercontent.com 2>$null
        }
        if ($LASTEXITCODE -ne 0) { Stop-Install RELEASE_SIGNATURE_INVALID }
        $lines = [regex]::Matches([IO.File]::ReadAllText((Resolve-Path -LiteralPath $sums)), '(?m)^([a-f0-9]{64})  ([^\r\n]+)$')
        $matching = @($lines | Where-Object { $_.Groups[2].Value -ceq $base })
        if ($matching.Count -ne 1) { Stop-Install RELEASE_CHECKSUM_MISSING }
        $actual = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actual -cne $matching[0].Groups[1].Value) { Stop-Install RELEASE_CHECKSUM_INVALID }
        if ($base -eq 'compose.release.yml') {
            $mainSeen = $true
            $worker = [regex]::Match([IO.File]::ReadAllText((Resolve-Path -LiteralPath $file)), '(?m)^  worker:\r?\n    image: ([^\r\n]+)')
            if (-not $worker.Success -or (Setting CREMORE_SETUP_IMAGE) -cne $worker.Groups[1].Value) {
                Stop-Install RELEASE_SETUP_IMAGE_MISMATCH
            }
        }
    }
    if (-not $mainSeen) { Stop-Install RELEASE_ASSET_MISSING }
    Report OK RELEASE_ASSETS_VERIFIED
}
Test-ReleaseAssets

# The bundled database volume of this install's Compose files, if they have one (Compose rule: COMPOSE_PROJECT_NAME, else the
# files' name: cremore).
function Get-DatabaseVolume {
    $ErrorActionPreference = 'Continue'
    $volumes = @(& docker compose @composeFiles config --volumes 2>$null)
    if ($LASTEXITCODE -ne 0 -or $volumes -notcontains 'postgres-data') { return '' }
    return "$(Setting COMPOSE_PROJECT_NAME 'cremore')_postgres-data"
}
function Write-DatabaseHelp([string]$Volume) {
    Write-Output "  -> The database volume $Volume belongs to an earlier CreMore install and keeps that install's database password."
    Write-Output '  -> To keep that data: run CreMore from the earlier install folder, or copy its secrets/ folder (with POSTGRES_PASSWORD) here.'
    Write-Output '  -> To start a new install: add a different COMPOSE_PROJECT_NAME to .env (for example COMPOSE_PROJECT_NAME=cremore2) and run this again.'
    Write-Output "  -> Removing the volume (docker volume rm $Volume) deletes all of its data for good."
}
# No database password file here yet (a new install) but a database volume of the same name exists: the database keeps that
# volume's earlier password and refuses the new one. The volume is left alone; only the cause and the fixes are shown.
function Test-DatabaseVolume {
    if (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'secrets/POSTGRES_PASSWORD') -PathType Leaf) { return }
    $volume = Get-DatabaseVolume
    if (-not $volume) { return }
    $ErrorActionPreference = 'Continue'
    $null = & docker volume inspect $volume 2>$null
    if ($LASTEXITCODE -ne 0) { return }
    Report FAIL DATABASE_VOLUME_EXISTS $volume
    Write-DatabaseHelp $volume
}
# Whether the api container keeps restarting because the database refuses its password (only the end of its log; nothing printed).
function Test-DatabasePasswordRejected {
    $ErrorActionPreference = 'Continue'
    return (@(& docker compose @composeFiles logs --no-color --tail 100 api 2>&1) -join "`n").Contains('password authentication failed')
}

# Relay only the check container's lines (<state> <code> <target>) and the fix lines under them ("  -> ...");
# no check line at all means the check did not run.
function Write-PreflightLines([string]$Service, $Lines) {
    $found = @($Lines | Where-Object { "$_" -cmatch '^((OK|WARN|TODO|FAIL) [A-Z0-9_]+( |$)|  -> )' })
    if (-not @($found | Where-Object { "$_" -cmatch '^(OK|WARN|TODO|FAIL) ' }).Count) { Report FAIL PREFLIGHT_UNAVAILABLE $Service; return }
    foreach ($line in $found) {
        Write-Output "$line"
        if ("$line".StartsWith('FAIL ')) { $script:Ready = $false }
    }
}
# Company infrastructure check (-Check): run this server's service containers once in check mode (services are not started).
function Invoke-Preflight {
    $ErrorActionPreference = 'Continue'  # docker compose writes progress to stderr
    # Server identity (AWS IAM Roles Anywhere): keys, certificates, chain, signing helper SHA-256, mounted files, .env (offline setup container)
    if (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'secrets/identity/identity.json')) {
        $lines = @(& docker compose @setupFiles run --rm -T setup cremore-setup /project --identity check 2>$null)
        Write-PreflightLines 'identity' $lines
    }
    $services = @(& docker compose @composeFiles config --services 2>$null)
    if ($LASTEXITCODE -ne 0) { Report FAIL PREFLIGHT_UNAVAILABLE compose; return }
    if ($services -contains 'api') {
        $lines = @(& docker compose @composeFiles run --rm --no-deps -T api python -m cremore.main_preflight 2>$null)
        Write-PreflightLines 'api' $lines
    }
}

function Test-ComposeVersion {
    try {
        $minimum = [version]([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'deploy/compose/min-version')).Trim())
        $version = (& docker compose version --short 2>$null | Out-String).Trim()
        if ($LASTEXITCODE -ne 0 -or $version -cnotmatch '^v?([0-9]+\.[0-9]+\.[0-9]+)([-+][0-9A-Za-z.+-]+)?$') { return $false }
        $number = [version]$Matches[1]
        return ($number -gt $minimum -or ($number -eq $minimum -and $Matches[2] -notlike '-*'))
    } catch { return $false }
}
# Compose 5 builds only through buildx bake, and buildx before deploy/compose/min-buildx-version joined the absolute Windows
# Dockerfile path onto the project folder (failed to evaluate path "C:\...\C:\...\Dockerfile"). Release images are not built.
function Test-BuildxVersion {
    if ($script:buildArgs -contains '--no-build') { return }
    $ErrorActionPreference = 'Continue'
    $text = (& docker buildx version 2>$null | Out-String).Trim()
    if ($LASTEXITCODE -eq 0) {
        if ($text -notmatch '(?:^|\s)(v?([0-9]+\.[0-9]+\.[0-9]+)\S*)') { Report WARN BUILDX_VERSION_UNKNOWN; return }
        $minimum = [version]([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'deploy/compose/min-buildx-version')).Trim())
        if ([version]$Matches[2] -ge $minimum) { Report OK BUILDX_SUPPORTED; return }
        Report FAIL BUILDX_TOO_OLD $Matches[1]
    } else { Report FAIL BUILDX_TOO_OLD }
    Write-Output '  -> Update Docker Desktop (Settings > Software updates). If you installed docker-compose separately in .docker\cli-plugins, rename it so Docker Desktop''s matching Compose is used.'
}

function Test-Install {
    $script:Ready = $true
    $dockerRunning = $false
    try {
        $null = & docker info 2>$null
        if ($LASTEXITCODE -ne 0) { throw 'unavailable' }
        Report OK DOCKER_RUNNING
        $dockerRunning = $true
    } catch { Report FAIL DOCKER_NOT_RUNNING }
    if (Test-ComposeVersion) { Report OK COMPOSE_SUPPORTED } else { Report FAIL COMPOSE_TOO_OLD }
    Test-BuildxVersion
    try {
        $memory = (& docker info --format '{{.MemTotal}}' 2>$null | Out-String).Trim()
        if ($LASTEXITCODE -ne 0 -or $memory -notmatch '^[0-9]+$' -or [long]$memory -lt 8GB) { throw 'memory' }
        Report OK DOCKER_MEMORY_OK
    } catch { Report FAIL DOCKER_MEMORY_LOW }
    try {
        $drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($PSScriptRoot))
        if ($drive.AvailableFreeSpace -lt 10GB) { throw 'disk' }
        Report OK DISK_OK
    } catch { Report FAIL DISK_LOW }
    $listening = @()
    try {
        $listening = @(Get-NetTCPConnection -State Listen -ErrorAction Stop | Select-Object -ExpandProperty LocalPort)
        # Ports published by this install's own running containers (-Check after docker compose up -d) are not taken by another program
        $own = @(& docker compose @composeFiles ps --status running --format '{{range .Publishers}}{{.PublishedPort}} {{end}}' 2>$null |
            ForEach-Object { "$_".Split(' ') } | Where-Object { $_ })
        $busy = @($ports | Where-Object { $listening -contains $_ -and $own -notcontains "$_" } | Select-Object -Unique)
        foreach ($number in $busy) {
            Report FAIL PORT_IN_USE "$number"
            Write-Output "  -> Another program (for example another CreMore install) uses port $number. Set a free port in .env, for example $(Get-PortKey $number)=<port>, and run this again."
        }
        if (-not $busy.Count) { Report OK PORTS_FREE }
    } catch { Report FAIL PORT_CHECK_UNAVAILABLE }
    try {
        $lines = @(& netsh interface ipv4 show excludedportrange protocol=tcp 2>$null)
        if ($LASTEXITCODE -ne 0 -or -not ($lines -match '-{3,}')) { throw 'netsh' }
        $ranges = @()
        foreach ($line in $lines) {
            if ($line -match '^\s*([0-9]+)\s+([0-9]+)\s*\*?\s*$') {
                $start = [int]$Matches[1]; $end = [int]$Matches[2]
                if ($start -lt 1 -or $end -gt 65535 -or $start -gt $end) { throw 'range' }
                $ranges += ,@($start, $end)
            }
        }
        $encoded = (@($ranges | ForEach-Object { "$_".Replace(' ', '-') } | Select-Object -Unique) -join ',')
        $text = $script:EnvText -replace "`r`n", "`n"
        $text = [regex]::Replace($text, '(?m)^HYPERV_EXCLUDED_PORT_RANGES=[^\n]*(\n|$)', '')
        $text = $text.TrimEnd("`n") + "`nHYPERV_EXCLUDED_PORT_RANGES=$encoded`n"
        Write-EnvText $text
        $conflicts = 0
        foreach ($number in ($ports | Select-Object -Unique)) {
            foreach ($range in $ranges) {
                if ($number -ge $range[0] -and $number -le $range[1]) {
                    Report FAIL HYPERV_PORT_RESERVED "$number $($range[0])-$($range[1])"
                    $conflicts++
                    $key = Get-PortKey $number
                    for ($candidate = $number + 20; $candidate -le 65535; $candidate += 20) {
                        $reserved = @($ranges | Where-Object { $candidate -ge $_[0] -and $candidate -le $_[1] }).Count
                        if (-not $reserved -and $ports -notcontains $candidate -and $listening -notcontains $candidate) { Write-Output "$key=$candidate"; break }
                    }
                    break
                }
            }
        }
        if (-not $conflicts) { Report OK HYPERV_PORTS_FREE }
    } catch { Report FAIL HYPERV_CHECK_FAILED }
    $bad = $false
    $files = @($envPath, (Join-Path $PSScriptRoot 'docker-compose.yml'))
    # 서버 역할별 파일(compose.*.yml)도 본다
    $files += @(Get-ChildItem -LiteralPath $PSScriptRoot -Filter 'compose.*.yml' -File | Select-Object -ExpandProperty FullName)
    $files += @(Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'deploy/compose') -Recurse -Filter '*.yml' -File | Select-Object -ExpandProperty FullName)
    foreach ($file in $files) {
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { continue }
        $raw = [IO.File]::ReadAllBytes($file)
        if ($raw -contains 13 -or ($file -eq $envPath -and $raw.Length -ge 3 -and $raw[0] -eq 239 -and $raw[1] -eq 187 -and $raw[2] -eq 191)) {
            Report FAIL CRLF_FOUND $file
            $bad = $true
        }
    }
    if ($bad) { Write-Output 'Set git config core.autocrlf false and save files with LF.' } else { Report OK LINE_ENDINGS_LF }
    if ($PSScriptRoot.Length -gt 120) { Report FAIL PATH_TOO_LONG } else { Report OK PATH_LENGTH_OK }
    $secretsReady = $true
    $names = @('FINGERPRINT_KEY','POSTGRES_PASSWORD','SEALING_KEY','AUDIT_CHAIN_KEY','PRIVATE_CA')
    foreach ($name in $names) {
        if (-not (Test-Path -LiteralPath (Join-Path $PSScriptRoot "secrets/$name") -PathType Leaf)) { $secretsReady = $false }
    }
    if ($secretsReady) { Report OK SETUP_READY } else { Report FAIL SETUP_NOT_RUN }
    Test-DatabaseVolume
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    foreach ($hostName in @('ghcr.io','registry-1.docker.io','cgr.dev')) {
        $connected = $false
        try {
            $options = @{ Uri = "https://$hostName/"; Method = 'Head'; UseBasicParsing = $true; TimeoutSec = 10; MaximumRedirection = 0 }
            $proxyUrl = [Environment]::GetEnvironmentVariable('HTTPS_PROXY', 'Process')
            if ($proxyUrl) {
                $uri = [Uri]$proxyUrl
                $options.Proxy = $uri.GetLeftPart([UriPartial]::Authority)
                if ($uri.UserInfo) {
                    $parts = $uri.UserInfo.Split([char[]]':', 2)
                    $password = if ($parts.Count -eq 2) { [Uri]::UnescapeDataString($parts[1]) } else { '' }
                    $secure = [Security.SecureString]::new()
                    foreach ($character in $password.ToCharArray()) { $secure.AppendChar($character) }
                    $secure.MakeReadOnly()
                    $options.ProxyCredential = [Management.Automation.PSCredential]::new([Uri]::UnescapeDataString($parts[0]), $secure)
                }
            }
            $null = Invoke-WebRequest @options
            $connected = $true
        } catch { $connected = $null -ne $_.Exception.Response -and [int]$_.Exception.Response.StatusCode -ne 407 }
        if ($connected) { Report OK REGISTRY_REACHABLE $hostName } else { Report FAIL REGISTRY_UNREACHABLE $hostName }
    }
    if ($composeFiles.Count) { Report OK COMPOSE_COMPANY_DATABASE }
    if ($Check -and $secretsReady -and $dockerRunning) { Invoke-Preflight }
    if ($script:Ready) { Write-Output 'READY' } else { Write-Output 'NOT_READY' }
}

if (-not $Check) {
    # The volume check and setup both need a running engine (Docker Desktop may still be starting)
    try { $null = & docker info 2>$null; $engine = $LASTEXITCODE -eq 0 } catch { $engine = $false }
    if (-not $engine) {
        Report FAIL DOCKER_NOT_RUNNING
        Write-Output '  -> Start Docker Desktop and wait until it shows Engine running, then run this again.'
        Write-Output 'NOT_READY'; exit 1
    }
    if (-not (Test-ComposeVersion)) { Stop-Install COMPOSE_TOO_OLD }
    # Only a failure is shown here; the checks after setup report the buildx line again
    $buildx = @(Test-BuildxVersion)
    if ($buildx -like 'FAIL *') { $buildx; Write-Output 'NOT_READY'; exit 1 }
    Test-DatabaseVolume
    if (-not $script:Ready) { Write-Output 'NOT_READY'; exit 1 }
    # In a terminal, setup asks the install questions (the address to open the console and API on).
    # Without one (CI, automation) it asks nothing (-T) and its output is dropped; the answers then come from .env.
    # For an internal address setup adds the HTTPS front to COMPOSE_FILE.
    $interactive = [Environment]::UserInteractive -and -not [Console]::IsInputRedirected -and -not [Console]::IsOutputRedirected
    try {
        if ($interactive) { Invoke-Compose @setupFiles run --rm @setupBuildArgs setup }
        else { $null = Invoke-Compose @setupFiles run --rm @setupBuildArgs -T setup 2>$null }
        if ($LASTEXITCODE -ne 0) { throw 'setup' }
    } catch { Stop-Install SETUP_FAILED }
    $script:EnvText = [IO.File]::ReadAllText($envPath)
    Set-BuildArguments
}
try { Test-Install } catch { Stop-Install CONFIG_ENV_INVALID }
if (-not $script:Ready) { exit 1 }
if ($Check) { exit 0 }
# On an EC2 server, the first install turns on the instance role (no overlay, no restart). A value already in .env or the
# environment stays. Container access is checked after start-up.
if (-not (Setting AWS_EC2_METADATA_DISABLED '') -and (Test-Imds)) {
    try { Write-EnvText (($script:EnvText -replace "`r`n", "`n").TrimEnd("`n") + "`nAWS_EC2_METADATA_DISABLED=false`n") }
    catch { Stop-Install CONFIG_ENV_INVALID }
    Report OK AWS_EC2_INSTANCE_ROLE
}
Write-Output 'Starting services (the first build can take several minutes)...'
try {
    $null = Invoke-Compose @composeFiles up @buildArgs -d 2>$null
    if ($LASTEXITCODE -ne 0) { throw 'up' }
} catch { Stop-Install COMPOSE_UP_FAILED }
Write-Output 'Waiting for the API (up to 3 minutes)...'
$timer = [Diagnostics.Stopwatch]::StartNew()
while ($timer.Elapsed.TotalSeconds -lt 180) {
    try {
        # A local health request must not use the corporate proxy or follow a redirect.
        $request = [Net.HttpWebRequest]::Create("http://127.0.0.1:$apiPort/healthz")
        $request.Proxy = $null; $request.AllowAutoRedirect = $false
        $request.Timeout = [int][Math]::Max(1, [Math]::Min(2000, (180 - $timer.Elapsed.TotalSeconds) * 1000))
        $response = $request.GetResponse()
        try { if ([int]$response.StatusCode -eq 200) { Test-HopLimit; Write-ConsoleAddress; exit 0 } }
        finally { $response.Close() }
    } catch {}
    $remainingMs = (180 - $timer.Elapsed.TotalSeconds) * 1000
    if ($remainingMs -le 0) { break }
    Start-Sleep -Milliseconds ([int][Math]::Max(1, [Math]::Min(250, $remainingMs)))
}
if (Test-DatabasePasswordRejected) {
    Report FAIL DATABASE_PASSWORD_REJECTED
    $volume = Get-DatabaseVolume
    if ($volume) {
        Write-Output '  -> First stop this attempt (volumes are kept): docker compose down'
        Write-DatabaseHelp $volume
    } else { Write-Output '  -> secrets/POSTGRES_PASSWORD is not the password of the database user in CREMORE_DATABASE_URL.' }
    Write-Output 'NOT_READY'; exit 1
}
Stop-Install API_HEALTH_TIMEOUT
