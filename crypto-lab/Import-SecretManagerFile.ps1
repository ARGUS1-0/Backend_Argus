param(
    [Parameter(Mandatory)][string]$Project,
    [Parameter(Mandatory)][string]$Secret,
    [Parameter(Mandatory)][ValidatePattern('^(latest|[1-9][0-9]*)$')][string]$Version,
    [Parameter(Mandatory)][ValidateSet('field-key.b64', 'signer-private.der', 'firebase-admin.json')][string]$FileName
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$directory = Join-Path $root 'secrets'
[void](New-Item -ItemType Directory -Force -Path $directory)
$path = Join-Path $directory $FileName
if (Test-Path -LiteralPath $path) { throw 'El destino ya existe. Conserva la copia anterior hasta planear su rotación.' }
$temporary = Join-Path $directory ("$FileName-" + [Guid]::NewGuid().ToString('N') + '.partial')
try {
    gcloud secrets versions access $Version "--secret=$Secret" "--project=$Project" "--out-file=$temporary"
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $temporary -PathType Leaf) -or
            (Get-Item -LiteralPath $temporary).Length -eq 0) {
        throw 'Secret Manager no entregó el archivo configurado.'
    }
    [IO.File]::Move($temporary, $path)
    Write-Output "Archivo disponible en secrets/$FileName."
} finally {
    if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary }
}
