[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string[]]$Paths
)

$ErrorActionPreference = "Stop"

function Get-PeSubsystem {
    param([Parameter(Mandatory = $true)][string]$Path)

    $bytes = [System.IO.File]::ReadAllBytes($Path)
    if ($bytes.Length -lt 0x40 -or $bytes[0] -ne 0x4D -or $bytes[1] -ne 0x5A) {
        throw "不是有效的 PE/DOS 文件: $Path"
    }

    $peOffset = [System.BitConverter]::ToInt32($bytes, 0x3C)
    if ($peOffset -lt 0 -or $peOffset + 24 -gt $bytes.Length) {
        throw "PE header 偏移无效: $Path"
    }
    $signature = [System.BitConverter]::ToUInt32($bytes, $peOffset)
    if ($signature -ne 0x00004550) {
        throw "缺少 PE signature: $Path"
    }

    $optionalHeaderOffset = $peOffset + 4 + 20
    $magic = [System.BitConverter]::ToUInt16($bytes, $optionalHeaderOffset)
    if ($magic -ne 0x010B -and $magic -ne 0x020B) {
        throw "未知 PE optional header 类型 0x$($magic.ToString('X4')): $Path"
    }

    $subsystemOffset = $optionalHeaderOffset + 68
    if ($subsystemOffset + 2 -gt $bytes.Length) {
        throw "PE optional header 不完整: $Path"
    }
    return [System.BitConverter]::ToUInt16($bytes, $subsystemOffset)
}

foreach ($path in $Paths) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "找不到待检查的 Windows executable: $path"
    }
    $subsystem = Get-PeSubsystem -Path $path
    Write-Host "PE Subsystem: $subsystem ($path)"
    if ($subsystem -ne 2) {
        throw "Windows executable 必须是 GUI subsystem=2，实际值为 ${subsystem}: $path"
    }
}
