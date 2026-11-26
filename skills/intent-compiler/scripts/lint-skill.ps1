param([string]$Dir = '.')

$ErrorActionPreference = 'Stop'
if (-not (Test-Path $Dir -PathType Container)) {
    [Console]::Error.WriteLine('error: dir not found')
    exit 2
}

$root = (Resolve-Path $Dir).Path

# 本 linter 校验的是「整个技能」：没有 SKILL.md 就不是技能，
# 直接判失败，不许因为「扫了 0 个坏样本」而报 clean。
$skillMd = Join-Path $root 'SKILL.md'
if (-not (Test-Path $skillMd -PathType Leaf)) {
    [Console]::Error.WriteLine("error: $root 下没有 SKILL.md，不是技能目录")
    exit 2
}
$bad = @('Toll', 'uds', 'Bergen', 'Logistics', 'sysLicense', 'stud_size')
$utf8 = New-Object System.Text.UTF8Encoding($false)
$hits = 0

$files = Get-ChildItem $root -Recurse -File -Include *.md |
    Where-Object { $_.FullName -notmatch '__pycache__' }

# 空扫描不算通过：没读到文件时 $hits 恒为 0，会伪装成 clean。
if (-not $files -or $files.Count -eq 0) {
    [Console]::Error.WriteLine("error: $root 下未找到任何 *.md，拒绝给出 clean")
    exit 2
}

foreach ($f in $files) {
    $rel = $f.FullName.Substring($root.Length).TrimStart('\', '/')
    $lines = [System.IO.File]::ReadAllLines($f.FullName, $utf8)
    $inFence = $false

    for ($i = 0; $i -lt $lines.Count; $i++) {
        $line = $lines[$i]

        if ($line -match '^\s*```') { $inFence = -not $inFence; continue }
        if ($inFence) { continue }

        $prose = [regex]::Replace($line, '`[^`]*`', ' ')

        foreach ($w in $bad) {
            if ($prose.Contains($w)) {
                Write-Output "FAIL ${rel}:$($i + 1) badword $w"
                $hits++
            }
        }

        foreach ($m in [regex]::Matches($prose, '[\u4e00-\u9fff][0-9]+[\u4e00-\u9fff\u3000-\u303f\uff01-\uff60]')) {
            Write-Output "FAIL ${rel}:$($i + 1) digit-in-cjk $($m.Value)"
            $hits++
        }

        $glue = [regex]::Matches($prose, '[\u4e00-\u9fff][A-Za-z]{2,}|[A-Za-z]{2,}[\u4e00-\u9fff]')
        foreach ($m in $glue) {
            Write-Output "FAIL ${rel}:$($i + 1) glue $($m.Value)"
            $hits++
        }

        if ($line -ne $line.TrimEnd()) {
            Write-Output "FAIL ${rel}:$($i + 1) trailing-space"
            $hits++
        }
    }
}

$docs = @((Join-Path $root 'SKILL.md')) + @(
    Get-ChildItem (Join-Path $root 'references') -File -Filter *.md -ErrorAction SilentlyContinue |
    ForEach-Object { $_.FullName })

foreach ($d in $docs) {
    if (-not (Test-Path $d)) { continue }
    $body = [System.IO.File]::ReadAllText($d, $utf8)
    $seen = @{}
    foreach ($m in [regex]::Matches($body, '(?:references|scripts)/[A-Za-z0-9._-]+\.(?:md|py|ps1)')) {
        $p = $m.Value
        if ($p -match 'xxx') { continue }
        if ($seen.ContainsKey($p)) { continue }
        $seen[$p] = $true
        if (-not (Test-Path (Join-Path $root $p))) {
            Write-Output "FAIL deadlink $p (in $(Split-Path $d -Leaf))"
            $hits++
        }
    }
}

if ($hits -eq 0) {
    Write-Output "clean: $root ($($files.Count) file(s) scanned)"
    exit 0
}
Write-Output "---- $hits problem(s) in $($files.Count) file(s)"
exit 1
