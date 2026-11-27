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

# 文本污染扫描覆盖 md / py / ps1 三类：
# 只扫 md 会漏掉脚本里的注入（本技能历史上有一批注入就落在脚本里）。
$files = Get-ChildItem $root -Recurse -File -Include *.md, *.py, *.ps1 |
    Where-Object { $_.FullName -notmatch '__pycache__' }

# 空扫描不算通过：没读到文件时 $hits 恒为 0，会伪装成 clean。
if (-not $files -or $files.Count -eq 0) {
    [Console]::Error.WriteLine("error: $root 下未找到任何 *.md / *.py / *.ps1，拒绝给出 clean")
    exit 2
}

foreach ($f in $files) {
    $rel = $f.FullName.Substring($root.Length).TrimStart('\', '/')
    $isMd = $f.Extension -eq '.md'
    $lines = [System.IO.File]::ReadAllLines($f.FullName, $utf8)
    $inFence = $false

    for ($i = 0; $i -lt $lines.Count; $i++) {
        $line = $lines[$i]

        if ($isMd) {
            if ($line -match '^\s*```') { $inFence = -not $inFence; continue }
            if ($inFence) { continue }
        }

        # 剥离行内代码：md 用它引用坏样本，py/ps1 里反引号少见，一起剥无副作用。
        $prose = [regex]::Replace($line, '`[^`]*`', ' ')

        # badword 清单自身会命中自己，跳过声明行（否则 linter 永远不 clean）。
        $isBadDecl = $prose.Contains('$bad = @(') -or $prose.Contains("`$bad = @(")

        foreach ($w in $bad) {
            if ($isBadDecl) { break }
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

# 死链：文档与脚本里提到的 references/、scripts/ 路径必须真实存在。
# 脚本也要扫——脚本互相引用同样会悬空。
$docs = @((Join-Path $root 'SKILL.md')) +
    @(Get-ChildItem (Join-Path $root 'references') -File -Filter *.md -ErrorAction SilentlyContinue |
        ForEach-Object { $_.FullName }) +
    @(Get-ChildItem (Join-Path $root 'scripts') -File -Recurse -ErrorAction SilentlyContinue |
        Where-Object { $_.Extension -in '.py', '.ps1' } |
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

# 版本一致性：SKILL.md 的 frontmatter 版本必须与 CHANGELOG 最新条目一致。
# 曾经两者脱节过（脚本还写着旧版号而 SKILL 已升级）。
$skillBody = [System.IO.File]::ReadAllText($skillMd, $utf8)
$verMatch = [regex]::Match($skillBody, '(?m)^\s*version:\s*"([^"]+)"')
$changelog = Join-Path $root 'CHANGELOG.md'
if ($verMatch.Success -and (Test-Path $changelog)) {
    $fw = $verMatch.Groups[1].Value
    $cb = [System.IO.File]::ReadAllText($changelog, $utf8)
    $head = [regex]::Match($cb, '(?m)^##\s*v([0-9][0-9.]*)\s')
    if ($head.Success) {
        $cv = $head.Groups[1].Value
        if ($fw -ne $cv) {
            Write-Output "FAIL version frontmatter=$fw but CHANGELOG=$cv"
            $hits++
        }
    }
}

# 资源清单完整性：references/ 与 scripts/ 下的每个文件都必须在 SKILL.md 里被指到。
# 反向死链：文件存在但没人引用，等于写了没人知道（历史事故：interception.md 一度不在清单里）。
$listed = @(
    @(Get-ChildItem (Join-Path $root 'references') -File -Filter *.md -ErrorAction SilentlyContinue) +
    @(Get-ChildItem (Join-Path $root 'scripts') -File -Recurse -ErrorAction SilentlyContinue |
        Where-Object { $_.Extension -in '.py', '.ps1' })
)
foreach ($f in $listed) {
    if (-not $f) { continue }
    $sub = $f.Directory.Name
    $rel = "$sub/$($f.Name)"
    if (-not $skillBody.Contains($rel)) {
        Write-Output "FAIL unlisted $rel (存在但 SKILL.md 未引用)"
        $hits++
    }
}

if ($hits -eq 0) {
    Write-Output "clean: $root ($($files.Count) file(s) scanned)"
    exit 0
}
Write-Output "---- $hits problem(s) in $($files.Count) file(s)"
exit 1
