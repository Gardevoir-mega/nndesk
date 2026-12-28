# @author kongweiguang
<#
.SYNOPSIS
    在 PowerShell（.NET）中生成 macOS 长期固定代码签名自签证书，不依赖 OpenSSL 或 Git Bash。

.DESCRIPTION
    生成的证书包含 Code Signing EKU、Digital Signature KeyUsage 与 BasicConstraints=CA:FALSE，
    导出的 PKCS#12（P12）可直接用于 GitHub Actions Secrets：
      MACOS_SIGNING_P12_BASE64  <- p12-base64.txt
      MACOS_SIGNING_P12_PASSWORD <- p12-password.txt
    证书与私钥是 macOS TCC 授权的稳定身份，严禁提交到仓库；更换证书会导致用户需要重新授权。

    所有文件先写入输出目录内的隔离暂存目录，全部生成成功后再带备份逐项提交；
    中途失败会回滚旧文件，避免 --force 留下新旧混搭的证书、密码或元数据。

.PARAMETER OutputDir
    输出目录，默认当前目录下的 macos-signing。
.PARAMETER CommonName
    证书 CN，默认 "nnDesk Release Signing"，必须与打包导入脚本默认值一致（或设置 MACOS_SIGNING_CERT_CN）。
.PARAMETER Days
    有效期天数，默认 36500（100 年）；证书过期后无法原地续期而不改变签名身份。
.PARAMETER Force
    覆盖已存在的证书；会更换签名身份并导致旧版本 TCC 授权失效，仅在确认轮换时使用。
#>

[CmdletBinding()]
param(
    [string]$OutputDir = 'macos-signing',
    [string]$CommonName = 'nnDesk Release Signing',
    [int]$Days = 36500,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'

if ($CommonName -notmatch '^[A-Za-z0-9._ ()-]+$') {
    throw 'CommonName 仅允许字母、数字、空格、点、下划线、连字符与括号'
}
if ($Days -lt 365) {
    throw 'Days 必须大于等于 365'
}

$outFull = [System.IO.Path]::GetFullPath($OutputDir)
$outputNames = @(
    'nndesk-macos-signing.p12',
    'nndesk-macos-signing.crt',
    'p12-base64.txt',
    'p12-password.txt',
    'cert-info.txt'
)
$outputPaths = @{}
foreach ($name in $outputNames) {
    $outputPaths[$name] = Join-Path $outFull $name
}

if (-not $Force) {
    foreach ($name in $outputNames) {
        if (Test-Path -LiteralPath $outputPaths[$name]) {
            throw "输出目录已存在签名文件: $($outputPaths[$name])；如确需更换签名身份请显式传入 -Force"
        }
    }
}

$directoryExisted = Test-Path -LiteralPath $outFull
if (-not $directoryExisted) {
    New-Item -ItemType Directory -Path $outFull | Out-Null
}

$rsa = $null
$password = $null
$p12Bytes = $null
$sha1 = $null
$notAfterText = $null
$runId = [Guid]::NewGuid().ToString('N')
$stageDir = Join-Path $outFull ".staging-$runId"
$backupDir = $null
$committed = $false
$backedUpNames = @()
$installedNames = @()

try {
    [void][System.IO.Directory]::CreateDirectory($stageDir)
    $stageP12 = Join-Path $stageDir 'nndesk-macos-signing.p12'
    $stageCrt = Join-Path $stageDir 'nndesk-macos-signing.crt'
    $stageBase64 = Join-Path $stageDir 'p12-base64.txt'
    $stagePassword = Join-Path $stageDir 'p12-password.txt'
    $stageInfo = Join-Path $stageDir 'cert-info.txt'

    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $passwordBytes = New-Object byte[] 24
        $rng.GetBytes($passwordBytes)
        $password = -join ($passwordBytes | ForEach-Object { $_.ToString('x2') })
    }
    finally {
        $rng.Dispose()
    }

    $rsa = [System.Security.Cryptography.RSACryptoServiceProvider]::new(3072)
    $rsa.PersistKeyInCsp = $false

    $dn = [System.Security.Cryptography.X509Certificates.X500DistinguishedName]::new("CN=$CommonName")
    $request = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
        $dn,
        $rsa,
        [System.Security.Cryptography.HashAlgorithmName]::SHA256,
        [System.Security.Cryptography.RSASignaturePadding]::Pkcs1
    )

    # X509ExtensionCollection.Add 返回 int 下标（0..3），PowerShell 会把未接住的返回值直接输出到 stdout，
    # 必须统一用 [void] 丢弃，避免脚本输出混入多余的 0/1/2/3 数字行。
    [void]$request.CertificateExtensions.Add(
        [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($false, $false, 0, $true)
    )
    [void]$request.CertificateExtensions.Add(
        [System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new(
            [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature,
            $true
        )
    )
    $codeSigningOids = [System.Security.Cryptography.OidCollection]::new()
    [void]$codeSigningOids.Add(
        [System.Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.3', 'Code Signing')
    )
    [void]$request.CertificateExtensions.Add(
        [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($codeSigningOids, $true)
    )
    [void]$request.CertificateExtensions.Add(
        [System.Security.Cryptography.X509Certificates.X509SubjectKeyIdentifierExtension]::new($request.PublicKey, $false)
    )

    $certificate = $request.CreateSelfSigned(
        [DateTimeOffset]::UtcNow.AddDays(-1),
        [DateTimeOffset]::UtcNow.AddDays($Days)
    )
    try {
        $p12Bytes = $certificate.Export(
            [System.Security.Cryptography.X509Certificates.X509ContentType]::Pkcs12,
            $password
        )
        # 统一用 LF 换行，避免 InsertLineBreaks 的 CRLF 与拼接处 LF 混用。
        $pemBody = [Convert]::ToBase64String(
            $certificate.RawData,
            [Base64FormattingOptions]::InsertLineBreaks
        ) -replace "`r`n", "`n"
        $pem = "-----BEGIN CERTIFICATE-----`n$pemBody`n-----END CERTIFICATE-----`n"
        $sha1 = $certificate.Thumbprint.ToUpperInvariant()
        # 与 Bash 版 `openssl x509 -enddate` 输出（如 "Dec 27 15:00:00 2126 GMT"）逐字符一致：
        # 使用 InvariantCulture 的英文月份缩写、空格左填充的两位日期以及 24 小时制 UTC。
        $invariant = [System.Globalization.CultureInfo]::InvariantCulture
        $notAfterUtc = $certificate.NotAfter.ToUniversalTime()
        $monthText = $notAfterUtc.ToString('MMM', $invariant)
        $dayText = $notAfterUtc.Day.ToString($invariant).PadLeft(2, [char]' ')
        $clockText = $notAfterUtc.ToString('HH:mm:ss', $invariant)
        $yearText = $notAfterUtc.ToString('yyyy', $invariant)
        $notAfterText = "$monthText $dayText $clockText $yearText GMT"
    }
    finally {
        $certificate.Dispose()
    }

    [System.IO.File]::WriteAllBytes($stageP12, $p12Bytes)
    [System.IO.File]::WriteAllText($stageCrt, $pem, [System.Text.Encoding]::ASCII)
    [System.IO.File]::WriteAllText(
        $stageBase64,
        [Convert]::ToBase64String($p12Bytes),
        [System.Text.Encoding]::ASCII
    )
    [System.IO.File]::WriteAllText($stagePassword, $password, [System.Text.Encoding]::ASCII)
    $infoText = "COMMON_NAME=$CommonName`nCERT_SHA1=$sha1`nNOT_AFTER=$notAfterText`n"
    [System.IO.File]::WriteAllText($stageInfo, $infoText, [System.Text.Encoding]::ASCII)

    # 提交阶段先把已有同名输出移动到隔离备份目录，再安装全部新文件；
    # 任意一步抛错都会在 finally 中删除已安装新文件并还原备份，保证旧身份完整保留。
    $backupDir = Join-Path $outFull ".backup-$runId"
    [void][System.IO.Directory]::CreateDirectory($backupDir)
    foreach ($name in $outputNames) {
        $finalPath = $outputPaths[$name]
        $backupPath = Join-Path $backupDir $name
        if (Test-Path -LiteralPath $finalPath) {
            $backedUpNames += $name
            [System.IO.File]::Move($finalPath, $backupPath)
        }
    }
    foreach ($name in $outputNames) {
        $stagePath = Join-Path $stageDir $name
        $finalPath = $outputPaths[$name]
        $installedNames += $name
        [System.IO.File]::Move($stagePath, $finalPath)
    }
    $committed = $true
    $password = $null
    $p12Bytes = $null
}
finally {
    if ($null -ne $rsa) {
        $rsa.Dispose()
    }
    if (-not $committed) {
        foreach ($name in $installedNames) {
            $finalPath = $outputPaths[$name]
            if (Test-Path -LiteralPath $finalPath) {
                Remove-Item -LiteralPath $finalPath -Force -ErrorAction SilentlyContinue
            }
        }
        if ($null -ne $backupDir) {
            foreach ($name in $backedUpNames) {
                $backupPath = Join-Path $backupDir $name
                if (Test-Path -LiteralPath $backupPath) {
                    $finalPath = $outputPaths[$name]
                    [System.IO.File]::Move($backupPath, $finalPath)
                }
            }
        }
    }
    if (Test-Path -LiteralPath $stageDir) {
        Remove-Item -LiteralPath $stageDir -Recurse -Force
    }
    if ($null -ne $backupDir -and (Test-Path -LiteralPath $backupDir)) {
        Remove-Item -LiteralPath $backupDir -Recurse -Force
    }
    if ((-not $directoryExisted) -and (Test-Path -LiteralPath $outFull)) {
        # 仅在目录由本次运行创建且回滚后为空时清理，绝不删除用户已有目录或无关文件。
        if (-not (Get-ChildItem -LiteralPath $outFull -Force | Select-Object -First 1)) {
            Remove-Item -LiteralPath $outFull -Force
        }
    }
}

Write-Host 'Generated macOS code-signing identity:'
Write-Host "  CN:        $CommonName"
Write-Host "  SHA-1:     $sha1"
Write-Host "  Not after: $notAfterText"
Write-Host "  Output:    $outFull"
Write-Host ''
Write-Host 'Configure GitHub Actions repository secrets (never commit these files):'
Write-Host "  gh secret set MACOS_SIGNING_P12_BASE64 < `"$($outputPaths['p12-base64.txt'])`""
Write-Host "  gh secret set MACOS_SIGNING_P12_PASSWORD < `"$($outputPaths['p12-password.txt'])`""
Write-Host 'If -CommonName differs from the default, also set repository variable MACOS_SIGNING_CERT_CN.'
