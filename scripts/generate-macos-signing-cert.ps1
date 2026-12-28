# @author kongweiguang
# 使用 Windows 原生 .NET CertificateRequest 离线生成 macOS 代码签名自签证书与 PKCS#12。
# 兼容 PowerShell 5.1（.NET Framework 4.7.2+）与 PowerShell 7+；无需额外外部工具或运行时。

param(
    [string]$OutputDir = 'macos-signing',
    [string]$CommonName = 'nnDesk Release Signing',
    [switch]$Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:TargetFiles = @(
    'nndesk-macos-signing.crt',
    'nndesk-macos-signing.p12',
    'p12-base64.txt',
    'p12-password.txt',
    'cert-info.txt'
)

# 输出脚本用法与覆盖风险提示。
function Show-Usage {
    Write-Host @'
Usage: powershell -ExecutionPolicy Bypass -File scripts\generate-macos-signing-cert.ps1 `
  [-OutputDir macos-signing] [-CommonName "nnDesk Release Signing"] [-Force]

Warning: re-generating the certificate changes the leaf SHA-1 fingerprint and
Designated Requirement; installed users may need to re-grant permissions.
Never commit *.key, *.p12, p12-password.txt or p12-base64.txt to Git.
'@
}

# 校验公共名称不含换行等控制字符，避免生成损坏的 X.500 主题。
function Assert-CommonName {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) {
        throw 'CommonName must not be empty.'
    }
    if ($Value -match "[`r`n`t]") {
        throw 'CommonName must not contain control characters.'
    }
}

# 将 UTF-8 无 BOM 文本以 LF 行尾写入文件，保证与其他平台版本输出格式一致。
function Write-Utf8NoBom {
    param(
        [string]$Path,
        [string]$Content
    )
    $encoding = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Content, $encoding)
}

# 在 Windows 上把输出目录 ACL 收紧为仅当前用户可访问，避免私钥被其他本地用户读取。
function Protect-Directory {
    param([string]$Path)
    if ([System.Environment]::OSVersion.Platform -ne [System.PlatformID]::Win32NT) {
        return
    }
    $currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    & icacls.exe $Path /inheritance:r /grant:r "${currentUser}:(OI)(CI)F" | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to restrict ACL on directory: $Path"
    }
}

# 使用密码学安全随机数生成 48 位十六进制 P12 密码，不使用固定密码或弱随机源。
function New-RandomP12Password {
    $bytes = New-Object byte[] 24
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($bytes)
    } finally {
        $rng.Dispose()
    }
    return (-join ($bytes | ForEach-Object { $_.ToString('x2') }))
}

# 把 DER 证书转为 64 列 LF 换行的 PEM 字符串。
function ConvertTo-PemCertificate {
    param([byte[]]$DerBytes)
    $base64 = [Convert]::ToBase64String($DerBytes)
    $builder = New-Object System.Text.StringBuilder
    [void]$builder.Append("-----BEGIN CERTIFICATE-----`n")
    for ($offset = 0; $offset -lt $base64.Length; $offset += 64) {
        $length = [Math]::Min(64, $base64.Length - $offset)
        [void]$builder.Append($base64.Substring($offset, $length))
        [void]$builder.Append("`n")
    }
    [void]$builder.Append("-----END CERTIFICATE-----`n")
    return $builder.ToString()
}

# 使用 .NET CertificateRequest 生成 RSA-4096、SHA-256 自签、带 Code Signing EKU 的证书。
function New-SigningCertificate {
    param([string]$SubjectCommonName)
    $rsa = [System.Security.Cryptography.RSA]::Create(4096)
    try {
        $distinguishedName = [System.Security.Cryptography.X509Certificates.X500DistinguishedName]::new(
            "CN=$SubjectCommonName"
        )
        $request = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
            $distinguishedName,
            $rsa,
            [System.Security.Cryptography.HashAlgorithmName]::SHA256,
            [System.Security.Cryptography.RSASignaturePadding]::Pkcs1
        )
        $basicConstraints = [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new(
            $false, $false, 0, $true
        )
        $keyUsageFlags = [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature -bor [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::NonRepudiation
        $keyUsage = [System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new($keyUsageFlags, $true)
        $oids = New-Object System.Security.Cryptography.OidCollection
        [void]$oids.Add([System.Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.3'))
        $enhancedKeyUsage = [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($oids, $true)
        $request.CertificateExtensions.Add($basicConstraints)
        $request.CertificateExtensions.Add($keyUsage)
        $request.CertificateExtensions.Add($enhancedKeyUsage)

        $notBefore = [System.DateTimeOffset]::UtcNow
        $notAfter = $notBefore.AddDays(36500)
        $certificate = $request.CreateSelfSigned($notBefore, $notAfter)
        return @{ Certificate = $certificate; Rsa = $rsa }
    } catch {
        $rsa.Dispose()
        throw
    }
}

# 将 SHA-1 指纹格式化为冒号分隔的大写十六进制。
function Format-Sha1Fingerprint {
    param([string]$Hex)
    return (($Hex.ToUpperInvariant() -replace '(..)', '$1:').TrimEnd(':'))
}

# 格式化到期时间为 GMT 文本（日字段空格填充，保持跨平台格式一致）。
function Format-GmtTime {
    param([datetime]$UtcTime)
    $invariant = [System.Globalization.CultureInfo]::InvariantCulture
    $month = $UtcTime.ToString('MMM', $invariant)
    $day = $UtcTime.Day.ToString($invariant).PadLeft(2, ' ')
    $time = $UtcTime.ToString('HH:mm:ss', $invariant)
    return ('{0} {1} {2} {3} GMT' -f $month, $day, $time, $UtcTime.Year)
}

# 在隔离暂存目录生成全部证书产物，并完成 P12 回读与私钥匹配校验。
function New-CertificateArtifacts {
    param(
        [string]$StageDir,
        [string]$SubjectCommonName
    )
    $password = New-RandomP12Password
    $certificate = $null
    $certificateRsa = $null
    $verifyCertificate = $null
    try {
        $created = New-SigningCertificate -SubjectCommonName $SubjectCommonName
        $certificate = $created.Certificate
        $certificateRsa = $created.Rsa
        $pfxBytes = $certificate.Export(
            [System.Security.Cryptography.X509Certificates.X509ContentType]::Pfx,
            $password
        )
        $verifyCertificate = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new(
            $pfxBytes,
            $password,
            [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::Exportable
        )
        if (-not $verifyCertificate.HasPrivateKey) {
            throw 'Generated PKCS#12 does not contain a private key.'
        }
        if ($verifyCertificate.Thumbprint -ne $certificate.Thumbprint) {
            throw 'Generated PKCS#12 certificate does not match the generated certificate.'
        }

        $derBytes = $certificate.Export(
            [System.Security.Cryptography.X509Certificates.X509ContentType]::Cert
        )
        $pemText = ConvertTo-PemCertificate -DerBytes $derBytes
        Write-Utf8NoBom -Path (Join-Path $StageDir 'nndesk-macos-signing.crt') -Content $pemText
        [System.IO.File]::WriteAllBytes((Join-Path $StageDir 'nndesk-macos-signing.p12'), $pfxBytes)

        $base64 = [Convert]::ToBase64String($pfxBytes)
        Write-Utf8NoBom -Path (Join-Path $StageDir 'p12-base64.txt') -Content $base64
        Write-Utf8NoBom -Path (Join-Path $StageDir 'p12-password.txt') -Content $password

        $fingerprint = Format-Sha1Fingerprint -Hex $certificate.Thumbprint
        $notAfter = Format-GmtTime -UtcTime $certificate.NotAfter.ToUniversalTime()
        $certInfo = "COMMON_NAME=$SubjectCommonName`nSHA1_FINGERPRINT=$fingerprint`nNOT_AFTER=$notAfter`n"
        Write-Utf8NoBom -Path (Join-Path $StageDir 'cert-info.txt') -Content $certInfo
    } finally {
        if ($null -ne $verifyCertificate) {
            $verifyCertificate.Dispose()
        }
        if ($null -ne $certificate) {
            $certificate.Dispose()
        }
        if ($null -ne $certificateRsa) {
            $certificateRsa.Dispose()
        }
    }
}

# 生成全部新文件后备份旧文件并逐项替换，发生错误时回滚，避免留下新旧混合产物。
function Publish-Artifacts {
    param(
        [string]$OutputPath,
        [string]$StageDir,
        [string]$BackupDir
    )
    $backedUp = New-Object System.Collections.Generic.List[string]
    $committed = New-Object System.Collections.Generic.List[string]
    try {
        foreach ($name in $script:TargetFiles) {
            $destination = Join-Path $OutputPath $name
            if (Test-Path -LiteralPath $destination) {
                Move-Item -LiteralPath $destination -Destination (Join-Path $BackupDir $name) -Force
                [void]$backedUp.Add($name)
            }
        }
        foreach ($name in $script:TargetFiles) {
            Move-Item -LiteralPath (Join-Path $StageDir $name) -Destination (Join-Path $OutputPath $name) -Force
            [void]$committed.Add($name)
        }
    } catch {
        foreach ($name in $committed) {
            $destination = Join-Path $OutputPath $name
            if (Test-Path -LiteralPath $destination) {
                Remove-Item -LiteralPath $destination -Force -ErrorAction SilentlyContinue
            }
        }
        foreach ($name in $backedUp) {
            $backup = Join-Path $BackupDir $name
            if (Test-Path -LiteralPath $backup) {
                $destination = Join-Path $OutputPath $name
                if (Test-Path -LiteralPath $destination) {
                    Remove-Item -LiteralPath $destination -Force -ErrorAction SilentlyContinue
                }
                Move-Item -LiteralPath $backup -Destination $destination -Force
            }
        }
        throw
    }
}

# 主入口：校验参数与覆盖保护，暂存生成并事务式提交全部证书文件。
function Invoke-Main {
    param([string[]]$Arguments)
    if ($Arguments -contains '-?' -or $Arguments -contains '--help' -or $Arguments -contains '-h') {
        Show-Usage
        return
    }
    Assert-CommonName -Value $CommonName

    $rooted = [System.IO.Path]::IsPathRooted($OutputDir)
    $outputPath = if ($rooted) { $OutputDir } else { Join-Path (Get-Location).Path $OutputDir }
    $outputPath = [System.IO.Path]::GetFullPath($outputPath)

    $existing = @()
    foreach ($name in $script:TargetFiles) {
        $candidate = Join-Path $outputPath $name
        if (Test-Path -LiteralPath $candidate) {
            $existing += $candidate
        }
    }
    if ($existing.Count -gt 0 -and -not $Force) {
        foreach ($item in $existing) {
            Write-Host "existing certificate output detected: $item" -ForegroundColor Red
        }
        Write-Host 'Refusing to overwrite existing certificate files. Use -Force only after reading the warning below.' -ForegroundColor Red
        Write-Host 'WARNING: re-generating the certificate changes the leaf SHA-1 fingerprint and Designated Requirement; installed users may need to re-grant system permissions.' -ForegroundColor Yellow
        exit 1
    }
    if ($Force) {
        Write-Host 'WARNING: -Force will generate a new certificate identity. Its leaf SHA-1 fingerprint and Designated Requirement will change, and existing users may need to re-grant macOS permissions.' -ForegroundColor Yellow
    }

    if (-not (Test-Path -LiteralPath $outputPath)) {
        New-Item -ItemType Directory -Path $outputPath -Force | Out-Null
    }
    Protect-Directory -Path $outputPath
    $stageDir = Join-Path $outputPath ('.nndesk-signing-stage-' + [Guid]::NewGuid().ToString('N'))
    $backupDir = Join-Path $outputPath ('.nndesk-signing-backup-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $stageDir -Force | Out-Null
    New-Item -ItemType Directory -Path $backupDir -Force | Out-Null
    Protect-Directory -Path $stageDir
    Protect-Directory -Path $backupDir
    try {
        New-CertificateArtifacts -StageDir $stageDir -SubjectCommonName $CommonName
        foreach ($name in $script:TargetFiles) {
            $generated = Join-Path $stageDir $name
            if (-not (Test-Path -LiteralPath $generated) -or (Get-Item -LiteralPath $generated).Length -le 0) {
                throw "generated output is missing or empty: $name"
            }
        }
        Publish-Artifacts -OutputPath $outputPath -StageDir $stageDir -BackupDir $backupDir
        $certInfoPath = Join-Path $outputPath 'cert-info.txt'
        $certInfo = Get-Content -LiteralPath $certInfoPath
        Write-Host "Certificate files generated in: $outputPath"
        foreach ($line in $certInfo) {
            $parts = $line -split '=', 2
            if ($parts.Length -eq 2 -and $parts[0] -in @('COMMON_NAME', 'SHA1_FINGERPRINT', 'NOT_AFTER')) {
                Write-Host "  $($parts[0]): $($parts[1])"
            }
        }
        Write-Host 'Sensitive files (NEVER commit or share): nndesk-macos-signing.p12, p12-password.txt, p12-base64.txt'
        Write-Host 'Back up the whole directory offline and configure the two GitHub Repository Secrets from p12-base64.txt and p12-password.txt.'
    } finally {
        if (Test-Path -LiteralPath $stageDir) {
            Remove-Item -LiteralPath $stageDir -Recurse -Force -ErrorAction SilentlyContinue
        }
        if (Test-Path -LiteralPath $backupDir) {
            Remove-Item -LiteralPath $backupDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

try {
    Invoke-Main -Arguments $args
} catch {
    Write-Error $_.Exception.Message
    exit 1
}
