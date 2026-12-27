# macOS 代码签名证书与发布流程

本文说明如何生成并配置 nnDesk 使用的固定 macOS 自签代码签名证书，以及为什么这样能解决升级后系统权限（屏幕录制、辅助功能等）失效的问题。

## 背景

ad-hoc 签名的 designated requirement 会退化为单次构建的 `cdhash`；每次发布二进制变化后，macOS 旧的 TCC 授权记录无法匹配新版本。改用长期固定的自签证书后，指定要求固定为：

```text
identifier "<bundle id>" and certificate leaf = H"<证书叶子 SHA-1>"
```

升级后只要 bundle id 和证书不变，macOS 就能沿用之前的系统权限授权。

## 1. 生成证书（一次性）

提供两套等价脚本，任选其一：

- **macOS / Linux / Windows Git Bash（OpenSSL）**

  ```bash
  bash scripts/generate-macos-signing-cert.sh --out-dir macos-signing
  ```

  仅依赖 `openssl`；脚本使用了 macOS `security import` 可解析的 `PBE-SHA1-3DES + SHA-1 MAC` PKCS#12 算法，兼容 OpenSSL 3/4 与 LibreSSL。

- **Windows PowerShell（原生 .NET，不依赖 OpenSSL / Git Bash）**

  ```powershell
  powershell -ExecutionPolicy Bypass -File scripts\generate-macos-signing-cert.ps1 -OutputDir macos-signing
  ```

  需要 PowerShell 5.1（.NET Framework 4.7.2+）或 PowerShell 7+；使用 `CertificateRequest` 直接生成带 Code Signing EKU 的自签证书与 P12。

脚本会在输出目录生成：

- `nndesk-macos-signing.crt` / `.p12`：公钥证书与包含私钥的 PKCS#12 包（Bash 版本另存 `.key` PEM 私钥）；
- `p12-base64.txt`：单行 base64，用作 GitHub Secret `MACOS_SIGNING_P12_BASE64`；
- `p12-password.txt`：P12 密码，用作 GitHub Secret `MACOS_SIGNING_P12_PASSWORD`；
- `cert-info.txt`：CN、SHA-1 指纹与到期时间（非敏感）。

默认证书 CN 为 `nnDesk Release Signing`，默认有效期 36500 天（约 100 年）。**请勿使用 `--force` / `-Force` 重新生成**：更换证书会改变签名身份，用户将需要重新授权并下载新包。请将 `macos-signing/` 目录离线备份，且不要提交到仓库（已在 `.gitignore` 中忽略）。

## 2. 配置 GitHub Actions Secrets

在仓库的 `Settings → Secrets and variables → Actions` 中添加：

- `MACOS_SIGNING_P12_BASE64`：填入 `p12-base64.txt` 内容；
- `MACOS_SIGNING_P12_PASSWORD`：填入 `p12-password.txt` 内容。

或使用 GitHub CLI：

```bash
gh secret set MACOS_SIGNING_P12_BASE64 < macos-signing/p12-base64.txt
gh secret set MACOS_SIGNING_P12_PASSWORD < macos-signing/p12-password.txt
```

如需自定义 CN（`--cn` / `-CommonName`），还需添加 Repository variable `MACOS_SIGNING_CERT_CN`，值与生成时的 CN 一致。未设置时使用默认 `nnDesk Release Signing`。

## 3. 发布打包流程

`.github/workflows/release.yml` 的 macOS 构建步骤会在打包前：

1. 调用 `scripts/prepare-macos-signing-keychain.sh`，从 Secrets 恢复 P12 到独立临时 keychain，导出真实证书 SHA-1；
2. 调用 `scripts/package-macos-dmg.sh` 使用稳定证书按 inside-out 顺序签名 `nndesk-host` 与 `nnDesk.app`，并校验 designated requirement 精确等于 `identifier + certificate leaf`，拒绝退化为 `cdhash`；
3. 调用 `scripts/smoke-macos-dmg.sh` 在 DMG 与更新归档两条路径上重复校验签名与结构；
4. 无论成功失败，最后清理临时 keychain。

正式发布需先将包含改动和 Secrets 配置的分支打上版本 tag；release workflow 会 checkout 该 tag 执行打包。若通过 `workflow_dispatch` 以新分支 workflow 重建不含稳定签名脚本的旧 tag，构建步骤会按 checkout 出的脚本能力自动跳过证书导入，沿用该旧 tag 的原始 ad-hoc 打包与 smoke（旧 tag 产物不获得稳定证书身份）；含签名脚本的新 tag 正常走稳定证书。

## 4. 证书过期与限制

- **证书过期后无法原地“续签”而不改变身份**：重新签发的新证书证书 DER 变化，SHA-1 叶子哈希随之变化；`designated requirement` 里的 `certificate leaf = H"..."` 就变了，用户升级到新证书签名的版本时需要重新授权一次。因此默认直接生成 100 年有效期，避免这一成本。
- 若未来确实必须轮换证书（到期、私钥泄露、CN 变更）：使用 `--force` / `-Force` 生成新证书 → 更新两个 Secrets → 发布新版本，并在 Release Notes 提前说明“本次升级需重新授予系统权限一次”；旧版本用户不会自动迁移授权。
- 自签证书无法通过 Apple 公证，首次从浏览器下载安装时仍可能出现 Gatekeeper 提示；但后续应用内升级不再丢失 TCC 授权。
- 不要在任何提交、Issue、日志或聊天中泄露 `*.key`、`*.p12`、`p12-password.txt` 或 `p12-base64.txt`。
