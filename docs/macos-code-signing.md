# macOS 固定代码签名证书与自动化发布

本文说明 nnDesk 如何生成并长期复用一套固定的 macOS 自签代码签名证书，以及如何通过 GitHub Actions 完成 macOS 应用的固定签名、校验与发布。本文内容与仓库中的脚本及 [release.yml](../.github/workflows/release.yml) 保持一致。

## 设计原理与边界

### 解决的问题

ad-hoc 签名的 Designated Requirement（指定要求）会退化为单次构建的 `cdhash`。二进制每次变化后 `cdhash` 都会变化，macOS 旧的 TCC 授权记录（屏幕录制、辅助功能、麦克风等）无法匹配新版本，用户升级后需要重新授予系统权限。

改用长期固定的自签证书、固定 Bundle Identifier 后，macOS 的 Designated Requirement 固定为：

```text
identifier "<bundle id>" and certificate leaf = H"<证书叶子 SHA-1>"
```

当前项目 Bundle Identifier 来自 [Info.plist](../resources/macos/Info.plist)，为 `com.kongweiguang.nndesk`。只要 Bundle Identifier 和证书叶子 SHA-1 不变，后续版本就具有兼容的代码签名身份，从而尽量保持 TCC 授权连续性。

### 三个概念必须区分

1. **代码签名（Code Signing）**：`codesign` 使用本仓库生成的固定自签证书对 `nndesk-host` 和 `nnDesk.app` 签名，决定 Designated Requirement、TCC 应用身份和签名完整性。本文的证书只服务于这一层。
2. **TCC 权限识别**：macOS 根据应用的指定要求判断是否为“同一个应用”。固定证书身份是保留权限的基础，但不同 macOS 版本、不同权限类别可能存在行为差异，不能保证所有权限在所有环境下都绝对不重新授权。
3. **Gatekeeper 与公证（Notarization）**：Gatekeeper 负责首次打开下载应用时的信任提示，Apple Notarization 需要 Apple Developer ID 账号与在线 Apple 服务。本项目**不引入 Apple Developer ID、不引入额外 Root CA 体系**，因此自签证书签名的正式包无法通过 Apple 公证，`spctl` 评估仍可能被拒绝；首次从浏览器下载安装时仍可能出现 Gatekeeper 提示。这不是代码签名身份失效，也不应通过关闭 Gatekeeper 来绕过。

### 更新签名体系保持独立

应用内更新清单（`nndesk-update-manifest.json`）使用 **Ed25519** 密钥对签名，相关配置为：

- Secret：`NNDESK_UPDATE_PRIVATE_KEY`
- Variable：`NNDESK_UPDATE_PUBLIC_KEY_BASE64`

macOS 代码签名证书是 **RSA/X.509 + PKCS#12**，属于独立体系。不得用代码签名证书替代更新清单签名，也不得改动或删除 `NNDESK_UPDATE_PRIVATE_KEY` / `NNDESK_UPDATE_PUBLIC_KEY_BASE64`。更新归档 `.app.tar.gz` 中打包的是同一份已固定签名的 `nnDesk.app`，应用内更新替换后仍保持相同签名身份。

## 1. 生成证书（只需要一次）

提供两套独立、离线、等价的脚本，任选其一。两套脚本均不读取项目文件、不访问网络、不需要 Xcode、不需要 Apple Developer 账号、不修改系统 Keychain、不修改系统证书信任设置、不上传任何文件、不依赖 Python 或 Node.js，也不需要安装额外运行时。

### 1.1 macOS / Linux / Windows Git Bash（Bash + OpenSSL）

```bash
bash scripts/generate-macos-signing-cert.sh --out-dir macos-signing
```

- 只依赖 `openssl`，兼容 OpenSSL 3、OpenSSL 4 与 macOS 自带 LibreSSL。
- 可选参数：`--out-dir DIR`、`--cn "nnDesk Release Signing"`、`--force` / `-f`。
- 默认生成 CN 为 `nnDesk Release Signing`、有效期 **36500 天（约 100 年）** 的自签证书。
- 使用 4096 位 RSA 私钥、随机序列号、SHA-256 证书签名算法，并设置 critical Code Signing EKU（`1.3.6.1.5.5.7.3.3`）、`CA:FALSE`、`digitalSignature,nonRepudiation`。
- 导出 P12 时固定使用 macOS `security import` 可解析的组合：`PBE-SHA1-3DES`（证书与私钥 PBE）+ `SHA-1 MAC`；如 OpenSSL 3/4 需要加载 legacy provider，脚本会检测工具是否支持 `-legacy` 后再重试，避免生成 macOS 无法导入的现代 AES/PBES2 PKCS#12。
- 额外导出 PEM 私钥 `nndesk-macos-signing.key`（权限 `0600`）。

### 1.2 Windows 10 / 11（PowerShell + .NET）

```powershell
powershell -ExecutionPolicy Bypass -File scripts\generate-macos-signing-cert.ps1 -OutputDir macos-signing
```

- 适用于 PowerShell 5.1（.NET Framework 4.7.2+）与 PowerShell 7+，不依赖 OpenSSL、Git Bash、Python。
- 可选参数：`-OutputDir`、`-CommonName`、`-Force`。
- 使用 .NET `CertificateRequest` 直接生成 RSA-4096、SHA-256 自签、带 Code Signing EKU 的证书，并导出与 Bash 版本用途一致的 PKCS#12 文件；不单独导出 `.key` PEM 私钥。
- 在 Windows 上使用 `icacls` 将输出目录权限收紧为仅当前用户可访问。

### 1.3 输出文件说明

默认输出目录 `macos-signing/`：

```text
macos-signing/
├── nndesk-macos-signing.crt   # 公开证书（PEM）
├── nndesk-macos-signing.p12   # 含私钥的 PKCS#12
├── nndesk-macos-signing.key   # Bash 版本额外导出的 PEM 私钥（PowerShell 版本无此文件）
├── p12-base64.txt             # P12 的单行 Base64，用于 Secret MACOS_SIGNING_P12_BASE64
├── p12-password.txt           # 随机 48 位十六进制 P12 密码，用于 Secret MACOS_SIGNING_P12_PASSWORD
└── cert-info.txt              # 非敏感元数据：COMMON_NAME、SHA1_FINGERPRINT、NOT_AFTER
```

- `cert-info.txt` 的 `NOT_AFTER` 与 OpenSSL `x509 -enddate` 输出格式一致（例如 `Dec  4 11:42:12 2126 GMT`）；`SHA1_FINGERPRINT` 为冒号分隔的大写 SHA-1 指纹。
- P12 密码由安全随机数生成，不写死、不硬编码、不输出到控制台日志；`p12-password.txt` 仅用于交付用户配置 GitHub Secrets，属于敏感文件。
- 私钥文件与输出目录均限制为当前用户访问（`umask 077`、目录 `0700`、文件 `0600`；Windows 使用 ACL 收紧）。
- 仓库 [.gitignore](../.gitignore) 已忽略 `/macos-signing/`、`*.key`、`*.p12`、`p12-password.txt`、`p12-base64.txt`。如果把 `--out-dir` / `-OutputDir` 指向其他位置，需自行确认该目录不会被 Git 跟踪。

### 1.4 覆盖保护与安全强制刷新

两套脚本都会先检查全部目标输出文件：

- 任意目标文件已存在时，默认明确提示证书已存在并停止执行，不写入任何文件。
- 只有显式传入 `--force` / `-Force` 才允许重新生成。
- 强制刷新时，先在输出目录内的隔离暂存目录生成全部新文件，完成 P12 回读与私钥/证书匹配校验后，再把旧文件移入备份目录并逐项替换；任一环节失败会自动回滚，不会留下新旧混合的证书、密码或元数据。
- **警告**：重新生成证书会改变叶子证书 SHA-1 指纹，进而改变 Designated Requirement，已经安装的用户可能需要重新授予系统权限，并且需要同步更新两个 GitHub Secrets。

## 2. 配置 GitHub Repository Secrets 与 Variables

证书只需要生成一次，后续所有正式 Release 均复用同一套证书。进入主仓库配置页（`Settings` → 左侧 `Security` → `Secrets and variables` → `Actions`，需要管理员权限）：

- Secrets 页：<https://github.com/kongweiguang/nndesk/settings/secrets/actions>（在 `Repository secrets` 下点 `New repository secret`）
- Variables 页：<https://github.com/kongweiguang/nndesk/settings/variables/actions>（切到 `Variables` 标签页，在 `Repository variables` 下点 `New repository variable`）

严格沿用以下命名（区分大小写）：

| Name | 存放位置 | 填什么 | 是否必填 |
| --- | --- | --- | --- |
| `MACOS_SIGNING_P12_BASE64` | Repository Secret | `macos-signing/p12-base64.txt` 的全部内容（单行 Base64，不是 `.crt`） | 必须 |
| `MACOS_SIGNING_P12_PASSWORD` | Repository Secret | 同一目录下 `macos-signing/p12-password.txt` 的内容（48 位随机密码） | 必须 |
| `MACOS_SIGNING_CERT_CN` | Repository Variable | 证书 CN，默认 `nnDesk Release Signing`；仅自定义 `--cn` / `-CommonName` 时填写且需保持一致 | 可选 |
| `NNDESK_UPDATE_PRIVATE_KEY` | Repository Secret | 更新清单 Ed25519 私钥 PEM 全文（含 `BEGIN/END PRIVATE KEY`），属于更新签名体系，保持不变 | 跑 `release.yml` 必须 |
| `NNDESK_UPDATE_PUBLIC_KEY_BASE64` | Repository Variable | 对应 Ed25519 32 字节公钥的 Base64（约 44 字符），保持不变 | 跑 `release.yml` 必须 |

配置核对要点：

1. **必须使用 Repository Secrets，不要使用 Environment Secrets**：`release.yml` 没有声明 `environment:`，放错区域会读到空值。
2. **必须使用 Repository Variables，不要把 `MACOS_SIGNING_CERT_CN` 或 `NNDESK_UPDATE_PUBLIC_KEY_BASE64` 放入 Secrets**；工作流分别通过 `secrets.*` 与 `vars.*` 读取。
3. `MACOS_SIGNING_P12_BASE64` 与 `MACOS_SIGNING_P12_PASSWORD` 必须来自同一次证书生成的同一目录，混用会报 `MAC verification failed`。
4. `NNDESK_UPDATE_PRIVATE_KEY` / `NNDESK_UPDATE_PUBLIC_KEY_BASE64` 属于应用更新签名机制，与 macOS 代码签名证书不是同一套密钥，不要替换或误贴 P12 Base64。
5. Secrets 保存后无法查看明文，只能覆盖更新；Variables 为明文可直接核对。

也可以用 `gh` 命令写入（自定义 CN 时再执行第三条）：

```bash
gh secret set MACOS_SIGNING_P12_BASE64 --repo kongweiguang/nndesk < macos-signing/p12-base64.txt
gh secret set MACOS_SIGNING_P12_PASSWORD --repo kongweiguang/nndesk < macos-signing/p12-password.txt
gh variable set MACOS_SIGNING_CERT_CN --repo kongweiguang/nndesk --body "nnDesk Release Signing"
```

## 3. GitHub Actions 发布流程

保留原有发布触发方式：推送版本 Tag（`v*`），或通过 `workflow_dispatch` 手动触发已有 Tag。保留原有 Rust 编译、DMG 打包、更新归档和 GitHub Release 流程，只修改 macOS 代码签名相关步骤。Windows/Linux 构建不受影响，代码签名证书只在 macOS Runner 上导入。

macOS 构建作业按以下顺序执行：

1. **Checkout** 对应 Tag 的源码。
2. **判断当前 Tag 是否包含稳定签名脚本**：检测 `prepare-macos-signing-keychain.sh`、`cleanup-macos-signing-keychain.sh`、`package-macos-dmg.sh`、`smoke-macos-dmg.sh` 以及打包/冒烟脚本中的 `MACOS_SIGNING_CERT_SHA1` 稳定签名标记，输出 `stable`。
3. **检查签名 Secrets 是否存在**：在安装 Rust 与编译之前校验 `MACOS_SIGNING_P12_BASE64`、`MACOS_SIGNING_P12_PASSWORD` 非空，避免编译耗时后才发现缺失配置。
4. **检查 P12 Base64 是否有效**：去除空白后校验 Base64 字符集、长度，解码到权限受控的临时文件，并优先使用系统 `/usr/bin/openssl` 验证 `PBE-SHA1-3DES` + SHA-1 MAC 的 PKCS#12 与密码可配对解析；默认解析失败时依次回退 `-legacy`、`-provider default -provider legacy`、`-provider legacy -provider default`，兼容 LibreSSL、OpenSSL 3 与 OpenSSL 4（含配置未启用 legacy provider 的情况）。每次尝试都要求 `-noout` 解析与 MAC 校验真正成功，全部回退耗尽时输出 OpenSSL 版本、逐次失败原因与尝试次数并失败，坏文件或错误密码不会被误判为通过，随后删除临时文件与日志。
5. **创建独立临时 Keychain**：`prepare-macos-signing-keychain.sh` 在 `RUNNER_TEMP`/`TMPDIR` 下创建 `0700` 临时目录与随机密码临时 Keychain（不覆盖用户原有 Keychain）。
6. **从 Secrets 恢复 P12 并导入签名证书**：Base64 解码后通过 `security import -A -T /usr/bin/codesign -T /usr/bin/security` 导入，使用 `security unlock-keychain`、`security set-keychain-settings` 与 `security set-key-partition-list` 以完全非交互方式授权签名，不依赖 GUI 弹窗；导入完成后立即删除临时 P12 文件。
7. **获取证书 SHA-1 指纹**：用 `security find-certificate -c "$MACOS_SIGNING_CERT_CN" -a -Z` 读取叶子证书 SHA-1，并校验 `security find-identity -p codesigning` 中存在对应签名身份。
8. **保存原始用户 Keychain Search List**：读取 `security list-keychains -d user`，逐行解析带引号的路径并写成 NUL 分隔的备份文件，保留原始顺序与特殊字符路径。
9. **安全追加临时 Keychain**：按“原始项在前、临时 Keychain 追加在后”的顺序调用 `security list-keychains -d user -s`。
10. **构建 macOS 应用**：照常编译 `nndesk-desktop` 与 `nndesk-host`。
11. **签名内部组件与主应用**：`package-macos-dmg.sh` 读取应用 `Info.plist` 的 `CFBundleIdentifier`，确认临时 Keychain 中证书 SHA-1 与 `MACOS_SIGNING_CERT_SHA1` 一致，按 inside-out 顺序先签 `nnDesk.app/Contents/MacOS/nndesk-host`，再签 `nnDesk.app`；所有 `codesign` 签名调用（含固定证书与旧 Tag ad-hoc 路径）均显式传入 `--timestamp=none`，避免依赖 Apple 时间戳服务并保持离线可复现；签名命令禁止 `--deep` 或 `-r`，不改动现有 Entitlements 声明。
12. **验证签名**：`codesign --verify --strict` 校验 helper，`codesign --verify --deep --strict` 校验主应用，并立即确认应用 Designated Requirement 精确等于 `identifier "<bundle id>" and certificate leaf = H"<小写 SHA-1>"`，拒绝 `cdhash`。
13. **执行 DMG 与更新归档 Smoke Test**：`smoke-macos-dmg.sh` 分别校验 DMG 挂载包和 `.app.tar.gz` 归档中的 `nnDesk.app`：结构文件、单架构、`CFBundleIdentifier`、最低系统版本、签名完整性、签名 Authority、叶子证书指纹、Designated Requirement 与版本输出；如果 Designated Requirement 退化为 `cdhash` 直接失败。
14. **恢复原始 Keychain Search List 并清理**：`Restore keychain search list and remove macOS signing keychain` 步骤使用 `if: always()`，无论构建成功或失败都会调用 `cleanup-macos-signing-keychain.sh`：先按 NUL 备份精确恢复原始搜索列表（并校验恢复结果与备份一致），再删除临时 Keychain、临时目录与所有临时敏感文件。
15. **导入脚本失败自动清理**：`prepare-macos-signing-keychain.sh` 在修改 Search List 前安装 `EXIT` trap，任何导入/校验失败会立即恢复原始 Search List、删除临时 Keychain 和临时目录。
16. **完成 Release 发布**：原有 DMG、更新归档、Ed25519 签名更新清单与 GitHub Release 发布流程保持不变。

### 旧 Tag 兼容性

对于不包含稳定签名脚本的历史 Tag：

- `Detect macOS stable signing scripts in release tag` 输出 `stable=false`；
- Secret 校验、临时 Keychain 导入与清理步骤全部跳过；
- 使用该 Tag 自带的旧版 `package-macos-dmg.sh` / `smoke-macos-dmg.sh` 沿用 ad-hoc 签名流程。

因此通过 `workflow_dispatch` 重建旧版本时不会因为新增 Secrets 检查而失败，但旧 Tag 产物不具备固定证书身份。包含新稳定签名脚本的新版本则必须使用固定证书签名，缺少 Secrets 会在编译前快速失败。

## 4. 本地签名与验证

### 4.1 生成并校验证书

```bash
bash scripts/generate-macos-signing-cert.sh --out-dir macos-signing
bash scripts/verify-macos-signing-cert.sh --out-dir macos-signing
```

`verify-macos-signing-cert.sh` 使用 OpenSSL 独立验证：P12 是否可解析、密码是否正确、证书是否有效、P12/`.crt`/`.key` 公钥是否匹配、Code Signing EKU 是否存在、SHA-256 签名算法与 `CA:FALSE` 是否正确、SHA-1 指纹是否与 `cert-info.txt` 一致、到期时间是否与 `cert-info.txt` 一致、`p12-base64.txt` 是否与 `.p12` 字节一致。

### 4.2 本地临时 Keychain 签名

本地没有 GitHub Actions 时可以复用同一套脚本，但必须走临时 Keychain，不修改系统默认 Keychain：

```bash
export MACOS_SIGNING_P12_BASE64="$(cat macos-signing/p12-base64.txt)"
export MACOS_SIGNING_P12_PASSWORD="$(cat macos-signing/p12-password.txt)"
export MACOS_SIGNING_CERT_CN="nnDesk Release Signing"   # 自定义 CN 时填写
bash scripts/prepare-macos-signing-keychain.sh
source "$MACOS_SIGNING_KEYCHAIN_DIR/env.sh"

bash scripts/package-macos-dmg.sh 0.1.48 dist aarch64-apple-darwin
bash scripts/smoke-macos-dmg.sh \
  dist/nnDesk-v0.1.48-macos-aarch64.dmg \
  dist/nnDesk-v0.1.48-macos-aarch64.app.tar.gz \
  0.1.48 arm64

bash scripts/cleanup-macos-signing-keychain.sh
```

说明：

- 本地运行 `prepare-macos-signing-keychain.sh` 会把环境变量写入临时状态目录下的 `env.sh` 并打印 `source` 与清理命令；在 GitHub Actions 中则通过 `GITHUB_ENV` 传递给后续步骤。
- 打包与冒烟前必须 `source` 该 `env.sh` 或确保 `MACOS_SIGNING_KEYCHAIN_PATH`、`MACOS_SIGNING_CERT_CN`、`MACOS_SIGNING_CERT_SHA1` 均已设置；只设置部分变量时 `package-macos-dmg.sh` 会直接失败，不会静默退化。
- 结束或失败后务必执行 `cleanup-macos-signing-keychain.sh`，它会精确恢复原始用户 Keychain Search List，而不是仅删除临时 Keychain 留下失效条目。
- `smoke-macos-dmg.sh` 强制要求 `MACOS_SIGNING_CERT_SHA1`（以及可选的 `MACOS_SIGNING_CERT_CN`）并精确校验 Designated Requirement，不再接受 ad-hoc 产物。

### 4.3 本地应用签名验证与版本对比

```bash
bash scripts/verify-macos-app-signing.sh /Applications/nnDesk.app
bash scripts/verify-macos-app-signing.sh /Applications/nnDesk.app \
  --compare /path/to/another-version/nnDesk.app
```

脚本使用 `codesign`、`security`、`spctl`（macOS 提供时）输出：

- `BUNDLE_IDENTIFIER` 与 `CODE_SIGNATURE_IDENTIFIER`
- `SIGNING_IDENTITY`（Authority）与 `CERT_SHA1`（叶子证书 SHA-1）
- `DESIGNATED_REQUIREMENT` 及状态（`stable-certificate-leaf` / `degraded-to-cdhash`）
- `ENTITLEMENTS` 与 `ENTITLEMENTS_SHA256`
- `SIGNATURE_INTEGRITY`、`HOST_SIGNATURE_INTEGRITY`
- `CERT_TRUST_ASSESSMENT`（自签证书预期为未受信任）
- `SPCTL_ASSESSMENT`（自签且未公证的包预期为 `rejected`）

当签名完整性失败或 Designated Requirement 退化为 `cdhash` 时脚本以非零状态退出。`--compare` 会逐项比较两个版本的 Bundle Identifier、签名身份、证书指纹、Designated Requirement 与 Entitlements 摘要，全部一致时输出 `COMPARE_*=SAME` 与 `APP_SIGNING_VERIFICATION=PASS`；任一项不同则失败。不同正式版本必须保持 `SAME`。

### 4.4 Release 签名验证

发布产物下载后可按以下命令独立核验：

```bash
codesign --verify --deep --strict /Applications/nnDesk.app
codesign -dvvv /Applications/nnDesk.app
codesign -d -r - /Applications/nnDesk.app
codesign -d --entitlements :- /Applications/nnDesk.app
security verify-cert -c /path/to/extracted-leaf-cert.der -p codeSign -L
spctl --assess --type execute --verbose=4 /Applications/nnDesk.app
bash scripts/verify-macos-app-signing.sh /Applications/nnDesk.app --compare /path/to/old/nnDesk.app
```

预期的 Designated Requirement 必须精确形如：

```text
designated => identifier "com.kongweiguang.nndesk" and certificate leaf = H"<40位小写十六进制SHA-1>"
```

其中 SHA-1 必须与 `MACOS_SIGNING_P12_BASE64` 对应证书的叶子 SHA-1 一致。DMG 和更新归档内的 `nnDesk.app` 都必须通过相同校验。

## 5. 证书备份、恢复、过期与更换风险

### 备份与恢复

- 生成后立即把整个 `macos-signing/` 目录离线备份到受控加密存储（不要只备份 `.crt`，必须同时保存 `.p12` 与 `p12-password.txt`，二者必须配套）。
- 严禁将 `*.key`、`*.p12`、`p12-password.txt`、`p12-base64.txt` 或整个 `macos-signing/` 提交到 GitHub、Issue、日志或聊天中。
- 恢复时把备份目录放回本地可信位置，重新把 `p12-base64.txt` 与 `p12-password.txt` 配置到两个 Repository Secrets；如果已有 GitHub Secrets，无需重新生成证书。

### 证书过期与更换风险

- 默认有效期 36500 天（约 100 年），正常情况下无需续签。
- **证书无法原地“续签”而不改变身份**：新签发证书的 DER 会变化，SHA-1 叶子指纹随之变化，Designated Requirement 中的 `certificate leaf = H"..."` 就变了。用户升级到新证书签名的版本时需要重新授权一次。
- 如果未来确实必须轮换证书（到期、私钥泄露、CN 变更）：
  1. 使用 `--force` / `-Force` 生成新证书；
  2. 更新 Repository Secrets `MACOS_SIGNING_P12_BASE64`、`MACOS_SIGNING_P12_PASSWORD`（以及自定义 CN 时的 `MACOS_SIGNING_CERT_CN`）；
  3. 发布新版本，并在 Release Notes 中提前说明“本次升级需重新授予系统权限一次”；
  4. 旧版本用户不会自动迁移旧授权。

## 6. 常见错误排查

| 现象 | 原因与处理 |
| --- | --- |
| `MAC verification failed during PKCS#12 import` | P12 与密码不配套，或 Secret 贴错；重新核对同一次生成目录下的 `p12-base64.txt` 与 `p12-password.txt` |
| `must decode to exactly 32 bytes` | 把 macOS P12 Base64 误填进了 `NNDESK_UPDATE_PUBLIC_KEY_BASE64`，恢复为 Ed25519 公钥 Base64 |
| `no identity found` / 签名提示找不到证书 | 未 `source env.sh` 或临时 Keychain 未加入 Search List；检查 `security list-keychains -d user` 与 `MACOS_SIGNING_KEYCHAIN_PATH` |
| `errSecInternalComponent` 或签名要求弹窗授权 | 临时 Keychain 未解锁、未设置 partition list 或导入未允许 codesign；确认使用 `prepare-macos-signing-keychain.sh` 中的 `unlock-keychain`、`security import -A -T /usr/bin/codesign` 与 `set-key-partition-list`，不要依赖 GUI 弹窗 |
| `unexpected Designated Requirement` / `degraded to cdhash` | 产物被 ad-hoc 签名、旧 Tag 旧脚本流程、缺少稳定 Secrets，或证书 SHA-1 变量与实际证书不一致；检查 `stable=true`、Secrets 配套与临时 Keychain 指纹 |
| `Refusing to overwrite existing certificate files` | 输出目录已有证书文件；默认禁止覆盖，确认要轮换身份并已阅读风险后再使用 `--force` / `-Force` |
| `certificate SHA-1 in signing keychain does not match` | `MACOS_SIGNING_CERT_SHA1` / `MACOS_SIGNING_CERT_CN` 与实际导入证书不一致；确认 Secrets 配套且 `MACOS_SIGNING_CERT_CN` 与证书 CN 一致 |
| 自签证书 `spctl` 被拒绝或首次打开提示 Gatekeeper | 自签证书无法通过 Apple 公证，属于预期限制；不要把 `spctl` 拒绝误判为代码签名损坏，也不要关闭 Gatekeeper |
| 旧 Tag 重建没有固定签名 | 不含稳定签名脚本的历史 Tag 会按设计沿用旧版 ad-hoc 流程，产物不具备固定证书身份；如需固定身份请发布包含新脚本的新 Tag |
| `p12-base64.txt` 被 Git 跟踪风险 | 检查 `git check-ignore -v macos-signing/p12-base64.txt`；自定义输出目录时自行确认未被跟踪 |

## 7. Gatekeeper 与 Apple Notarization 限制

- 自签证书不是 Apple Developer ID 证书，**无法通过 Apple 公证服务（Notarization）**；`spctl --assess` 对正式自签包预期返回 `rejected`，首次下载安装可能触发 Gatekeeper 提示。
- 本方案的目标不是绕过 Gatekeeper，而是保持应用更新/覆盖安装后的代码签名身份与 TCC 授权连续性。
- 固定签名身份与固定 Designated Requirement 是保持 TCC 应用身份连续性的基础，但不同 macOS 版本、不同权限类别（屏幕录制、辅助功能、麦克风、系统音频等）可能存在差异，需在真实 macOS 环境人工验证权限保留情况，不能仅凭自动化脚本断言所有权限都不会重新授权。
- 严禁在任何提交、Issue、日志或聊天中泄露 `*.key`、`*.p12`、`p12-password.txt` 或 `p12-base64.txt`。
