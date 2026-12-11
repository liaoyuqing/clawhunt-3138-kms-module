# 会员空间平台 KMS 模块（Terraform / alicloud）

本仓库提供一个可复用的 Terraform 模块 `modules/kms`，为「会员空间平台」创建三个对称主密钥（CMK）、
五个凭据管家条目，以及应用角色 / 运维角色的最小权限 RAM 策略，并附带一套无需云凭据即可跑的
源码级取证脚本与自动化测试。

模块目标：数据库与对象存储的服务端加密、应用层字段加密（TOTP 密钥、第三方令牌）、凭据管家加密，
三者密钥分离，互不复用；运维可以管理密钥但读不到应用层明文。

## 1. 目录结构

    .
    ├── modules/kms/                 # 模块本体
    │   ├── main.tf                  # 3 个 CMK + 3 个别名
    │   ├── secrets.tf               # 凭据管家条目 + random_password
    │   ├── ram.tf                   # 两个 RAM 策略与角色绑定
    │   ├── variables.tf             # 输入变量与校验
    │   ├── outputs.tf               # 只输出 ID / 名称 / 策略文本，不输出凭据明文
    │   ├── versions.tf              # provider 版本约束
    │   └── policies/
    │       ├── app_policy.json.tftpl
    │       └── ops_policy.json.tftpl
    ├── envs/dev/                    # 调用示例（dev 环境）
    │   ├── main.tf
    │   ├── variables.tf
    │   └── terraform.tfvars
    ├── docs/secret-inventory.csv    # 凭据命名表
    ├── scripts/                     # 取证脚本（纯标准库，不联网、不调云）
    │   ├── plan_semantics_check.py
    │   ├── render_policies.py
    │   ├── ram_boundary_check.py
    │   ├── ac_request_check.py      # AC2/AC3 请求级判定表
    │   ├── write_manifest.py
    │   ├── write_evidence_manifest.py
    │   └── verify_manifest.py
    ├── tests/                       # unittest，从零可跑
    ├── evidence/                    # 运行日志与清单
    └── MANIFEST.sha256              # 源码文件校验和

## 2. 三个主密钥

| 资源名 | 别名 | 用途 | 自动轮换 | 删除等待期 |
| --- | --- | --- | --- | --- |
| `alicloud_kms_key.data` | `alias/{prefix}-{env}-data` | 数据库、对象存储的服务端加密 | 开启 | 30 天 |
| `alicloud_kms_key.app` | `alias/{prefix}-{env}-app` | 应用层字段加密：TOTP 密钥、第三方令牌 | 开启 | 30 天 |
| `alicloud_kms_key.secrets` | `alias/{prefix}-{env}-secrets` | 凭据管家（KMS Secret）加密 | 开启 | 30 天 |

三者都是 `Aliyun_AES_256` / `ENCRYPT/DECRYPT` 的对称密钥。轮换周期由变量 `rotation_interval` 控制，
默认 `365d`；模块把它同时写进 `rotation_interval` 与 `automatic_rotation = "Enabled"`。
删除一律走「计划删除」：`pending_window_in_days = 30`，即删除后仍有 30 天可撤销（见第 8 节）。

## 3. 变量

| 变量 | 必填 | 默认 | 说明 |
| --- | --- | --- | --- |
| `prefix` | 是 | — | 资源名前缀，`^[a-z][a-z0-9-]{1,15}$` |
| `env` | 是 | — | 环境名，`^[a-z][a-z0-9-]{0,11}$` |
| `rotation_interval` | 否 | `365d` | 轮换周期，90d–2560d，必须为正 |
| `app_role_name` | 是 | — | 应用角色名，绑定应用策略 |
| `ops_role_name` | 是 | — | 运维角色名，绑定运维策略 |
| `alert_webhook_url` | 是 | — | 告警 webhook 地址，sensitive |
| `secret_values` | 否 | `{}` | 调用方显式传入的凭据值，sensitive |
| `secret_name_separator` | 否 | `/` | 凭据名分隔符，只允许 `/`、`-`、`_` |
| `generated_secret_length` | 否 | `48` | 生成凭据长度，16–64；random provider 使用 crypto/rand |
| `region` | 否 | `cn-hangzhou` | 用于拼 ARN |
| `account_id` | 否 | `` | ARN 账号段，留空时用 `*`（同账号语义） |
| `tags` | 否 | `{}` | 追加标签 |

## 4. 凭据管家与命名规则

凭据名规则固定为 `{prefix}/{env}/{name}`（由 `secret_name_separator` 分隔，默认 `/`），
因此「应用角色只能读本环境凭据」可以直接用 ARN 前缀表达：
`acs:kms:{region}:{account}:secret/{prefix}/{env}/` + `*`。

| 凭据名 | 完整名示例 | 值来源 | 用途 |
| --- | --- | --- | --- |
| `db_password` | `mbrspace/dev/db_password` | random_password 生成，可被覆盖 | 会员库账号密码 |
| `redis_password` | `mbrspace/dev/redis_password` | random_password 生成，可被覆盖 | 缓存密码 |
| `jwt_signing_key` | `mbrspace/dev/jwt_signing_key` | random_password 生成，可被覆盖 | 会话 JWT 签名 |
| `qr_login_app_secret` | `mbrspace/dev/qr_login_app_secret` | random_password 生成，可被覆盖 | 扫码登录应用密钥 |
| `alert_webhook_url` | `mbrspace/dev/alert_webhook_url` | 变量 `alert_webhook_url` 传入 | 告警 webhook |

优先级：`random_password` 生成值 < `secret_values` 显式传入 < `alert_webhook_url` 变量。
`random_password` 由 Terraform random provider 以 crypto/rand 生成，默认 48 字符（16–64 可调），生成的明文只进 state。
示例（虚构占位）：`alert_webhook_url = "https://alert-hook.invalid/webhook/mbrspace-dev"`，使用 `.invalid` 保留域。
凭据条目都用 `encryption_key_id = alicloud_kms_key.secrets.id` 加密，初始版本 `version_id = "v1"`，
删除保留期 `recovery_window_in_days = 30`。明文只出现在 Terraform state 中，模块输出不含明文。

## 5. RAM 授权边界

**应用角色**（`app_role_name`）只有两条 Allow：

- `kms:Decrypt`、`kms:GenerateDataKey` —— 资源为三个 CMK；
- `kms:GetSecretValue` —— 资源仅本环境前缀 `acs:kms:{region}:{account}:secret/{prefix}/{env}/*`。

没有 `kms:CreateKey`、`kms:ScheduleKeyDeletion`、`kms:PutSecretValue`，也没有任何跨环境通配。

**运维角色**（`ops_role_name`）可以管理密钥（列举、别名、启停、计划删除/取消删除、轮换策略、标签、密钥策略）
和凭据（`GetSecretValue`、`DescribeSecret`、`PutSecretValue`、`UpdateSecretVersionStage` 等，限本环境前缀），
只有一条显式 Deny：

- Deny `kms:Decrypt` / `GenerateDataKey` / `GenerateDataKeyWithoutPlaintext` / `ReEncryptFrom` / `ReEncryptTo` on `cmk_app`。

题面只要求「运维可管理密钥但不可解 cmk_app」，因此不对凭据读取额外加码；显式 Deny 优先于任何 Allow，
即便后续给运维补了宽泛的 Allow，读取 `cmk_app` 明文这条路仍然关闭。

## 6. 运行与测试

依赖：Terraform >= 1.5、Python 3.9+（脚本只用标准库）。模块无外部 SaaS 依赖。

    # 1) 格式与静态校验（不需要云凭据）
    terraform fmt -check -recursive
    terraform -chdir=modules/kms init -backend=false
    terraform -chdir=modules/kms validate
    terraform -chdir=envs/dev init -backend=false
    terraform -chdir=envs/dev validate

    # 2) 离线 plan（占位凭据，-refresh=false，不会创建任何资源）
    export ALICLOUD_ACCESS_KEY=offline-plan-placeholder
    export ALICLOUD_SECRET_KEY=offline-plan-placeholder
    export ALICLOUD_REGION=cn-hangzhou
    terraform -chdir=envs/dev plan -input=false -no-color -refresh=false

    # 3) 源码级语义断言 + RAM 边界正反断言 + 策略渲染
    python scripts/plan_semantics_check.py
    python scripts/render_policies.py
    python scripts/ram_boundary_check.py
    python scripts/ac_request_check.py      # AC2/AC3 请求级判定表（离线）

    # 4) 自动化测试
    python -m unittest discover -s tests -v

    # 5) 校验源码校验和
    python scripts/write_manifest.py
    python scripts/verify_manifest.py

`plan_semantics_check.py` 逐条解析 `modules/kms/*.tf`、`envs/dev/*.tf`、`terraform.tfvars`、
`docs/secret-inventory.csv` 与 `README.md`，断言三个 CMK、别名格式、`automatic_rotation`、
`pending_window_in_days = 30`、轮换周期为正且默认 365 天、凭据命名规则、角色绑定、README 章节。
它是 **source-level** 检查：不联网、不调用 terraform、不需要云凭据。

## 7. AC 对应证据

| AC | 要求 | 证据位置 |
| --- | --- | --- |
| AC1 | plan 中 3 个主密钥均开启自动轮换、删除等待 30 天 | `evidence/04-plan-offline.log`（真实 `terraform plan`，19 个资源，`automatic_rotation = "Enabled"` / `rotation_interval = "365d"` / `pending_window_in_days = 30`）；`evidence/05-plan-semantics.log` |
| AC2 | 运维角色解 `cmk_app` 无权限 | `evidence/06-ram-boundary.log`（`ops` 对 `cmk_app` 的 `kms:Decrypt` 求值为 `Deny`）、`evidence/09-ac-requests.log`（请求级：ops 解 cmk_app → Deny / 云上等价 `AccessDenied`；ops 读本环境凭据 → Allow）；`evidence/ram-evaluation.json` |
| AC3 | 应用角色读本环境凭据可、读他环境被拒 | `evidence/06-ram-boundary.log` 与 `evidence/09-ac-requests.log` 中的 `app` 用例：`secret/mbrspace/dev/db_password` → `Allow`，`secret/mbrspace/prod/db_password` → `ImplicitDeny`（云上等价 `AccessDenied`） |
| AC4 | README 两段回滚说明 | 第 8 节（取消计划删除）、第 9 节（凭据版本回退） |

说明：本机没有云凭据，也没有真实阿里云账号，因此 AC2 / AC3 的「日志」来自对模块渲染出的 RAM 策略
JSON 做本地求值（显式 Deny 优先、Action 通配、Resource 通配），而不是云上真实调用的错误码。
拿到云凭据后可用第 8、9 节的 aliyun kms CLI 按同一策略执行真实调用复验；plan 只做 diff，不 `apply`，不会产生密钥与凭据。

## 8. 回滚：取消计划删除

删除 CMK 时阿里云只会「计划删除」，等待期结束才真正销毁。模块把等待期固定为 30 天
（`pending_window_in_days = 30`），所以 `terraform destroy` 之后、30 天之内都能撤销。

    # 查出被计划删除的 CMK 与剩余等待天数
    aliyun kms DescribeKey --KeyId <key-id>

    # 取消计划删除，密钥恢复可用（必须在 30 天等待期内执行）
    aliyun kms CancelKeyDeletion --KeyId <key-id>

    # 复核：KeyState 应从 PendingDeletion 回到 Enabled
    aliyun kms DescribeKey --KeyId <key-id>

Terraform 侧配套动作：如果是误删，先把 `alicloud_kms_key` 资源加回配置，再执行上面的
`CancelKeyDeletion` 撤销删除计划，最后 `terraform import` 把已有密钥纳管
（`terraform import module.kms.alicloud_kms_key.app <key-id>`），避免再次创建同名新密钥。
别名 `alias/{prefix}-{env}-{用途}` 不会随计划删除立刻消失，取消后无需重建。

## 9. 回滚：凭据版本回退

凭据管家保留历史版本，`ACSCurrent` 指向当前生效版本。误更新时不需要重新写入明文，
只要把 `ACSCurrent` 指回上一版本。

    # 列出全部版本与版本标签
    aliyun kms ListSecretVersionIds --SecretName mbrspace/dev/db_password

    # 把 ACSCurrent 从 v2 回退到 v1
    aliyun kms UpdateSecretVersionStage \
      --SecretName mbrspace/dev/db_password \
      --VersionStage ACSCurrent \
      --MoveToVersion v1

    # 复核当前值（应用侧无需改动，重新拉取即可）
    aliyun kms GetSecretValue --SecretName mbrspace/dev/db_password --VersionStage ACSCurrent

回退后建议同时确认 `ACSPrevious` 指向 v2，保留双向可回退；确认无误后再决定是否清理旧版本。
版本号 `v1` 由模块的 `version_id` 初始写入，后续 `PutSecretValue` 会递增到 `v2`、`v3`。
`recovery_window_in_days = 30` 与 `force_delete_without_recovery = false` 保证凭据本身也不会被立即物理删除。

## 10. 依赖与对接点

- Terraform >= 1.5；`alicloud` provider `>= 1.210, < 2.0`；`random` provider `>= 3.6, < 4.0`。
- 云凭据只从环境变量读取（`ALICLOUD_ACCESS_KEY` / `ALICLOUD_SECRET_KEY` / `ALICLOUD_REGION`），仓库内没有任何密钥。
- 对接方：应用运行时从凭据管家按 `{prefix}/{env}/{name}` 取名；数据库与对象存储只配置 CMK 别名，不持有密钥材料；
  告警系统接收 `alert_webhook_url` 里登记的 webhook。
- 无其他外部依赖，不引入任何向境外发送数据的 SDK，样例数据全部为虚构值（前缀 `mbrspace`、webhook 使用 `.invalid` 保留域）。

## 11. 已验证与未验证

已验证（本机、无云凭据）：

- `terraform fmt -check -recursive` 通过；
- `modules/kms` 与 `envs/dev` 的 `init -backend=false` + `validate` 均为 Success，无 warning；
- `envs/dev` 离线 plan 成功，19 个资源待创建，三个 CMK 的轮换与删除等待期字段如 AC1 所述；
- 源码级语义断言、RAM 边界正反断言、请求级判定表（`evidence/09-ac-requests.log`）、策略渲染、unittest 全部通过。

未验证（需要云凭据，本单不具备）：真实 `apply`、云上真实的 `AccessDenied` 响应、真实轮换事件。
本 README 与证据目录不包含任何伪造的云上调用日志；AC2 / AC3 的结论限于策略语义层面，并已在第 7 节标注。
