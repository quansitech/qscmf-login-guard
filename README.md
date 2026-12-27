# quansitech/qscmf-login-guard

qscmf 后台登录防暴力破解扩展（composer 包，无需 Addon）。

- 按「账号」和「IP」两个维度记录后台登录失败次数（存 MySQL，不依赖 session，清 cookie 无效）
- 达到阈值后锁定：账号 15 分钟失败 5 次锁 15 分钟；IP 15 分钟失败 20 次封 15 分钟
- 失败达到 3 次起，强制输入验证码（复用 qscmf 后台登录页的验证码）
- 登录成功清空该账号的失败记录
- 不改项目登录代码：通过 think-core 的 `Provider` + `action_begin` 钩子拦截 `Admin/Public/login` 的 POST 请求

## 安装

```bash
composer require quansitech/qscmf-login-guard
php artisan migrate
```

`composer require` 时项目的 `post-autoload-dump` 会执行 `artisan qscmf:discover`，包自动注册，无需改业务代码。
若项目没有该脚本，手动执行一次：

```bash
php artisan qscmf:discover
```

## 配置（`.env`，都可选）

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `LOGIN_GUARD_WINDOW` | `900` | 失败次数统计窗口（秒） |
| `LOGIN_GUARD_ACCOUNT_MAX_FAIL` | `5` | 同一账号窗口内允许的最大失败次数 |
| `LOGIN_GUARD_ACCOUNT_LOCK` | `900` | 达到后锁定时长（秒） |
| `LOGIN_GUARD_IP_MAX_FAIL` | `20` | 同一 IP 窗口内允许的最大失败次数 |
| `LOGIN_GUARD_IP_LOCK` | `900` | 达到后封禁时长（秒） |
| `LOGIN_GUARD_CAPTCHA_AFTER` | `3` | 失败达到该次数后必须输入验证码 |
| `LOGIN_GUARD_TRUST_PROXY` | `0` | `1` = 用 `get_client_ip()` 解析代理头（站点在可信反代后才开） |

## 数据表

迁移会在库里建 `qs_login_guard_attempt`：

| 字段 | 说明 |
| --- | --- |
| `id` | 自增主键 |
| `account` | 登录账号（小写） |
| `ip` | 来源 IP |
| `success` | 1=成功，0=失败 |
| `created_at` | Unix 时间戳 |

## 卸载

```bash
composer remove quansitech/qscmf-login-guard
```

`qs_login_guard_attempt` 表不会自动删除，确认不再需要后手工 DROP。

## 注意

- 依赖 qscmf 标准后台登录入口 `/Admin/Public/login`（模块 `Admin`、控制器 `Public`、操作 `login`）。若项目改过登录路由则不生效。
- 依赖 `tiderjian/think-core` v12 的 `Bootstrap\Context::providerRegister()` / `Think\Hook` 机制。
- 防暴力破解逻辑异常时放行（fail-open），不会因为本扩展阻断正常登录。
