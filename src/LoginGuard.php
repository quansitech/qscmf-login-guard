<?php

namespace Quansitech\LoginGuard;

/**
 * 后台登录防暴力破解核心逻辑。
 *
 * 计数记录在 qs_login_guard_attempt 表（按账号、IP 维度，不依赖 session）。
 * 默认规则：
 *   - 同一账号 15 分钟内失败 5 次 -> 锁定 15 分钟
 *   - 同一 IP   15 分钟内失败 20 次 -> 封禁 15 分钟
 *   - 失败达到 3 次 -> 必须输入验证码（校验失败也计入失败次数并作废当前验证码）
 *   - 登录成功 -> 清除该账号的失败记录
 *
 * 阈值可用 .env 覆盖：LOGIN_GUARD_WINDOW / LOGIN_GUARD_ACCOUNT_MAX_FAIL /
 * LOGIN_GUARD_ACCOUNT_LOCK / LOGIN_GUARD_IP_MAX_FAIL / LOGIN_GUARD_IP_LOCK /
 * LOGIN_GUARD_CAPTCHA_AFTER / LOGIN_GUARD_TRUSTED_PROXIES
 */
class LoginGuard
{
    /** 默认配置（秒 / 次） */
    private const DEFAULTS = [
        'WINDOW'           => 900,
        'ACCOUNT_MAX_FAIL' => 5,
        'ACCOUNT_LOCK'     => 900,
        'IP_MAX_FAIL'      => 20,
        'IP_LOCK'          => 900,
        'CAPTCHA_AFTER'    => 3,
    ];

    /** @var bool 同一个请求只处理一次 */
    private static $started = false;

    /**
     * 后台登录 POST 入口（由 LoginGuardBeginBehavior 调用）。
     *
     * 流程：
     *   1. 先在库里占位一条“尝试”记录（并发请求彼此可见，避免 TOCTOU 绕过）
     *   2. 校验锁定 / 验证码（验证码只校验不消费，留给项目控制器二次校验并消费）
     *   3. 放行后由 register_shutdown_function 判定登录成功/失败并记账
     */
    public static function guardRequest(): void
    {
        if (self::$started) {
            return;
        }
        self::$started = true;

        $attemptId = null;
        $locks = [];

        try {
            $account   = self::accountKey(self::requestValue('uid'));
            $ip        = self::clientIp();
            $wasLogged = session('ADMIN_LOGIN') === true;

            // 同账号 / 同 IP 的“检查 + 占位”用 MySQL 咨询锁串行化
            $locks = self::acquireLocks($account, $ip);

            // 先占位（成功登录后会删除；失败 / 验证码错误则保留为失败记录）
            $attemptId = self::reserveAttempt($account, $ip);

            $state = self::check($account, $ip, $attemptId);

            if ($state['locked']) {
                self::deleteAttempt($attemptId);
                $attemptId = null;
                self::releaseLocks($locks);
                $locks = [];

                $minutes = max(1, (int) ceil($state['locked_seconds'] / 60));
                $message = $state['reason'] === 'ip'
                    ? "当前网络登录尝试过于频繁，请 {$minutes} 分钟后再试"
                    : "登录失败次数过多，请 {$minutes} 分钟后再试";
                self::deny($message, false);
                return;
            }

            if ($state['need_captcha']) {
                // 让登录页与 PublicController 的 isShowVerify() 判定与扩展一致
                self::syncSessionVerifyState();

                $code = trim((string) self::requestValue('verify'));
                if (!self::verifyCaptcha($code)) {
                    // 验证码错误：本次占位记录保留（计入失败次数），并作废当前验证码
                    self::clearCaptcha();
                    $attemptId = null;
                    self::releaseLocks($locks);
                    $locks = [];
                    self::deny('验证码错误，请刷新页面后重新输入', true);
                    return;
                }
                // 验证码正确：不消费 session 中的验证码（verifyCaptcha 使用 reset=false），
                // 交给 PublicController::adminLogin() 的 checkVerify() 消费
            }

            self::releaseLocks($locks);
            $locks = [];

            // 放行后，在请求结束时按 session('ADMIN_LOGIN') 判定成功 / 失败并记账。
            // 登录成功时 UserModel::adminLogin() 会设置 session('ADMIN_LOGIN', true)。
            register_shutdown_function(function () use ($account, $ip, $wasLogged, $attemptId) {
                self::finishRequest($account, $ip, $wasLogged, $attemptId);
            });
        } catch (\Throwable $e) {
            if (class_exists('\\Qscmf\\Exception\\TestingException')
                && $e instanceof \Qscmf\Exception\TestingException) {
                throw $e;
            }
            if ($locks) {
                self::releaseLocks($locks);
            }
            if ($attemptId !== null) {
                try {
                    self::deleteAttempt($attemptId);
                } catch (\Throwable $ignore) {
                }
            }
            // 防暴力破解逻辑出错时不影响正常登录（fail-open）
            self::logError($e);
        }
    }

    /**
     * 请求结束时记账。
     */
    public static function finishRequest(string $account, string $ip, bool $wasLogged, ?int $attemptId = null): void
    {
        try {
            if ($wasLogged) {
                // 请求前就已是登录态时无法从 session 区分本次登录结果，不记账
                if ($attemptId !== null) {
                    self::deleteAttempt($attemptId);
                }
                return;
            }

            if (session('ADMIN_LOGIN') === true) {
                self::recordSuccess($account, $ip);
                self::clearLoginFailSession();
            }
            // 失败：占位的尝试记录已在库里，即本次失败记录
        } catch (\Throwable $e) {
            self::logError($e);
        }
    }

    /**
     * 检查当前账号 / IP 是否需要锁定或验证码。
     *
     * @param int|null $excludeId 排除本次请求自己占位的记录
     * @return array{locked:bool,reason:string,locked_seconds:int,need_captcha:bool}
     */
    public static function check(string $account, string $ip, ?int $excludeId = null): array
    {
        $now    = time();
        $window = self::config('WINDOW');

        $result = [
            'locked'         => false,
            'reason'         => '',
            'locked_seconds' => 0,
            'need_captcha'   => false,
        ];

        // 账号维度
        $accountWindowFails = self::countFails('account', $account, $now - $window, $excludeId);
        $accountLookback    = max($window, self::config('ACCOUNT_LOCK'));
        $accountFails       = $accountLookback > $window
            ? self::countFails('account', $account, $now - $accountLookback, $excludeId)
            : $accountWindowFails;

        if ($accountFails >= self::config('ACCOUNT_MAX_FAIL')) {
            $remain = self::lockRemain(
                'account',
                $account,
                $now,
                self::config('ACCOUNT_LOCK'),
                $accountLookback,
                $excludeId
            );
            if ($remain > 0) {
                $result['locked']         = true;
                $result['reason']         = 'account';
                $result['locked_seconds'] = $remain;
                return $result;
            }
        }

        // IP 维度
        $ipWindowFails = self::countFails('ip', $ip, $now - $window, $excludeId);
        $ipLookback    = max($window, self::config('IP_LOCK'));
        $ipFails       = $ipLookback > $window
            ? self::countFails('ip', $ip, $now - $ipLookback, $excludeId)
            : $ipWindowFails;

        if ($ipFails >= self::config('IP_MAX_FAIL')) {
            $remain = self::lockRemain(
                'ip',
                $ip,
                $now,
                self::config('IP_LOCK'),
                $ipLookback,
                $excludeId
            );
            if ($remain > 0) {
                $result['locked']         = true;
                $result['reason']         = 'ip';
                $result['locked_seconds'] = $remain;
                return $result;
            }
        }

        $result['need_captcha'] = $accountWindowFails >= self::config('CAPTCHA_AFTER')
            || $ipWindowFails >= self::config('CAPTCHA_AFTER');

        return $result;
    }

    /**
     * 记录一次登录失败（独立调用入口，占位流程内部不会重复调用）。
     */
    public static function recordFailure(string $account, string $ip): void
    {
        $now = time();

        self::attemptModel()->add([
            'account'    => self::truncate($account, 191),
            'ip'         => $ip,
            'success'    => 0,
            'created_at' => $now,
        ]);

        self::maybeCleanup($now);
    }

    /**
     * 记录一次登录成功，并清除该账号此前的失败记录。
     */
    public static function recordSuccess(string $account, string $ip): void
    {
        $now = time();

        self::attemptModel()->where([
            'account' => $account,
            'success' => 0,
        ])->delete();

        self::attemptModel()->add([
            'account'    => self::truncate($account, 191),
            'ip'         => $ip,
            'success'    => 1,
            'created_at' => $now,
        ]);

        self::maybeCleanup($now);
    }

    /**
     * 把登录名解析为稳定的账号标识（同一用户用邮箱 / 昵称登录时归到同一个计数桶）。
     *
     * 能查到用户时返回 "uid:<用户ID>"，查不到（或项目没有 User 模型）时退化为小写登录名。
     */
    public static function accountKey(string $uid): string
    {
        $uid = trim($uid);
        if ($uid === '') {
            return '';
        }

        try {
            if (function_exists('D')) {
                $user = D('User')->getUserByEmailOrNickName($uid);
                if (is_array($user) && !empty($user['id'])) {
                    return 'uid:' . $user['id'];
                }
            }
        } catch (\Throwable $e) {
            // 忽略：解析失败时退化为按登录名计数
        }

        return strtolower($uid);
    }

    /**
     * 校验验证码（与后台登录页 PublicController::verify 使用同一套 Think\Verify）。
     *
     * 使用 reset=false：校验通过后不消费 session 里的验证码，
     * 由项目控制器的 checkVerify() 再校验并消费，避免重复校验时验证码已被清空。
     */
    public static function verifyCaptcha(string $code): bool
    {
        if ($code === '') {
            return false;
        }

        $verify = new \Think\Verify(['reset' => false]);
        return (bool) $verify->check($code);
    }

    /**
     * 作废当前 session 中的验证码（验证码错误时调用，下一次必须刷新页面重新取）。
     */
    public static function clearCaptcha(): void
    {
        try {
            $verify = new \Think\Verify();
            $ref = new \ReflectionMethod($verify, 'authcode');
            $ref->setAccessible(true);
            $key = $ref->invoke($verify, $verify->seKey);
            session($key, null);
        } catch (\Throwable $e) {
            // 忽略
        }
    }

    /**
     * 让 session 里的 login_fail_times 达到项目的验证码阈值，
     * 使登录页模板（isShowVerify）与 PublicController::adminLogin 的验证码校验与扩展判定一致。
     */
    public static function syncSessionVerifyState(): void
    {
        $threshold = (int) C('LOGIN_ERROR_TIMES', null, 3);
        if ($threshold < 1) {
            $threshold = 1;
        }

        if ((int) session('login_fail_times') < $threshold) {
            session('login_fail_times', $threshold);
        }
    }

    /**
     * 当前 IP 是否已达到必须输入验证码的阈值。
     */
    public static function ipNeedsCaptcha(): bool
    {
        try {
            $ip = self::clientIp();
            return self::countFails('ip', $ip, time() - self::config('WINDOW')) >= self::config('CAPTCHA_AFTER');
        } catch (\Throwable $e) {
            return false;
        }
    }

    /**
     * 取客户端 IP。
     *
     * 默认只认 REMOTE_ADDR（不信任可伪造的 X-Forwarded-For 等请求头）。
     * 站点在反向代理后时，可配置 .env 的 LOGIN_GUARD_TRUSTED_PROXIES（逗号分隔的 IP 或 CIDR），
     * 仅当 REMOTE_ADDR 属于可信代理时，才从 X-Forwarded-For 右侧向左跳过可信代理取真实客户端 IP。
     */
    public static function clientIp(): string
    {
        $remote = isset($_SERVER['REMOTE_ADDR']) ? (string) $_SERVER['REMOTE_ADDR'] : '';
        if (!filter_var($remote, FILTER_VALIDATE_IP)) {
            return '0.0.0.0';
        }

        $trusted = self::trustedProxies();
        if ($trusted && self::ipInList($remote, $trusted)
            && !empty($_SERVER['HTTP_X_FORWARDED_FOR'])) {
            $parts = array_map('trim', explode(',', (string) $_SERVER['HTTP_X_FORWARDED_FOR']));
            for ($i = count($parts) - 1; $i >= 0; $i--) {
                $ip = $parts[$i];
                if (!filter_var($ip, FILTER_VALIDATE_IP)) {
                    continue;
                }
                if (self::ipInList($ip, $trusted)) {
                    continue;
                }
                return $ip;
            }
        }

        return $remote;
    }

    /**
     * 读取整数配置（默认值 -> .env 覆盖，最小为 1）。
     */
    public static function config(string $key): int
    {
        $default = self::DEFAULTS[$key] ?? 0;
        $value   = self::getEnv('LOGIN_GUARD_' . $key);

        if ($value === null || $value === '' || !is_numeric($value)) {
            return $default;
        }

        return max(1, (int) $value);
    }

    /**
     * 按字段统计窗口期内的失败次数。
     */
    private static function countFails(string $field, string $value, int $since, ?int $excludeId = null): int
    {
        $map = [
            $field       => $value,
            'success'    => 0,
            'created_at' => ['egt', $since],
        ];
        if ($excludeId !== null) {
            $map['id'] = ['neq', $excludeId];
        }

        return (int) self::attemptModel()->where($map)->count();
    }

    /**
     * 从最后一次失败时间起算，还剩多少秒解锁（<=0 表示已解锁）。
     */
    private static function lockRemain(
        string $field,
        string $value,
        int $now,
        int $lockSeconds,
        int $lookback,
        ?int $excludeId
    ): int {
        $map = [
            $field       => $value,
            'success'    => 0,
            'created_at' => ['egt', $now - $lookback],
        ];
        if ($excludeId !== null) {
            $map['id'] = ['neq', $excludeId];
        }

        $last = self::attemptModel()->where($map)->max('created_at');
        if (!$last) {
            return 0;
        }

        return ($lockSeconds - ($now - (int) $last));
    }

    /**
     * 过期记录只按概率清理（默认约 2% 的请求触发），避免每次登录都做全表 DELETE。
     */
    private static function maybeCleanup(int $now): void
    {
        try {
            if (random_int(1, 100) > 2) {
                return;
            }
            $keep = max(86400, self::config('WINDOW') * 2);
            self::attemptModel()->where(['created_at' => ['elt', $now - $keep]])->delete();
        } catch (\Throwable $e) {
            // 忽略清理失败
        }
    }

    /**
     * 占位：先插入一条失败记录，返回记录 id。
     */
    private static function reserveAttempt(string $account, string $ip): int
    {
        $now = time();

        $id = self::attemptModel()->add([
            'account'    => self::truncate($account, 191),
            'ip'         => $ip,
            'success'    => 0,
            'created_at' => $now,
        ]);

        self::maybeCleanup($now);

        return (int) $id;
    }

    private static function deleteAttempt(int $id): void
    {
        self::attemptModel()->where(['id' => $id])->delete();
    }

    /**
     * @return string[]
     */
    private static function acquireLocks(string $account, string $ip): array
    {
        $names = ['lg_a_' . md5($account), 'lg_i_' . md5($ip)];
        $acquired = [];
        foreach ($names as $name) {
            if (self::acquireLock($name)) {
                $acquired[] = $name;
            }
        }
        return $acquired;
    }

    private static function acquireLock(string $name, int $timeout = 2): bool
    {
        try {
            $rows = M()->query("SELECT GET_LOCK('" . $name . "', " . $timeout . ") AS l");
            return !empty($rows) && (int) $rows[0]['l'] === 1;
        } catch (\Throwable $e) {
            // 不支持 GET_LOCK 或数据库不可用时降级（仍走占位逻辑，不阻断登录）
            return false;
        }
    }

    /**
     * @param string[] $locks
     */
    private static function releaseLocks(array $locks): void
    {
        foreach (array_reverse($locks) as $name) {
            try {
                M()->query("SELECT RELEASE_LOCK('" . $name . "')");
            } catch (\Throwable $e) {
                // 忽略
            }
        }
    }

    /**
     * @return \Think\Model
     */
    private static function attemptModel()
    {
        return M('LoginGuardAttempt');
    }

    /**
     * 拒绝本次登录请求，输出与 qscmf 后台登录页 AJAX 约定一致的 JSON。
     *
     * url 指向登录页：页面 JS 在错误弹窗确认后会跳转/刷新，
     * 刷新后 session 里已有验证码状态，页面会渲染验证码输入框。
     */
    private static function deny(string $message, bool $verifyShow): void
    {
        $url = '';
        try {
            if (function_exists('U')) {
                $url = (string) U('Public/login');
            }
        } catch (\Throwable $e) {
            $url = '';
        }

        $json = json_encode([
            'info'        => $message,
            'status'      => 0,
            'url'         => $url,
            'verify_show' => $verifyShow,
        ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);

        if (!headers_sent()) {
            header('Content-Type: application/json; charset=utf-8');
        }

        if (function_exists('qs_exit')) {
            qs_exit($json);
        } else {
            exit($json);
        }
    }

    /**
     * 登录成功后清掉项目原生的登录失败计数，避免下次登录无故被要求验证码。
     */
    private static function clearLoginFailSession(): void
    {
        try {
            session('login_fail_times', null);
        } catch (\Throwable $e) {
            // 忽略
        }
    }

    /**
     * 读取请求参数（兼容 GET 直连 adminLogin 的方式），返回去首尾空白后的字符串。
     *
     * @return string
     */
    private static function requestValue(string $name)
    {
        $value = I('post.' . $name);
        if ($value === null || $value === '') {
            $value = I('get.' . $name);
        }
        return trim((string) $value);
    }

    /**
     * @return string[]
     */
    private static function trustedProxies(): array
    {
        $raw = self::getEnv('LOGIN_GUARD_TRUSTED_PROXIES');
        if ($raw === null || $raw === '') {
            return [];
        }
        return array_values(array_filter(array_map('trim', explode(',', $raw))));
    }

    /**
     * @param string[] $list IP 或 CIDR
     */
    private static function ipInList(string $ip, array $list): bool
    {
        $ipBin = @inet_pton($ip);
        if ($ipBin === false) {
            return false;
        }

        foreach ($list as $item) {
            if (strpos($item, '/') === false) {
                if ($item === $ip) {
                    return true;
                }
                continue;
            }

            [$subnet, $bits] = explode('/', $item, 2);
            $subnetBin = @inet_pton($subnet);
            if ($subnetBin === false || strlen($subnetBin) !== strlen($ipBin)) {
                continue;
            }

            $bits = (int) $bits;
            $maxBits = strlen($subnetBin) * 8;
            if ($bits < 0 || $bits > $maxBits) {
                continue;
            }

            $bytes = intdiv($bits, 8);
            $rem   = $bits % 8;
            if ($bytes > 0 && substr($ipBin, 0, $bytes) !== substr($subnetBin, 0, $bytes)) {
                continue;
            }
            if ($rem > 0) {
                $mask = (0xFF << (8 - $rem)) & 0xFF;
                if (((ord($ipBin[$bytes]) ^ ord($subnetBin[$bytes])) & $mask) !== 0) {
                    continue;
                }
            }
            return true;
        }

        return false;
    }

    private static function truncate(string $value, int $length): string
    {
        if (function_exists('mb_substr')) {
            return mb_substr($value, 0, $length, 'UTF-8');
        }
        return substr($value, 0, $length);
    }

    /**
     * 读取 .env / 环境变量（不依赖 Laravel env() 是否加载）。
     *
     * @return string|null
     */
    private static function getEnv(string $name)
    {
        $value = getenv($name);
        if ($value !== false && $value !== '') {
            return $value;
        }

        if (isset($_ENV[$name]) && $_ENV[$name] !== '') {
            return $_ENV[$name];
        }

        if (isset($_SERVER[$name]) && $_SERVER[$name] !== '') {
            return $_SERVER[$name];
        }

        if (function_exists('env')) {
            $value = env($name);
            if ($value !== null && $value !== '') {
                return $value;
            }
        }

        return null;
    }

    private static function logError(\Throwable $e): void
    {
        if (class_exists('\\Think\\Log')) {
            try {
                \Think\Log::record('[LoginGuard] ' . $e->getMessage(), 'ERR');
            } catch (\Throwable $ignore) {
                // 忽略日志记录失败
            }
        }
    }
}
