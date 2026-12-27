<?php

namespace Quansitech\LoginGuard;

/**
 * action_begin 行为：处理后台登录相关请求（Admin/Public/login 与 Admin/Public/adminLogin）。
 *
 * 在每个 Think\Controller 实例化时被触发（Think\Controller::__construct()）。
 * - 后台登录 POST：在登录控制器执行之前完成锁定校验与验证码校验，全部通过后放行，
 *   并在请求结束时按 session('ADMIN_LOGIN') 记账成功/失败
 * - 后台登录 GET：若当前 IP 已达到验证码阈值，同步 session 让登录页渲染验证码输入框
 * - 直接访问 PublicController::adminLogin（任意 HTTP 方法）同样纳入防护，
 *   防止绕过 login() 直接调用登录执行方法
 */
class LoginGuardBeginBehavior
{
    public function run(&$params)
    {
        if (IS_CLI) {
            return;
        }

        if (strtolower((string) MODULE_NAME) !== 'admin'
            || strtolower((string) CONTROLLER_NAME) !== 'public') {
            return;
        }

        $action = strtolower((string) ACTION_NAME);

        // 直接访问登录执行方法（正常只有 login() 内部会调它），任何 HTTP 方法都要防护
        if ($action === 'adminlogin') {
            LoginGuard::guardRequest();
            return;
        }

        if ($action !== 'login') {
            return;
        }

        if (IS_POST) {
            LoginGuard::guardRequest();
            return;
        }

        // GET 登录页：IP 维度已触发验证码阈值时，让页面直接渲染验证码输入框
        try {
            if (LoginGuard::ipNeedsCaptcha()) {
                LoginGuard::syncSessionVerifyState();
            }
        } catch (\Throwable $e) {
            // 忽略
        }
    }
}
