<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

class CreateQsLoginGuardAttemptTable extends Migration
{
    public function beforeCmmUp()
    {
    }

    public function beforeCmmDown()
    {
    }

    public function up()
    {
        if (Schema::hasTable('qs_login_guard_attempt')) {
            return;
        }

        Schema::create('qs_login_guard_attempt', function (Blueprint $table) {
            $table->bigIncrements('id');
            $table->string('account', 191)->default('')->comment('登录账号（小写）');
            $table->string('ip', 64)->default('')->comment('来源 IP');
            $table->tinyInteger('success')->default(0)->comment('1=成功 0=失败');
            $table->integer('created_at')->default(0)->comment('时间戳');

            $table->index(['account', 'created_at'], 'idx_login_guard_account');
            $table->index(['ip', 'created_at'], 'idx_login_guard_ip');
            $table->index('created_at', 'idx_login_guard_created');
        });
    }

    public function down()
    {
        Schema::dropIfExists('qs_login_guard_attempt');
    }

    public function afterCmmUp()
    {
    }

    public function afterCmmDown()
    {
    }
}
