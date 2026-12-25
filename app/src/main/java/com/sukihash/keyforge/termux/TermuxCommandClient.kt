package com.sukihash.keyforge.termux

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.withTimeout
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

data class TermuxCommandResult(
    val stdout: String,
    val stderr: String,
    val exitCode: Int,
    val internalError: Int,
    val internalErrorMessage: String?
)

private object TermuxExecutionRegistry {
    private val nextId = AtomicInteger(1000)
    val pending = ConcurrentHashMap<Int, CompletableDeferred<TermuxCommandResult>>()
    fun nextId(): Int = nextId.incrementAndGet()
}

class TermuxResultReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val id = intent.getIntExtra(EXTRA_EXECUTION_ID, -1)
        val deferred = TermuxExecutionRegistry.pending.remove(id) ?: return
        val result = intent.getBundleExtra(RESULT_BUNDLE)
        if (result == null) {
            deferred.completeExceptionally(IllegalStateException("Termux 没有返回执行结果"))
            return
        }
        deferred.complete(
            TermuxCommandResult(
                stdout = result.getString(RESULT_STDOUT).orEmpty(),
                stderr = result.getString(RESULT_STDERR).orEmpty(),
                exitCode = result.getInt(RESULT_EXIT_CODE, -1),
                internalError = result.getInt(RESULT_INTERNAL_ERROR, -1),
                internalErrorMessage = result.getString(RESULT_INTERNAL_ERROR_MESSAGE)
            )
        )
    }

    companion object {
        const val EXTRA_EXECUTION_ID = "keyforge.termux.execution_id"
        private const val RESULT_BUNDLE = "result"
        private const val RESULT_STDOUT = "stdout"
        private const val RESULT_STDERR = "stderr"
        private const val RESULT_EXIT_CODE = "exitCode"
        private const val RESULT_INTERNAL_ERROR = "err"
        private const val RESULT_INTERNAL_ERROR_MESSAGE = "errmsg"
    }
}

class TermuxCommandClient(private val context: Context) {
    fun isInstalled(): Boolean = try {
        if (Build.VERSION.SDK_INT >= 33) {
            context.packageManager.getPackageInfo(
                TERMUX_PACKAGE,
                PackageManager.PackageInfoFlags.of(0)
            )
        } else {
            @Suppress("DEPRECATION")
            context.packageManager.getPackageInfo(TERMUX_PACKAGE, 0)
        }
        true
    } catch (_: PackageManager.NameNotFoundException) {
        false
    }

    fun hasRunCommandPermission(): Boolean =
        context.checkSelfPermission(RUN_COMMAND_PERMISSION) == PackageManager.PERMISSION_GRANTED

    suspend fun probeKeytool(): String {
        check(isInstalled()) { "未检测到 Termux" }
        check(hasRunCommandPermission()) {
            "尚未授予 Termux 命令权限。请到系统设置 → 应用 → KeyForge → 权限中检查。"
        }

        val id = TermuxExecutionRegistry.nextId()
        val deferred = CompletableDeferred<TermuxCommandResult>()
        TermuxExecutionRegistry.pending[id] = deferred

        val callbackIntent = Intent(context, TermuxResultReceiver::class.java)
            .putExtra(TermuxResultReceiver.EXTRA_EXECUTION_ID, id)
        val flags = PendingIntent.FLAG_ONE_SHOT or
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) PendingIntent.FLAG_MUTABLE else 0
        val callback = PendingIntent.getBroadcast(context, id, callbackIntent, flags)

        val command = Intent().apply {
            setClassName(TERMUX_PACKAGE, TERMUX_RUN_COMMAND_SERVICE)
            action = TERMUX_RUN_COMMAND_ACTION
            putExtra(EXTRA_COMMAND_PATH, "$PREFIX/bin/keytool")
            putExtra(EXTRA_ARGUMENTS, arrayOf("-help"))
            putExtra(EXTRA_BACKGROUND, true)
            putExtra(EXTRA_COMMAND_LABEL, "KeyForge · 检测 keytool")
            putExtra(EXTRA_COMMAND_DESCRIPTION, "仅检查 Termux 中 keytool 是否可用，不会生成或修改文件。")
            putExtra(EXTRA_PENDING_INTENT, callback)
        }

        try {
            context.startService(command)
            val result = withTimeout(25_000L) { deferred.await() }
            check(result.internalError == -1) {
                result.internalErrorMessage ?: "Termux 未能启动命令，请检查 allow-external-apps 设置"
            }
            check(result.exitCode == 0) {
                result.stderr.ifBlank { result.stdout }.ifBlank { "keytool 执行失败，退出码：${result.exitCode}" }
            }
            val output = (result.stdout + "\n" + result.stderr).trim()
            check(
                output.contains("keytool", ignoreCase = true) ||
                    output.contains("Key and Certificate Management Tool", ignoreCase = true)
            ) {
                "命令已执行，但返回内容不像 keytool。请检查 Termux 的 Java 安装。"
            }
            output.lineSequence().firstOrNull { it.isNotBlank() } ?: "Termux keytool 可用"
        } catch (error: SecurityException) {
            throw IllegalStateException(
                "Termux 拒绝了命令请求。请确认已授予 RUN_COMMAND 权限，并在 Termux 的 termux.properties 中启用 allow-external-apps。",
                error
            )
        } finally {
            TermuxExecutionRegistry.pending.remove(id)
            callback.cancel()
        }
    }

    companion object {
        private const val TERMUX_PACKAGE = "com.termux"
        private const val TERMUX_RUN_COMMAND_SERVICE = "com.termux.app.RunCommandService"
        private const val TERMUX_RUN_COMMAND_ACTION = "com.termux.RUN_COMMAND"
        private const val RUN_COMMAND_PERMISSION = "com.termux.permission.RUN_COMMAND"
        private const val EXTRA_COMMAND_PATH = "com.termux.RUN_COMMAND_PATH"
        private const val EXTRA_ARGUMENTS = "com.termux.RUN_COMMAND_ARGUMENTS"
        private const val EXTRA_BACKGROUND = "com.termux.RUN_COMMAND_BACKGROUND"
        private const val EXTRA_COMMAND_LABEL = "com.termux.RUN_COMMAND_COMMAND_LABEL"
        private const val EXTRA_COMMAND_DESCRIPTION = "com.termux.RUN_COMMAND_COMMAND_DESCRIPTION"
        private const val EXTRA_PENDING_INTENT = "com.termux.RUN_COMMAND_PENDING_INTENT"
        private const val PREFIX = "$" + "PREFIX"
    }
}
