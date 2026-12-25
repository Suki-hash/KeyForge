package com.sukihash.keyforge.termux

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.util.Base64
import com.sukihash.keyforge.crypto.GenerateKeystoreRequest
import com.sukihash.keyforge.crypto.KeystoreFormat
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

/**
 * Runs a small allowlist of KeyForge-authored commands inside Termux.
 * No arbitrary shell command is accepted from the UI or caller.
 */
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
        val result = executeCommand(
            commandPath = "$PREFIX/bin/keytool",
            arguments = arrayOf("-help"),
            label = "KeyForge · 检测 keytool",
            description = "仅检查 Termux 中 keytool 是否可用，不会生成或修改文件。"
        )
        val output = (result.stdout + "\n" + result.stderr).trim()
        check(
            output.contains("keytool", ignoreCase = true) ||
                output.contains("Key and Certificate Management Tool", ignoreCase = true)
        ) {
            "命令已执行，但返回内容不像 keytool。请检查 Termux 的 Java 安装。"
        }
        return output.lineSequence().firstOrNull { it.isNotBlank() } ?: "Termux keytool 可用"
    }

    /**
     * Generate a JKS inside Termux's private temporary directory, verify it
     * with keytool, then return the small keystore as Base64 over RUN_COMMAND.
     * Passwords are passed through stdin, never as command-line arguments.
     */
    suspend fun generateJks(request: GenerateKeystoreRequest): ByteArray {
        return try {
            require(request.format == KeystoreFormat.JKS) { "Termux 引擎仅用于 JKS" }
            require(request.alias.isNotBlank() && request.alias.length <= 128) { "密钥别名无效" }
            require(request.alias.none { it.isISOControl() }) { "密钥别名包含控制字符" }
            require(request.keystorePassword.size >= 6 && request.keyPassword.size >= 6) {
                "密钥库密码和私钥密码至少需要 6 个字符"
            }
            require(request.keystorePassword.none { it == '\n' || it == '\r' || it == '\u0000' }) {
                "密钥库密码不能包含换行符或空字符"
            }
            require(request.keyPassword.none { it == '\n' || it == '\r' || it == '\u0000' }) {
                "私钥密码不能包含换行符或空字符"
            }
            require(request.keySize in setOf(2048, 3072, 4096)) { "RSA 位数无效" }
            require(request.validityDays in 1..36_500) { "证书有效期无效" }
            require(request.commonName.isNotBlank() && request.organization.isNotBlank()) {
                "证书主体信息不能为空"
            }

            val distinguishedName =
                "CN=" + escapeDn(request.commonName) + ",O=" + escapeDn(request.organization)
            val script = listOf(
                "set -euo pipefail",
                "IFS= read -r storepass",
                "IFS= read -r keypass",
                "export KEYFORGE_STOREPASS=\"\$storepass\"",
                "export KEYFORGE_KEYPASS=\"\$keypass\"",
                "tmp=\"$(mktemp \"\${TMPDIR:-\$HOME}/keyforge.XXXXXX\")\"",
                "trap 'rm -f \"\$tmp\"' EXIT",
                "\"\$PREFIX/bin/keytool\" -genkeypair -alias \"\$1\" -keyalg RSA -keysize \"\$2\" -validity \"\$3\" -dname \"\$4\" -storetype JKS -keystore \"\$tmp\" -storepass:env KEYFORGE_STOREPASS -keypass:env KEYFORGE_KEYPASS >/dev/null 2>&1",
                "\"\$PREFIX/bin/keytool\" -list -keystore \"\$tmp\" -storetype JKS -storepass:env KEYFORGE_STOREPASS -alias \"\$1\" >/dev/null 2>&1",
                "base64 \"\$tmp\" | tr -d '\\n'"
            ).joinToString("\n")

            val stdin = String(request.keystorePassword) + "\n" + String(request.keyPassword) + "\n"
            val result = executeCommand(
                commandPath = "$PREFIX/bin/bash",
                arguments = arrayOf(
                    "-c", script, "keyforge",
                    request.alias,
                    request.keySize.toString(),
                    request.validityDays.toString(),
                    distinguishedName
                ),
                stdin = stdin,
                label = "KeyForge · 生成 JKS",
                description = "在 Termux 临时目录生成并验证 JKS，完成后清理临时文件。"
            )

            val encoded = result.stdout.filterNot(Char::isWhitespace)
            require(encoded.isNotEmpty() && encoded.length <= MAX_BASE64_LENGTH) {
                "Termux 返回的 JKS 数据为空或超过安全传输上限"
            }
            require(encoded.all { it.isLetterOrDigit() || it == '+' || it == '/' || it == '=' }) {
                "Termux 返回的数据不是有效 Base64"
            }
            val bytes = Base64.decode(encoded, Base64.DEFAULT)
            require(bytes.isNotEmpty()) { "生成的 JKS 文件为空" }
            bytes
        } finally {
            request.keystorePassword.fill(0.toChar())
            request.keyPassword.fill(0.toChar())
        }
    }

    private suspend fun executeCommand(
        commandPath: String,
        arguments: Array<String>,
        stdin: String? = null,
        label: String,
        description: String
    ): TermuxCommandResult {
        check(isInstalled()) { "未检测到 Termux" }
        check(hasRunCommandPermission()) {
            "尚未授予 Termux 命令权限。请到系统设置 → 应用 → KeyForge → 权限中检查。"
        }

        val id = TermuxExecutionRegistry.nextId()
        val deferred = CompletableDeferred<TermuxCommandResult>()
        TermuxExecutionRegistry.pending[id] = deferred

        val callbackIntent = Intent(context, TermuxResultReceiver::class.java)
            .putExtra(TermuxResultReceiver.EXTRA_EXECUTION_ID, id)
        val mutableFlag =
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) PendingIntent.FLAG_MUTABLE else 0
        val callback = PendingIntent.getBroadcast(
            context,
            id,
            callbackIntent,
            PendingIntent.FLAG_ONE_SHOT or mutableFlag
        )

        return try {
            val command = Intent().apply {
                setClassName(TERMUX_PACKAGE, TERMUX_RUN_COMMAND_SERVICE)
                action = TERMUX_RUN_COMMAND_ACTION
                putExtra(EXTRA_COMMAND_PATH, commandPath)
                putExtra(EXTRA_ARGUMENTS, arguments)
                putExtra(EXTRA_BACKGROUND, true)
                putExtra(EXTRA_COMMAND_LABEL, label)
                putExtra(EXTRA_COMMAND_DESCRIPTION, description)
                putExtra(EXTRA_PENDING_INTENT, callback)
                if (stdin != null) putExtra(EXTRA_STDIN, stdin)
            }
            context.startService(command)
            val result = withTimeout(COMMAND_TIMEOUT_MS) { deferred.await() }
            check(result.internalError == -1) {
                result.internalErrorMessage ?: "Termux 未能启动命令，请检查 allow-external-apps 设置"
            }
            check(result.exitCode == 0) {
                result.stderr.ifBlank { result.stdout }
                    .ifBlank { "Termux 命令执行失败，退出码：" + result.exitCode }
            }
            result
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

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    companion object {
        private const val TERMUX_PACKAGE = "com.termux"
        private const val TERMUX_RUN_COMMAND_SERVICE = "com.termux.app.RunCommandService"
        private const val TERMUX_RUN_COMMAND_ACTION = "com.termux.RUN_COMMAND"
        private const val RUN_COMMAND_PERMISSION = "com.termux.permission.RUN_COMMAND"
        private const val EXTRA_COMMAND_PATH = "com.termux.RUN_COMMAND_PATH"
        private const val EXTRA_ARGUMENTS = "com.termux.RUN_COMMAND_ARGUMENTS"
        private const val EXTRA_STDIN = "com.termux.RUN_COMMAND_STDIN"
        private const val EXTRA_BACKGROUND = "com.termux.RUN_COMMAND_BACKGROUND"
        private const val EXTRA_COMMAND_LABEL = "com.termux.RUN_COMMAND_COMMAND_LABEL"
        private const val EXTRA_COMMAND_DESCRIPTION = "com.termux.RUN_COMMAND_COMMAND_DESCRIPTION"
        private const val EXTRA_PENDING_INTENT = "com.termux.RUN_COMMAND_PENDING_INTENT"
        private const val PREFIX = "$" + "PREFIX"
        private const val COMMAND_TIMEOUT_MS = 60_000L
        private const val MAX_BASE64_LENGTH = 96 * 1024
    }
}
