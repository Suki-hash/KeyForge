package com.sukihash.keyforge.termux

import android.util.Base64
import com.sukihash.keyforge.crypto.GenerateKeystoreRequest
import com.sukihash.keyforge.storage.RootShell
import java.io.IOException

/**
 * Uses Root to invoke the keytool installed in Termux.
 * Temporary keystore data is staged in /data/local/tmp, not Termux's optional tmp directory.
 */
class RootTermuxKeytool(
    private val shell: RootShell = RootShell(timeoutSeconds = 90, mountMaster = true),
    private val prefix: String = "/data/user/0/com.termux/files/usr",
    private val home: String = "/data/user/0/com.termux/files/home",
    private val stagingDirectory: String = "/data/local/tmp/keyforge"
) {
    fun isAvailable(): Boolean = runCatching {
        shell.requireSuccess(
            "test -d '$home' && " +
                "(test -x '$prefix/bin/keytool' || " +
                "test -x '/data/user/0/com.termux/files/usr/bin/keytool')"
        )
        true
    }.getOrDefault(false)

    fun probe(): String {
        val script = environment() + """
            set -eu
            if [ -x "${'$'}PREFIX/bin/keytool" ]; then
                KEYTOOL="${'$'}PREFIX/bin/keytool"
            elif [ -x "/data/user/0/com.termux/files/usr/bin/keytool" ]; then
                KEYTOOL="/data/user/0/com.termux/files/usr/bin/keytool"
            else
                echo "未找到可执行的 keytool。检查："
                ls -ld /data/user/0/com.termux /data/user/0/com.termux/files "${'$'}PREFIX" "${'$'}PREFIX/bin" 2>&1 || true
                ls -l "${'$'}PREFIX/bin/keytool" 2>&1 || true
                exit 127
            fi
            "${'$'}KEYTOOL" -help 2>&1 | head -n 6
        """.trimIndent()
        val result = shell.run(script)
        val output = (result.stdout.toString(Charsets.UTF_8) + "\n" + result.stderr).trim()
        check(result.exitCode == 0 &&
            (output.contains("keytool", ignoreCase = true) ||
                output.contains("Key and Certificate Management Tool", ignoreCase = true))) {
            "Termux keytool 检测失败（退出码 ${result.exitCode}）：${output.ifBlank { "无输出" }}"
        }
        return output.lineSequence().firstOrNull { it.isNotBlank() } ?: "keytool 可用"
    }

    fun generate(request: GenerateKeystoreRequest): ByteArray {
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

        val dn = "CN=${escapeDn(request.commonName)},O=${escapeDn(request.organization)}"
        val script = environment() + """
            set -eu
            umask 077
            IFS= read -r storepass || { echo "无法从 Root Shell 标准输入读取密钥库密码" >&2; exit 31; }
            IFS= read -r keypass || { echo "无法从 Root Shell 标准输入读取私钥密码" >&2; exit 32; }
            export KEYFORGE_STOREPASS="${'$'}storepass"
            export KEYFORGE_KEYPASS="${'$'}keypass"
            if [ -x "${'$'}PREFIX/bin/keytool" ]; then
                KEYTOOL="${'$'}PREFIX/bin/keytool"
            elif [ -x "/data/user/0/com.termux/files/usr/bin/keytool" ]; then
                KEYTOOL="/data/user/0/com.termux/files/usr/bin/keytool"
            else
                echo "未找到可执行的 Termux keytool" >&2
                exit 127
            fi
            tmp="$(mktemp "${'$'}KEYFORGE_TMPDIR/keyforge.XXXXXX")"
            trap 'rm -f "${'
        """.trimIndent()
        val command = "sh -c ${quote(script)} keyforge ${quote(request.alias)} " +
            "${request.keySize} ${request.validityDays} ${quote(dn)}"
        val stdin = (String(request.keystorePassword) + "\n" +
            String(request.keyPassword) + "\n").toByteArray(Charsets.UTF_8)

        return try {
            val result = shell.run(command, stdin)
            check(result.exitCode == 0) {
                result.stderr.ifBlank {
                    result.stdout.toString(Charsets.UTF_8).take(1000)
                        .ifBlank { "Root 调用 Termux keytool 失败（${result.exitCode}）" }
                }
            }
            val encoded = result.stdout.toString(Charsets.US_ASCII).filterNot(Char::isWhitespace)
            require(encoded.isNotEmpty() && encoded.length <= 96 * 1024) {
                "Termux 返回的 JKS 数据为空或超过安全传输上限"
            }
            require(encoded.all { it.isLetterOrDigit() || it == '+' || it == '/' || it == '=' }) {
                "Termux 返回的数据不是有效 Base64"
            }
            Base64.decode(encoded, Base64.DEFAULT).also {
                require(it.isNotEmpty()) { "生成的 JKS 文件为空" }
            }
        } finally {
            request.keystorePassword.fill(0.toChar())
            request.keyPassword.fill(0.toChar())
            stdin.fill(0)
        }
    }

    private fun environment(): String = """
        PREFIX='$prefix'
        HOME='$home'
        KEYFORGE_TMPDIR='$stagingDirectory'
        export PREFIX HOME KEYFORGE_TMPDIR
        export PATH="${'$'}PREFIX/bin:/system/bin:/system/xbin"
        export LD_LIBRARY_PATH="${'$'}PREFIX/lib"
        if [ -r "${'$'}PREFIX/lib/libtermux-exec.so" ]; then
            export LD_PRELOAD="${'$'}PREFIX/lib/libtermux-exec.so"
        fi
        mkdir -p "${'$'}KEYFORGE_TMPDIR"
        chmod 700 "${'$'}KEYFORGE_TMPDIR"
    """.trimIndent() + "\n"

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
}tmp" "${'
        """.trimIndent()
        val command = "sh -c ${quote(script)} keyforge ${quote(request.alias)} " +
            "${request.keySize} ${request.validityDays} ${quote(dn)}"
        val stdin = (String(request.keystorePassword) + "\n" +
            String(request.keyPassword) + "\n").toByteArray(Charsets.UTF_8)

        return try {
            val result = shell.run(command, stdin)
            check(result.exitCode == 0) {
                result.stderr.ifBlank {
                    result.stdout.toString(Charsets.UTF_8).take(1000)
                        .ifBlank { "Root 调用 Termux keytool 失败（${result.exitCode}）" }
                }
            }
            val encoded = result.stdout.toString(Charsets.US_ASCII).filterNot(Char::isWhitespace)
            require(encoded.isNotEmpty() && encoded.length <= 96 * 1024) {
                "Termux 返回的 JKS 数据为空或超过安全传输上限"
            }
            require(encoded.all { it.isLetterOrDigit() || it == '+' || it == '/' || it == '=' }) {
                "Termux 返回的数据不是有效 Base64"
            }
            Base64.decode(encoded, Base64.DEFAULT).also {
                require(it.isNotEmpty()) { "生成的 JKS 文件为空" }
            }
        } finally {
            request.keystorePassword.fill(0.toChar())
            request.keyPassword.fill(0.toChar())
            stdin.fill(0)
        }
    }

    private fun environment(): String = """
        PREFIX='$prefix'
        HOME='$home'
        KEYFORGE_TMPDIR='$stagingDirectory'
        export PREFIX HOME KEYFORGE_TMPDIR
        export PATH="${'$'}PREFIX/bin:/system/bin:/system/xbin"
        export LD_LIBRARY_PATH="${'$'}PREFIX/lib"
        if [ -r "${'$'}PREFIX/lib/libtermux-exec.so" ]; then
            export LD_PRELOAD="${'$'}PREFIX/lib/libtermux-exec.so"
        fi
        mkdir -p "${'$'}KEYFORGE_TMPDIR"
        chmod 700 "${'$'}KEYFORGE_TMPDIR"
    """.trimIndent() + "\n"

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
}tmp.out" "${'
        """.trimIndent()
        val command = "sh -c ${quote(script)} keyforge ${quote(request.alias)} " +
            "${request.keySize} ${request.validityDays} ${quote(dn)}"
        val stdin = (String(request.keystorePassword) + "\n" +
            String(request.keyPassword) + "\n").toByteArray(Charsets.UTF_8)

        return try {
            val result = shell.run(command, stdin)
            check(result.exitCode == 0) {
                result.stderr.ifBlank {
                    result.stdout.toString(Charsets.UTF_8).take(1000)
                        .ifBlank { "Root 调用 Termux keytool 失败（${result.exitCode}）" }
                }
            }
            val encoded = result.stdout.toString(Charsets.US_ASCII).filterNot(Char::isWhitespace)
            require(encoded.isNotEmpty() && encoded.length <= 96 * 1024) {
                "Termux 返回的 JKS 数据为空或超过安全传输上限"
            }
            require(encoded.all { it.isLetterOrDigit() || it == '+' || it == '/' || it == '=' }) {
                "Termux 返回的数据不是有效 Base64"
            }
            Base64.decode(encoded, Base64.DEFAULT).also {
                require(it.isNotEmpty()) { "生成的 JKS 文件为空" }
            }
        } finally {
            request.keystorePassword.fill(0.toChar())
            request.keyPassword.fill(0.toChar())
            stdin.fill(0)
        }
    }

    private fun environment(): String = """
        PREFIX='$prefix'
        HOME='$home'
        KEYFORGE_TMPDIR='$stagingDirectory'
        export PREFIX HOME KEYFORGE_TMPDIR
        export PATH="${'$'}PREFIX/bin:/system/bin:/system/xbin"
        export LD_LIBRARY_PATH="${'$'}PREFIX/lib"
        if [ -r "${'$'}PREFIX/lib/libtermux-exec.so" ]; then
            export LD_PRELOAD="${'$'}PREFIX/lib/libtermux-exec.so"
        fi
        mkdir -p "${'$'}KEYFORGE_TMPDIR"
        chmod 700 "${'$'}KEYFORGE_TMPDIR"
    """.trimIndent() + "\n"

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
}tmp.err" "${'
        """.trimIndent()
        val command = "sh -c ${quote(script)} keyforge ${quote(request.alias)} " +
            "${request.keySize} ${request.validityDays} ${quote(dn)}"
        val stdin = (String(request.keystorePassword) + "\n" +
            String(request.keyPassword) + "\n").toByteArray(Charsets.UTF_8)

        return try {
            val result = shell.run(command, stdin)
            check(result.exitCode == 0) {
                result.stderr.ifBlank {
                    result.stdout.toString(Charsets.UTF_8).take(1000)
                        .ifBlank { "Root 调用 Termux keytool 失败（${result.exitCode}）" }
                }
            }
            val encoded = result.stdout.toString(Charsets.US_ASCII).filterNot(Char::isWhitespace)
            require(encoded.isNotEmpty() && encoded.length <= 96 * 1024) {
                "Termux 返回的 JKS 数据为空或超过安全传输上限"
            }
            require(encoded.all { it.isLetterOrDigit() || it == '+' || it == '/' || it == '=' }) {
                "Termux 返回的数据不是有效 Base64"
            }
            Base64.decode(encoded, Base64.DEFAULT).also {
                require(it.isNotEmpty()) { "生成的 JKS 文件为空" }
            }
        } finally {
            request.keystorePassword.fill(0.toChar())
            request.keyPassword.fill(0.toChar())
            stdin.fill(0)
        }
    }

    private fun environment(): String = """
        PREFIX='$prefix'
        HOME='$home'
        KEYFORGE_TMPDIR='$stagingDirectory'
        export PREFIX HOME KEYFORGE_TMPDIR
        export PATH="${'$'}PREFIX/bin:/system/bin:/system/xbin"
        export LD_LIBRARY_PATH="${'$'}PREFIX/lib"
        if [ -r "${'$'}PREFIX/lib/libtermux-exec.so" ]; then
            export LD_PRELOAD="${'$'}PREFIX/lib/libtermux-exec.so"
        fi
        mkdir -p "${'$'}KEYFORGE_TMPDIR"
        chmod 700 "${'$'}KEYFORGE_TMPDIR"
    """.trimIndent() + "\n"

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
}tmp.list.out" "${'
        """.trimIndent()
        val command = "sh -c ${quote(script)} keyforge ${quote(request.alias)} " +
            "${request.keySize} ${request.validityDays} ${quote(dn)}"
        val stdin = (String(request.keystorePassword) + "\n" +
            String(request.keyPassword) + "\n").toByteArray(Charsets.UTF_8)

        return try {
            val result = shell.run(command, stdin)
            check(result.exitCode == 0) {
                result.stderr.ifBlank {
                    result.stdout.toString(Charsets.UTF_8).take(1000)
                        .ifBlank { "Root 调用 Termux keytool 失败（${result.exitCode}）" }
                }
            }
            val encoded = result.stdout.toString(Charsets.US_ASCII).filterNot(Char::isWhitespace)
            require(encoded.isNotEmpty() && encoded.length <= 96 * 1024) {
                "Termux 返回的 JKS 数据为空或超过安全传输上限"
            }
            require(encoded.all { it.isLetterOrDigit() || it == '+' || it == '/' || it == '=' }) {
                "Termux 返回的数据不是有效 Base64"
            }
            Base64.decode(encoded, Base64.DEFAULT).also {
                require(it.isNotEmpty()) { "生成的 JKS 文件为空" }
            }
        } finally {
            request.keystorePassword.fill(0.toChar())
            request.keyPassword.fill(0.toChar())
            stdin.fill(0)
        }
    }

    private fun environment(): String = """
        PREFIX='$prefix'
        HOME='$home'
        KEYFORGE_TMPDIR='$stagingDirectory'
        export PREFIX HOME KEYFORGE_TMPDIR
        export PATH="${'$'}PREFIX/bin:/system/bin:/system/xbin"
        export LD_LIBRARY_PATH="${'$'}PREFIX/lib"
        if [ -r "${'$'}PREFIX/lib/libtermux-exec.so" ]; then
            export LD_PRELOAD="${'$'}PREFIX/lib/libtermux-exec.so"
        fi
        mkdir -p "${'$'}KEYFORGE_TMPDIR"
        chmod 700 "${'$'}KEYFORGE_TMPDIR"
    """.trimIndent() + "\n"

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
}tmp.list.err"' EXIT
            if ! "${'
        """.trimIndent()
        val command = "sh -c ${quote(script)} keyforge ${quote(request.alias)} " +
            "${request.keySize} ${request.validityDays} ${quote(dn)}"
        val stdin = (String(request.keystorePassword) + "\n" +
            String(request.keyPassword) + "\n").toByteArray(Charsets.UTF_8)

        return try {
            val result = shell.run(command, stdin)
            check(result.exitCode == 0) {
                result.stderr.ifBlank {
                    result.stdout.toString(Charsets.UTF_8).take(1000)
                        .ifBlank { "Root 调用 Termux keytool 失败（${result.exitCode}）" }
                }
            }
            val encoded = result.stdout.toString(Charsets.US_ASCII).filterNot(Char::isWhitespace)
            require(encoded.isNotEmpty() && encoded.length <= 96 * 1024) {
                "Termux 返回的 JKS 数据为空或超过安全传输上限"
            }
            require(encoded.all { it.isLetterOrDigit() || it == '+' || it == '/' || it == '=' }) {
                "Termux 返回的数据不是有效 Base64"
            }
            Base64.decode(encoded, Base64.DEFAULT).also {
                require(it.isNotEmpty()) { "生成的 JKS 文件为空" }
            }
        } finally {
            request.keystorePassword.fill(0.toChar())
            request.keyPassword.fill(0.toChar())
            stdin.fill(0)
        }
    }

    private fun environment(): String = """
        PREFIX='$prefix'
        HOME='$home'
        KEYFORGE_TMPDIR='$stagingDirectory'
        export PREFIX HOME KEYFORGE_TMPDIR
        export PATH="${'$'}PREFIX/bin:/system/bin:/system/xbin"
        export LD_LIBRARY_PATH="${'$'}PREFIX/lib"
        if [ -r "${'$'}PREFIX/lib/libtermux-exec.so" ]; then
            export LD_PRELOAD="${'$'}PREFIX/lib/libtermux-exec.so"
        fi
        mkdir -p "${'$'}KEYFORGE_TMPDIR"
        chmod 700 "${'$'}KEYFORGE_TMPDIR"
    """.trimIndent() + "\n"

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
}KEYTOOL" -genkeypair -alias "${'
        """.trimIndent()
        val command = "sh -c ${quote(script)} keyforge ${quote(request.alias)} " +
            "${request.keySize} ${request.validityDays} ${quote(dn)}"
        val stdin = (String(request.keystorePassword) + "\n" +
            String(request.keyPassword) + "\n").toByteArray(Charsets.UTF_8)

        return try {
            val result = shell.run(command, stdin)
            check(result.exitCode == 0) {
                result.stderr.ifBlank {
                    result.stdout.toString(Charsets.UTF_8).take(1000)
                        .ifBlank { "Root 调用 Termux keytool 失败（${result.exitCode}）" }
                }
            }
            val encoded = result.stdout.toString(Charsets.US_ASCII).filterNot(Char::isWhitespace)
            require(encoded.isNotEmpty() && encoded.length <= 96 * 1024) {
                "Termux 返回的 JKS 数据为空或超过安全传输上限"
            }
            require(encoded.all { it.isLetterOrDigit() || it == '+' || it == '/' || it == '=' }) {
                "Termux 返回的数据不是有效 Base64"
            }
            Base64.decode(encoded, Base64.DEFAULT).also {
                require(it.isNotEmpty()) { "生成的 JKS 文件为空" }
            }
        } finally {
            request.keystorePassword.fill(0.toChar())
            request.keyPassword.fill(0.toChar())
            stdin.fill(0)
        }
    }

    private fun environment(): String = """
        PREFIX='$prefix'
        HOME='$home'
        KEYFORGE_TMPDIR='$stagingDirectory'
        export PREFIX HOME KEYFORGE_TMPDIR
        export PATH="${'$'}PREFIX/bin:/system/bin:/system/xbin"
        export LD_LIBRARY_PATH="${'$'}PREFIX/lib"
        if [ -r "${'$'}PREFIX/lib/libtermux-exec.so" ]; then
            export LD_PRELOAD="${'$'}PREFIX/lib/libtermux-exec.so"
        fi
        mkdir -p "${'$'}KEYFORGE_TMPDIR"
        chmod 700 "${'$'}KEYFORGE_TMPDIR"
    """.trimIndent() + "\n"

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
}1" -keyalg RSA -keysize "${'
        """.trimIndent()
        val command = "sh -c ${quote(script)} keyforge ${quote(request.alias)} " +
            "${request.keySize} ${request.validityDays} ${quote(dn)}"
        val stdin = (String(request.keystorePassword) + "\n" +
            String(request.keyPassword) + "\n").toByteArray(Charsets.UTF_8)

        return try {
            val result = shell.run(command, stdin)
            check(result.exitCode == 0) {
                result.stderr.ifBlank {
                    result.stdout.toString(Charsets.UTF_8).take(1000)
                        .ifBlank { "Root 调用 Termux keytool 失败（${result.exitCode}）" }
                }
            }
            val encoded = result.stdout.toString(Charsets.US_ASCII).filterNot(Char::isWhitespace)
            require(encoded.isNotEmpty() && encoded.length <= 96 * 1024) {
                "Termux 返回的 JKS 数据为空或超过安全传输上限"
            }
            require(encoded.all { it.isLetterOrDigit() || it == '+' || it == '/' || it == '=' }) {
                "Termux 返回的数据不是有效 Base64"
            }
            Base64.decode(encoded, Base64.DEFAULT).also {
                require(it.isNotEmpty()) { "生成的 JKS 文件为空" }
            }
        } finally {
            request.keystorePassword.fill(0.toChar())
            request.keyPassword.fill(0.toChar())
            stdin.fill(0)
        }
    }

    private fun environment(): String = """
        PREFIX='$prefix'
        HOME='$home'
        KEYFORGE_TMPDIR='$stagingDirectory'
        export PREFIX HOME KEYFORGE_TMPDIR
        export PATH="${'$'}PREFIX/bin:/system/bin:/system/xbin"
        export LD_LIBRARY_PATH="${'$'}PREFIX/lib"
        if [ -r "${'$'}PREFIX/lib/libtermux-exec.so" ]; then
            export LD_PRELOAD="${'$'}PREFIX/lib/libtermux-exec.so"
        fi
        mkdir -p "${'$'}KEYFORGE_TMPDIR"
        chmod 700 "${'$'}KEYFORGE_TMPDIR"
    """.trimIndent() + "\n"

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
}2" -validity "${'
        """.trimIndent()
        val command = "sh -c ${quote(script)} keyforge ${quote(request.alias)} " +
            "${request.keySize} ${request.validityDays} ${quote(dn)}"
        val stdin = (String(request.keystorePassword) + "\n" +
            String(request.keyPassword) + "\n").toByteArray(Charsets.UTF_8)

        return try {
            val result = shell.run(command, stdin)
            check(result.exitCode == 0) {
                result.stderr.ifBlank {
                    result.stdout.toString(Charsets.UTF_8).take(1000)
                        .ifBlank { "Root 调用 Termux keytool 失败（${result.exitCode}）" }
                }
            }
            val encoded = result.stdout.toString(Charsets.US_ASCII).filterNot(Char::isWhitespace)
            require(encoded.isNotEmpty() && encoded.length <= 96 * 1024) {
                "Termux 返回的 JKS 数据为空或超过安全传输上限"
            }
            require(encoded.all { it.isLetterOrDigit() || it == '+' || it == '/' || it == '=' }) {
                "Termux 返回的数据不是有效 Base64"
            }
            Base64.decode(encoded, Base64.DEFAULT).also {
                require(it.isNotEmpty()) { "生成的 JKS 文件为空" }
            }
        } finally {
            request.keystorePassword.fill(0.toChar())
            request.keyPassword.fill(0.toChar())
            stdin.fill(0)
        }
    }

    private fun environment(): String = """
        PREFIX='$prefix'
        HOME='$home'
        KEYFORGE_TMPDIR='$stagingDirectory'
        export PREFIX HOME KEYFORGE_TMPDIR
        export PATH="${'$'}PREFIX/bin:/system/bin:/system/xbin"
        export LD_LIBRARY_PATH="${'$'}PREFIX/lib"
        if [ -r "${'$'}PREFIX/lib/libtermux-exec.so" ]; then
            export LD_PRELOAD="${'$'}PREFIX/lib/libtermux-exec.so"
        fi
        mkdir -p "${'$'}KEYFORGE_TMPDIR"
        chmod 700 "${'$'}KEYFORGE_TMPDIR"
    """.trimIndent() + "\n"

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
}3" -dname "${'
        """.trimIndent()
        val command = "sh -c ${quote(script)} keyforge ${quote(request.alias)} " +
            "${request.keySize} ${request.validityDays} ${quote(dn)}"
        val stdin = (String(request.keystorePassword) + "\n" +
            String(request.keyPassword) + "\n").toByteArray(Charsets.UTF_8)

        return try {
            val result = shell.run(command, stdin)
            check(result.exitCode == 0) {
                result.stderr.ifBlank {
                    result.stdout.toString(Charsets.UTF_8).take(1000)
                        .ifBlank { "Root 调用 Termux keytool 失败（${result.exitCode}）" }
                }
            }
            val encoded = result.stdout.toString(Charsets.US_ASCII).filterNot(Char::isWhitespace)
            require(encoded.isNotEmpty() && encoded.length <= 96 * 1024) {
                "Termux 返回的 JKS 数据为空或超过安全传输上限"
            }
            require(encoded.all { it.isLetterOrDigit() || it == '+' || it == '/' || it == '=' }) {
                "Termux 返回的数据不是有效 Base64"
            }
            Base64.decode(encoded, Base64.DEFAULT).also {
                require(it.isNotEmpty()) { "生成的 JKS 文件为空" }
            }
        } finally {
            request.keystorePassword.fill(0.toChar())
            request.keyPassword.fill(0.toChar())
            stdin.fill(0)
        }
    }

    private fun environment(): String = """
        PREFIX='$prefix'
        HOME='$home'
        KEYFORGE_TMPDIR='$stagingDirectory'
        export PREFIX HOME KEYFORGE_TMPDIR
        export PATH="${'$'}PREFIX/bin:/system/bin:/system/xbin"
        export LD_LIBRARY_PATH="${'$'}PREFIX/lib"
        if [ -r "${'$'}PREFIX/lib/libtermux-exec.so" ]; then
            export LD_PRELOAD="${'$'}PREFIX/lib/libtermux-exec.so"
        fi
        mkdir -p "${'$'}KEYFORGE_TMPDIR"
        chmod 700 "${'$'}KEYFORGE_TMPDIR"
    """.trimIndent() + "\n"

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
}4" -storetype JKS -keystore "${'
        """.trimIndent()
        val command = "sh -c ${quote(script)} keyforge ${quote(request.alias)} " +
            "${request.keySize} ${request.validityDays} ${quote(dn)}"
        val stdin = (String(request.keystorePassword) + "\n" +
            String(request.keyPassword) + "\n").toByteArray(Charsets.UTF_8)

        return try {
            val result = shell.run(command, stdin)
            check(result.exitCode == 0) {
                result.stderr.ifBlank {
                    result.stdout.toString(Charsets.UTF_8).take(1000)
                        .ifBlank { "Root 调用 Termux keytool 失败（${result.exitCode}）" }
                }
            }
            val encoded = result.stdout.toString(Charsets.US_ASCII).filterNot(Char::isWhitespace)
            require(encoded.isNotEmpty() && encoded.length <= 96 * 1024) {
                "Termux 返回的 JKS 数据为空或超过安全传输上限"
            }
            require(encoded.all { it.isLetterOrDigit() || it == '+' || it == '/' || it == '=' }) {
                "Termux 返回的数据不是有效 Base64"
            }
            Base64.decode(encoded, Base64.DEFAULT).also {
                require(it.isNotEmpty()) { "生成的 JKS 文件为空" }
            }
        } finally {
            request.keystorePassword.fill(0.toChar())
            request.keyPassword.fill(0.toChar())
            stdin.fill(0)
        }
    }

    private fun environment(): String = """
        PREFIX='$prefix'
        HOME='$home'
        KEYFORGE_TMPDIR='$stagingDirectory'
        export PREFIX HOME KEYFORGE_TMPDIR
        export PATH="${'$'}PREFIX/bin:/system/bin:/system/xbin"
        export LD_LIBRARY_PATH="${'$'}PREFIX/lib"
        if [ -r "${'$'}PREFIX/lib/libtermux-exec.so" ]; then
            export LD_PRELOAD="${'$'}PREFIX/lib/libtermux-exec.so"
        fi
        mkdir -p "${'$'}KEYFORGE_TMPDIR"
        chmod 700 "${'$'}KEYFORGE_TMPDIR"
    """.trimIndent() + "\n"

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
}tmp" -storepass:env KEYFORGE_STOREPASS -keypass:env KEYFORGE_KEYPASS >"${'
        """.trimIndent()
        val command = "sh -c ${quote(script)} keyforge ${quote(request.alias)} " +
            "${request.keySize} ${request.validityDays} ${quote(dn)}"
        val stdin = (String(request.keystorePassword) + "\n" +
            String(request.keyPassword) + "\n").toByteArray(Charsets.UTF_8)

        return try {
            val result = shell.run(command, stdin)
            check(result.exitCode == 0) {
                result.stderr.ifBlank {
                    result.stdout.toString(Charsets.UTF_8).take(1000)
                        .ifBlank { "Root 调用 Termux keytool 失败（${result.exitCode}）" }
                }
            }
            val encoded = result.stdout.toString(Charsets.US_ASCII).filterNot(Char::isWhitespace)
            require(encoded.isNotEmpty() && encoded.length <= 96 * 1024) {
                "Termux 返回的 JKS 数据为空或超过安全传输上限"
            }
            require(encoded.all { it.isLetterOrDigit() || it == '+' || it == '/' || it == '=' }) {
                "Termux 返回的数据不是有效 Base64"
            }
            Base64.decode(encoded, Base64.DEFAULT).also {
                require(it.isNotEmpty()) { "生成的 JKS 文件为空" }
            }
        } finally {
            request.keystorePassword.fill(0.toChar())
            request.keyPassword.fill(0.toChar())
            stdin.fill(0)
        }
    }

    private fun environment(): String = """
        PREFIX='$prefix'
        HOME='$home'
        KEYFORGE_TMPDIR='$stagingDirectory'
        export PREFIX HOME KEYFORGE_TMPDIR
        export PATH="${'$'}PREFIX/bin:/system/bin:/system/xbin"
        export LD_LIBRARY_PATH="${'$'}PREFIX/lib"
        if [ -r "${'$'}PREFIX/lib/libtermux-exec.so" ]; then
            export LD_PRELOAD="${'$'}PREFIX/lib/libtermux-exec.so"
        fi
        mkdir -p "${'$'}KEYFORGE_TMPDIR"
        chmod 700 "${'$'}KEYFORGE_TMPDIR"
    """.trimIndent() + "\n"

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
}tmp.out" 2>"${'
        """.trimIndent()
        val command = "sh -c ${quote(script)} keyforge ${quote(request.alias)} " +
            "${request.keySize} ${request.validityDays} ${quote(dn)}"
        val stdin = (String(request.keystorePassword) + "\n" +
            String(request.keyPassword) + "\n").toByteArray(Charsets.UTF_8)

        return try {
            val result = shell.run(command, stdin)
            check(result.exitCode == 0) {
                result.stderr.ifBlank {
                    result.stdout.toString(Charsets.UTF_8).take(1000)
                        .ifBlank { "Root 调用 Termux keytool 失败（${result.exitCode}）" }
                }
            }
            val encoded = result.stdout.toString(Charsets.US_ASCII).filterNot(Char::isWhitespace)
            require(encoded.isNotEmpty() && encoded.length <= 96 * 1024) {
                "Termux 返回的 JKS 数据为空或超过安全传输上限"
            }
            require(encoded.all { it.isLetterOrDigit() || it == '+' || it == '/' || it == '=' }) {
                "Termux 返回的数据不是有效 Base64"
            }
            Base64.decode(encoded, Base64.DEFAULT).also {
                require(it.isNotEmpty()) { "生成的 JKS 文件为空" }
            }
        } finally {
            request.keystorePassword.fill(0.toChar())
            request.keyPassword.fill(0.toChar())
            stdin.fill(0)
        }
    }

    private fun environment(): String = """
        PREFIX='$prefix'
        HOME='$home'
        KEYFORGE_TMPDIR='$stagingDirectory'
        export PREFIX HOME KEYFORGE_TMPDIR
        export PATH="${'$'}PREFIX/bin:/system/bin:/system/xbin"
        export LD_LIBRARY_PATH="${'$'}PREFIX/lib"
        if [ -r "${'$'}PREFIX/lib/libtermux-exec.so" ]; then
            export LD_PRELOAD="${'$'}PREFIX/lib/libtermux-exec.so"
        fi
        mkdir -p "${'$'}KEYFORGE_TMPDIR"
        chmod 700 "${'$'}KEYFORGE_TMPDIR"
    """.trimIndent() + "\n"

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
}tmp.err"; then
                echo "KEYTOOL_GENERATE_FAILED" >&2
                cat "${'
        """.trimIndent()
        val command = "sh -c ${quote(script)} keyforge ${quote(request.alias)} " +
            "${request.keySize} ${request.validityDays} ${quote(dn)}"
        val stdin = (String(request.keystorePassword) + "\n" +
            String(request.keyPassword) + "\n").toByteArray(Charsets.UTF_8)

        return try {
            val result = shell.run(command, stdin)
            check(result.exitCode == 0) {
                result.stderr.ifBlank {
                    result.stdout.toString(Charsets.UTF_8).take(1000)
                        .ifBlank { "Root 调用 Termux keytool 失败（${result.exitCode}）" }
                }
            }
            val encoded = result.stdout.toString(Charsets.US_ASCII).filterNot(Char::isWhitespace)
            require(encoded.isNotEmpty() && encoded.length <= 96 * 1024) {
                "Termux 返回的 JKS 数据为空或超过安全传输上限"
            }
            require(encoded.all { it.isLetterOrDigit() || it == '+' || it == '/' || it == '=' }) {
                "Termux 返回的数据不是有效 Base64"
            }
            Base64.decode(encoded, Base64.DEFAULT).also {
                require(it.isNotEmpty()) { "生成的 JKS 文件为空" }
            }
        } finally {
            request.keystorePassword.fill(0.toChar())
            request.keyPassword.fill(0.toChar())
            stdin.fill(0)
        }
    }

    private fun environment(): String = """
        PREFIX='$prefix'
        HOME='$home'
        KEYFORGE_TMPDIR='$stagingDirectory'
        export PREFIX HOME KEYFORGE_TMPDIR
        export PATH="${'$'}PREFIX/bin:/system/bin:/system/xbin"
        export LD_LIBRARY_PATH="${'$'}PREFIX/lib"
        if [ -r "${'$'}PREFIX/lib/libtermux-exec.so" ]; then
            export LD_PRELOAD="${'$'}PREFIX/lib/libtermux-exec.so"
        fi
        mkdir -p "${'$'}KEYFORGE_TMPDIR"
        chmod 700 "${'$'}KEYFORGE_TMPDIR"
    """.trimIndent() + "\n"

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
}tmp.out" >&2
                cat "${'
        """.trimIndent()
        val command = "sh -c ${quote(script)} keyforge ${quote(request.alias)} " +
            "${request.keySize} ${request.validityDays} ${quote(dn)}"
        val stdin = (String(request.keystorePassword) + "\n" +
            String(request.keyPassword) + "\n").toByteArray(Charsets.UTF_8)

        return try {
            val result = shell.run(command, stdin)
            check(result.exitCode == 0) {
                result.stderr.ifBlank {
                    result.stdout.toString(Charsets.UTF_8).take(1000)
                        .ifBlank { "Root 调用 Termux keytool 失败（${result.exitCode}）" }
                }
            }
            val encoded = result.stdout.toString(Charsets.US_ASCII).filterNot(Char::isWhitespace)
            require(encoded.isNotEmpty() && encoded.length <= 96 * 1024) {
                "Termux 返回的 JKS 数据为空或超过安全传输上限"
            }
            require(encoded.all { it.isLetterOrDigit() || it == '+' || it == '/' || it == '=' }) {
                "Termux 返回的数据不是有效 Base64"
            }
            Base64.decode(encoded, Base64.DEFAULT).also {
                require(it.isNotEmpty()) { "生成的 JKS 文件为空" }
            }
        } finally {
            request.keystorePassword.fill(0.toChar())
            request.keyPassword.fill(0.toChar())
            stdin.fill(0)
        }
    }

    private fun environment(): String = """
        PREFIX='$prefix'
        HOME='$home'
        KEYFORGE_TMPDIR='$stagingDirectory'
        export PREFIX HOME KEYFORGE_TMPDIR
        export PATH="${'$'}PREFIX/bin:/system/bin:/system/xbin"
        export LD_LIBRARY_PATH="${'$'}PREFIX/lib"
        if [ -r "${'$'}PREFIX/lib/libtermux-exec.so" ]; then
            export LD_PRELOAD="${'$'}PREFIX/lib/libtermux-exec.so"
        fi
        mkdir -p "${'$'}KEYFORGE_TMPDIR"
        chmod 700 "${'$'}KEYFORGE_TMPDIR"
    """.trimIndent() + "\n"

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
}tmp.err" >&2
                exit 41
            fi
            if ! "${'
        """.trimIndent()
        val command = "sh -c ${quote(script)} keyforge ${quote(request.alias)} " +
            "${request.keySize} ${request.validityDays} ${quote(dn)}"
        val stdin = (String(request.keystorePassword) + "\n" +
            String(request.keyPassword) + "\n").toByteArray(Charsets.UTF_8)

        return try {
            val result = shell.run(command, stdin)
            check(result.exitCode == 0) {
                result.stderr.ifBlank {
                    result.stdout.toString(Charsets.UTF_8).take(1000)
                        .ifBlank { "Root 调用 Termux keytool 失败（${result.exitCode}）" }
                }
            }
            val encoded = result.stdout.toString(Charsets.US_ASCII).filterNot(Char::isWhitespace)
            require(encoded.isNotEmpty() && encoded.length <= 96 * 1024) {
                "Termux 返回的 JKS 数据为空或超过安全传输上限"
            }
            require(encoded.all { it.isLetterOrDigit() || it == '+' || it == '/' || it == '=' }) {
                "Termux 返回的数据不是有效 Base64"
            }
            Base64.decode(encoded, Base64.DEFAULT).also {
                require(it.isNotEmpty()) { "生成的 JKS 文件为空" }
            }
        } finally {
            request.keystorePassword.fill(0.toChar())
            request.keyPassword.fill(0.toChar())
            stdin.fill(0)
        }
    }

    private fun environment(): String = """
        PREFIX='$prefix'
        HOME='$home'
        KEYFORGE_TMPDIR='$stagingDirectory'
        export PREFIX HOME KEYFORGE_TMPDIR
        export PATH="${'$'}PREFIX/bin:/system/bin:/system/xbin"
        export LD_LIBRARY_PATH="${'$'}PREFIX/lib"
        if [ -r "${'$'}PREFIX/lib/libtermux-exec.so" ]; then
            export LD_PRELOAD="${'$'}PREFIX/lib/libtermux-exec.so"
        fi
        mkdir -p "${'$'}KEYFORGE_TMPDIR"
        chmod 700 "${'$'}KEYFORGE_TMPDIR"
    """.trimIndent() + "\n"

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
}KEYTOOL" -list -keystore "${'
        """.trimIndent()
        val command = "sh -c ${quote(script)} keyforge ${quote(request.alias)} " +
            "${request.keySize} ${request.validityDays} ${quote(dn)}"
        val stdin = (String(request.keystorePassword) + "\n" +
            String(request.keyPassword) + "\n").toByteArray(Charsets.UTF_8)

        return try {
            val result = shell.run(command, stdin)
            check(result.exitCode == 0) {
                result.stderr.ifBlank {
                    result.stdout.toString(Charsets.UTF_8).take(1000)
                        .ifBlank { "Root 调用 Termux keytool 失败（${result.exitCode}）" }
                }
            }
            val encoded = result.stdout.toString(Charsets.US_ASCII).filterNot(Char::isWhitespace)
            require(encoded.isNotEmpty() && encoded.length <= 96 * 1024) {
                "Termux 返回的 JKS 数据为空或超过安全传输上限"
            }
            require(encoded.all { it.isLetterOrDigit() || it == '+' || it == '/' || it == '=' }) {
                "Termux 返回的数据不是有效 Base64"
            }
            Base64.decode(encoded, Base64.DEFAULT).also {
                require(it.isNotEmpty()) { "生成的 JKS 文件为空" }
            }
        } finally {
            request.keystorePassword.fill(0.toChar())
            request.keyPassword.fill(0.toChar())
            stdin.fill(0)
        }
    }

    private fun environment(): String = """
        PREFIX='$prefix'
        HOME='$home'
        KEYFORGE_TMPDIR='$stagingDirectory'
        export PREFIX HOME KEYFORGE_TMPDIR
        export PATH="${'$'}PREFIX/bin:/system/bin:/system/xbin"
        export LD_LIBRARY_PATH="${'$'}PREFIX/lib"
        if [ -r "${'$'}PREFIX/lib/libtermux-exec.so" ]; then
            export LD_PRELOAD="${'$'}PREFIX/lib/libtermux-exec.so"
        fi
        mkdir -p "${'$'}KEYFORGE_TMPDIR"
        chmod 700 "${'$'}KEYFORGE_TMPDIR"
    """.trimIndent() + "\n"

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
}tmp" -storetype JKS -storepass:env KEYFORGE_STOREPASS -alias "${'
        """.trimIndent()
        val command = "sh -c ${quote(script)} keyforge ${quote(request.alias)} " +
            "${request.keySize} ${request.validityDays} ${quote(dn)}"
        val stdin = (String(request.keystorePassword) + "\n" +
            String(request.keyPassword) + "\n").toByteArray(Charsets.UTF_8)

        return try {
            val result = shell.run(command, stdin)
            check(result.exitCode == 0) {
                result.stderr.ifBlank {
                    result.stdout.toString(Charsets.UTF_8).take(1000)
                        .ifBlank { "Root 调用 Termux keytool 失败（${result.exitCode}）" }
                }
            }
            val encoded = result.stdout.toString(Charsets.US_ASCII).filterNot(Char::isWhitespace)
            require(encoded.isNotEmpty() && encoded.length <= 96 * 1024) {
                "Termux 返回的 JKS 数据为空或超过安全传输上限"
            }
            require(encoded.all { it.isLetterOrDigit() || it == '+' || it == '/' || it == '=' }) {
                "Termux 返回的数据不是有效 Base64"
            }
            Base64.decode(encoded, Base64.DEFAULT).also {
                require(it.isNotEmpty()) { "生成的 JKS 文件为空" }
            }
        } finally {
            request.keystorePassword.fill(0.toChar())
            request.keyPassword.fill(0.toChar())
            stdin.fill(0)
        }
    }

    private fun environment(): String = """
        PREFIX='$prefix'
        HOME='$home'
        KEYFORGE_TMPDIR='$stagingDirectory'
        export PREFIX HOME KEYFORGE_TMPDIR
        export PATH="${'$'}PREFIX/bin:/system/bin:/system/xbin"
        export LD_LIBRARY_PATH="${'$'}PREFIX/lib"
        if [ -r "${'$'}PREFIX/lib/libtermux-exec.so" ]; then
            export LD_PRELOAD="${'$'}PREFIX/lib/libtermux-exec.so"
        fi
        mkdir -p "${'$'}KEYFORGE_TMPDIR"
        chmod 700 "${'$'}KEYFORGE_TMPDIR"
    """.trimIndent() + "\n"

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
}1" >"${'
        """.trimIndent()
        val command = "sh -c ${quote(script)} keyforge ${quote(request.alias)} " +
            "${request.keySize} ${request.validityDays} ${quote(dn)}"
        val stdin = (String(request.keystorePassword) + "\n" +
            String(request.keyPassword) + "\n").toByteArray(Charsets.UTF_8)

        return try {
            val result = shell.run(command, stdin)
            check(result.exitCode == 0) {
                result.stderr.ifBlank {
                    result.stdout.toString(Charsets.UTF_8).take(1000)
                        .ifBlank { "Root 调用 Termux keytool 失败（${result.exitCode}）" }
                }
            }
            val encoded = result.stdout.toString(Charsets.US_ASCII).filterNot(Char::isWhitespace)
            require(encoded.isNotEmpty() && encoded.length <= 96 * 1024) {
                "Termux 返回的 JKS 数据为空或超过安全传输上限"
            }
            require(encoded.all { it.isLetterOrDigit() || it == '+' || it == '/' || it == '=' }) {
                "Termux 返回的数据不是有效 Base64"
            }
            Base64.decode(encoded, Base64.DEFAULT).also {
                require(it.isNotEmpty()) { "生成的 JKS 文件为空" }
            }
        } finally {
            request.keystorePassword.fill(0.toChar())
            request.keyPassword.fill(0.toChar())
            stdin.fill(0)
        }
    }

    private fun environment(): String = """
        PREFIX='$prefix'
        HOME='$home'
        KEYFORGE_TMPDIR='$stagingDirectory'
        export PREFIX HOME KEYFORGE_TMPDIR
        export PATH="${'$'}PREFIX/bin:/system/bin:/system/xbin"
        export LD_LIBRARY_PATH="${'$'}PREFIX/lib"
        if [ -r "${'$'}PREFIX/lib/libtermux-exec.so" ]; then
            export LD_PRELOAD="${'$'}PREFIX/lib/libtermux-exec.so"
        fi
        mkdir -p "${'$'}KEYFORGE_TMPDIR"
        chmod 700 "${'$'}KEYFORGE_TMPDIR"
    """.trimIndent() + "\n"

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
}tmp.list.out" 2>"${'
        """.trimIndent()
        val command = "sh -c ${quote(script)} keyforge ${quote(request.alias)} " +
            "${request.keySize} ${request.validityDays} ${quote(dn)}"
        val stdin = (String(request.keystorePassword) + "\n" +
            String(request.keyPassword) + "\n").toByteArray(Charsets.UTF_8)

        return try {
            val result = shell.run(command, stdin)
            check(result.exitCode == 0) {
                result.stderr.ifBlank {
                    result.stdout.toString(Charsets.UTF_8).take(1000)
                        .ifBlank { "Root 调用 Termux keytool 失败（${result.exitCode}）" }
                }
            }
            val encoded = result.stdout.toString(Charsets.US_ASCII).filterNot(Char::isWhitespace)
            require(encoded.isNotEmpty() && encoded.length <= 96 * 1024) {
                "Termux 返回的 JKS 数据为空或超过安全传输上限"
            }
            require(encoded.all { it.isLetterOrDigit() || it == '+' || it == '/' || it == '=' }) {
                "Termux 返回的数据不是有效 Base64"
            }
            Base64.decode(encoded, Base64.DEFAULT).also {
                require(it.isNotEmpty()) { "生成的 JKS 文件为空" }
            }
        } finally {
            request.keystorePassword.fill(0.toChar())
            request.keyPassword.fill(0.toChar())
            stdin.fill(0)
        }
    }

    private fun environment(): String = """
        PREFIX='$prefix'
        HOME='$home'
        KEYFORGE_TMPDIR='$stagingDirectory'
        export PREFIX HOME KEYFORGE_TMPDIR
        export PATH="${'$'}PREFIX/bin:/system/bin:/system/xbin"
        export LD_LIBRARY_PATH="${'$'}PREFIX/lib"
        if [ -r "${'$'}PREFIX/lib/libtermux-exec.so" ]; then
            export LD_PRELOAD="${'$'}PREFIX/lib/libtermux-exec.so"
        fi
        mkdir -p "${'$'}KEYFORGE_TMPDIR"
        chmod 700 "${'$'}KEYFORGE_TMPDIR"
    """.trimIndent() + "\n"

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
}tmp.list.err"; then
                echo "KEYTOOL_VERIFY_FAILED" >&2
                cat "${'
        """.trimIndent()
        val command = "sh -c ${quote(script)} keyforge ${quote(request.alias)} " +
            "${request.keySize} ${request.validityDays} ${quote(dn)}"
        val stdin = (String(request.keystorePassword) + "\n" +
            String(request.keyPassword) + "\n").toByteArray(Charsets.UTF_8)

        return try {
            val result = shell.run(command, stdin)
            check(result.exitCode == 0) {
                result.stderr.ifBlank {
                    result.stdout.toString(Charsets.UTF_8).take(1000)
                        .ifBlank { "Root 调用 Termux keytool 失败（${result.exitCode}）" }
                }
            }
            val encoded = result.stdout.toString(Charsets.US_ASCII).filterNot(Char::isWhitespace)
            require(encoded.isNotEmpty() && encoded.length <= 96 * 1024) {
                "Termux 返回的 JKS 数据为空或超过安全传输上限"
            }
            require(encoded.all { it.isLetterOrDigit() || it == '+' || it == '/' || it == '=' }) {
                "Termux 返回的数据不是有效 Base64"
            }
            Base64.decode(encoded, Base64.DEFAULT).also {
                require(it.isNotEmpty()) { "生成的 JKS 文件为空" }
            }
        } finally {
            request.keystorePassword.fill(0.toChar())
            request.keyPassword.fill(0.toChar())
            stdin.fill(0)
        }
    }

    private fun environment(): String = """
        PREFIX='$prefix'
        HOME='$home'
        KEYFORGE_TMPDIR='$stagingDirectory'
        export PREFIX HOME KEYFORGE_TMPDIR
        export PATH="${'$'}PREFIX/bin:/system/bin:/system/xbin"
        export LD_LIBRARY_PATH="${'$'}PREFIX/lib"
        if [ -r "${'$'}PREFIX/lib/libtermux-exec.so" ]; then
            export LD_PRELOAD="${'$'}PREFIX/lib/libtermux-exec.so"
        fi
        mkdir -p "${'$'}KEYFORGE_TMPDIR"
        chmod 700 "${'$'}KEYFORGE_TMPDIR"
    """.trimIndent() + "\n"

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
}tmp.list.out" >&2
                cat "${'
        """.trimIndent()
        val command = "sh -c ${quote(script)} keyforge ${quote(request.alias)} " +
            "${request.keySize} ${request.validityDays} ${quote(dn)}"
        val stdin = (String(request.keystorePassword) + "\n" +
            String(request.keyPassword) + "\n").toByteArray(Charsets.UTF_8)

        return try {
            val result = shell.run(command, stdin)
            check(result.exitCode == 0) {
                result.stderr.ifBlank {
                    result.stdout.toString(Charsets.UTF_8).take(1000)
                        .ifBlank { "Root 调用 Termux keytool 失败（${result.exitCode}）" }
                }
            }
            val encoded = result.stdout.toString(Charsets.US_ASCII).filterNot(Char::isWhitespace)
            require(encoded.isNotEmpty() && encoded.length <= 96 * 1024) {
                "Termux 返回的 JKS 数据为空或超过安全传输上限"
            }
            require(encoded.all { it.isLetterOrDigit() || it == '+' || it == '/' || it == '=' }) {
                "Termux 返回的数据不是有效 Base64"
            }
            Base64.decode(encoded, Base64.DEFAULT).also {
                require(it.isNotEmpty()) { "生成的 JKS 文件为空" }
            }
        } finally {
            request.keystorePassword.fill(0.toChar())
            request.keyPassword.fill(0.toChar())
            stdin.fill(0)
        }
    }

    private fun environment(): String = """
        PREFIX='$prefix'
        HOME='$home'
        KEYFORGE_TMPDIR='$stagingDirectory'
        export PREFIX HOME KEYFORGE_TMPDIR
        export PATH="${'$'}PREFIX/bin:/system/bin:/system/xbin"
        export LD_LIBRARY_PATH="${'$'}PREFIX/lib"
        if [ -r "${'$'}PREFIX/lib/libtermux-exec.so" ]; then
            export LD_PRELOAD="${'$'}PREFIX/lib/libtermux-exec.so"
        fi
        mkdir -p "${'$'}KEYFORGE_TMPDIR"
        chmod 700 "${'$'}KEYFORGE_TMPDIR"
    """.trimIndent() + "\n"

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
}tmp.list.err" >&2
                exit 42
            fi
            base64 "${'
        """.trimIndent()
        val command = "sh -c ${quote(script)} keyforge ${quote(request.alias)} " +
            "${request.keySize} ${request.validityDays} ${quote(dn)}"
        val stdin = (String(request.keystorePassword) + "\n" +
            String(request.keyPassword) + "\n").toByteArray(Charsets.UTF_8)

        return try {
            val result = shell.run(command, stdin)
            check(result.exitCode == 0) {
                result.stderr.ifBlank {
                    result.stdout.toString(Charsets.UTF_8).take(1000)
                        .ifBlank { "Root 调用 Termux keytool 失败（${result.exitCode}）" }
                }
            }
            val encoded = result.stdout.toString(Charsets.US_ASCII).filterNot(Char::isWhitespace)
            require(encoded.isNotEmpty() && encoded.length <= 96 * 1024) {
                "Termux 返回的 JKS 数据为空或超过安全传输上限"
            }
            require(encoded.all { it.isLetterOrDigit() || it == '+' || it == '/' || it == '=' }) {
                "Termux 返回的数据不是有效 Base64"
            }
            Base64.decode(encoded, Base64.DEFAULT).also {
                require(it.isNotEmpty()) { "生成的 JKS 文件为空" }
            }
        } finally {
            request.keystorePassword.fill(0.toChar())
            request.keyPassword.fill(0.toChar())
            stdin.fill(0)
        }
    }

    private fun environment(): String = """
        PREFIX='$prefix'
        HOME='$home'
        KEYFORGE_TMPDIR='$stagingDirectory'
        export PREFIX HOME KEYFORGE_TMPDIR
        export PATH="${'$'}PREFIX/bin:/system/bin:/system/xbin"
        export LD_LIBRARY_PATH="${'$'}PREFIX/lib"
        if [ -r "${'$'}PREFIX/lib/libtermux-exec.so" ]; then
            export LD_PRELOAD="${'$'}PREFIX/lib/libtermux-exec.so"
        fi
        mkdir -p "${'$'}KEYFORGE_TMPDIR"
        chmod 700 "${'$'}KEYFORGE_TMPDIR"
    """.trimIndent() + "\n"

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
}tmp" | tr -d '\n'
        """.trimIndent()
        val command = "sh -c ${quote(script)} keyforge ${quote(request.alias)} " +
            "${request.keySize} ${request.validityDays} ${quote(dn)}"
        val stdin = (String(request.keystorePassword) + "\n" +
            String(request.keyPassword) + "\n").toByteArray(Charsets.UTF_8)

        return try {
            val result = shell.run(command, stdin)
            check(result.exitCode == 0) {
                result.stderr.ifBlank {
                    result.stdout.toString(Charsets.UTF_8).take(1000)
                        .ifBlank { "Root 调用 Termux keytool 失败（${result.exitCode}）" }
                }
            }
            val encoded = result.stdout.toString(Charsets.US_ASCII).filterNot(Char::isWhitespace)
            require(encoded.isNotEmpty() && encoded.length <= 96 * 1024) {
                "Termux 返回的 JKS 数据为空或超过安全传输上限"
            }
            require(encoded.all { it.isLetterOrDigit() || it == '+' || it == '/' || it == '=' }) {
                "Termux 返回的数据不是有效 Base64"
            }
            Base64.decode(encoded, Base64.DEFAULT).also {
                require(it.isNotEmpty()) { "生成的 JKS 文件为空" }
            }
        } finally {
            request.keystorePassword.fill(0.toChar())
            request.keyPassword.fill(0.toChar())
            stdin.fill(0)
        }
    }

    private fun environment(): String = """
        PREFIX='$prefix'
        HOME='$home'
        KEYFORGE_TMPDIR='$stagingDirectory'
        export PREFIX HOME KEYFORGE_TMPDIR
        export PATH="${'$'}PREFIX/bin:/system/bin:/system/xbin"
        export LD_LIBRARY_PATH="${'$'}PREFIX/lib"
        if [ -r "${'$'}PREFIX/lib/libtermux-exec.so" ]; then
            export LD_PRELOAD="${'$'}PREFIX/lib/libtermux-exec.so"
        fi
        mkdir -p "${'$'}KEYFORGE_TMPDIR"
        chmod 700 "${'$'}KEYFORGE_TMPDIR"
    """.trimIndent() + "\n"

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
