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
    private val shell: RootShell = RootShell(timeoutSeconds = 90),
    private val prefix: String = "/data/data/com.termux/files/usr",
    private val home: String = "/data/data/com.termux/files/home",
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
                ls -ld /data/data/com.termux /data/data/com.termux/files "${'$'}PREFIX" "${'$'}PREFIX/bin" 2>&1 || true
                ls -l "${'$'}PREFIX/bin/keytool" 2>&1 || true
                exit 127
            fi
            probe_output="${'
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
            IFS= read -r storepass
            IFS= read -r keypass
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
            trap 'rm -f "${'$'}tmp"' EXIT
            "${'$'}KEYTOOL" -genkeypair -alias "${'$'}1" -keyalg RSA -keysize "${'$'}2" -validity "${'$'}3" -dname "${'$'}4" -storetype JKS -keystore "${'$'}tmp" -storepass:env KEYFORGE_STOREPASS -keypass:env KEYFORGE_KEYPASS >/dev/null 2>&1
            "${'$'}KEYTOOL" -list -keystore "${'$'}tmp" -storetype JKS -storepass:env KEYFORGE_STOREPASS -alias "${'$'}1" >/dev/null 2>&1
            base64 "${'$'}tmp" | tr -d '\n'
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
        export LD_LIBRARY_PATH="${'
        mkdir -p "${'$'}KEYFORGE_TMPDIR"
        chmod 700 "${'$'}KEYFORGE_TMPDIR"
    """.trimIndent() + "\n"

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
}KEYFORGE_TMPDIR/keytool-probe.$"
            if "${'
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
            IFS= read -r storepass
            IFS= read -r keypass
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
            trap 'rm -f "${'$'}tmp"' EXIT
            "${'$'}KEYTOOL" -genkeypair -alias "${'$'}1" -keyalg RSA -keysize "${'$'}2" -validity "${'$'}3" -dname "${'$'}4" -storetype JKS -keystore "${'$'}tmp" -storepass:env KEYFORGE_STOREPASS -keypass:env KEYFORGE_KEYPASS >/dev/null 2>&1
            "${'$'}KEYTOOL" -list -keystore "${'$'}tmp" -storetype JKS -storepass:env KEYFORGE_STOREPASS -alias "${'$'}1" >/dev/null 2>&1
            base64 "${'$'}tmp" | tr -d '\n'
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
        mkdir -p "${'$'}KEYFORGE_TMPDIR"
        chmod 700 "${'$'}KEYFORGE_TMPDIR"
    """.trimIndent() + "\n"

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
}KEYTOOL" -help > "${'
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
            IFS= read -r storepass
            IFS= read -r keypass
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
            trap 'rm -f "${'$'}tmp"' EXIT
            "${'$'}KEYTOOL" -genkeypair -alias "${'$'}1" -keyalg RSA -keysize "${'$'}2" -validity "${'$'}3" -dname "${'$'}4" -storetype JKS -keystore "${'$'}tmp" -storepass:env KEYFORGE_STOREPASS -keypass:env KEYFORGE_KEYPASS >/dev/null 2>&1
            "${'$'}KEYTOOL" -list -keystore "${'$'}tmp" -storetype JKS -storepass:env KEYFORGE_STOREPASS -alias "${'$'}1" >/dev/null 2>&1
            base64 "${'$'}tmp" | tr -d '\n'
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
        mkdir -p "${'$'}KEYFORGE_TMPDIR"
        chmod 700 "${'$'}KEYFORGE_TMPDIR"
    """.trimIndent() + "\n"

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
}probe_output" 2>&1; then
                probe_status=0
            else
                probe_status="${'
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
            IFS= read -r storepass
            IFS= read -r keypass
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
            trap 'rm -f "${'$'}tmp"' EXIT
            "${'$'}KEYTOOL" -genkeypair -alias "${'$'}1" -keyalg RSA -keysize "${'$'}2" -validity "${'$'}3" -dname "${'$'}4" -storetype JKS -keystore "${'$'}tmp" -storepass:env KEYFORGE_STOREPASS -keypass:env KEYFORGE_KEYPASS >/dev/null 2>&1
            "${'$'}KEYTOOL" -list -keystore "${'$'}tmp" -storetype JKS -storepass:env KEYFORGE_STOREPASS -alias "${'$'}1" >/dev/null 2>&1
            base64 "${'$'}tmp" | tr -d '\n'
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
        mkdir -p "${'$'}KEYFORGE_TMPDIR"
        chmod 700 "${'$'}KEYFORGE_TMPDIR"
    """.trimIndent() + "\n"

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
}?"
            fi
            head -n 8 "${'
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
            IFS= read -r storepass
            IFS= read -r keypass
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
            trap 'rm -f "${'$'}tmp"' EXIT
            "${'$'}KEYTOOL" -genkeypair -alias "${'$'}1" -keyalg RSA -keysize "${'$'}2" -validity "${'$'}3" -dname "${'$'}4" -storetype JKS -keystore "${'$'}tmp" -storepass:env KEYFORGE_STOREPASS -keypass:env KEYFORGE_KEYPASS >/dev/null 2>&1
            "${'$'}KEYTOOL" -list -keystore "${'$'}tmp" -storetype JKS -storepass:env KEYFORGE_STOREPASS -alias "${'$'}1" >/dev/null 2>&1
            base64 "${'$'}tmp" | tr -d '\n'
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
        mkdir -p "${'$'}KEYFORGE_TMPDIR"
        chmod 700 "${'$'}KEYFORGE_TMPDIR"
    """.trimIndent() + "\n"

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
}probe_output" || true
            rm -f "${'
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
            IFS= read -r storepass
            IFS= read -r keypass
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
            trap 'rm -f "${'$'}tmp"' EXIT
            "${'$'}KEYTOOL" -genkeypair -alias "${'$'}1" -keyalg RSA -keysize "${'$'}2" -validity "${'$'}3" -dname "${'$'}4" -storetype JKS -keystore "${'$'}tmp" -storepass:env KEYFORGE_STOREPASS -keypass:env KEYFORGE_KEYPASS >/dev/null 2>&1
            "${'$'}KEYTOOL" -list -keystore "${'$'}tmp" -storetype JKS -storepass:env KEYFORGE_STOREPASS -alias "${'$'}1" >/dev/null 2>&1
            base64 "${'$'}tmp" | tr -d '\n'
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
        mkdir -p "${'$'}KEYFORGE_TMPDIR"
        chmod 700 "${'$'}KEYFORGE_TMPDIR"
    """.trimIndent() + "\n"

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
}probe_output"
            exit "${'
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
            IFS= read -r storepass
            IFS= read -r keypass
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
            trap 'rm -f "${'$'}tmp"' EXIT
            "${'$'}KEYTOOL" -genkeypair -alias "${'$'}1" -keyalg RSA -keysize "${'$'}2" -validity "${'$'}3" -dname "${'$'}4" -storetype JKS -keystore "${'$'}tmp" -storepass:env KEYFORGE_STOREPASS -keypass:env KEYFORGE_KEYPASS >/dev/null 2>&1
            "${'$'}KEYTOOL" -list -keystore "${'$'}tmp" -storetype JKS -storepass:env KEYFORGE_STOREPASS -alias "${'$'}1" >/dev/null 2>&1
            base64 "${'$'}tmp" | tr -d '\n'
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
        mkdir -p "${'$'}KEYFORGE_TMPDIR"
        chmod 700 "${'$'}KEYFORGE_TMPDIR"
    """.trimIndent() + "\n"

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
}probe_status"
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
            IFS= read -r storepass
            IFS= read -r keypass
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
            trap 'rm -f "${'$'}tmp"' EXIT
            "${'$'}KEYTOOL" -genkeypair -alias "${'$'}1" -keyalg RSA -keysize "${'$'}2" -validity "${'$'}3" -dname "${'$'}4" -storetype JKS -keystore "${'$'}tmp" -storepass:env KEYFORGE_STOREPASS -keypass:env KEYFORGE_KEYPASS >/dev/null 2>&1
            "${'$'}KEYTOOL" -list -keystore "${'$'}tmp" -storetype JKS -storepass:env KEYFORGE_STOREPASS -alias "${'$'}1" >/dev/null 2>&1
            base64 "${'$'}tmp" | tr -d '\n'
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
        mkdir -p "${'$'}KEYFORGE_TMPDIR"
        chmod 700 "${'$'}KEYFORGE_TMPDIR"
    """.trimIndent() + "\n"

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
}PREFIX/lib"
        if [ -r "${'
        mkdir -p "${'$'}KEYFORGE_TMPDIR"
        chmod 700 "${'$'}KEYFORGE_TMPDIR"
    """.trimIndent() + "\n"

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
}KEYFORGE_TMPDIR/keytool-probe.$"
            if "${'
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
            IFS= read -r storepass
            IFS= read -r keypass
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
            trap 'rm -f "${'$'}tmp"' EXIT
            "${'$'}KEYTOOL" -genkeypair -alias "${'$'}1" -keyalg RSA -keysize "${'$'}2" -validity "${'$'}3" -dname "${'$'}4" -storetype JKS -keystore "${'$'}tmp" -storepass:env KEYFORGE_STOREPASS -keypass:env KEYFORGE_KEYPASS >/dev/null 2>&1
            "${'$'}KEYTOOL" -list -keystore "${'$'}tmp" -storetype JKS -storepass:env KEYFORGE_STOREPASS -alias "${'$'}1" >/dev/null 2>&1
            base64 "${'$'}tmp" | tr -d '\n'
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
        mkdir -p "${'$'}KEYFORGE_TMPDIR"
        chmod 700 "${'$'}KEYFORGE_TMPDIR"
    """.trimIndent() + "\n"

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
}KEYTOOL" -help > "${'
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
            IFS= read -r storepass
            IFS= read -r keypass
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
            trap 'rm -f "${'$'}tmp"' EXIT
            "${'$'}KEYTOOL" -genkeypair -alias "${'$'}1" -keyalg RSA -keysize "${'$'}2" -validity "${'$'}3" -dname "${'$'}4" -storetype JKS -keystore "${'$'}tmp" -storepass:env KEYFORGE_STOREPASS -keypass:env KEYFORGE_KEYPASS >/dev/null 2>&1
            "${'$'}KEYTOOL" -list -keystore "${'$'}tmp" -storetype JKS -storepass:env KEYFORGE_STOREPASS -alias "${'$'}1" >/dev/null 2>&1
            base64 "${'$'}tmp" | tr -d '\n'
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
        mkdir -p "${'$'}KEYFORGE_TMPDIR"
        chmod 700 "${'$'}KEYFORGE_TMPDIR"
    """.trimIndent() + "\n"

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
}probe_output" 2>&1; then
                probe_status=0
            else
                probe_status="${'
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
            IFS= read -r storepass
            IFS= read -r keypass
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
            trap 'rm -f "${'$'}tmp"' EXIT
            "${'$'}KEYTOOL" -genkeypair -alias "${'$'}1" -keyalg RSA -keysize "${'$'}2" -validity "${'$'}3" -dname "${'$'}4" -storetype JKS -keystore "${'$'}tmp" -storepass:env KEYFORGE_STOREPASS -keypass:env KEYFORGE_KEYPASS >/dev/null 2>&1
            "${'$'}KEYTOOL" -list -keystore "${'$'}tmp" -storetype JKS -storepass:env KEYFORGE_STOREPASS -alias "${'$'}1" >/dev/null 2>&1
            base64 "${'$'}tmp" | tr -d '\n'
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
        mkdir -p "${'$'}KEYFORGE_TMPDIR"
        chmod 700 "${'$'}KEYFORGE_TMPDIR"
    """.trimIndent() + "\n"

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
}?"
            fi
            head -n 8 "${'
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
            IFS= read -r storepass
            IFS= read -r keypass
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
            trap 'rm -f "${'$'}tmp"' EXIT
            "${'$'}KEYTOOL" -genkeypair -alias "${'$'}1" -keyalg RSA -keysize "${'$'}2" -validity "${'$'}3" -dname "${'$'}4" -storetype JKS -keystore "${'$'}tmp" -storepass:env KEYFORGE_STOREPASS -keypass:env KEYFORGE_KEYPASS >/dev/null 2>&1
            "${'$'}KEYTOOL" -list -keystore "${'$'}tmp" -storetype JKS -storepass:env KEYFORGE_STOREPASS -alias "${'$'}1" >/dev/null 2>&1
            base64 "${'$'}tmp" | tr -d '\n'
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
        mkdir -p "${'$'}KEYFORGE_TMPDIR"
        chmod 700 "${'$'}KEYFORGE_TMPDIR"
    """.trimIndent() + "\n"

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
}probe_output" || true
            rm -f "${'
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
            IFS= read -r storepass
            IFS= read -r keypass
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
            trap 'rm -f "${'$'}tmp"' EXIT
            "${'$'}KEYTOOL" -genkeypair -alias "${'$'}1" -keyalg RSA -keysize "${'$'}2" -validity "${'$'}3" -dname "${'$'}4" -storetype JKS -keystore "${'$'}tmp" -storepass:env KEYFORGE_STOREPASS -keypass:env KEYFORGE_KEYPASS >/dev/null 2>&1
            "${'$'}KEYTOOL" -list -keystore "${'$'}tmp" -storetype JKS -storepass:env KEYFORGE_STOREPASS -alias "${'$'}1" >/dev/null 2>&1
            base64 "${'$'}tmp" | tr -d '\n'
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
        mkdir -p "${'$'}KEYFORGE_TMPDIR"
        chmod 700 "${'$'}KEYFORGE_TMPDIR"
    """.trimIndent() + "\n"

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
}probe_output"
            exit "${'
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
            IFS= read -r storepass
            IFS= read -r keypass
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
            trap 'rm -f "${'$'}tmp"' EXIT
            "${'$'}KEYTOOL" -genkeypair -alias "${'$'}1" -keyalg RSA -keysize "${'$'}2" -validity "${'$'}3" -dname "${'$'}4" -storetype JKS -keystore "${'$'}tmp" -storepass:env KEYFORGE_STOREPASS -keypass:env KEYFORGE_KEYPASS >/dev/null 2>&1
            "${'$'}KEYTOOL" -list -keystore "${'$'}tmp" -storetype JKS -storepass:env KEYFORGE_STOREPASS -alias "${'$'}1" >/dev/null 2>&1
            base64 "${'$'}tmp" | tr -d '\n'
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
        mkdir -p "${'$'}KEYFORGE_TMPDIR"
        chmod 700 "${'$'}KEYFORGE_TMPDIR"
    """.trimIndent() + "\n"

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
}probe_status"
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
            IFS= read -r storepass
            IFS= read -r keypass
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
            trap 'rm -f "${'$'}tmp"' EXIT
            "${'$'}KEYTOOL" -genkeypair -alias "${'$'}1" -keyalg RSA -keysize "${'$'}2" -validity "${'$'}3" -dname "${'$'}4" -storetype JKS -keystore "${'$'}tmp" -storepass:env KEYFORGE_STOREPASS -keypass:env KEYFORGE_KEYPASS >/dev/null 2>&1
            "${'$'}KEYTOOL" -list -keystore "${'$'}tmp" -storetype JKS -storepass:env KEYFORGE_STOREPASS -alias "${'$'}1" >/dev/null 2>&1
            base64 "${'$'}tmp" | tr -d '\n'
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
        mkdir -p "${'$'}KEYFORGE_TMPDIR"
        chmod 700 "${'$'}KEYFORGE_TMPDIR"
    """.trimIndent() + "\n"

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
}PREFIX/lib/libtermux-exec.so" ]; then
            export LD_PRELOAD="${'
        mkdir -p "${'$'}KEYFORGE_TMPDIR"
        chmod 700 "${'$'}KEYFORGE_TMPDIR"
    """.trimIndent() + "\n"

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
}KEYFORGE_TMPDIR/keytool-probe.$"
            if "${'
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
            IFS= read -r storepass
            IFS= read -r keypass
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
            trap 'rm -f "${'$'}tmp"' EXIT
            "${'$'}KEYTOOL" -genkeypair -alias "${'$'}1" -keyalg RSA -keysize "${'$'}2" -validity "${'$'}3" -dname "${'$'}4" -storetype JKS -keystore "${'$'}tmp" -storepass:env KEYFORGE_STOREPASS -keypass:env KEYFORGE_KEYPASS >/dev/null 2>&1
            "${'$'}KEYTOOL" -list -keystore "${'$'}tmp" -storetype JKS -storepass:env KEYFORGE_STOREPASS -alias "${'$'}1" >/dev/null 2>&1
            base64 "${'$'}tmp" | tr -d '\n'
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
        mkdir -p "${'$'}KEYFORGE_TMPDIR"
        chmod 700 "${'$'}KEYFORGE_TMPDIR"
    """.trimIndent() + "\n"

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
}KEYTOOL" -help > "${'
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
            IFS= read -r storepass
            IFS= read -r keypass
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
            trap 'rm -f "${'$'}tmp"' EXIT
            "${'$'}KEYTOOL" -genkeypair -alias "${'$'}1" -keyalg RSA -keysize "${'$'}2" -validity "${'$'}3" -dname "${'$'}4" -storetype JKS -keystore "${'$'}tmp" -storepass:env KEYFORGE_STOREPASS -keypass:env KEYFORGE_KEYPASS >/dev/null 2>&1
            "${'$'}KEYTOOL" -list -keystore "${'$'}tmp" -storetype JKS -storepass:env KEYFORGE_STOREPASS -alias "${'$'}1" >/dev/null 2>&1
            base64 "${'$'}tmp" | tr -d '\n'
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
        mkdir -p "${'$'}KEYFORGE_TMPDIR"
        chmod 700 "${'$'}KEYFORGE_TMPDIR"
    """.trimIndent() + "\n"

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
}probe_output" 2>&1; then
                probe_status=0
            else
                probe_status="${'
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
            IFS= read -r storepass
            IFS= read -r keypass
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
            trap 'rm -f "${'$'}tmp"' EXIT
            "${'$'}KEYTOOL" -genkeypair -alias "${'$'}1" -keyalg RSA -keysize "${'$'}2" -validity "${'$'}3" -dname "${'$'}4" -storetype JKS -keystore "${'$'}tmp" -storepass:env KEYFORGE_STOREPASS -keypass:env KEYFORGE_KEYPASS >/dev/null 2>&1
            "${'$'}KEYTOOL" -list -keystore "${'$'}tmp" -storetype JKS -storepass:env KEYFORGE_STOREPASS -alias "${'$'}1" >/dev/null 2>&1
            base64 "${'$'}tmp" | tr -d '\n'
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
        mkdir -p "${'$'}KEYFORGE_TMPDIR"
        chmod 700 "${'$'}KEYFORGE_TMPDIR"
    """.trimIndent() + "\n"

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
}?"
            fi
            head -n 8 "${'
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
            IFS= read -r storepass
            IFS= read -r keypass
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
            trap 'rm -f "${'$'}tmp"' EXIT
            "${'$'}KEYTOOL" -genkeypair -alias "${'$'}1" -keyalg RSA -keysize "${'$'}2" -validity "${'$'}3" -dname "${'$'}4" -storetype JKS -keystore "${'$'}tmp" -storepass:env KEYFORGE_STOREPASS -keypass:env KEYFORGE_KEYPASS >/dev/null 2>&1
            "${'$'}KEYTOOL" -list -keystore "${'$'}tmp" -storetype JKS -storepass:env KEYFORGE_STOREPASS -alias "${'$'}1" >/dev/null 2>&1
            base64 "${'$'}tmp" | tr -d '\n'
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
        mkdir -p "${'$'}KEYFORGE_TMPDIR"
        chmod 700 "${'$'}KEYFORGE_TMPDIR"
    """.trimIndent() + "\n"

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
}probe_output" || true
            rm -f "${'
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
            IFS= read -r storepass
            IFS= read -r keypass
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
            trap 'rm -f "${'$'}tmp"' EXIT
            "${'$'}KEYTOOL" -genkeypair -alias "${'$'}1" -keyalg RSA -keysize "${'$'}2" -validity "${'$'}3" -dname "${'$'}4" -storetype JKS -keystore "${'$'}tmp" -storepass:env KEYFORGE_STOREPASS -keypass:env KEYFORGE_KEYPASS >/dev/null 2>&1
            "${'$'}KEYTOOL" -list -keystore "${'$'}tmp" -storetype JKS -storepass:env KEYFORGE_STOREPASS -alias "${'$'}1" >/dev/null 2>&1
            base64 "${'$'}tmp" | tr -d '\n'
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
        mkdir -p "${'$'}KEYFORGE_TMPDIR"
        chmod 700 "${'$'}KEYFORGE_TMPDIR"
    """.trimIndent() + "\n"

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
}probe_output"
            exit "${'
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
            IFS= read -r storepass
            IFS= read -r keypass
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
            trap 'rm -f "${'$'}tmp"' EXIT
            "${'$'}KEYTOOL" -genkeypair -alias "${'$'}1" -keyalg RSA -keysize "${'$'}2" -validity "${'$'}3" -dname "${'$'}4" -storetype JKS -keystore "${'$'}tmp" -storepass:env KEYFORGE_STOREPASS -keypass:env KEYFORGE_KEYPASS >/dev/null 2>&1
            "${'$'}KEYTOOL" -list -keystore "${'$'}tmp" -storetype JKS -storepass:env KEYFORGE_STOREPASS -alias "${'$'}1" >/dev/null 2>&1
            base64 "${'$'}tmp" | tr -d '\n'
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
        mkdir -p "${'$'}KEYFORGE_TMPDIR"
        chmod 700 "${'$'}KEYFORGE_TMPDIR"
    """.trimIndent() + "\n"

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
}probe_status"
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
            IFS= read -r storepass
            IFS= read -r keypass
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
            trap 'rm -f "${'$'}tmp"' EXIT
            "${'$'}KEYTOOL" -genkeypair -alias "${'$'}1" -keyalg RSA -keysize "${'$'}2" -validity "${'$'}3" -dname "${'$'}4" -storetype JKS -keystore "${'$'}tmp" -storepass:env KEYFORGE_STOREPASS -keypass:env KEYFORGE_KEYPASS >/dev/null 2>&1
            "${'$'}KEYTOOL" -list -keystore "${'$'}tmp" -storetype JKS -storepass:env KEYFORGE_STOREPASS -alias "${'$'}1" >/dev/null 2>&1
            base64 "${'$'}tmp" | tr -d '\n'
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
        mkdir -p "${'$'}KEYFORGE_TMPDIR"
        chmod 700 "${'$'}KEYFORGE_TMPDIR"
    """.trimIndent() + "\n"

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
}PREFIX/lib/libtermux-exec.so"
        fi
        mkdir -p "${'$'}KEYFORGE_TMPDIR"
        chmod 700 "${'$'}KEYFORGE_TMPDIR"
    """.trimIndent() + "\n"

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
}KEYFORGE_TMPDIR/keytool-probe.$"
            if "${'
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
            IFS= read -r storepass
            IFS= read -r keypass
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
            trap 'rm -f "${'$'}tmp"' EXIT
            "${'$'}KEYTOOL" -genkeypair -alias "${'$'}1" -keyalg RSA -keysize "${'$'}2" -validity "${'$'}3" -dname "${'$'}4" -storetype JKS -keystore "${'$'}tmp" -storepass:env KEYFORGE_STOREPASS -keypass:env KEYFORGE_KEYPASS >/dev/null 2>&1
            "${'$'}KEYTOOL" -list -keystore "${'$'}tmp" -storetype JKS -storepass:env KEYFORGE_STOREPASS -alias "${'$'}1" >/dev/null 2>&1
            base64 "${'$'}tmp" | tr -d '\n'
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
        mkdir -p "${'$'}KEYFORGE_TMPDIR"
        chmod 700 "${'$'}KEYFORGE_TMPDIR"
    """.trimIndent() + "\n"

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
}KEYTOOL" -help > "${'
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
            IFS= read -r storepass
            IFS= read -r keypass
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
            trap 'rm -f "${'$'}tmp"' EXIT
            "${'$'}KEYTOOL" -genkeypair -alias "${'$'}1" -keyalg RSA -keysize "${'$'}2" -validity "${'$'}3" -dname "${'$'}4" -storetype JKS -keystore "${'$'}tmp" -storepass:env KEYFORGE_STOREPASS -keypass:env KEYFORGE_KEYPASS >/dev/null 2>&1
            "${'$'}KEYTOOL" -list -keystore "${'$'}tmp" -storetype JKS -storepass:env KEYFORGE_STOREPASS -alias "${'$'}1" >/dev/null 2>&1
            base64 "${'$'}tmp" | tr -d '\n'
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
        mkdir -p "${'$'}KEYFORGE_TMPDIR"
        chmod 700 "${'$'}KEYFORGE_TMPDIR"
    """.trimIndent() + "\n"

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
}probe_output" 2>&1; then
                probe_status=0
            else
                probe_status="${'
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
            IFS= read -r storepass
            IFS= read -r keypass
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
            trap 'rm -f "${'$'}tmp"' EXIT
            "${'$'}KEYTOOL" -genkeypair -alias "${'$'}1" -keyalg RSA -keysize "${'$'}2" -validity "${'$'}3" -dname "${'$'}4" -storetype JKS -keystore "${'$'}tmp" -storepass:env KEYFORGE_STOREPASS -keypass:env KEYFORGE_KEYPASS >/dev/null 2>&1
            "${'$'}KEYTOOL" -list -keystore "${'$'}tmp" -storetype JKS -storepass:env KEYFORGE_STOREPASS -alias "${'$'}1" >/dev/null 2>&1
            base64 "${'$'}tmp" | tr -d '\n'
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
        mkdir -p "${'$'}KEYFORGE_TMPDIR"
        chmod 700 "${'$'}KEYFORGE_TMPDIR"
    """.trimIndent() + "\n"

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
}?"
            fi
            head -n 8 "${'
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
            IFS= read -r storepass
            IFS= read -r keypass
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
            trap 'rm -f "${'$'}tmp"' EXIT
            "${'$'}KEYTOOL" -genkeypair -alias "${'$'}1" -keyalg RSA -keysize "${'$'}2" -validity "${'$'}3" -dname "${'$'}4" -storetype JKS -keystore "${'$'}tmp" -storepass:env KEYFORGE_STOREPASS -keypass:env KEYFORGE_KEYPASS >/dev/null 2>&1
            "${'$'}KEYTOOL" -list -keystore "${'$'}tmp" -storetype JKS -storepass:env KEYFORGE_STOREPASS -alias "${'$'}1" >/dev/null 2>&1
            base64 "${'$'}tmp" | tr -d '\n'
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
        mkdir -p "${'$'}KEYFORGE_TMPDIR"
        chmod 700 "${'$'}KEYFORGE_TMPDIR"
    """.trimIndent() + "\n"

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
}probe_output" || true
            rm -f "${'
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
            IFS= read -r storepass
            IFS= read -r keypass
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
            trap 'rm -f "${'$'}tmp"' EXIT
            "${'$'}KEYTOOL" -genkeypair -alias "${'$'}1" -keyalg RSA -keysize "${'$'}2" -validity "${'$'}3" -dname "${'$'}4" -storetype JKS -keystore "${'$'}tmp" -storepass:env KEYFORGE_STOREPASS -keypass:env KEYFORGE_KEYPASS >/dev/null 2>&1
            "${'$'}KEYTOOL" -list -keystore "${'$'}tmp" -storetype JKS -storepass:env KEYFORGE_STOREPASS -alias "${'$'}1" >/dev/null 2>&1
            base64 "${'$'}tmp" | tr -d '\n'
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
        mkdir -p "${'$'}KEYFORGE_TMPDIR"
        chmod 700 "${'$'}KEYFORGE_TMPDIR"
    """.trimIndent() + "\n"

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
}probe_output"
            exit "${'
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
            IFS= read -r storepass
            IFS= read -r keypass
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
            trap 'rm -f "${'$'}tmp"' EXIT
            "${'$'}KEYTOOL" -genkeypair -alias "${'$'}1" -keyalg RSA -keysize "${'$'}2" -validity "${'$'}3" -dname "${'$'}4" -storetype JKS -keystore "${'$'}tmp" -storepass:env KEYFORGE_STOREPASS -keypass:env KEYFORGE_KEYPASS >/dev/null 2>&1
            "${'$'}KEYTOOL" -list -keystore "${'$'}tmp" -storetype JKS -storepass:env KEYFORGE_STOREPASS -alias "${'$'}1" >/dev/null 2>&1
            base64 "${'$'}tmp" | tr -d '\n'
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
        mkdir -p "${'$'}KEYFORGE_TMPDIR"
        chmod 700 "${'$'}KEYFORGE_TMPDIR"
    """.trimIndent() + "\n"

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
}probe_status"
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
            IFS= read -r storepass
            IFS= read -r keypass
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
            trap 'rm -f "${'$'}tmp"' EXIT
            "${'$'}KEYTOOL" -genkeypair -alias "${'$'}1" -keyalg RSA -keysize "${'$'}2" -validity "${'$'}3" -dname "${'$'}4" -storetype JKS -keystore "${'$'}tmp" -storepass:env KEYFORGE_STOREPASS -keypass:env KEYFORGE_KEYPASS >/dev/null 2>&1
            "${'$'}KEYTOOL" -list -keystore "${'$'}tmp" -storetype JKS -storepass:env KEYFORGE_STOREPASS -alias "${'$'}1" >/dev/null 2>&1
            base64 "${'$'}tmp" | tr -d '\n'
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
        mkdir -p "${'$'}KEYFORGE_TMPDIR"
        chmod 700 "${'$'}KEYFORGE_TMPDIR"
    """.trimIndent() + "\n"

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
