package com.sukihash.keyforge.storage

import java.io.IOException

class RootShell {
    data class Result(val exitCode: Int, val stdout: ByteArray, val stderr: String)

    fun run(script: String, stdin: ByteArray? = null): Result {
        val process = ProcessBuilder("su", "-c", script).start()
        process.outputStream.use { output -> if (stdin != null) output.write(stdin) }
        val stdout = process.inputStream.readBytes()
        val stderr = process.errorStream.readBytes().toString(Charsets.UTF_8)
        val code = process.waitFor()
        return Result(code, stdout, stderr)
    }

    fun requireSuccess(script: String, stdin: ByteArray? = null): ByteArray {
        val result = run(script, stdin)
        if (result.exitCode != 0) {
            throw IOException(result.stderr.ifBlank { "Root 命令执行失败（${result.exitCode}）" })
        }
        return result.stdout
    }
}
