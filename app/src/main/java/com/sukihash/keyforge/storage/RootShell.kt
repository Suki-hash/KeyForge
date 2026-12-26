package com.sukihash.keyforge.storage

import java.io.IOException
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit

class RootShell(
    private val timeoutSeconds: Long = 60,
    private val mountMaster: Boolean = false
) {
    data class Result(val exitCode: Int, val stdout: ByteArray, val stderr: String)

    fun run(script: String, stdin: ByteArray? = null): Result {
        val suArgs = if (mountMaster) listOf("su", "-M", "-c", script) else listOf("su", "-c", script)
        val process = ProcessBuilder(suArgs).start()

        // Drain both output streams concurrently. Reading them sequentially can deadlock
        // when one pipe fills while the process is blocked writing to the other.
        val stdoutFuture = CompletableFuture.supplyAsync {
            process.inputStream.use { it.readBytes() }
        }
        val stderrFuture = CompletableFuture.supplyAsync {
            process.errorStream.use { it.readBytes() }
        }

        try {
            process.outputStream.use { output ->
                if (stdin != null) output.write(stdin)
            }

            if (!process.waitFor(timeoutSeconds, TimeUnit.SECONDS)) {
                process.destroyForcibly()
                process.waitFor()
                throw IOException("Root 命令执行超时（${timeoutSeconds}s）")
            }

            val stdout = stdoutFuture.get(5, TimeUnit.SECONDS)
            val stderr = stderrFuture.get(5, TimeUnit.SECONDS).toString(Charsets.UTF_8)
            return Result(process.exitValue(), stdout, stderr)
        } catch (error: Exception) {
            process.destroyForcibly()
            runCatching { process.outputStream.close() }
            runCatching { process.inputStream.close() }
            runCatching { process.errorStream.close() }
            stdoutFuture.cancel(true)
            stderrFuture.cancel(true)
            if (error is IOException) throw error
            throw IOException("Root 命令执行失败：${error.message ?: error.javaClass.simpleName}", error)
        }
    }

    fun requireSuccess(script: String, stdin: ByteArray? = null): ByteArray {
        val result = run(script, stdin)
        if (result.exitCode != 0) {
            throw IOException(result.stderr.ifBlank { "Root 命令执行失败（${result.exitCode}）" })
        }
        return result.stdout
    }
}
