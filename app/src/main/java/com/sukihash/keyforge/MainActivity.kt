package com.sukihash.keyforge

import android.content.Context
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import com.sukihash.keyforge.crypto.GenerateKeystoreRequest
import com.sukihash.keyforge.crypto.KeystoreFormat
import com.sukihash.keyforge.crypto.KeystoreManager
import com.sukihash.keyforge.storage.StorageBackend
import com.sukihash.keyforge.storage.StorageBackendSelector
import com.sukihash.keyforge.storage.StorageItem
import com.sukihash.keyforge.termux.TermuxCommandClient
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme {
                KeyForgeHome(cacheDir, StorageBackendSelector(this), this)
            }
        }
    }
}

@Composable
private fun KeyForgeHome(
    temporaryDirectory: java.io.File,
    storageSelector: StorageBackendSelector,
    context: Context
) {
    val scope = rememberCoroutineScope()
    val manager = remember { KeystoreManager() }
    val termuxClient = remember(context) { TermuxCommandClient(context.applicationContext) }
    val keystores = remember { mutableStateListOf<StorageItem>() }
    var backend by remember { mutableStateOf<StorageBackend?>(null) }
    var showCreateDialog by remember { mutableStateOf(false) }
    var status by remember { mutableStateOf("正在检查 Root 和存储环境…") }
    var busy by remember { mutableStateOf(false) }
    var termuxBusy by remember { mutableStateOf(false) }
    var termuxStatus by remember {
        mutableStateOf(if (termuxClient.isInstalled()) "已检测到 Termux，尚未检查 keytool" else "未检测到 Termux")
    }

    suspend fun refreshFiles() {
        val selected = backend ?: return
        val files = withContext(Dispatchers.IO) { selected.listKeystores() }
        keystores.clear()
        keystores.addAll(files)
    }

    LaunchedEffect(Unit) {
        busy = true
        runCatching { withContext(Dispatchers.IO) { storageSelector.select() } }
            .onSuccess { selected ->
                backend = selected
                status = "当前存储：${selected.displayName}"
                refreshFiles()
            }
            .onFailure { error -> status = "环境初始化失败：" + (error.message ?: "未知错误") }
        busy = false
    }

    Surface(modifier = Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(20.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            item {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("KeyForge", style = MaterialTheme.typography.headlineLarge)
                    Text("Android 密钥库管理器", style = MaterialTheme.typography.titleMedium)
                    Text("v0.4.0 · Root 优先 · Termux 可选引擎", style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
            item {
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    Button(onClick = { showCreateDialog = true }, enabled = !busy && backend != null) {
                        Text("生成密钥库")
                    }
                    OutlinedButton(
                        onClick = { scope.launch { runCatching { refreshFiles() }
                            .onFailure { status = "刷新失败：${it.message}" } } },
                        enabled = !busy && backend != null
                    ) { Text("刷新") }
                }
            }
            item {
                OutlinedButton(
                    modifier = Modifier.fillMaxWidth(),
                    onClick = {
                        termuxBusy = true
                        termuxStatus = "正在通过 Termux 检测 keytool…"
                        scope.launch {
                            runCatching { withContext(Dispatchers.IO) { termuxClient.probeKeytool() } }
                                .onSuccess { output -> termuxStatus = "Termux keytool 可用：$output" }
                                .onFailure { error -> termuxStatus = "Termux 检测失败：${error.message ?: "未知错误"}" }
                            termuxBusy = false
                        }
                    },
                    enabled = !termuxBusy && termuxClient.isInstalled()
                ) { Text(if (termuxBusy) "检测中…" else "检测 Termux keytool") }
            }
            item {
                Text(termuxStatus, style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            item {
                Text(status, style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            item { Text("本机密钥库（${keystores.size}）", style = MaterialTheme.typography.titleLarge) }
            if (keystores.isEmpty()) {
                item {
                    FeatureCard("还没有密钥库", "生成 RSA 密钥后，会在这里显示 JKS 或 PKCS12 文件。")
                }
            } else {
                items(keystores, key = { it.name }) { item ->
                    val sizeLabel = item.sizeBytes?.let { size -> "$size bytes" } ?: "Root 文件"
                    val formatLabel = KeystoreFormat.fromFileName(item.name)?.displayName ?: "未知格式"
                    FeatureCard(item.name, "$sizeLabel · $formatLabel")
                }
            }
            item {
                Text(
                    "安全提示：Root 存储目录权限为 0700，密钥文件为 0600。不要将真实密钥库、私钥或密码提交到公开代码仓库。",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error
                )
            }
        }
    }

    if (showCreateDialog) {
        CreateKeystoreDialog(
            onDismiss = { if (!busy) showCreateDialog = false },
            onGenerate = { alias, password, format, keySize, commonName ->
                val selected = backend ?: return@CreateKeystoreDialog
                busy = true
                showCreateDialog = false
                scope.launch {
                    val result: Result<String> = withContext(Dispatchers.IO) {
                        runCatching {
                            val request = GenerateKeystoreRequest(
                                alias = alias,
                                keystorePassword = password.toCharArray(),
                                format = format,
                                keySize = keySize,
                                commonName = commonName
                            )
                            val data: ByteArray
                            val detail: String
                            if (format == KeystoreFormat.JKS && !manager.supportsFormat(KeystoreFormat.JKS)) {
                                data = termuxClient.generateJks(request)
                                detail = "已由 Termux keytool 生成并通过 keytool -list 验证 JKS"
                            } else {
                                val generated = manager.generateBytes(temporaryDirectory, request).getOrThrow()
                                data = generated.first
                                val inspection = generated.second
                                detail = "已创建并验证 " + inspection.format.displayName +
                                    "，包含 " + inspection.entries.size + " 个条目"
                            }
                            val safeBaseName = alias.replace(Regex("[^A-Za-z0-9._-]"), "_")
                                .trim('.', '_').ifBlank { "keystore" }
                            selected.saveKeystore(safeBaseName + "." + format.fileExtension, data)
                            detail + "。存储：" + selected.displayName
                        }
                    }
                    busy = false
                    result.onSuccess { message -> status = message }
                        .onFailure { error -> status = "创建失败：" + (error.message ?: "未知错误") }
                    runCatching { refreshFiles() }
                }
            }
        )
    }
}

@Composable
private fun CreateKeystoreDialog(
    onDismiss: () -> Unit,
    onGenerate: (String, String, KeystoreFormat, Int, String) -> Unit
) {
    var alias by remember { mutableStateOf("release") }
    var password by remember { mutableStateOf("") }
    var commonName by remember { mutableStateOf("KeyForge User") }
    var format by remember { mutableStateOf(KeystoreFormat.PKCS12) }
    var keySize by remember { mutableStateOf(3072) }
    var formatMenu by remember { mutableStateOf(false) }
    var keySizeMenu by remember { mutableStateOf(false) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("生成密钥库") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                OutlinedTextField(value = alias, onValueChange = { alias = it },
                    label = { Text("密钥别名") }, singleLine = true)
                OutlinedTextField(value = commonName, onValueChange = { commonName = it },
                    label = { Text("证书使用者名称") }, singleLine = true)
                OutlinedTextField(value = password, onValueChange = { password = it },
                    label = { Text("密钥库密码（至少 6 位）") },
                    visualTransformation = PasswordVisualTransformation(), singleLine = true)
                Column {
                    Text("格式：${format.displayName}")
                    TextButton(onClick = { formatMenu = true }) { Text("选择格式") }
                    DropdownMenu(expanded = formatMenu, onDismissRequest = { formatMenu = false }) {
                        KeystoreFormat.entries.forEach { option ->
                            DropdownMenuItem(text = { Text(option.displayName) },
                                onClick = { format = option; formatMenu = false })
                        }
                    }
                }
                Column {
                    Text("RSA 位数：$keySize")
                    TextButton(onClick = { keySizeMenu = true }) { Text("选择位数") }
                    DropdownMenu(expanded = keySizeMenu, onDismissRequest = { keySizeMenu = false }) {
                        listOf(2048, 3072, 4096).forEach { option ->
                            DropdownMenuItem(text = { Text(option.toString()) },
                                onClick = { keySize = option; keySizeMenu = false })
                        }
                    }
                }
                Text("目前使用自签名证书。JKS 是否可用取决于当前引擎提供的 JKS Provider。",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        },
        confirmButton = {
            Button(enabled = alias.isNotBlank() && password.length >= 6 && commonName.isNotBlank(),
                onClick = { onGenerate(alias.trim(), password, format, keySize, commonName.trim()) }) {
                Text("生成")
            }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("取消") } }
    )
}

@Composable
private fun FeatureCard(title: String, description: String) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(title, style = MaterialTheme.typography.titleMedium)
            Text(description, style = MaterialTheme.typography.bodyMedium)
        }
    }
}
