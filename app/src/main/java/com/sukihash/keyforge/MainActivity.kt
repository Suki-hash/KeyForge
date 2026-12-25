package com.sukihash.keyforge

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
import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme {
                KeyForgeHome(
                    keystoreDirectory = File(filesDir, "keystores")
                )
            }
        }
    }
}

@Composable
private fun KeyForgeHome(keystoreDirectory: File) {
    val scope = rememberCoroutineScope()
    val manager = remember { KeystoreManager() }
    val keystores = remember { mutableStateListOf<File>() }
    var showCreateDialog by remember { mutableStateOf(false) }
    var status by remember { mutableStateOf("密钥文件保存在应用私有目录中。") }
    var busy by remember { mutableStateOf(false) }

    fun refreshFiles() {
        keystores.clear()
        keystores.addAll(
            keystoreDirectory.listFiles()
                ?.filter { it.isFile && KeystoreFormat.fromFileName(it.name) != null }
                ?.sortedBy { it.name.lowercase() }
                .orEmpty()
        )
    }

    LaunchedEffect(keystoreDirectory) {
        withContext(Dispatchers.IO) {
            if (!keystoreDirectory.exists()) keystoreDirectory.mkdirs()
        }
        refreshFiles()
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
                    Text("v0.2.0 · 密钥生成与验证核心", style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
            item {
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    Button(onClick = { showCreateDialog = true }, enabled = !busy) {
                        Text("生成密钥库")
                    }
                    OutlinedButton(onClick = { refreshFiles() }, enabled = !busy) {
                        Text("刷新")
                    }
                }
            }
            item {
                Text(status, style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            item {
                Text("本机密钥库（${keystores.size}）", style = MaterialTheme.typography.titleLarge)
            }
            if (keystores.isEmpty()) {
                item {
                    FeatureCard(
                        title = "还没有密钥库",
                        description = "生成 RSA 密钥后，会在这里显示 JKS 或 PKCS12 文件。"
                    )
                }
            } else {
                items(keystores, key = { it.name }) { file ->
                    FeatureCard(
                        title = file.name,
                        description = "${file.length()} bytes · ${KeystoreFormat.fromFileName(file.name)?.displayName ?: "未知格式"}"
                    )
                }
            }
            item {
                Text(
                    "安全提示：不要将真实密钥库、私钥或密码提交到代码仓库。应用私有存储也不是独立备份。",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error
                )
            }
        }
    }

    if (showCreateDialog) {
        CreateKeystoreDialog(
            busy = busy,
            onDismiss = { if (!busy) showCreateDialog = false },
            onGenerate = { alias, password, format, keySize, commonName ->
                busy = true
                showCreateDialog = false
                scope.launch {
                    val result = withContext(Dispatchers.IO) {
                        val request = GenerateKeystoreRequest(
                            alias = alias,
                            keystorePassword = password.toCharArray(),
                            format = format,
                            keySize = keySize,
                            commonName = commonName
                        )
                        manager.generate(
                            File(keystoreDirectory, "$alias.${format.fileExtension}"),
                            request
                        )
                    }
                    busy = false
                    result.onSuccess { inspection ->
                        status = "已创建并验证 ${inspection.format.displayName}，包含 ${inspection.entries.size} 个条目。"
                    }.onFailure { error ->
                        status = "创建失败：${error.message ?: "未知错误"}"
                    }
                    refreshFiles()
                }
            }
        )
    }
}

@Composable
private fun CreateKeystoreDialog(
    busy: Boolean,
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
                OutlinedTextField(
                    value = alias,
                    onValueChange = { alias = it },
                    label = { Text("密钥别名") },
                    singleLine = true
                )
                OutlinedTextField(
                    value = commonName,
                    onValueChange = { commonName = it },
                    label = { Text("证书使用者名称") },
                    singleLine = true
                )
                OutlinedTextField(
                    value = password,
                    onValueChange = { password = it },
                    label = { Text("密钥库密码（至少 6 位）") },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true
                )
                Column {
                    Text("格式：${format.displayName}")
                    TextButton(onClick = { formatMenu = true }) { Text("选择格式") }
                    DropdownMenu(expanded = formatMenu, onDismissRequest = { formatMenu = false }) {
                        KeystoreFormat.entries.forEach { option ->
                            DropdownMenuItem(
                                text = { Text(option.displayName) },
                                onClick = { format = option; formatMenu = false }
                            )
                        }
                    }
                }
                Column {
                    Text("RSA 位数：$keySize")
                    TextButton(onClick = { keySizeMenu = true }) { Text("选择位数") }
                    DropdownMenu(expanded = keySizeMenu, onDismissRequest = { keySizeMenu = false }) {
                        listOf(2048, 3072, 4096).forEach { option ->
                            DropdownMenuItem(
                                text = { Text(option.toString()) },
                                onClick = { keySize = option; keySizeMenu = false }
                            )
                        }
                    }
                }
                Text(
                    "目前使用自签名证书。JKS 是否可用取决于设备运行时是否提供 JKS Provider。",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        },
        confirmButton = {
            Button(
                enabled = !busy && alias.isNotBlank() && password.length >= 6 && commonName.isNotBlank(),
                onClick = { onGenerate(alias.trim(), password, format, keySize, commonName.trim()) }
            ) { Text("生成") }
        },
        dismissButton = { TextButton(onClick = onDismiss, enabled = !busy) { Text("取消") } }
    )
}

@Composable
private fun FeatureCard(title: String, description: String) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier.padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Text(title, style = MaterialTheme.typography.titleMedium)
            Text(description, style = MaterialTheme.typography.bodyMedium)
        }
    }
}
