package com.sukihash.keyforge

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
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
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import com.sukihash.keyforge.crypto.GenerateKeystoreRequest
import com.sukihash.keyforge.crypto.KeystoreFormat
import com.sukihash.keyforge.crypto.KeystoreManager
import com.sukihash.keyforge.storage.RootShell
import com.sukihash.keyforge.storage.StorageBackend
import com.sukihash.keyforge.storage.StorageBackendSelector
import com.sukihash.keyforge.storage.StorageItem
import com.sukihash.keyforge.termux.RootTermuxKeytool
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private enum class AppPage { KEYSTORES, SETTINGS }

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme {
                KeyForgeApp(this, cacheDir, StorageBackendSelector(this))
            }
        }
    }
}

@Composable
private fun KeyForgeApp(
    activity: ComponentActivity,
    temporaryDirectory: java.io.File,
    storageSelector: StorageBackendSelector
) {
    var page by remember { mutableStateOf(AppPage.KEYSTORES) }
    Scaffold(
        bottomBar = {
            NavigationBar {
                NavigationBarItem(
                    selected = page == AppPage.KEYSTORES,
                    onClick = { page = AppPage.KEYSTORES },
                    icon = { Text("▦") },
                    label = { Text("密钥库") }
                )
                NavigationBarItem(
                    selected = page == AppPage.SETTINGS,
                    onClick = { page = AppPage.SETTINGS },
                    icon = { Text("⚙") },
                    label = { Text("设置") }
                )
            }
        }
    ) { padding ->
        when (page) {
            AppPage.KEYSTORES -> KeyForgeHome(
                temporaryDirectory, storageSelector, activity,
                Modifier.padding(padding)
            )
            AppPage.SETTINGS -> PermissionSettingsPage(
                activity,
                Modifier.padding(padding)
            )
        }
    }
}

@Composable
private fun KeyForgeHome(
    temporaryDirectory: java.io.File,
    storageSelector: StorageBackendSelector,
    context: Context,
    modifier: Modifier = Modifier
) {
    val scope = rememberCoroutineScope()
    val manager = remember { KeystoreManager() }
    val rootTermux = remember { RootTermuxKeytool() }
    val keystores = remember { mutableStateListOf<StorageItem>() }
    var backend by remember { mutableStateOf<StorageBackend?>(null) }
    var showCreateDialog by remember { mutableStateOf(false) }
    var status by remember { mutableStateOf("正在检查 Root 和存储环境…") }
    var busy by remember { mutableStateOf(false) }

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

    Surface(modifier = modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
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
                Text(status, style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            item { Text("本机密钥库（${keystores.size}）", style = MaterialTheme.typography.titleLarge) }
            if (keystores.isEmpty()) {
                item { FeatureCard("还没有密钥库", "生成 RSA 密钥后，会在这里显示 JKS 或 PKCS12 文件。") }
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
                                data = rootTermux.generate(request)
                                detail = "已由 Termux keytool 生成并验证 JKS"
                            } else {
                                val generated = manager.generateBytes(temporaryDirectory, request).getOrThrow()
                                data = generated.first
                                val inspection = generated.second
                                detail = "已创建并验证 ${inspection.format.displayName}，包含 ${inspection.entries.size} 个条目"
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
private fun PermissionSettingsPage(activity: ComponentActivity, modifier: Modifier = Modifier) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val termux = remember { RootTermuxKeytool() }
    var notificationGranted by remember { mutableStateOf(isNotificationGranted(context)) }
    var rootStatus by remember { mutableStateOf("正在检测…") }
    var termuxProbeStatus by remember { mutableStateOf("尚未检测 keytool") }
    var termuxAvailable by remember { mutableStateOf(false) }
    var rootAvailable by remember { mutableStateOf(false) }
    var checkingRoot by remember { mutableStateOf(false) }
    var checkingTermux by remember { mutableStateOf(false) }

    val notificationLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted -> notificationGranted = granted }

    suspend fun checkRoot() {
        checkingRoot = true
        val result = withContext(Dispatchers.IO) {
            runCatching {
                val shellResult = RootShell(timeoutSeconds = 8).run("id -u")
                val granted = shellResult.exitCode == 0 &&
                    shellResult.stdout.toString(Charsets.UTF_8).trim() == "0"
                granted to if (granted) "已获得 Root（UID 0）" else "未获得 Root 授权"
            }.getOrElse { false to ("Root 不可用：" + (it.message ?: "请求失败或被拒绝")) }
        }
        rootAvailable = result.first
        rootStatus = result.second
        checkingRoot = false
    }

    LaunchedEffect(Unit) {
        notificationGranted = isNotificationGranted(context)
        checkRoot()
        termuxAvailable = withContext(Dispatchers.IO) { termux.isAvailable() }
    }

    Surface(modifier = modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(20.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            item {
                Text("设置", style = MaterialTheme.typography.headlineLarge)
                Text("权限与运行环境", style = MaterialTheme.typography.titleMedium)
                Text("在这里检查 KeyForge 所需的系统权限和外部工具。", style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            item { Text("常规权限", style = MaterialTheme.typography.titleLarge) }
            item {
                PermissionCard(
                    "通知权限",
                    if (Build.VERSION.SDK_INT < 33) "当前 Android 版本无需单独申请通知运行时权限"
                    else if (notificationGranted) "已授权"
                    else "未授权。KeyForge 当前核心功能不依赖通知权限。",
                    if (Build.VERSION.SDK_INT < 33 || notificationGranted) "已满足" else "请求授权",
                    notificationGranted || Build.VERSION.SDK_INT < 33
                ) {
                    if (Build.VERSION.SDK_INT >= 33) {
                        notificationLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                    }
                }
            }
            item {
                PermissionCard(
                    "文件与存储",
                    "当前密钥库使用应用私有目录或 Root 专用目录，不需要申请广泛文件访问权限。使用 SAF 导入/导出时再按需授予目录访问权。",
                    "按需授权",
                    true
                ) { openAppDetails(context) }
            }
            item { Text("特殊权限与运行环境", style = MaterialTheme.typography.titleLarge) }
            item {
                PermissionCard(
                    "Root",
                    rootStatus,
                    if (checkingRoot) "检测中…" else "重新检测",
                    rootStatus.startsWith("已获得")
                ) { scope.launch { checkRoot() } }
            }
            item {
                PermissionCard(
                    "Shizuku",
                    if (rootAvailable) "当前无需：Root 已可用，Shizuku 作为无 Root 设备的备用执行方式。"
                    else "尚未接入 Shizuku API。后续会区分服务连接、普通 Shell 权限和 Root 权限。",
                    if (rootAvailable) "当前无需" else "打开 Shizuku",
                    rootAvailable,
                    neutral = rootAvailable
                ) { if (!rootAvailable) openPackageOrDetails(context, "moe.shizuku.privileged.api") }
            }
            item {
                PermissionCard(
                    "Termux",
                    when {
                        !termuxAvailable -> "未检测到 Termux keytool，或 Root 无法访问其安装目录。"
                        rootAvailable -> "已检测到 Termux 安装目录。由 Root 直接调用 keytool，不需要 RUN_COMMAND 权限。"
                        else -> "检测到 Termux，但当前没有 Root。Termux 直连执行暂不可用，后续可接入 Shizuku。"
                    },
                    if (checkingTermux) "检测中…" else "Root 检测 keytool",
                    termuxAvailable && rootAvailable
                ) {
                    if (!rootAvailable) {
                        termuxProbeStatus = "需要 Root 才能通过此执行后端调用 Termux。"
                    } else {
                        checkingTermux = true
                        termuxProbeStatus = "正在通过 Root 检测…"
                        scope.launch {
                            termuxProbeStatus = withContext(Dispatchers.IO) {
                                runCatching { termux.probe() }
                                    .fold({ "keytool 可用：" + it }, { "检测失败：" + (it.message ?: "未知错误") })
                            }
                            checkingTermux = false
                        }
                    }
                }
            }
            item {
                FeatureCard("Termux 检测结果", termuxProbeStatus)
            }
            item {
                TextButton(onClick = { openAppDetails(context) }) {
                    Text("打开 KeyForge 系统应用设置")
                }
            }
        }
    }
}

@Composable
private fun PermissionCard(
    title: String,
    description: String,
    actionLabel: String,
    granted: Boolean,
    neutral: Boolean = false,
    onAction: () -> Unit
) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Row(horizontalArrangement = Arrangement.SpaceBetween, modifier = Modifier.fillMaxWidth()) {
                Text(title, style = MaterialTheme.typography.titleMedium)
                Text(if (neutral) "当前无需" else if (granted) "已满足" else "需处理",
                    color = when {
                        neutral -> MaterialTheme.colorScheme.onSurfaceVariant
                        granted -> MaterialTheme.colorScheme.primary
                        else -> MaterialTheme.colorScheme.error
                    },
                    style = MaterialTheme.typography.labelMedium)
            }
            Text(description, style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant)
            OutlinedButton(onClick = onAction, enabled = actionLabel != "检测中…" && actionLabel != "当前无需") {
                Text(actionLabel)
            }
        }
    }
}

private fun isNotificationGranted(context: Context): Boolean =
    Build.VERSION.SDK_INT < 33 ||
        ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) ==
        PackageManager.PERMISSION_GRANTED

private fun openAppDetails(context: Context) {
    val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
        data = Uri.fromParts("package", context.packageName, null)
        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    }
    context.startActivity(intent)
}

private fun openPackageOrDetails(context: Context, packageName: String) {
    val launch = context.packageManager.getLaunchIntentForPackage(packageName)
    if (launch != null) context.startActivity(launch)
    else openAppDetails(context)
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
