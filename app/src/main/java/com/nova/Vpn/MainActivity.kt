package com.nova.vpn

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.*
import java.net.URL

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val prefs = getSharedPreferences("nova", MODE_PRIVATE)
        setContent { MaterialTheme(colorScheme = darkColorScheme()) { Surface(Modifier.fillMaxSize()) { App(prefs) } } }
    }

    @Composable
    fun App(prefs: android.content.SharedPreferences) {
        val scope = rememberCoroutineScope()
        var input by remember { mutableStateOf("") }
        var servers by remember { mutableStateOf(Parser.parseAny(prefs.getString("raw", "") ?: "")) }
        var sel by remember { mutableIntStateOf(prefs.getInt("sel", 0)) }
        var on by remember { mutableStateOf(BoxService.running) }
        var msg by remember { mutableStateOf("") }

        fun launch() {
            val s = servers.getOrNull(sel) ?: run { msg = "Выберите сервер"; return }
            startForegroundService(Intent(this, BoxService::class.java).setAction(BoxService.ACTION_START)
                .putExtra(BoxService.EXTRA_CONFIG, ConfigBuilder.build(s)))
            on = true; msg = "Подключение…"
        }
        val perm = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) {
            if (it.resultCode == Activity.RESULT_OK) launch()
        }
        LaunchedEffect(Unit) { while (true) { delay(1000); on = BoxService.running; BoxService.lastError?.let { msg = "Ошибка: $it" } } }

        Column(Modifier.padding(16.dp).statusBarsPadding(), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text("Nova VPN", style = MaterialTheme.typography.headlineMedium)
            OutlinedTextField(input, { input = it }, Modifier.fillMaxWidth(),
                label = { Text("Ссылка подписки или vless:// vmess:// trojan:// ss://") })
            Button({
                scope.launch {
                    val raw = withContext(Dispatchers.IO) {
                        runCatching { if (input.startsWith("http")) URL(input.trim()).readText() else input }.getOrElse { msg = "Ошибка загрузки: ${it.message}"; "" }
                    }
                    val list = Parser.parseAny(raw)
                    if (list.isNotEmpty()) { servers = list; sel = 0; prefs.edit().putString("raw", raw).putInt("sel", 0).apply(); msg = "Серверов: ${list.size}" }
                    else if (msg.isEmpty()) msg = "Серверы не найдены"
                }
            }, Modifier.fillMaxWidth()) { Text("Импортировать") }

            Button({
                if (on) startService(Intent(this@MainActivity, BoxService::class.java).setAction(BoxService.ACTION_STOP)).also { on = false; msg = "Отключено" }
                else VpnService.prepare(this@MainActivity)?.let { perm.launch(it) } ?: launch()
            }, Modifier.fillMaxWidth().height(56.dp),
                colors = ButtonDefaults.buttonColors(containerColor = if (on) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary)
            ) { Text(if (on) "ОТКЛЮЧИТЬ" else "ПОДКЛЮЧИТЬ") }
            if (msg.isNotEmpty()) Text(msg, style = MaterialTheme.typography.bodySmall)

            LazyColumn {
                itemsIndexed(servers) { i, s ->
                    Row(Modifier.fillMaxWidth().clickable { sel = i; prefs.edit().putInt("sel", i).apply() }.padding(vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically) {
                        RadioButton(sel == i, { sel = i; prefs.edit().putInt("sel", i).apply() })
                        Column { Text(s.name); Text(s.outbound.optString("type").uppercase(), style = MaterialTheme.typography.labelSmall) }
                    }
                }
            }
        }
    }
}
