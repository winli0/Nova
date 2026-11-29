package com.nova.vpn

import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import java.net.URI
import java.net.URLDecoder

data class Server(val name: String, val outbound: JSONObject)

object Parser {
    private fun b64(s: String): String {
        val t = s.trim().replace('-', '+').replace('_', '/')
        return String(Base64.decode(t + "=".repeat((4 - t.length % 4) % 4), Base64.DEFAULT))
    }

    /** Принимает: одну ссылку, список ссылок или содержимое подписки (plain/base64). */
    fun parseAny(text: String): List<Server> {
        var body = text.trim()
        if (!body.contains("://")) body = runCatching { b64(body) }.getOrDefault(body)
        return body.lines().mapNotNull { runCatching { parseLink(it.trim()) }.getOrNull() }
    }

    fun parseLink(l: String): Server? = when {
        l.startsWith("vless://") -> vless(l)
        l.startsWith("vmess://") -> vmess(l)
        l.startsWith("trojan://") -> trojan(l)
        l.startsWith("ss://") -> shadowsocks(l)
        else -> null
    }

    private fun q(u: URI): Map<String, String> = (u.rawQuery ?: "").split("&").filter { it.contains("=") }
        .associate { it.substringBefore("=") to URLDecoder.decode(it.substringAfter("="), "UTF-8") }

    private fun name(u: URI, def: String) = u.rawFragment?.let { URLDecoder.decode(it, "UTF-8") } ?: def

    private fun transport(type: String?, host: String?, path: String?, service: String?): JSONObject? = when (type) {
        "ws" -> JSONObject().put("type", "ws").put("path", path ?: "/")
            .apply { if (!host.isNullOrEmpty()) put("headers", JSONObject().put("Host", host)) }
        "grpc" -> JSONObject().put("type", "grpc").put("service_name", service ?: path ?: "")
        "httpupgrade" -> JSONObject().put("type", "httpupgrade").put("path", path ?: "/").put("host", host ?: "")
        else -> null
    }

    private fun tls(p: Map<String, String>, server: String): JSONObject? {
        val sec = p["security"]
        if (sec != "tls" && sec != "reality") return null
        val t = JSONObject().put("enabled", true).put("server_name", p["sni"] ?: p["host"] ?: server)
        if (p["allowInsecure"] == "1") t.put("insecure", true)
        p["alpn"]?.let { t.put("alpn", JSONArray(it.split(","))) }
        val fp = p["fp"]
        if (!fp.isNullOrEmpty() || sec == "reality")
            t.put("utls", JSONObject().put("enabled", true).put("fingerprint", fp ?: "chrome"))
        if (sec == "reality")
            t.put("reality", JSONObject().put("enabled", true)
                .put("public_key", p["pbk"] ?: "").put("short_id", p["sid"] ?: ""))
        return t
    }

    private fun vless(l: String): Server {
        val u = URI(l); val p = q(u)
        val o = JSONObject().put("type", "vless").put("tag", "proxy")
            .put("server", u.host).put("server_port", u.port).put("uuid", u.userInfo)
        p["flow"]?.takeIf { it.isNotEmpty() }?.let { o.put("flow", it) }
        tls(p, u.host)?.let { o.put("tls", it) }
        transport(p["type"], p["host"], p["path"], p["serviceName"])?.let { o.put("transport", it) }
        return Server(name(u, u.host), o)
    }

    private fun vmess(l: String): Server {
        val j = JSONObject(b64(l.removePrefix("vmess://")))
        val o = JSONObject().put("type", "vmess").put("tag", "proxy")
            .put("server", j.getString("add")).put("server_port", j.get("port").toString().toInt())
            .put("uuid", j.getString("id")).put("alter_id", j.optString("aid", "0").toIntOrNull() ?: 0)
            .put("security", j.optString("scy", "auto").ifEmpty { "auto" })
        if (j.optString("tls") == "tls") o.put("tls", JSONObject().put("enabled", true)
            .put("server_name", j.optString("sni").ifEmpty { j.optString("host").ifEmpty { j.getString("add") } }))
        transport(j.optString("net"), j.optString("host"), j.optString("path"), j.optString("path"))?.let { o.put("transport", it) }
        return Server(j.optString("ps", j.getString("add")), o)
    }

    private fun trojan(l: String): Server {
        val u = URI(l); val p = q(u)
        val o = JSONObject().put("type", "trojan").put("tag", "proxy")
            .put("server", u.host).put("server_port", u.port).put("password", u.userInfo)
        o.put("tls", tls(p + ("security" to (p["security"] ?: "tls")), u.host))
        transport(p["type"], p["host"], p["path"], p["serviceName"])?.let { o.put("transport", it) }
        return Server(name(u, u.host), o)
    }

    private fun shadowsocks(l: String): Server {
        val noFrag = l.removePrefix("ss://").substringBefore("#")
        val nm = l.substringAfter("#", "").let { if (it.isEmpty()) "" else URLDecoder.decode(it, "UTF-8") }
        val main = noFrag.substringBefore("?")
        val (cred, hp) = if (main.contains("@")) main.substringBeforeLast("@").let {
            (if (it.contains(":")) it else b64(it)) to main.substringAfterLast("@")
        } else b64(main).let { it.substringBeforeLast("@") to it.substringAfterLast("@") }
        val host = hp.substringBeforeLast(":"); val port = hp.substringAfterLast(":").toInt()
        val o = JSONObject().put("type", "shadowsocks").put("tag", "proxy").put("server", host)
            .put("server_port", port).put("method", cred.substringBefore(":")).put("password", cred.substringAfter(":"))
        return Server(nm.ifEmpty { host }, o)
    }
}
