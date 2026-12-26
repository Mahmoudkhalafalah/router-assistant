package ra.sim

import ra.*
import ra.net.Crypto
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.interfaces.RSAPrivateKey
import java.security.interfaces.RSAPublicKey
import javax.crypto.Cipher

/** The router's side of an RSA key. */
class SimRsa(bits: Int) {
    private val pair = KeyPairGenerator.getInstance("RSA").apply { initialize(bits) }.generateKeyPair()
    val size = bits / 8
    val n: String = (pair.public as RSAPublicKey).modulus.toString(16).padStart(size * 2, '0').uppercase()
    val e = "010001"
    private fun blocks(hex: String) = hex.also { require(it.isNotEmpty() && it.length % (size * 2) == 0) { "bad block length" } }.chunked(size * 2)
    private fun open(hex: String, pad: String) = blocks(hex).joinToString("") { b -> String(Cipher.getInstance("RSA/ECB/$pad").run { init(Cipher.DECRYPT_MODE, pair.private); doFinal(Crypto.unhex(b)) }) }
    fun pkcs1(hex: String) = open(hex, "PKCS1Padding")
    fun oaep(hex: String) = open(hex, "OAEPWithSHA-1AndMGF1Padding")
    /** Zeros at the end of a block are filler. */
    fun raw(hex: String) = blocks(hex).joinToString("") { b ->
        val k = pair.private as RSAPrivateKey
        val m = BigInteger(b, 16).modPow(k.privateExponent, k.modulus).toString(16).padStart(size * 2, '0')
        String(Crypto.unhex(m)).trimEnd('\u0000')
    }
}

/** A device in a simulated TP-Link. Counters are in bytes. */
class TpDev(val mac: String, val name: String, val ip: String, val type: String, var online: Boolean = true, val guest: Boolean = false, val down: Long = 0, val up: Long = 0) {
    var time = 0L; var rx = 0L; var tx = 0L
}

fun tpHouse() = listOf(
    TpDev("3c:24:25:24:30:79", "SERVER", "192.168.0.10", "wired", down = 100_000, up = 50_000),
    TpDev("f4:aa:bb:cc:dd:ee", "هاتف أحمد", "192.168.0.11", "5G", down = 1_000_000, up = 20_000),
    TpDev("da:12:34:56:78:9a", "UNKNOWN", "192.168.0.12", "2.4G", down = 5_000, up = 1_000), // private MAC and no name
    TpDev("a4:77:33:01:02:03", "Guest-Tab", "192.168.0.50", "2.4G", guest = true, down = 2_000, up = 2_000),
    TpDev("9c:5c:8e:00:11:22", "Old-Laptop", "192.168.0.13", "5G", online = false)
)

enum class LuciKind { CLASSIC, RSA_ONLY, SG, UNCLEAR }

/** An Archer with the LuCI interface. It checks signatures, encryption, token, cookie and Referer itself. */
class TpLinkArcherSim(val kind: LuciKind = LuciKind.CLASSIC, val password: String = "test-pass-1", val user: String = "admin", val extras: Boolean = true) : Sim() {
    private val pwKey = SimRsa(if (kind == LuciKind.RSA_ONLY) 2048 else 1024)
    private val signKey = SimRsa(if (kind == LuciKind.SG || kind == LuciKind.UNCLEAR) 512 else 1024)
    private val seq = 382829019L
    private class S(val stok: String, val auth: String, val key: String, val iv: String, val hash: String)
    private var s: S? = null

    val devices = tpHouse().toMutableList()
    var acOn = false; var acMode = "black"; var maxRules = 64
    val black = ArrayList<Pair<String, String>>()
    val wifi = linkedMapOf(
        "wireless_2g" to linkedMapOf("enable" to "on", "ssid" to "Home", "hidden" to "off", "encryption" to "psk", "psk_version" to "rsn", "psk_key" to "wifi-pass-1", "channel" to "auto", "current_channel" to "6", "htmode" to "40"),
        "wireless_5g" to linkedMapOf("enable" to "on", "ssid" to "Home_5G", "hidden" to "off", "encryption" to "psk", "psk_version" to "auto", "psk_key" to "wifi-pass-1", "channel" to "48", "current_channel" to "48", "htmode" to "80"),
        "guest_2g" to linkedMapOf("enable" to "off", "ssid" to "Home_Guest", "hidden" to "off", "encryption" to "none", "psk_version" to "rsn", "psk_key" to "")
    )
    /** Writes answer "success" but change nothing. */
    var ignoreWrites = false
    var refuse403 = false; var attemptsLeft = 10
    /** After a takeover: a plain 403 page, or the "timeout" answer. */
    var endWith403 = false
    var logins = 0; var reboots = 0; val writes = ArrayList<String>(); val asked = ArrayList<String>()

    fun advance(sec: Long) { for (d in devices) if (d.online) { d.time += sec; d.rx += d.down * sec; d.tx += d.up * sec } }
    init { advance(100) }
    /** Someone else signs in; the router keeps one session. */
    fun takeover() { s = S("other", "other", "0".repeat(16), "0".repeat(16), "") }

    private fun page(code: Int) = SimReply("<html>$code</html>", code)
    private fun json(o: Any?) = SimReply(Json.str(o), type = "application/json")
    private fun aes(enc: Boolean, k: String, i: String, t: ByteArray) = Crypto.aesCbc(enc, k.toByteArray(), i.toByteArray(), t)

    override fun handle(r: SimRequest): SimReply {
        val m = Regex("/cgi-bin/luci/;stok=([^/]*)/(.+)").matchEntire(r.path) ?: return page(404)
        if (r.method != "POST") return page(405)
        val (stok, path) = m.destructured; val form = r.query["form"] ?: return page(404)
        if (r.header("Referer") != "$base/webpages/index.html") return page(403)
        if (stok.isEmpty()) return door(r, path, form)
        val s = s
        if (s == null || stok != s.stok || r.cookies["sysauth"] != s.auth) return if (endWith403) page(403) else json(mapOf("success" to false, "errorcode" to "timeout"))
        if (!path.startsWith("admin/") || r.header("Origin").let { it != null && it != base }) return page(403) // Java on a desktop leaves Origin out
        val args: Map<String, String> = when (kind) {
            LuciKind.RSA_ONLY -> jsonArgs(r, r.body)
            LuciKind.CLASSIC -> {
                val f = strict(r.body); val data = f.getValue("data")
                check(signKey.pkcs1(f.getValue("sign")) == "h=${s.hash}&s=${seq + data.length}") { "bad signature" }
                jsonArgs(r, String(aes(false, s.key, s.iv, Crypto.unb64(data))))
            }
            else -> {
                val f = strict(r.body); val data = f.getValue("data")
                check(r.header("Content-Type") == "application/x-www-form-urlencoded")
                val key = "k=${s.key}&i=${s.iv}".toByteArray()
                val want = "h=${Crypto.sha256Hex(data)}&s=${seq + data.length}".chunked(53).joinToString("") { Crypto.hex(Crypto.hmacSha256(key, it.toByteArray())) }
                check(f.getValue("sign") == want) { "bad signature" }
                val down = SimRequest.decode(String(aes(false, s.key, s.iv, Crypto.unb64(data))))
                if (down.keys.any { it in r.query }) return sealed(mapOf("success" to false, "errorcode" to "no such callback"))
                check(r.query.keys.all { it == "form" || it == "operation" })
                r.query + down
            }
        }
        val a = answer(path.removePrefix("admin/") + "?form=" + form, args) ?: return sealed(mapOf("success" to false, "errorcode" to "no such callback"))
        return sealed(linkedMapOf("success" to true, "data" to a.first) + (a.second?.let { mapOf("others" to it) } ?: emptyMap()))
    }

    private fun strict(body: String): Map<String, String> = SimRequest.decode(body).also { check(it.keys == setOf("sign", "data")) { "unexpected body fields" } }

    private fun jsonArgs(r: SimRequest, body: String): Map<String, String> {
        check(r.header("Content-Type") == "application/json"); check(body.all { it.code < 128 })
        val b = Json.obj(body).mapValues { it.value.toString() }
        check(b == r.query - "form") { "address and body differ" }
        return b
    }

    private fun sealed(o: Any?): SimReply = if (kind == LuciKind.RSA_ONLY) json(o) else json(mapOf("data" to s!!.let { Crypto.b64(aes(true, it.key, it.iv, Json.str(o).toByteArray())) }))

    private fun door(r: SimRequest, path: String, form: String): SimReply {
        if (path == "device_config" && form == "config") {
            check(r.body == "operation=read")
            return json(mapOf("success" to true, "data" to mapOf("certification" to if (kind == LuciKind.SG) listOf("SG CLS L1 STAGE2") else emptyList())))
        }
        if (path != "login") return page(404)
        if (form == "keys" && r.query["operation"] == "read") return json(mapOf("success" to true, "data" to mapOf("mode" to "router", "username" to "", "password" to listOf(pwKey.n, pwKey.e))))
        if (form == "auth" && r.query["operation"] == "read") return json(mapOf("success" to true, "data" to mapOf("seq" to seq, "key" to listOf(signKey.n, signKey.e))))
        if (form != "login") return page(404)
        logins++
        val key: String; val iv: String; val args: Map<String, String>; var hashOk = true; val hash: String
        if (kind == LuciKind.RSA_ONLY) { key = ""; iv = ""; hash = ""; args = SimRequest.decode(r.body); check(args.keys == setOf("operation", "password")) } else {
            val f = strict(r.body); val data = f.getValue("data")
            val sign = SimRequest.decode(if (kind == LuciKind.CLASSIC) signKey.pkcs1(f.getValue("sign")) else signKey.oaep(f.getValue("sign")))
            check(sign.keys.toList() == listOf("k", "i", "h", "s") && sign["s"] == (seq + data.length).toString()) { "bad sign-in signature" }
            key = sign.getValue("k"); iv = sign.getValue("i"); hash = sign.getValue("h")
            hashOk = hash == if (kind == LuciKind.CLASSIC) Crypto.md5Hex(user + password) else Crypto.sha256Hex(user + password)
            args = SimRequest.decode(String(aes(false, key, iv, Crypto.unb64(data))))
            check(args["confirm"] == "true")
        }
        check(args["operation"] == "login")
        fun reply(o: Any?, headers: List<Pair<String, String>> = emptyList()) = Json.str(o).let { t -> SimReply(if (key.isEmpty()) t else Json.str(mapOf("data" to Crypto.b64(aes(true, key, iv, t.toByteArray())))), type = "application/json", headers = headers) }
        if (attemptsLeft > 0 && hashOk && pwKey.pkcs1(args.getValue("password")) == password) {
            val n = S(Crypto.digits(32), Crypto.digits(32), key, iv, hash); s = n
            return reply(mapOf("success" to true, "data" to mapOf("stok" to n.stok)), listOf("Set-Cookie" to "sysauth=${n.auth}; path=/cgi-bin/luci; HttpOnly"))
        }
        if (refuse403) return page(403)
        attemptsLeft = maxOf(0, attemptsLeft - 1)
        return reply(mapOf("success" to false, "errorcode" to "login failed", "data" to mapOf("failureCount" to 10 - attemptsLeft, "attemptsAllowed" to attemptsLeft)))
    }

    private fun blockedNow(d: TpDev) = acOn && acMode == "black" && black.any { it.first.equals(d.mac.replace(':', '-'), true) }

    /** Null: the router has no such form or operation. */
    private fun answer(form: String, a: Map<String, String>): Pair<Any?, Any?>? {
        val op = a["operation"]; asked += "$form $op"
        val change = op !in setOf("read", "load", "loadDevice")
        if (change) writes += "$form $op"
        val seen = devices.filter { it.online && !blockedNow(it) }
        fun row(d: TpDev) = mapOf("wire_type" to d.type, "macaddr" to d.mac.uppercase().replace(':', '-'), "ipaddr" to d.ip, "hostname" to d.name)
        when (form) {
            "status?form=all" -> {
                if (op != "read") return null
                val st = linkedMapOf<String, Any?>(
                    "lan_macaddr" to "06:e6:97:9e:23:f5", "wan_macaddr" to "d6:0b:40:57:da:60", "wan_ipv4_ipaddr" to "41.33.1.2", "wan_ipv4_conntype" to "pppoe", "wan_ipv4_uptime" to 86400,
                    "wan_ipv4_pridns" to "8.8.8.8", "wan_ipv4_snddns" to "0.0.0.0", "access_devices_wired" to seen.filter { it.type == "wired" }.map(::row),
                    "access_devices_wireless_host" to seen.filter { it.type != "wired" && !it.guest }.map(::row), "access_devices_wireless_guest" to seen.filter { it.guest }.map(::row)
                )
                if (extras) { st["mem_usage"] = 0.43; st["cpu_usage"] = 0.28 }
                for ((f, v) in wifi) for ((k, x) in v) if (extras || k == "enable") st["${f}_$k"] = x
                return st to null
            }
            "status?form=perf" -> return mapOf("mem_usage" to 0.5, "cpu_usage" to 0.1) to null
            "status?form=internet" -> return if (extras) mapOf("internet_status" to "connected") to null else null
            "firmware?form=upgrade" -> return if (op == "read") mapOf("model" to "Archer AX23", "hardware_version" to "Archer AX23 v1.0", "firmware_version" to "1.1.2 Build 20230101") to null else null
            "smart_network?form=game_accelerator" -> {
                if (!extras || op != "loadDevice") return null
                return devices.filter { !blockedNow(it) }.map { d ->
                    linkedMapOf<String, Any?>("mac" to d.mac.uppercase().replace(':', '-'), "deviceTag" to d.type, "isGuest" to d.guest, "ip" to d.ip, "deviceName" to d.name,
                        "downloadSpeed" to if (d.online) d.down else 0, "uploadSpeed" to if (d.online) d.up else 0, "onlineTime" to if (d.online) d.time + 0.25 else 0, "trafficUsage" to d.rx + d.tx) +
                        (if (d.type == "wired") emptyMap() else mapOf("signal" to -55, "txrate" to 866700, "rxrate" to 6000))
                } to null
            }
            "wireless?form=statistics" -> return if (op == "load") listOf(
                mapOf("mac" to "F4-AA-BB-CC-DD-EE", "type" to "5GHz", "rxpkts" to 1, "txpkts" to 2), mapOf("mac" to "1C-7A-BD-F7-20-0D", "type" to "5GHz", "rxpkts" to 1, "txpkts" to 2), mapOf("mac" to "02-7A-BD-F7-20-0D", "rxpkts" to 1)) to null else null
            "access_control?form=enable" -> { if (op == "write") { check(a["enable"] in setOf("on", "off")); if (!ignoreWrites) acOn = a["enable"] == "on"; return emptyMap<String, Any>() to null }; return mapOf("host_mac" to "02-00-00-00-00-A0", "enable" to if (acOn) "on" else "off") to null }
            "access_control?form=mode" -> return if (op == "read") mapOf("access_mode" to acMode) to null else null
            "access_control?form=black_list" -> return when (op) {
                "load" -> (if (black.isEmpty()) emptyMap<String, Any>() else black.map { mapOf(".type" to "black_list", "mac" to it.first, "name" to it.second, ".anonymous" to true) }) to mapOf("max_rules" to maxRules)
                "insert" -> { val n = Json.obj(a.getValue("new")); check(Regex("([0-9A-F]{2}-){5}[0-9A-F]{2}").matches(n.s("mac")!!)); if (!ignoreWrites) black.add(a.getValue("index").toInt(), n.s("mac")!! to n.s("name")!!); n to null }
                "remove" -> { val i = a.getValue("index").toInt(); check(black[i].first == a["key"]); if (!ignoreWrites) black.removeAt(i); listOf(mapOf("success" to true, "index" to a["index"], "key" to a["key"])) to null }
                else -> null
            }
            "system?form=reboot" -> { if (op != "write") return null; reboots++; s = s?.copyEnded(); return emptyMap<String, Any>() to null }
            "system?form=logout" -> return emptyMap<String, Any>() to null
        }
        val f = form.removePrefix("wireless?form="); val w = wifi[f] ?: return null
        if (op == "read") return (if (extras) w.toMap() else w.mapKeys { "${f}_${it.key}" }) to null
        if (op != "write") return null
        val fields = a - "operation" - "form"
        check(if (fields.size == 1 && "enable" in fields) true else fields.keys.all { it.startsWith(f + "_") }) { "wrong field names" }
        if (!ignoreWrites) for ((k, v) in fields) { val key = k.removePrefix(f + "_"); check(key in w) { "unknown field" }; w[key] = v; if (key == "channel" && v != "auto") w["current_channel"] = v }
        return emptyMap<String, Any>() to null
    }

    // The answer to a restart still has to be sealed with the old key, but the old token stops working.
    private fun S.copyEnded() = S("down", "down", key, iv, hash)
}
