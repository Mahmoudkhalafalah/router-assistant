package ra

/**
 * One phone, more than one home. Each home keeps its own router, sign-in, devices, history and rules, and the app uses those of the
 * Wi-Fi that the phone is on. The first home has no prefix, so everything saved by older versions belongs to it.
 */
class Homes(private val phone: Platform) : Platform by phone {
    /** Empty for the first home. */
    @Volatile var now: String = phone.read(NOW)?.trim('"')?.takeIf { it in all() } ?: ""
        private set

    fun all(): List<String> = listOf("") + phone.keys("h").mapNotNull { Regex("^(h\\d{1,3})/settings$").find(it)?.groupValues?.get(1) }.distinct().sortedBy { it.drop(1).toInt() }
    fun move(to: String) { now = to; phone.write(NOW, Json.str(to)) }
    /** The next free one. It exists once something is saved in it. */
    fun fresh(): String = "h" + ((all().mapNotNull { it.drop(1).toIntOrNull() }.maxOrNull() ?: 1) + 1)
    private fun at(home: String, key: String) = if (home.isEmpty() || key.startsWith("ui/")) key else "$home/$key"

    override fun read(key: String) = phone.read(at(now, key))
    override fun write(key: String, text: String?) = phone.write(at(now, key), text)
    override fun secret(key: String) = phone.secret(at(now, key))
    override fun setSecret(key: String, value: String?) = phone.setSecret(at(now, key), value)
    fun settings(home: String): Obj = phone.read(at(home, "settings"))?.let { try { Json.obj(it) } catch (e: JsonException) { null } } ?: emptyMap()
    fun shared(change: Map<String, Any?>) = phone.write("settings", Json.str(LinkedHashMap(settings("")).apply { putAll(change) }))

    companion object { const val NOW = "home-now" }
}
