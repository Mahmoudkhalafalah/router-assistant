package ra.sim

import java.net.HttpURLConnection
import java.net.URL
import ra.net.Http

/**
 * The JDK's small web server now and then resets a fresh connection before it reads the request (about 1 POST in 200).
 * The JDK's client repeats such a request by itself, but only for a body whose length was not fixed in advance.
 */
fun calmHttp(base: String) = Http(base, { Calm(it.openConnection() as HttpURLConnection) })

private class Calm(private val c: HttpURLConnection) : HttpURLConnection(c.url as URL) {
    override fun setRequestMethod(m: String) { c.requestMethod = m }
    override fun getRequestMethod(): String = c.requestMethod
    override fun setConnectTimeout(t: Int) { c.connectTimeout = t }
    override fun setReadTimeout(t: Int) { c.readTimeout = t }
    override fun setInstanceFollowRedirects(f: Boolean) { c.instanceFollowRedirects = f }
    override fun setUseCaches(u: Boolean) { c.useCaches = u }
    override fun setRequestProperty(k: String, v: String) = c.setRequestProperty(k, v)
    override fun setDoOutput(d: Boolean) { c.doOutput = d }
    override fun setFixedLengthStreamingMode(n: Int) {}
    override fun getOutputStream() = c.outputStream
    override fun getInputStream() = c.inputStream
    override fun getErrorStream() = c.errorStream
    override fun getResponseCode() = c.responseCode
    override fun getHeaderFields(): Map<String, List<String>> = c.headerFields
    override fun connect() = c.connect()
    override fun disconnect() = c.disconnect()
    override fun usingProxy() = c.usingProxy()
}
