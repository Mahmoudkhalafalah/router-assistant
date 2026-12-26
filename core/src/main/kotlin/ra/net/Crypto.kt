package ra.net

import java.math.BigInteger
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.PublicKey
import java.security.SecureRandom
import java.security.spec.RSAPublicKeySpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

object Crypto {
    private const val B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    val random = SecureRandom()

    fun hash(alg: String, b: ByteArray): ByteArray = MessageDigest.getInstance(alg).digest(b)
    fun sha256(s: String) = hash("SHA-256", s.toByteArray())
    fun sha256Hex(s: String) = hex(sha256(s))
    fun md5Hex(s: String) = hex(hash("MD5", s.toByteArray()))
    fun sha1Hex(s: String) = hex(hash("SHA-1", s.toByteArray()))
    fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray = Mac.getInstance("HmacSHA256").run { init(SecretKeySpec(key, "HmacSHA256")); doFinal(data) }

    fun hex(b: ByteArray): String = b.joinToString("") { "%02x".format(it) }
    fun unhex(s: String): ByteArray = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }

    // Written out because java.util.Base64 needs Android 8 and android.util.Base64 does not exist on a desktop.
    fun b64(b: ByteArray): String {
        val o = StringBuilder()
        var i = 0
        while (i < b.size) {
            val n = ((b[i].toInt() and 255) shl 16) or ((if (i + 1 < b.size) b[i + 1].toInt() and 255 else 0) shl 8) or (if (i + 2 < b.size) b[i + 2].toInt() and 255 else 0)
            o.append(B64[n shr 18]).append(B64[(n shr 12) and 63])
            o.append(if (i + 1 < b.size) B64[(n shr 6) and 63] else '=').append(if (i + 2 < b.size) B64[n and 63] else '=')
            i += 3
        }
        return o.toString()
    }
    fun unb64(s: String): ByteArray {
        val out = java.io.ByteArrayOutputStream(); var n = 0; var bits = 0
        for (c in s) {
            val v = when (c) { '-' -> 62; '_' -> 63; else -> B64.indexOf(c) }
            if (v < 0) { if (c == '=') break; if (c.isWhitespace()) continue; throw IllegalArgumentException("bad base64") }
            n = (n shl 6) or v; bits += 6
            if (bits >= 8) { bits -= 8; out.write((n shr bits) and 255) }
        }
        return out.toByteArray()
    }

    fun aesCbc(encrypt: Boolean, key: ByteArray, iv: ByteArray, data: ByteArray, padding: String = "PKCS5Padding"): ByteArray =
        Cipher.getInstance("AES/CBC/$padding").run { init(if (encrypt) Cipher.ENCRYPT_MODE else Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(iv)); doFinal(data) }

    fun rsaKey(modulusHex: String, exponentHex: String): PublicKey = KeyFactory.getInstance("RSA").generatePublic(RSAPublicKeySpec(BigInteger(modulusHex, 16), BigInteger(exponentHex, 16)))
    fun rsaKeyPem(pem: String): PublicKey = KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(unb64(pem.replace("\\n", "").replace(Regex("-----[A-Z ]+-----"), "").replace(Regex("\\s"), ""))))
    fun rsa(key: PublicKey, data: ByteArray): ByteArray = Cipher.getInstance("RSA/ECB/PKCS1Padding").run { init(Cipher.ENCRYPT_MODE, key); doFinal(data) }
    /** Textbook RSA of one block, for routers whose own page pads by itself (usually with zeros at the end). */
    fun rsaRaw(modulus: BigInteger, exponent: BigInteger, block: ByteArray): ByteArray {
        val size = (modulus.bitLength() + 7) / 8
        val r = BigInteger(1, block).modPow(exponent, modulus).toByteArray().dropWhile { it == 0.toByte() }.toByteArray()
        return ByteArray(size - r.size) + r
    }
    fun digits(n: Int) = buildString { repeat(n) { append('0' + random.nextInt(10)) } }
}
