package org.universalsoftware.keygate.net

import android.annotation.SuppressLint
import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.DataInputStream
import java.io.IOException
import java.io.InputStream
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.security.MessageDigest
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509TrustManager

/** The certificate is not the one of the QR code. */
class WrongCertificate : CertificateException("another certificate")

/**
 * Accepts exactly the certificate with this SHA-256 and checks nothing else about it: no name, dates or issuer. TLS itself
 * checks that the other end holds its key.
 */
// Stricter than the platform's: one certificate and no other. The certificate is self-signed, so no authority would do.
@SuppressLint("CustomX509TrustManager")
class Pinned(private val fingerprint: ByteArray) : X509TrustManager {
    override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
        val leaf = chain?.firstOrNull() ?: throw WrongCertificate()
        val got = MessageDigest.getInstance("SHA-256").digest(leaf.encoded)
        if (!MessageDigest.isEqual(got, fingerprint)) throw WrongCertificate()
    }

    override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) =
        throw CertificateException("no clients")

    override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
}

private const val MAX_FROM_PC = 2 * 1024 * 1024
private const val CHUNK = 16 * 1024

/**
 * One frame's payload: a length of 4 bytes, then that many. Never asks for zero bytes, which Android's TLS stream answers
 * only when more arrive (so `readNBytes`, which ends with such a read, hangs there), and reserves only as much as arrives.
 */
fun readFrame(input: InputStream): ByteArray {
    val length = DataInputStream(input).readInt()
    if (length < 0 || length > MAX_FROM_PC) throw IOException("frame too large")
    val payload = ByteArrayOutputStream(minOf(length, CHUNK))
    val chunk = ByteArray(CHUNK)
    while (payload.size() < length) {
        val read = input.read(chunk, 0, minOf(CHUNK, length - payload.size()))
        if (read < 0) throw IOException("cut off")
        payload.write(chunk, 0, read)
    }
    return payload.toByteArray()
}

/** One short connection of `docs/BRIDGE.md`. It is closed at its deadline whatever it is doing. */
class Bridge private constructor(private val socket: SSLSocket, private val alarm: Closeable) : Closeable {
    private val input = socket.inputStream

    /** The payload of the next frame. */
    fun read(): ByteArray = readFrame(input)

    fun write(frame: ByteArray) {
        socket.outputStream.write(frame)
        socket.outputStream.flush()
    }

    override fun close() {
        alarm.close()
        socket.close()
    }

    companion object {
        private val timer: ScheduledExecutorService = Executors.newSingleThreadScheduledExecutor { task ->
            Thread(task, "deadline").apply { isDaemon = true }
        }

        private val dnsPool = Executors.newCachedThreadPool { task ->
            Thread(task, "dns").apply { isDaemon = true }
        }

        private fun resolveAllBounded(host: String, timeoutMs: Int): List<InetAddress> {
            val future = dnsPool.submit<List<InetAddress>> { InetAddress.getAllByName(host).toList() }
            val all = try {
                future.get(timeoutMs.toLong(), TimeUnit.MILLISECONDS)
            } catch (e: java.util.concurrent.TimeoutException) {
                future.cancel(true)
                throw SocketTimeoutException("DNS lookup timed out")
            } catch (e: java.util.concurrent.ExecutionException) {
                throw (e.cause as? IOException) ?: IOException("DNS lookup failed", e.cause)
            }
            // Prefer IPv4 (bridge listens on IPv4) and skip un-scoped link-local IPv6 addresses returned by mDNS.
            val ipv4 = all.filterIsInstance<Inet4Address>()
            val ipv6 = all.filter { it !is Inet4Address && !it.isLinkLocalAddress }
            return (ipv4 + ipv6).ifEmpty { all }
        }

        fun open(address: String, port: Int, fingerprint: ByteArray, connectMs: Int, totalMs: Int): Bridge {
            val deadlineNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(totalMs.toLong())
            val candidates = resolveAllBounded(address, connectMs)
            var lastError: Exception? = null
            for (resolved in candidates) {
                val leftMs = TimeUnit.NANOSECONDS.toMillis(deadlineNs - System.nanoTime()).toInt()
                if (leftMs <= 0) break
                val plain = Socket()
                val alarm = timer.schedule({ plain.close() }, leftMs.toLong(), TimeUnit.MILLISECONDS)
                try {
                    plain.connect(InetSocketAddress(resolved, port), minOf(connectMs, leftMs))
                    plain.soTimeout = leftMs
                    val context = SSLContext.getInstance("TLSv1.3")
                    context.init(null, arrayOf(Pinned(fingerprint)), null)
                    val socket = context.socketFactory.createSocket(plain, "keygate", port, true) as SSLSocket
                    socket.enabledProtocols = arrayOf("TLSv1.3")
                    socket.startHandshake()
                    return Bridge(socket) { alarm.cancel(false) }
                } catch (e: Exception) {
                    alarm.cancel(false)
                    plain.close()
                    lastError = e
                }
            }
            throw lastError ?: SocketTimeoutException("connection timed out")
        }
    }
}
