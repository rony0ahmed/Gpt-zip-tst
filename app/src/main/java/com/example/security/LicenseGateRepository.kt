package com.example.security

import android.util.Base64
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.CacheControl
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONObject

interface RemoteLicenseTransport {
  suspend fun fetchText(url: String, isGitHubApi: Boolean): RemoteFetchResult
}

data class RemoteFetchResult(
  val code: Int,
  val body: String?,
  val error: Throwable? = null,
)

class OkHttpLicenseTransport : RemoteLicenseTransport {
  private val client: OkHttpClient by lazy {
    OkHttpClient.Builder()
      .cache(null)
      .connectTimeout(12, TimeUnit.SECONDS)
      .readTimeout(15, TimeUnit.SECONDS)
      .followRedirects(true)
      .followSslRedirects(true)
      .build()
  }

  override suspend fun fetchText(url: String, isGitHubApi: Boolean): RemoteFetchResult =
    withContext(Dispatchers.IO) {
      runCatching {
          val builder =
            Request.Builder()
              .url(url)
              .cacheControl(CacheControl.FORCE_NETWORK)
              .header("Cache-Control", "no-cache, no-store, max-age=0")
              .header("Pragma", "no-cache")
          if (isGitHubApi) {
            builder.header("Accept", "application/json")
          }
          client.newCall(builder.build()).execute().use { resp ->
            val raw = resp.body?.string()
            RemoteFetchResult(code = resp.code, body = raw)
          }
        }
        .getOrElse { err ->
          RemoteFetchResult(code = -1, body = null, error = err)
        }
    }
}

class LicenseGateRepository(
  private val identityProvider: DeviceIdentityProvider,
  private val integrityChecker: IntegrityChecker,
  private val transport: RemoteLicenseTransport = OkHttpLicenseTransport(),
) {

  fun currentDeviceHwid(): String = identityProvider.getPermanentHwid()

  suspend fun verifyLiveAccess(): GateUiState {
    val hwid = identityProvider.getPermanentHwid()

    // 1. Force Update Check (takes precedence over license unlock)
    when (val updateOutcome = checkForceUpdateLive()) {
      is UpdateFetchOutcome.Required -> {
        return GateUiState.ForceUpdate(hwid = hwid, updateInfo = updateOutcome.info)
      }
      is UpdateFetchOutcome.NotRequired -> {
        // Proceed to integrity & license check
      }
      is UpdateFetchOutcome.Error -> {
        return GateUiState.Locked(
          hwid = hwid,
          reason = LockReason.OFFLINE_OR_ERROR,
          detailMessage = "Unable to verify service status online. Connect to the internet and retry.",
        )
      }
    }

    // 2. Runtime Integrity & Anti-Tamper Check (off main thread for socket/maps checks)
    val integrity = kotlinx.coroutines.withContext(Dispatchers.IO) { integrityChecker.verifyEnvironment() }
    if (!integrity.isClean) {
      return GateUiState.Locked(
        hwid = hwid,
        reason = LockReason.TAMPERED,
        detailMessage = integrity.failureReason ?: "Security verification failed on this device.",
      )
    }

    // 3. Live Fail-Closed HWID Check against Userkey.txt (no local approval flag ever saved)
    val keyText =
      fetchUserKeysLive()
        ?: return GateUiState.Locked(
          hwid = hwid,
          reason = LockReason.OFFLINE_OR_ERROR,
          detailMessage = "Unable to verify license online. Connect to the internet and retry.",
        )

    val matched =
      keyText
        .lineSequence()
        .map { it.trim() }
        .any { line -> line.isNotEmpty() && line == hwid }

    return if (matched) {
      GateUiState.Unlocked(hwid = hwid, verifiedAtMs = System.currentTimeMillis())
    } else {
      GateUiState.Locked(
        hwid = hwid,
        reason = LockReason.UNREGISTERED,
        detailMessage = "This device is not registered in the license list yet.",
      )
    }
  }

  private sealed class UpdateFetchOutcome {
    data class Required(val info: ForceUpdateInfo) : UpdateFetchOutcome()
    data object NotRequired : UpdateFetchOutcome()
    data object Error : UpdateFetchOutcome()
  }

  private suspend fun checkForceUpdateLive(): UpdateFetchOutcome {
    val fallbackTelegram = RuntimeEndpointAssembler.buildTelegramFallbackUrl()
    val apiUrl = RuntimeEndpointAssembler.buildUpdateApiUrl()
    val apiRes = transport.fetchText(apiUrl, isGitHubApi = true)

    val rawJson: String? =
      when {
        apiRes.code == 200 && !apiRes.body.isNullOrBlank() -> decodeGitHubContentPayload(apiRes.body)
        apiRes.code == 404 -> {
          // Confirm on raw URL in case API cache lags, or treat 404 as absent update
          val rawUrl = RuntimeEndpointAssembler.buildUpdateRawUrl(System.currentTimeMillis())
          val rawRes = transport.fetchText(rawUrl, isGitHubApi = false)
          when {
            rawRes.code == 404 -> return UpdateFetchOutcome.NotRequired
            rawRes.code == 200 && !rawRes.body.isNullOrBlank() -> rawRes.body
            else -> return UpdateFetchOutcome.NotRequired
          }
        }
        else -> {
          val rawUrl = RuntimeEndpointAssembler.buildUpdateRawUrl(System.currentTimeMillis())
          val rawRes = transport.fetchText(rawUrl, isGitHubApi = false)
          when {
            rawRes.code == 404 -> return UpdateFetchOutcome.NotRequired
            rawRes.code == 200 && !rawRes.body.isNullOrBlank() -> rawRes.body
            else -> return UpdateFetchOutcome.Error
          }
        }
      }

    if (rawJson.isNullOrBlank()) return UpdateFetchOutcome.NotRequired
    val parsed = runCatching { JSONObject(rawJson) }.getOrNull() ?: return UpdateFetchOutcome.NotRequired
    val enabled = parsed.optBoolean("updateEnabled", false)
    if (!enabled) return UpdateFetchOutcome.NotRequired

    val telegramUrl =
      parsed.optString("telegramChannelUrl").trim().ifBlank { fallbackTelegram }
    val info =
      ForceUpdateInfo(
        updateEnabled = true,
        version = parsed.optString("version").trim().ifBlank { "Latest" },
        title = parsed.optString("title").trim().ifBlank { "Update Required" },
        message =
          parsed
            .optString("message")
            .trim()
            .ifBlank { "A mandatory update has been published. Join our Telegram channel for the latest release." },
        telegramChannelUrl = telegramUrl,
        forceJoinTelegram = parsed.optBoolean("forceJoinTelegram", true),
        updatedAt = parsed.optString("updatedAt").trim(),
      )
    return UpdateFetchOutcome.Required(info)
  }

  private suspend fun fetchUserKeysLive(): String? {
    val apiUrl = RuntimeEndpointAssembler.buildKeyApiUrl()
    val apiRes = transport.fetchText(apiUrl, isGitHubApi = true)
    if (apiRes.code == 200 && !apiRes.body.isNullOrBlank()) {
      decodeGitHubContentPayload(apiRes.body)?.let { return it }
    }

    val rawUrl = RuntimeEndpointAssembler.buildKeyRawUrl(System.currentTimeMillis())
    val rawRes = transport.fetchText(rawUrl, isGitHubApi = false)
    if (rawRes.code == 200 && rawRes.body != null) {
      return rawRes.body
    }
    return null
  }

  internal fun decodeGitHubContentPayload(apiJson: String): String? {
    val obj = runCatching { JSONObject(apiJson) }.getOrNull() ?: return null
    val contentB64 = obj.optString("content").replace("\n", "").replace("\r", "").trim()
    if (contentB64.isEmpty()) return null
    val encoding = obj.optString("encoding", "base64")
    if (!encoding.equals("base64", ignoreCase = true)) return contentB64
    return runCatching {
        String(Base64.decode(contentB64, Base64.DEFAULT), Charsets.UTF_8)
      }
      .getOrNull()
  }
}
