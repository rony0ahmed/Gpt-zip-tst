package com.example.data

import android.content.Context
import android.provider.Settings
import android.util.Log
import com.example.license.LicenseDuration
import com.example.license.LicenseManager
import com.example.license.LocalLicenseRecord
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.TimeUnit

class SheetLicenseRepository(private val context: Context) {

    companion object {
        private const val TAG = "SheetLicense"
        
        // ⚠️ এখানে আপনার Apps Script Web App URL বসান
        const val SHEET_WEB_APP_URL = "https://script.google.com/macros/s/AKfycbwtZJsbz655veFrgWQy7RVrFgsqptg7bbMue02J5Rzm1hySUvus4_SusZJ0g8eiM0z38w/exec"
        
        // ⚠️ Apps Script-এ যে APP_SECRET এবং ADMIN_SECRET দিয়েছেন, সেটি এখানে বসান
        const val APP_SECRET = "app-8521790f0d84f256df6f0975"
        const val ADMIN_SECRET = "adm-7e431a9ccd736685560d4494"

        private val JSON_TYPE = "application/json; charset=utf-8".toMediaType()
    }

    private val client = OkHttpClient.Builder()
        .connectTimeout(15, TimeUnit.SECONDS)
        .readTimeout(25, TimeUnit.SECONDS)
        .followRedirects(true)
        .followSslRedirects(true)
        .build()

    fun getDeviceId(): String {
        return try {
            Settings.Secure.getString(context.contentResolver, Settings.Secure.ANDROID_ID)
                ?.takeIf { it.isNotBlank() && it != "9774d56d682e549c" }
                ?: java.util.UUID.randomUUID().toString()
        } catch (_: Exception) {
            java.util.UUID.randomUUID().toString()
        }
    }

    data class Result(val success: Boolean, val message: String, val record: LocalLicenseRecord? = null)
    data class GenResult(val success: Boolean, val message: String, val key: String? = null)
    
    data class RemoteKey(
        val key: String,
        val duration: String,
        val maxDevices: Int,
        val devices: List<String>,
        val status: String,
        val createdAt: String,
        val note: String
    )

    suspend fun activateKey(rawKey: String): Result = withContext(Dispatchers.IO) {
        val key = LicenseManager.normalizeKey(rawKey)
        if (key.isBlank()) return@withContext Result(false, "Enter a license key.")
        
        val deviceId = getDeviceId()
        val payload = JSONObject()
            .put("action", "activate")
            .put("appSecret", APP_SECRET)
            .put("keyCode", key)
            .put("deviceId", deviceId)
            .put("uid", "android-user")
            .put("email", "user@android.com")
            .put("expiresAtEpochMs", 0)

        when (val resp = post(payload)) {
            is Resp.Ok -> {
                if (resp.json.optBoolean("ok")) {
                    val lic = resp.json.getJSONObject("license")
                    val record = LocalLicenseRecord(
                        key = lic.getString("keyCode"),
                        durationCode = lic.getString("plan"),
                        activatedAtMs = System.currentTimeMillis(),
                        expiresAtMs = if (lic.optLong("expiresAtEpochMs") > 0) lic.optLong("expiresAtEpochMs") else null,
                        maxDevices = lic.optInt("maxDevices", 1),
                        deviceId = deviceId,
                        lastOnlineCheckMs = System.currentTimeMillis(),
                        serverStatus = lic.getString("status")
                    )
                    Result(true, "License Activated Successfully", record)
                } else {
                    Result(false, resp.json.optString("error", "Activation failed"))
                }
            }
            is Resp.Err -> Result(false, resp.message)
        }
    }

    suspend fun adminGenerateKey(
        duration: LicenseDuration,
        adminPin: String,
        note: String = ""
    ): GenResult = withContext(Dispatchers.IO) {
        val key = LicenseManager.generateKey(duration)
        val payload = JSONObject()
            .put("action", "create")
            .put("adminSecret", ADMIN_SECRET)
            .put("keyCode", LicenseManager.normalizeKey(key))
            .put("plan", duration.code)
            .put("durationDays", if (duration.durationMs != null) duration.durationMs / 86_400_000 else 0)
            .put("maxDevices", 1)
            .put("createdByUid", "admin")
            .put("note", note)

        when (val resp = post(payload)) {
            is Resp.Ok -> {
                if (resp.json.optBoolean("ok")) {
                    GenResult(true, "Key saved to Sheet", key)
                } else {
                    GenResult(false, resp.json.optString("error", "Failed to create key"))
                }
            }
            is Resp.Err -> GenResult(false, resp.message)
        }
    }

    suspend fun adminRevokeKey(rawKey: String, adminPin: String): GenResult =
        withContext(Dispatchers.IO) {
            val payload = JSONObject()
                .put("action", "revoke")
                .put("adminSecret", ADMIN_SECRET)
                .put("keyCode", LicenseManager.normalizeKey(rawKey))
            when (val resp = post(payload)) {
                is Resp.Ok -> if (resp.json.optBoolean("ok")) GenResult(true, "Key REVOKED", LicenseManager.normalizeKey(rawKey))
                else GenResult(false, resp.json.optString("error", "Failed"))
                is Resp.Err -> GenResult(false, resp.message)
            }
        }

    suspend fun adminListKeys(adminPin: String): Pair<Boolean, List<RemoteKey>> =
        withContext(Dispatchers.IO) {
            // Apps Script GET request for list
            val url = "$SHEET_WEB_APP_URL?action=list&adminSecret=$ADMIN_SECRET"
            try {
                val request = Request.Builder().url(url).get().build()
                client.newCall(request).execute().use { response ->
                    val text = response.body?.string().orEmpty()
                    if (!response.isSuccessful) return@withContext false to emptyList()
                    val json = JSONObject(text)
                    if (!json.optBoolean("ok")) return@withContext false to emptyList()
                    
                    val arr = json.optJSONArray("licenses") ?: JSONArray()
                    val list = mutableListOf<RemoteKey>()
                    for (i in 0 until arr.length()) {
                        val o = arr.optJSONObject(i) ?: continue
                        val devArr = o.optJSONArray("boundDeviceIds") ?: JSONArray()
                        val devices = (0 until devArr.length()).map { devArr.optString(it) }
                        list.add(
                            RemoteKey(
                                key = o.optString("keyCode"),
                                duration = o.optString("plan"),
                                maxDevices = o.optInt("maxDevices", 1),
                                devices = devices,
                                status = o.optString("status"),
                                createdAt = o.optLong("createdAt").toString(),
                                note = o.optString("note")
                            )
                        )
                    }
                    true to list
                }
            } catch (e: Exception) {
                Log.e(TAG, "list error", e)
                false to emptyList()
            }
        }

    private sealed class Resp {
        data class Ok(val json: JSONObject) : Resp()
        data class Err(val message: String) : Resp()
    }

    private fun post(payload: JSONObject): Resp {
        if (SHEET_WEB_APP_URL.contains("আপনার_Web_App_URL")) {
            return Resp.Err("Web App URL not set")
        }
        return try {
            val body = payload.toString().toRequestBody(JSON_TYPE)
            val request = Request.Builder()
                .url(SHEET_WEB_APP_URL)
                .post(body)
                .header("Content-Type", "application/json")
                .build()
            client.newCall(request).execute().use { response ->
                val text = response.body?.string().orEmpty()
                if (!response.isSuccessful) return Resp.Err("HTTP ${response.code}")
                val json = try { JSONObject(text) } catch (_: Exception) {
                    return Resp.Err("Invalid server response")
                }
                Resp.Ok(json)
            }
        } catch (e: Exception) {
            Log.e(TAG, "net", e)
            Resp.Err("Network: ${e.message}")
        }
    }
}
